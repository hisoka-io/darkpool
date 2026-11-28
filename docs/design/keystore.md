# Keystore accounts

A keystore account lets a Howl user rotate or recover a spend key without moving a single note. A note's owner
commits to an account; the account's spend authority lives in one leaf of a separate keystore tree, and a proof
rewrites that leaf in place. The shape follows Privacy Pools v2 (`0xbow-io/privacy-pools-v2-monorepo` at `61fac03`,
`packages/contracts/src/contracts/Keystore.sol`): a stable account, a keystore tree of account leaves, a recency
window for superseded roots. Howl adds private (proof-driven) mutation, a rotation timelock, a recovery key that
can be a FROST guardian group, and a recovery-key change.

Live in this repository:

- Noir: `packages/circuits/keystore/keystore_lib` (hashes, tree, mutation rules, spend-side rule),
  `keystore_register`, `keystore_rotate`, with their `--optimized` Solidity verifiers.
- Solidity: `contracts/keystore/Keystore.sol` and `contracts/interfaces/IKeystore.sol`.
- TypeScript: `@hisoka/wallets/keystore` (hashes, transition rules, tree rebuilt from events, single-key signer)
  and `proveKeystoreRegister` / `proveKeystoreRotate` in `@hisoka/prover`.
- One golden vector pinned in all three languages (Noir `kat_tests.nr`, `wallets/src/__tests__/keystore.test.ts`,
  `evm-contracts/test/keystore/KeystoreRealProof.test.ts`), a real-proof lifecycle on a local chain, and stateful
  Foundry invariants for the recency window (`test/invariant/KeystoreInvariant.t.sol`).
- `planKeySweep` in `@hisoka/wallets/tx` for key-owned notes (section 5).

The next milestone is the spend side: v2 spend circuits that accept account-owned notes (section 6).

## 1. Accounts, leaves and the tree

```
account_id      = P2([ACCOUNT_DOMAIN, slot, acc_secret])
key_commit      = P2([KEY_DOMAIN, account_id, K.x, K.y])           spend key or scheduled key
recovery_commit = P2([RECOVERY_DOMAIN, account_id, R.x, R.y])      0 = no recovery key
leaf            = P2([LEAF_DOMAIN, account_id, nk_hash, version, spend_commit, recovery_commit,
                      pending_commit, pending_eta])
node            = P2([left, right, level])                          empty leaf 0, depth 20
```

`P2(x)` is `Poseidon2::hash(x, x.len())`. Domains are `keccak256(label) % BN254_Fr` with labels
`hisoka.keystore.{account,key,recovery,leaf}.v1`. The empty-tree root is
`0x16c0adee9d5bf5bf207a2a661b1e17b61c21079db759db2db4981ceeffc711e4`, pinned in Noir, TypeScript and Solidity.

- `account_id` commits to its slot. It is written once, by `register`, and every mutation copies it and `nk_hash`
  from the old leaf, so an account has exactly one leaf position and one nullifier-key commitment for life.
  A thief who learns `acc_secret` cannot reach the account's notes from another slot.
- `version` grows by one per mutation, so a slot never holds the same leaf twice and a root never returns. That
  makes every signed transition single-use and lets `supersededAt` be written once per root.
- Key commitments are salted with `account_id`, so one guardian group protecting many accounts, or one key reused
  across accounts, never links those accounts' events.
- `pending_commit` and `pending_eta` hold a scheduled key: from `pending_eta` on it is the only key that spends.
- Depth 20 holds 1,048,576 accounts. Because empty subtrees hash with their level, a depth-20 root is the
  leftmost node of a deeper tree; growing the tree is a verifier change, never a migration of leaves.

## 2. Mutations

Every mutation is one proof that rewrites the account's leaf from `old_root` to `new_root` at a public slot, and
every one publishes the new leaf's mutable fields (`version`, the three commitments, `pending_eta`). A holder of
the account statics (`account_id`, `nk_hash`) can therefore always open the current leaf from public data. This
matters in a theft: after a thief schedules its own key, the owner still opens its leaf (the thief's commitment
is public), so it can keep spending with the still-valid key until the eta and can overwrite the schedule.

| op           | signer         | effect                                                                |
| ------------ | -------------- | --------------------------------------------------------------------- |
| register     | none           | writes the first leaf into an empty slot; recovery key optional       |
| SCHEDULE     | live spend key | folds in a live scheduled key, schedules `new_commit` at `now + 48 h` |
| RECOVER      | recovery key   | `new_commit` becomes the spend key now; drops any schedule            |
| CANCEL       | recovery key   | drops a schedule that is still pending                                |
| SET_RECOVERY | recovery key   | `new_commit` becomes the recovery commitment                          |

- **One signature per mutation.** The rotate circuit verifies one Schnorr signature with the repository's
  in-circuit FROST verifier (`shared/src/multisig/frost.nr verify_frost_spend`, the BabyJubJub ciphersuite of the
  multisig notes). A cold key signs it alone (FROST with one signer, `signKeystoreAction`); a guardian group signs
  it with FROST. The same holds for the spend key, so a FROST group key can sit in the leaf as the spend key and a
  member change is one RECOVER or SCHEDULE.
- **The message binds the transition, not the root:**
  `P2([ACTION_KEYSTORE, chain_id, op, slot, old_leaf, new_leaf])`, with `ACTION_KEYSTORE` in the FROST action
  family. Another account's mutation changes the root, never this account's leaves, so a guardian signature
  survives contention and only the proof is redone (tested on chain). `chain_id` is a public input the contract
  compares with `block.chainid`.
- **Guardians recover without `acc_secret`.** Rotations read `account_id` from the old leaf; registration alone
  derives it from the slot. Guardians hold `(slot, account_id, nk_hash)` from setup and read the rest from events.
- **Contest semantics.** A live spend key may replace a schedule that is still pending, so an owner and a thief
  holding the same key contest each other and the delay restarts each time; the recovery key ends the contest.
  Once a scheduled key is live, CANCEL refuses ("recover instead"), so a guardian can never entrench a thief by
  cancelling late.
- **Recovery key changes** only by the current recovery key. A spend key can never add or change a recovery key:
  a thief holding the spend key would otherwise install its own guardian and take the account at once.
- **Registration carries no signature.** A registration proof lands only where the keystore's current root equals
  its old root (on another chain or keystore, only an identical history), and then writes the registrant's own
  leaf. A wrong key in it bricks only the registrant's own account.

Public inputs. Register: `[slot, old_root, new_root, leaf, spend_commit, recovery_commit]`. Rotate:
`[chain_id, slot, now, op, old_root, new_root, leaf, version, spend_commit, recovery_commit, pending_commit,
pending_eta]`.

## 3. The contract

`Keystore.sol` keeps `currentRoot` and `supersededAt[root]`. A mutation must name `currentRoot` as its old root
(design P: proof-updated root, serial mutations); a racing mutation forces a re-prove, never a loss of state.

- **Recency.** `isRecentRoot(root)`: the current root, always; a superseded root while
  `block.timestamp - supersededAt[root] < rootWindow`. A time window, not a count ring: a block of registrations
  can flush a ring of 64 roots for about $13, while a window cannot be flushed.
- **Time bounds.** A rotation's `now` lies within 15 minutes of the block either way: a backdated `now` would
  shorten the 48 h delay before a scheduled key activates. A spend's `now` lies in
  `[block.timestamp - rootWindow, block.timestamp + 15 min]` (`requireSpendable`): a scheduled key cannot activate
  early, and a spend proof may wait as long as its root stays recent.
- **Parameters.** `rootWindow` is set at deployment within `[15 min, 48 h]` (W at most T); the first deployment
  uses W = 6 h. The verifiers and the window are immutable.
- Every public input is checked below the BN254 scalar field before verification, so a reducing verifier cannot
  make one root into two storage keys.

## 4. Funds stay spendable, and recovery works through any pause

- The keystore is ownerless, unpausable and immutable. Its ABI is pinned by a test
  (`exposes no admin, pause or upgrade surface`), so adding an owner, a pause or an upgrade hook fails CI.
- The current root never expires (tested after 20 years idle). A wallet holding the account statics rebuilds its
  path from public `LeafWritten` events at any time, so a spend against the current root is always possible.
- DarkPool's pause covers DarkPool's entrypoints only. Keystore mutations run in their own contract, so a theft
  response (RECOVER) lands during any DarkPool pause. The rotation also lands before the pause lifts,
  and a retired key's roots expire W after the recovery, so a pause longer than W ends with the thief locked out.
- **Exits and the 72 h rule.** An exit of an account-owned note needs a recent keystore root. The keystore adds at
  most one path refresh (a public-data sync) and one re-prove (about half a second native) to any exit: an exit
  never depends on a stale keystore root, because the current one is always valid and always derivable from chain
  data. Under griefing (a mutation every block) a proof against root R stays valid for W after R is superseded.
  Pointing DarkPool at a different keystore is a governance upgrade under the 48 h timelock, inside the 72 h rule.
- If a keystore verifier ever needed replacing, spends continue against the frozen current root (every account
  keeps its keys) while a successor keystore seeded with that root is deployed. The seeded constructor is the
  milestone that lands with that runbook.

## 5. Design tensions resolved

**Offline wallets versus the 6 h window.** Note roots stay valid forever; superseded keystore roots stay valid for W.
The two pull apart only for pre-built proofs, and the design keeps them apart:

1. The current keystore root never expires, so an idle keystore never ages a wallet out.
2. A returning wallet refreshes its keystore path from `LeafWritten` events (32-byte leaf plus slot per mutation;
   about 32 MB for a full rebuild at a million accounts [estimate]). This is a public-data sync; the wallet fetches
   whole block ranges or uses Raven PIR, never a path by slot from a plain server (that reveals the slot).
3. Signatures never bind a keystore root. A keystore mutation signs its leaves; a v2 spend signs its action, whose
   message leaves the roots out. An offline or hardware signer signs once and the online prover attaches a fresh
   path when it submits. W bounds proof age, never signature age.
4. Only proofs built ahead of time live at most W: Kage intents and Nox-relayed or pre-proven
   transactions carrying a keystore root expire within W, or are re-proven. W = 6 h covers relay delays.

**Keystore versus batch sweep.** The typed owner slot keeps both. Key-owned notes (all v1 notes, and
v2 notes minted to a plain key address) rotate by a batch sweep (`planKeySweep`): one transfer per note to the new
key's address, largest first, about 1M gas each, racing anyone else who holds the old key. Joining first costs the
same number of transactions and secures nothing until the last one lands. Account-owned notes rotate in
place for one 0.86M-gas mutation however many notes the account holds, and recover lost or stolen keys through
the recovery key, which a sweep cannot do. Recommendation: wallets open a keystore account for every new v2
identity and keep the sweep for v1 notes and plain-key addresses.

**The self-mint owner pin.** With per-address blinds every change owner differs, so the pin binds
the account, never the owner hash: a change output of an account-owned note must open to the spender's
`account_id` and `NK.x` with a free blind (section 6). Cost about two permutations, about 160 gates per pinned
output [estimate: 79 to 80 gates per Poseidon2 permutation, measured on the keystore path]. Key-owned change keeps
the plain pin `owner_out == owner_in` (+1 to +2 gates [estimate]).

## 6. Plugging into note format v2

Note format v2 (`docs/design/note-format-v2.md` on the v2 branch) sets `owner = H_OWNER([AK.x, AK.y, NK.x])` with
64-bit capacity tags and spends by a Schnorr signature of `AK` over the action. The keystore plugs in as the
account kind of a typed owner slot, with no further note-format change:

```
key owner      = H_OWNER([AK.x, AK.y, NK.x])                tag hisoka.v2.owner          0x4d3bcac56a0adbe2
handle         = H_HANDLE([account_id, blind])              tag hisoka.v2.owner.handle   0x1de3a7bbfaa8ad1c
account owner  = H_OWNER_ACCOUNT([handle, NK.x])            tag hisoka.v2.owner.account  0x33d8ffe11c91006e
leaf.nk_hash   = NK.x
```

- An account address carries `handle`, `NK` and `V`. The payer computes the owner from `handle` and `NK.x`, so the
  payment output binds ciphertext word 4 (`NK.x`, which compliance needs for `c * NK`) exactly as a key address
  does, and the payer never sees `account_id`.
- A spend of an account-owned note proves, privately: the owner opens to `(account_id, blind, NK.x)`; `NK = nk * G`
  with `NK.x == leaf.nk_hash`, which fixes the nullifier key per account; `account_id` derives from
  `(slot, acc_secret)`; the leaf is in `ks_root`; `AK` is the key live at `now`
  (`keystore_lib::authorize_key`); the Schnorr signature of `AK` over the action, as for a key-owned note.
- The owner kind stays private: every v2 spend carries the public inputs `ks_root` and `now`, and the contract
  calls `IKeystore.requireSpendable(ks_root, now)` for every spend, so key-owned and account-owned spends look
  identical on chain. A key-owned spend passes the current root and the circuit leaves it unconstrained.
- Costs. Circuit: `authorize_key` (keystore leaf, key commitment, account id, the live-key rule and the 20-level
  path) measures +2,048 gates over a circuit that already pays the u64 range table, as every spend does (4,859
  against 2,811 for the same inputs without it). The v2 circuits, measured with a depth-20 keystore path added: withdraw 12,490 and transfer 15,405 gates stay at LOG_N 14;
  join reaches 17,044, 665 gates over LOG_N 14, so the join port is where the keystore saving work goes (the
  one-permutation tagged key commitment and one shared path for two notes of one account are the first two
  levers). Chain: `requireSpendable` as one cold external call costs
  5,470 gas (current root) or 7,749 (superseded), measured; inlined into DarkPool it would be about 2.2k / 4.5k
  [estimate] at the price of DarkPool bytecode, close to its EIP-170 budget, and of the structural pause separation
  in section 4.
- Curve. v2 moves keys to Grumpkin. The keystore rotate circuit then swaps `verify_frost_spend` (BabyJubJub) for
  the v2 Grumpkin Schnorr check (one two-point MSM) and its hashes for the v2 tagged sponge (the key commitment
  then absorbs in one permutation instead of two). The leaf layout, tree, contract, events and TypeScript tree
  stay as they are; the v2 keystore is a fresh `Keystore` deployment with the v2 verifiers.

## 7. Recovery model and passkeys (design)

- Recovery key: a cold key (one signer) or a FROST guardian group (t-of-n, the repository's FROST stack). Guardians
  learn `account_id`, never `acc_secret`, `nk` or any blind, so they can neither spend nor recognise notes.
- Timelock: a spend-key rotation takes 48 h, during which the recovery key can cancel it or recover outright.
- Viewing keys (`v`, `nk`) are account statics; the keystore rotates spend authority only. A leaked `nk` ends the
  privacy of that account's spends; the answer is a new account and a sweep.
- Multisig: a FROST group key as the spend key in the leaf; membership changes are one mutation.
- Passkeys (P-256): recommended as recovery or scheduling authority, never as the spend key, so spend circuits and
  the note format stay as they are. Two forms: an in-circuit secp256r1 check in a dedicated rotate circuit (about
  42,300 gates, LOG_N 16, paid only on the rare mutation), or the P256VERIFY precompile (EIP-7951 on Ethereum,
  RIP-7212 on several L2s [verify per target chain]) checking the passkey signature over the transition message on
  chain, with the circuit opening `recovery_commit` to the passkey's public key.

## 8. Wallet rules

- Register and rotate through Nox or a relayer, never from the depositing EOA: the slot of a mutation is public.
- Register before handing out any account address: an address names a slot through its account, and notes sent to
  an account whose slot someone else took first stay unspendable. Filling all 2^20 slots costs about $187k
  [estimate]; depth 24 multiplies that by 16 for +317 gates per spend.
- Round a spend's public `now` down to about an hour; it shows how long a proof waited. A rotation's `now` stays
  within 15 minutes of the chain.
- Re-sync keystore paths by full event sync or Raven PIR.

## 9. Measured (nargo 1.0.0, bb 5.3.0, solc 0.8.28 cancun, hardhat)

| item                                   | value                                                                             |
| -------------------------------------- | --------------------------------------------------------------------------------- |
| `keystore_register`                    | 3,731 gates, LOG_N 12 (247 ACIR opcodes)                                          |
| `keystore_rotate`                      | 12,094 gates, LOG_N 14 (4,991 ACIR opcodes)                                       |
| register transaction (real proof)      | 804,580 to 805,048 gas                                                            |
| rotate transaction (real proof, 4 ops) | 856,657 to 857,509 gas                                                            |
| `requireSpendable`, cold external call | 5,470 gas current root, 7,749 superseded                                          |
| `Keystore` deployed bytecode           | 2,601 bytes (optimizer runs 1; runs 200 costs 68 bytes and 23 gas more per check) |
| verifiers                              | 16,305 bytes (register), 16,856 bytes (rotate)                                    |
| DarkPool                               | unchanged, 19,788 bytes                                                           |
