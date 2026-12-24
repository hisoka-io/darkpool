# Keystore accounts

A keystore account lets a Howl user rotate or recover a spend key without moving a single note. A note's owner
commits to an account; the account's spend authority lives in one leaf of a separate keystore tree, and a proof
rewrites that leaf in place. The shape follows Privacy Pools v2 (`0xbow-io/privacy-pools-v2-monorepo` at `61fac03`,
`packages/contracts/src/contracts/Keystore.sol`): a stable account, a keystore tree of account leaves, a recency
window for superseded roots. Howl adds private (proof-driven) mutation, a rotation timelock, a recovery key that
can be a FROST guardian group, and a recovery-key change.

In this repository:

- Solidity: `contracts/keystore/Keystore.sol` and `contracts/interfaces/IKeystore.sol`, with stateful Foundry
  invariants for the recency window (`test/invariant/KeystoreInvariant.t.sol`).
- `planKeySweep` in `@hisoka/wallets/tx` for key-owned notes (section 5).
- circom: the keystore library and the spend rule in `packages/circuits-circom/circuits/lib` (`keystore.circom`,
  `spend.circom`) and the `keystore_register` and `keystore_rotate` circuits beside it, on Jubjub and the note
  format's tagged sponge.
- TypeScript: hashes, mutation rules, the tree rebuilt from events and the signer in `@hisoka/wallets/keystore`.
- Golden vectors pinned in the circuit tests, TypeScript and Solidity: the account id, the key and recovery commitments, the
  registered and scheduled leaves and roots, the signed message, the empty root and the account owner (Solidity
  recomputes them with `NoteLib.taggedHash` in `test/note-lib.test.ts`). The recovered and cancelled leaves and
  roots are pinned in the circuit tests and TypeScript.

Every spend circuit accepts both owner kinds (section 6). The pool's `requireSpendable` call and the keystore
verifiers land with the pool wiring.

## 1. Accounts, leaves and the tree

```
account_id      = H_KS_ACCOUNT([slot, acc_secret])
key_commit      = H_KS_KEY([account_id, K.x, K.y])                 spend key or scheduled key
recovery_commit = H_KS_RECOVERY([account_id, R.x, R.y])            0 = no recovery key
leaf            = H_KS_LEAF([account_id, version, spend_commit, recovery_commit,
                             pending_commit, pending_eta])
node            = Poseidon2([left, right, level])                  empty leaf 0, depth 20
```

`H_X` is the note format's tagged sponge (`docs/design/note-format.md` section 3: a 64-bit tag in the capacity
word, the top 8 bytes of `keccak256(label)`), with labels `hisoka.keystore.account`, `hisoka.keystore.key`,
`hisoka.keystore.recovery`, `hisoka.keystore.leaf` and `hisoka.keystore.msg` (the signed message, section 2). The node
is the note tree's untagged node: a leaf is a tagged hash, so no leaf equals a node. The empty-tree root
`0x1855bba4cb537fe17de67c011bc7ec7e1df765bb8cd3f75c9ee3c20d672f1f7f` depends on the node alone (every leaf of the
empty tree is 0) and is pinned in the circuit tests (`keystore_register.test.ts` and the tree vectors), TypeScript (`keystore/constants.ts`,
recomputed by `KeystoreTree.create`) and Solidity (`Keystore.EMPTY_ROOT`, compared with the TypeScript tree by
`Keystore.test.ts`).

- `account_id` commits to its slot. It is written once, by `register`, and every mutation copies it from the old
  leaf, so an account has exactly one leaf position for life. The leaf names no nullifier point (section 6).
  A thief who learns `acc_secret` cannot reach the account's notes from another slot.
- `version` grows by one per mutation, so a slot never holds the same leaf twice and a root never returns. That
  makes every signed transition single-use and lets `supersededAt` be written once per root.
- Key commitments are salted with `account_id`, so one guardian group protecting many accounts, or one key reused
  across accounts, never links those accounts' events.
- `pending_commit` and `pending_eta` hold a scheduled key, which takes over from `pending_eta`. A SCHEDULE and a
  RECOVER both write it, so a recovered key waits the same 48 h. The hand-over overlaps with the stored key for up
  to W plus 15 minutes (section 3, time bounds).
- Depth 20 holds 1,048,576 accounts. Because empty subtrees hash with their level, a depth-20 root is the
  leftmost node of a deeper tree; growing the tree is a verifier change, never a migration of leaves.

## 2. Mutations

Every mutation is one proof that rewrites the account's leaf from `old_root` to `new_root` at a public slot, and
every one publishes the new leaf's mutable fields (`version`, the three commitments, `pending_eta`). A holder of
the account's slot and `account_id` can therefore always open the current leaf from public data. This
matters in a theft: after a thief schedules its own key, the owner still opens its leaf (the thief's commitment
is public), so it can keep spending with the still-valid key until the eta and can cancel or overwrite the
schedule. After a RECOVER the owner likewise opens its leaf, keeps spending until the eta and can cancel.

| op           | signer         | effect                                                                |
| ------------ | -------------- | --------------------------------------------------------------------- |
| register     | none           | writes the first leaf into an empty slot; recovery key optional       |
| SCHEDULE     | live spend key | folds in a live scheduled key, schedules `new_commit` at `now + 48 h` |
| RECOVER      | recovery key   | the same transition as SCHEDULE: `new_commit` takes over in 48 h      |
| CANCEL       | live spend key | drops a schedule (a recovery or a rotation) that is still pending     |
| SET_RECOVERY | recovery key   | `new_commit` becomes the recovery commitment                          |

- **One signature per mutation.** The rotate circuit verifies one Schnorr signature with the in-circuit
  Schnorr check every spend uses (FROST-GRUMPKIN-POSEIDON2-v1, on Jubjub). A cold key signs it alone (FROST with one signer,
  `signKeystoreAction`); a guardian group signs it with FROST. The same holds for the spend key, so a FROST group key can sit in the leaf as the spend key and a
  member change is one RECOVER or SCHEDULE.
- **The message binds the transition, not the root:**
  `H_KS_MSG([chain_id, op, slot, old_leaf, new_leaf])`; its tag separates it from every spend message. Another account's mutation changes the root, never this account's leaves, so a guardian signature survives
  contention and only the proof is redone at the signed time (tested on chain). `chain_id` is a public input the
  contract compares with `block.chainid`. The message binds the chain, and the leaves bind the instance: two
  keystores hold the same leaf only when one is seeded from the other (section 4), and there a signed transition
  also lands on the successor, a SCHEDULE or a RECOVER within 15 minutes of its signed time (the retired instance is
  no longer read by DarkPool). A fresh deployment of the keystore has different leaves.
- **Guardians recover without `acc_secret`.** Rotations read `account_id` from the old leaf; registration alone
  derives it from the slot. Guardians hold `(slot, account_id)` from setup and read the rest from events.
- **Contest semantics.** Every pending key, scheduled or recovered, waits 48 h, and the live spend key may cancel
  it or replace it with its own schedule until its eta. A RECOVER likewise replaces any schedule that is not yet
  live. Once a pending key is live, CANCEL refuses ("scheduled key already live"): the pending key is then the live
  spend key and acts for the account.
- **RECOVER answers a lost key; CANCEL answers a recovery or rotation the owner did not want.** A lost spend key
  cannot cancel, so a RECOVER completes after 48 h. A hostile or stolen recovery key gains nothing while the owner
  watches: the owner cancels each RECOVER within its 48 h. The trade-off is availability against a stolen spend
  key: whoever holds the live spend key can cancel every recovery, so recovery serves a lost key, and a stolen
  spend key is answered by a sweep to a fresh account (section 7).
- **Recovery key changes** only by the current recovery key. A spend key can never add or change a recovery key:
  a thief holding the spend key would otherwise install its own guardian and take the account at once.
- **Registration carries no signature.** A registration proof lands wherever the keystore's current root equals
  its old root, and then writes the registrant's own leaf. A wrong key in it bricks only the registrant's own
  account. Every fresh deployment starts at the empty root, so the first registration on one deployment also fits
  any other fresh deployment of the same circuits. Wallets therefore use a fresh slot and `acc_secret` per chain and
  per deployment: a replayed registration then holds only the registrant's own keys for an account it never uses.

Public inputs. Register: `[slot, old_root, new_root, leaf, spend_commit, recovery_commit]`. Rotate:
`[chain_id, slot, now, op, old_root, new_root, leaf, version, spend_commit, recovery_commit, pending_commit,
pending_eta]`.

## 3. The contract

`Keystore.sol` keeps `currentRoot` and `supersededAt[root]`. A mutation must name `currentRoot` as its old root
(design P: proof-updated root, serial mutations). Under honest load a racing mutation costs one re-prove, the
signature carries over, and one mutation lands per block.

- **Recency.** `isRecentRoot(root)`: the current root, always; a superseded root while
  `block.timestamp - supersededAt[root] < rootWindow`. A time window, not a count ring: a block of registrations
  can flush a ring of 64 roots for about $13 [estimate], while a window cannot be flushed.
- **Time bounds.** A rotation's `now` lies within 15 minutes of the block either way, so a backdated `now` shortens
  the 48 h delay by at most 15 minutes. A spend's `now` lies in
  `[block.timestamp - rootWindow, block.timestamp + 15 min]` (`requireSpendable`), so a spend proof dated while its
  root was current may wait as long as that root stays recent. Together they set the hand-over
  of a rotation scheduled in a block at time `T`, with `eta` within 15 minutes of `T + 48 h`: in block time the
  scheduled key spends from `eta - 15 min` (no earlier than `T + 48 h - 30 min`), and the key it replaces spends
  until `eta + W` (a proof dated before `eta` against the then-current root, landed up to W later). A superseded
  root vouches only for the times it was current: `requireSpendable` takes a proof time at most 15 minutes past the
  root's supersession. A CANCEL (or a replacing SCHEDULE or RECOVER) that lands before `eta - 15 min` therefore
  stops the pending key for good, even from roots that still hold it. The same 15 minutes sit after the eta: until
  block time `eta + 15 min` a rotation proof dated before the eta still treats the replaced key as live, so that key
  can CANCEL or overwrite the hand-over in that tail. A rotation or a recovery is a hand-over with that overlap;
  moving away from a key that may have leaked is a sweep.
- **W at most T.** `rootWindow <= ROTATION_DELAY` keeps the overlap (`eta - 15 min` to `eta + W`) no longer than the
  delay that announced it, for a rotation and a recovery alike. The owner's cancel window is the full delay up to
  `eta - 15 min` whatever W is, because of the supersession bound above.
- **Contention and censorship.** Every mutation advances the one root, so a funded party can make a chosen mutation
  revert by landing another one ahead of it in the same block: a registration into a fresh slot or a rotation of its
  own account, 293k to 343k gas per block held (section 9). The cost scales with the target chain: that gas at its gas price in every block, so a chain
  with 2-second blocks takes six times the blocks of a 12-second chain for the same hold. Spends and exits stay open
  throughout: a spend proof dated while its root was current stays valid for W
  after that root is superseded and the current root never expires, so the 72 h exit rule holds under censorship.
  What censorship delays is account control: an owner CANCEL until the pending key's eta, a RECOVER for as long as
  the attacker keeps paying. Holding back an owner's CANCEL for a recovery's whole 48 h costs the attacker that gas
  in each of those blocks: 14,400 blocks on a 12-second chain, 86,400 on a 2-second chain. The attacker can pre-prove
  a chain of mutations of its own account, so the owner wins a block only with a proof against that block's head:
  the CANCEL signature binds leaves, not the root, so after one signature any prover re-proves it per block (the
  rotate circuit proves in under a second with the native prover on a desktop), and a client prover slower than
  one block hands the race to the attacker. Guardian operations and theft responses therefore go through private
  submission (Nox or a relayer bundle) with a priority fee and a prover that keeps up with the block time (section
  8): an attacker then has to outbid them blind in every block. If the CANCEL has still not landed close to the
  eta, the wallet sweeps account-owned notes to a key-owned address or to an account registered beforehand
  (section 8), which keeps the funds safe whatever the contention. A contract-stored leaf tree, where a mutation proves
  against any recent root and the contract rewrites the leaf, lifts the one-mutation-per-block bound at about 1.4M
  gas per mutation [estimate]; it is the next step if contention shows on chain.
- **Parameters.** `rootWindow` is set at deployment within `[15 min, 48 h]` (W at most T); the first deployment
  uses W = 6 h. The verifiers and the window are immutable.
- Every public input is checked below the BLS12-381 scalar field before verification, so a reducing verifier cannot
  make one root into two storage keys.
- **Monitoring signal.** Everything a watcher needs is in
  `LeafWritten(slot, op, leaf, version, spendCommit, recoveryCommit, pendingCommit, pendingEta, newRoot)`. Per
  account: an event for the wallet's slot with `op = 1` (RECOVER) that the wallet did not request is a pending
  recovery, and `pendingEta` is when it takes over; the owner answers with a CANCEL (`op = 2`) before
  `pendingEta - 15 min`. Global: one `LeafWritten` per block from slots the watcher does not recognise, sustained
  while its own mutation reverts with `StaleKeystoreRoot`, is contention on the single root; its cost to the sender
  is 293k to 343k gas per block (section 9), and it delays account control only, since spends and exits keep the
  current and recent roots.

## 4. Funds stay spendable, and recovery works through any pause

- The keystore is ownerless, unpausable and immutable. Its ABI is pinned by a test
  (`exposes no admin, pause or upgrade surface`), so adding an owner, a pause or an upgrade hook fails CI.
- The current root never expires (tested after 20 years idle). A wallet holding the account statics rebuilds its
  path from public `LeafWritten` events, so a spend against the current root is always possible. The keystore keeps
  its leaves in the event log, so the rebuild reads a node or archive that serves the log back to the keystore's
  deployment, or Raven PIR over the same data; a checkpointed path sync, which resumes from a recent published
  checkpoint, is the next wallet milestone for wallets away longer than their provider's log retention.
- DarkPool's pause covers DarkPool's entrypoints only. Keystore mutations run in their own contract, so a theft
  response (a CANCEL or a RECOVER) can land during any DarkPool pause (subject to the contention bound in
  section 3), and a recovery's 48 h runs during the pause too.
- **Exits and the 72 h rule.** Every exit carries a keystore root and the pool checks it, for both owner kinds; both
  kinds pass the root of the wallet's last keystore sync (section 8), which a key owner's proof leaves
  unconstrained. The keystore adds at most one path refresh (a public-data sync, account owners only) and one
  re-prove to any exit: an exit never needs a root newer than the chain head, because the current one is always
  valid, always readable from chain and never expires, and a root the chain has not written is never accepted
  (tested at the keystore: `the head root an exit reads stays spendable while a mutation races it`; the pool's
  hatch test lands with the pool wiring). Under griefing (a mutation every block) a proof dated while root R was
  current stays valid for W after R is superseded. Pointing DarkPool at a different keystore for good is a
  governance upgrade under the 48 h timelock, and in-flight proofs re-prove against the new keystore's current root
  (the timelock announcement is the notice). For one closure episode the security council can switch spends to the
  standby keystore that governance set in the verifier registry under the addition delay floors (after the kernel
  freeze, an announcement 30 days ahead); the council chooses when, never which keystore. The verifier registry
  fails the pool over only to a SeededKeystore that continues the pool's keystore, whatever the age of its seed. The
  standby carries every key mutation up to its seed; the mutations since the seed are absent from it for the rest of
  the episode, up to 72 h, so a schedule cancelled in that span can go live and a rotated-out key spends again there,
  cases `requireSpendable` refuses on the live keystore. The security council keeps a refreshable standby current
  through the registry's `refreshStandbyKeystore()`, with no delay: the registry deploys a successor with the
  standby's verifiers and window, seeded at the keystore's root at the call, so the council chooses no code and no
  root, and its cadence bounds what a failover undoes. A refresh is refused while a closure episode or a freeze runs
  and from a cryptographic emergency declaration on, the times the newest roots may be forged ones. A standby the
  governor sets as not refreshable, such as one seeded at the last honest root, stays until the governor
  replaces it.
  After the kernel freeze an implementation upgrade can no longer repoint the pool, so the governor adopts that
  standby for good through the registry's `adoptStandbyKeystore`, again announced 30 days ahead; the adoption ends a
  running failover.
- **Which root an adoption takes.** A refreshable standby is adopted at the root the pool's keystore holds when the
  adoption executes: the registry deploys a successor with the standby's verifiers and window there, so every
  registration, rotation, recovery and cancel of the 30 days stays in force and each slot keeps its account. While a
  closure episode or a freeze runs that adoption is refused, and the same timelock call executes once both are over,
  so a pause or a freeze delays it and never decides which keys are live. A failover to that standby, or an emergency
  declaration, does decide it: a key change only the live keystore took is then lost. The announced contract itself is
  adopted, at its own root and also during an episode or a freeze, in three cases: the governor pinned it (set it as
  not refreshable), a cryptographic emergency was ever declared, or that same standby has served a failover, whether
  or not the episode has ended. A key change the live keystore took after that contract's seed is then absent from it, so
  a key replaced in that time spends again there and an account registered in that time is missing.
- **What the governor does after an incident.** The registry cannot tell a forged root from an honest one. With no
  declaration, no failover and no pin, an adoption takes the live root as soon as a pause or a freeze is over; and a
  refreshable standby set after another one served a failover is adopted at the live root too. So after any keystore
  incident the governor sets the standby as not refreshable. It does the same whenever the standby's code, its
  predecessor or its seed matters: an adoption of a refreshable one keeps only its verifiers and its window, in a
  SeededKeystore the registry deploys.
- **What a wallet does while the announced contract will be adopted.** From the announcement of a pinned standby, or
  from an emergency declaration, the wallet lands on the standby every key change of its account since that contract's
  seed, the ones made before the announcement or the declaration included, and every later one on both keystores when
  it makes it. A CANCEL and a SET_RECOVERY keep their signatures while the leaf they rewrite is the one they signed; an
  earlier SCHEDULE or RECOVER is signed again and waits its 48 hours again there, so the wallet does this at once and
  not at the end of the notice. A new SCHEDULE or RECOVER takes one signature and one proof per keystore, both inside
  the 15 minutes around its `now`. An account registered after the seed moves its notes to a key address before the
  adoption executes, or registers the same slot and secret on the standby.
- **Gas.** The adoption of a refreshable standby deploys a contract: about 0.76M gas for the timelock's call, against
  about 0.1M for a pinned one [measured with stub verifiers].
- **What the governor does around an adoption.**
  1. Before announcing: call `registerVerifier()`, `rotateVerifier()` and `rootWindow()` on a refreshable standby and
     compare the answers with the ones wanted. `setStandbyKeystore` checks only that the address holds code. A refreshable
     standby that does not answer can be neither refreshed nor adopted, unless a declaration stands or it has served a
     failover: then, as when it is pinned, the named contract is adopted as it is, whatever it answers. So make the same
     check on a standby to be pinned, and once more right before executing in those three cases, and execute only when
     it passes.
  2. An adoption clears the standby, and a new one waits its own 30 days: until then `failoverKeystore` and
     `refreshStandbyKeystore` revert `NoStandbyKeystore`, and a keystore fault meets only the closure episodes. So
     announce `setStandbyKeystore(template, true)` together with the adoption, `template` being a deployed `Keystore`
     with the wanted verifiers and window.
  3. Right before executing: replay `LeafWritten` up to the live root and check every change, since the adoption takes
     that root as it stands. Send the execution through a private channel, so nobody can place a change of their own
     between the check and the adoption; compare the adopted contract's `seedRoot()` with the checked root after.
  4. Execute `setStandbyKeystore(template, true)` right after the adoption, and the council calls
     `refreshStandbyKeystore()` at once: the pool then has a standby seeded from the adopted keystore, which the council
     can fail over to in the same hour.
- **Refreshes during the notice.** The announced call names the standby's address, so a council refresh in the notice
  makes the call revert and the governor announces the new address for another 30 days. The council therefore refreshes
  before the announcement and holds further refreshes until the adoption executes, unless it needs a fresher standby
  for a failover.
- **The one exception to the 72 h exit budget.** After the kernel freeze, a keystore that starts refusing spends
  holds exits for the time from the fault to the council's failover (detection), and, when the adoption outlasts
  one closure episode, for the cooldowns between failover episodes until it executes. Every hold inside an episode
  counts against the shared budget; detection time and those cooldowns do not. Before the freeze an implementation
  upgrade under the 48 h timelock ends the hold.
- **Verifier replacement.** The keystore is immutable and its root cannot be frozen, so a soundness bug in a
  keystore verifier is answered by a successor. Key-owned notes are unaffected throughout. For account-owned notes,
  a forged mutation can supersede the root every block, and the last honest root R* stays spendable for W after its
  supersession by proofs dated no later than 15 minutes past that supersession (section 8, the spend time rule).
  Runbook: (1) find the first `LeafWritten` the honest circuits could not have produced; R* is the `newRoot` of the
  event before it, a replay of public data anyone can check; (2) deploy a successor seeded with R* and fixed
  verifiers; (3) repoint DarkPool under the 48 h timelock (after the kernel freeze: set it as the registry's standby,
  fail over to it and adopt it, each addition announced 30 days ahead, the standby set as not refreshable; the seeded
  constructor takes R* while it is recent in the keystore, within W of its supersession, and a governance-vouched
  seed for an older R* is the next keystore milestone); (4) re-land the honest mutations after R* on the
  successor, each account's in order. A CANCEL and a SET_RECOVERY keep their original signatures, which bind leaves,
  not roots, while the leaf they rewrite is the one they signed. A SCHEDULE and a RECOVER are signed again and wait
  their 48 hours again: the signed leaf holds `eta = now + 48 h`, and the successor takes a `now` only within 15
  minutes of the block. Until that new eta the key they replace is live on the successor, so an owner who replaced a
  key that may have leaked sweeps first (section 7). A registration needs a new proof and no signature. A root the
  pool trusts is half of an
  account's spend authority: under a forged root, whoever holds `acc_secret`, `nk` and the note blind spends without
  the spend key. That is why only governance, under its delay floors, chooses the keystore the pool trusts, and the
  council's failover reaches only the standby governance announced. The hold from W after the first forged root until
  the repoint counts against the shared 72 h exit budget, in the same closure episode as any hard pause, and the pool
  wiring enforces the shared count. The seeded constructor lands with this runbook as the next keystore milestone,
  before any deployment that holds funds; until then a successor starts at the empty root, so every account
  re-registers on it and the first registration of a slot wins.

## 5. Design tensions resolved

**Offline wallets versus the 6 h window.** Note roots stay valid forever; a superseded keystore root stays valid for
W for proofs dated while it was current. The two pull apart only for pre-built proofs, and the design keeps them
apart:

1. The current keystore root never expires, so an idle keystore never ages a wallet out.
2. A returning wallet refreshes its keystore path from `LeafWritten` events (32-byte leaf plus slot per mutation;
   about 32 MB for a full rebuild at a million accounts [estimate]). This is a public-data sync; the wallet fetches
   whole block ranges or uses Raven PIR, never a path by slot from a plain server (that reveals the slot).
3. Signatures never bind a keystore root. A keystore mutation signs its leaves; a spend signs its action, whose
   message leaves the roots out, so the online prover attaches a fresh path when it submits. A CANCEL or
   SET_RECOVERY signature survives any number of re-proves. A SCHEDULE or RECOVER signature binds its `eta`, hence
   its `now`, so it re-proves only within 15 minutes of that `now`; a later submission signs again (for a guardian
   group, one more FROST round).
4. **Every spend proof lives at most W = 6 h.** Every spend statement carries `ks_root` and the time word, and the
   pool calls `requireSpendable(ks_root, now)` for every spend of either owner kind. A proof is therefore accepted
   from 15 minutes before its `now` until W after it, and no longer than its circuit's router window; against a
   superseded root, only when dated no later than 15 minutes after that root was superseded. Tested in
   `Keystore.test.ts` ("proof life"): a proof against the current root stays valid for W from its time however old
   the root is; a superseded root expires W after its supersession; the head root an exit reads stays spendable
   while a mutation races it. This narrows the forever-valid roots rule for proofs, and every note root stays valid
   forever, so an offline or long-cached wallet still proves from any note root it holds. What it reads first
   depends on the owner kind: a key owner reads one public value (the keystore head); an account owner also
   refreshes its keystore path when a mutation landed since its last sync (item 2, or Raven PIR), and with a
   recovery key set it checks its slot at least once per 48 h (section 7). Pre-built proofs (Kage intents,
   Nox-relayed or pre-proven transactions) re-prove when they wait longer than W. W = 6 h covers relay delays.

**Keystore versus batch sweep.** The typed owner slot keeps both. Key-owned notes (notes minted to a plain
key address) rotate by a batch sweep (`planKeySweep`): one transfer per note to the new
key's address, largest first, about 1M gas each [estimate], racing anyone else who holds the old key. Joining first costs the
same number of transactions and secures nothing until the last one lands. Account-owned notes rotate in
place for one mutation (about 343k gas) however many notes the account holds, and recover lost or stolen keys through
the recovery key, which a sweep cannot do. Recommendation: wallets open a keystore account for every new
identity and keep the sweep for plain-key addresses.

**The self-mint owner pin.** A key owner's change, split and join outputs carry the input's own owner
(`owner_out == owner_in`). An account owner's carry the spender's account under the input's own `NK_d.x` with a free
blind, `H_OWNER_ACCOUNT([H_HANDLE([account_id, blind_out]), NK_d.x, W_d])`, so each change owner differs while the pin
binds the account; a join's second input opens the same way under its own blind. Measured: 147 gates per pinned
output over plain owner equality (section 6).

## 6. Plugging into the note format

The note format (`docs/design/note-format.md`) carries the owner in one typed slot with two kinds that no public
value tells apart:

```
key owner      = H_OWNER([AK_d.x, NK_d.x, R_d])             tag hisoka.howl.owner            0x665812e0bacdba9a
handle_d       = H_HANDLE([account_id, blind_d])            tag hisoka.howl.owner.handle     0x4577f17b553a6373
account owner  = H_OWNER_ACCOUNT([handle_d, NK_d.x, W_d])   tag hisoka.howl.owner.account    0x1872ffb67dc742d1
NK_d           = NK + rn_d * G                              derived in the wallet (per-address nullifier point)
```

- **Addresses.** An account address carries `handle_d`, `NK_d` and `V_d`, each from its own per-address value (a
  blind, a nullifier tweak, a view tweak), so two addresses of one account share no item: not the handle, not the
  nullifier point, not the view point (tested in the model-made circuit vectors and TypeScript). The wallet derives `NK_d` from an account-wide
  `NK` and a per-address tweak; the keystore leaf names neither. A payer computes the owner from `handle_d` and `NK_d.x` and never sees `account_id`; the payment output binds
  ciphertext word 4 (`NK_d.x`, which compliance needs for `c * NK_d`) as it does for a key address. Payments,
  deposits and postings take either kind of address.
- **The spend** (`shared::spend::authorize`), privately: the nullifier scalar `nk` of the input's own address (the
  wallet's mod-q witness, below) gives `NK_d = nk * G`, whose x enters the owner and whose scalar alone gives the
  nullifier. For an account owner the circuit also proves: the owner opens to `(account_id, blind_d, NK_d.x)`;
  `account_id` derives from `(slot, acc_secret)`; the key that signs the action is the leaf's key live at `now` (the low word of the time word); the leaf is in
  `ks_root`. A key owner passes `is_account = false` and an all-zero keystore witness; the keystore asserts apply to
  account owners, so any key-owner witness with a slot below 2^20 proves.
- **One statement.** Every spend carries `ks_root` beside the time word (`bound, time_word, ks_root, hook_root, C.x,
C.y, ...`). The pool calls `IKeystore.requireSpendable(ks_root, now)` for every spend, so key-owned and
  account-owned spends look identical on chain; both kinds pass the root of the wallet's last keystore sync (section
  8), which a key owner's proof leaves unconstrained. The circuit binds `ks_root` and checks an account's leaf under
  it; whether the keystore wrote that root is the pool's check: a proof under a self-made root verifies, and
  `requireSpendable` refuses it at every spend entrypoint.
- **Per-address nullifier point.** The owner fixes `NK_d.x` and the nullifier reads only the scalar behind it, so
  the spend proves knowledge of `nk_d` directly. A relation `NK_d = NK + rn_d * G` to an account-wide point would
  add one base nullifier point per account and no spend property, at 656 gates on every spend. Spend authority is
  the handle opening (`account_id`, bound to its slot), the leaf's live key and the knowledge of `nk_d`. The
  relation is on the outside review list with the rest of the nullifier design.
- **One nullifier per note.** The nullifier reads one scalar, the one whose G-multiple's x is the
  owner's `NK_d.x`, so every accepted witness is `+-nk_d mod q` with the same nullifier. Tested: a wallet that
  combines the base scalar negated (`q - nk`) or the tweak negated names another point
  and fails; both negated give the same nullifier; `nk + rn` reduced mod p instead of mod q fails.
- **The mod-q witness.** The address scalar `s = (nk + rn_d) mod q` is below p, since q is, and enters the circuit
  as its 252-bit word (`accountNullifierScalar` in `packages/wallets/src/note/note.ts`; note format section 2).
- **Costs, measured on the Noir circuits** (bb gates). The keystore owner slot (both owner kinds, depth-20 `ks_root` membership, the
  account-id pin of self outputs) adds 2,291 (withdraw), 2,369 (transfer, with 78 for the payee kind), 2,438 (split)
  and 2,439 (join) gates to the key-only circuits; the address kind adds 79 to deposit and posting. The account-id
  pin costs 147 per self output over plain owner equality. Join trim levers, each measured alone on join at 17,922:
  both inputs under one compliance key -777; the strict index order checked on the 32-bit indexes the inclusion
  proofs already bound, instead of two u32 casts, -745; one permutation for both owner forms -66 (on every spend,
  -132 on transfer, -70 on deposit and posting); owner equality for self outputs -295 (not taken: join fits
  without it; it stays in reserve). The key commitment `H_KS_KEY([account_id, K.x, K.y])` is one permutation already.
  Totals with the owner tag: withdraw 13,083, transfer 16,077, split 15,132 and join 16,359 (LOG_N 14, join 20 under
  the 16,379 ceiling); deposit 4,804 and posting 4,722 (LOG_N 13). A per-address base-point relation would add 656 to every
  spend. Chain: `requireSpendable` as one cold external call cost 5,414 gas (current root) or 7,808 (superseded) on
  the earlier keystore build; re-measured with the pool wiring.

## 7. Recovery model and passkeys (design)

- Recovery key: a cold key (one signer) or a FROST guardian group (t-of-n, the repository's FROST stack). Guardians
  learn `account_id`, never `acc_secret`, `nk` or any blind, so they can neither spend nor recognise notes, as long as
  no guardian also proves the account's spends (see delegated proving below).
- What the recovery key holds. RECOVER schedules its key with the same 48 h delay as a rotation, and the live spend
  key can cancel it until the eta, so a lost spend key is recovered after 48 h and a hostile or compromised recovery
  key takes nothing from an owner who watches its slot: every RECOVER the owner did not request is cancelled within
  the 48 h (tested in the circuit suites and on chain, including a cancelled recovery that never goes live from the root that held
  it). It can still hold the owner's own rotations back: a RECOVER replaces any pending key that is not yet live, so
  a hostile recovery key can answer every owner SCHEDULE with a RECOVER, which the owner then cancels, as often as
  it pays for. Only the recovery key changes the recovery key, so the owner's way out of that loop is a sweep to a
  key-owned address or to an account registered beforehand. Spending stays with the spend key; guardians hold
  `account_id` only, never `acc_secret` or `nk`. The consequence: whoever holds the live spend key can cancel every
  recovery, so a thief holding the spend key is answered by the same sweep, which the owner starts at once, since
  the owner's copy of the key signs as the stolen one does. A recovery key is one the user holds or a guardian
  group of parties the user chose; Hisoka runs no guardian service.
- The owner's watch is what keeps a hostile recovery key harmless. An owner away longer than 48 h while a hostile
  recovery key acts loses control of the account: the recovered key cannot spend account-owned notes (spending also
  needs `acc_secret`, `nk` and the note blind), and the owner's key is no longer live, so those notes stay frozen
  until the holder of the recovered key schedules the owner's key back, a ransom position. The CANCEL signs the
  transition out of the hostile leaf, so the owner signs it after the RECOVER lands; once signed, any prover can
  re-prove it every block. Hence the wallet rule (section 8): with a recovery key set, the owner checks its slot
  more often than every 48 h, or keeps the spend key in a FROST group whose members can sign the CANCEL. This case is
  on the outside review list with the recovery delay.
- Timelock: a spend-key rotation and a recovery each take 48 h. It protects control of the account. A stolen spend
  key alone cannot spend account-owned notes (spending also needs `acc_secret`, `nk` and the note blind), and it can
  contest control: it can schedule its own key and cancel the owner's schedules. A wallet that detects a theft
  therefore sweeps every account-owned note to a key-owned address or to an account registered beforehand, one
  spend per note through the spend circuits (`planKeySweep` in `@hisoka/wallets/tx` plans the key-owned case).
- Delegated proving. A witness of an account-held spend carries `acc_secret`, the input address's `w_d` and the
  blinds, so any prover the wallet does not run (a remote prover, a hardware wallet's host) holds the second half of
  spend authority from then on. That prover together with a stolen spend key, or with a hostile recovery that goes
  live, spends the account's notes at once: the 48 h window protects only an account whose witnesses never left the
  owner's devices. The wallet hands such a witness out only on an explicit `revealAccountSecret`
  (`assertWitnessDelegable` in `@hisoka/wallets/tx`); an owner that delegated sweeps to a fresh account when it would
  otherwise rely on the window. A per-spend commitment to `account_id` that keeps `acc_secret` from the prover is on
  the format review list.
- Viewing keys (`v`, `nk`) are account statics; the keystore rotates spend authority only. A leaked `nk` ends the
  privacy of that account's spends; the answer is a new account and a sweep.
- Groups: a FROST group key as the spend key in the leaf; membership changes are one mutation.
- Passkeys (P-256): recommended as recovery or scheduling authority, never as the spend key, so spend circuits and
  the note format stay as they are. Two forms: an in-circuit secp256r1 check in a dedicated rotate circuit (about
  42,300 gates for the check alone, measured outside this repository, and LOG_N 16 [estimate], paid only on the
  rare mutation), or the P256VERIFY precompile (EIP-7951 on Ethereum,
  RIP-7212 on several L2s [verify per target chain]) checking the passkey signature over the transition message on
  chain, with the circuit opening `recovery_commit` to the passkey's public key.

## 8. Wallet rules

- Register and rotate through Nox or a relayer, never from the depositing EOA: the slot of a mutation is public.
- Guardian operations (RECOVER), owner cancels and every theft response go through private submission with a
  priority fee (section 3, contention).
- Watch `LeafWritten` for the wallet's slot. On a RECOVER the wallet did not request, CANCEL it before
  `pendingEta - 15 min` (section 3, monitoring signal). With a recovery key set, check the slot more often than every
  48 h, or keep the spend key in a FROST group whose members can sign the CANCEL (section 7).
- Prove a CANCEL with a prover that keeps up with the target chain's block time, or hand the signed CANCEL to a
  prover service that re-proves it per block (the signature binds leaves, not the root). If the CANCEL has not
  landed by `pendingEta - 1 h`, sweep every account-owned note to a key-owned address or to an account registered
  beforehand: a fresh registration competes for the same root as the CANCEL.
- Register before handing out any account address, and show an account address only once its `LeafWritten` event
  is final: an address names a slot through its account, and notes sent to an account whose slot someone else took
  first stay unspendable. Filling all 2^20 slots takes 2^20 registrations at 293k gas, 3.1e11 gas in all, about $68k
  at $0.22 per million gas [estimate] and proportionally less on a cheaper chain; depth 24 multiplies that by 16 for
  about +317 gates per spend [estimate]. A filled keystore leaves exits and existing accounts as they are; new accounts then register on
  a seeded successor of greater depth, the same seeded constructor as the verifier-replacement runbook (section 4).
- Use a fresh slot and `acc_secret` per chain and per keystore deployment (section 2, registration).
- To move away from a key that may have leaked, sweep; a SCHEDULE or RECOVER leaves the old key spending until
  `eta + W`.
- Both owner kinds choose `ks_root` and `now` by one rule, on one sync schedule, with no input from the owner kind:
  the root of the wallet's last keystore sync, and a `now` no later than the block time at which the wallet last
  saw that root current (the synced root's block time, or the time the root was superseded): `requireSpendable`
  takes a superseded root only for a `now` at most 15 minutes past its supersession. Then round that `now` down to
  the hour grid; it shows how long a proof waited, and rounding down keeps it inside the root's life. A rotation's
  `now` stays within 15 minutes of the chain.
- A scheduled or recovered key with eta E spends with a grid `now` at or after E, so from the first hour boundary
  after E; until then the key it replaces, where the wallet holds it, spends with a grid `now` below E. Every wallet
  keeps to the grid: a `now` off the grid within an hour of a public `pendingEta` would link the spend to that
  slot.
- Re-sync keystore paths by full event sync or Raven PIR. `KeystoreTree.fromEvents` checks every event's emitted
  root and the final root against `currentRoot()`, so a dropped or reordered event fails before proving. A full
  rebuild needs the event log back to the keystore's deployment (section 4).

## 9. Measured (circom 2.2.3 at O2, Groth16 over BLS12-381, local anvil)

| item                                   | value                                                                        |
| -------------------------------------- | ---------------------------------------------------------------------------- |
| `keystore_register`                    | 11,942 constraints, domain 2^14                                              |
| `keystore_rotate`                      | 16,349 constraints, domain 2^14 (one Schnorr check)                          |
| register and rotate transactions       | real proofs: register 292,526 to 292,922 gas; rotate 342,556 to 343,360      |
| `keystore_rotate` native prove         | 0.8 to 0.9 s in that rehearsal, witness included                             |
| `requireSpendable`, cold external call | 5,414 gas current root, 7,808 superseded (measured on the Noir build)        |
| `Keystore` deployed bytecode           | 2,762 bytes (optimizer runs 1; runs 200 costs 68 bytes and 23 gas more each) |
