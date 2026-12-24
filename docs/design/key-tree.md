# Key tree

This note designs the keys a Howl wallet holds under the note format. It covers which key spends, which reads,
which finds notes and which sees spends; how addresses are made; how a payer tags a payment; how a sender re-reads
what it sent; how a group view key survives a member leaving; and how a hardware wallet signs. It is written against
the note format (`docs/design/note-format.md`): Jubjub keys, `owner = H_OWNER([AK.x, NK.x, R])`,
`nf = H_NF([(nk * C_mint).x, psi, leaf_index])`, tagged Poseidon2 sponges. Each place where this design asks that
format for something is listed in section 11.

In this repository:

- `@hisoka/wallets/keys` (`packages/wallets/src/keys/`): the tree, the label registry, the tiers, form A addresses
  and their string, ephemerals, the sender record writer and reader, payment requests, invoices and keystore
  registration. Golden vectors and tests in `keyTree.test.ts`, `address.test.ts`, `seed.test.ts`, `payments.test.ts`,
  `request.test.ts`, `invoice.test.ts` and `keystoreWallet.test.ts`.
- `@hisoka/wallets/note`: the note format helpers a wallet calls directly (owners, the nullifier witness rule,
  the cipher, the sender record).
- `@hisoka/wallets/tx` (`outputs.ts`, `assemble.ts`): every output an action mints, computed off circuit from the
  wallet's keys, and the witness of each note circuit (`assembleDeposit` .. `assembleJoin`), which `@hisoka/prover`
  proves. Tests in `outputs.test.ts` and `assemble.test.ts`.
- `@hisoka/wallets/state`: the pool history a wallet reads from the chain's logs (`readPoolHistory`), the compliance
  key history, deposit lanes, address issuing within the restore window, and the seed-only restore (section 14).
  Tests in `restore.test.ts`, `chain.test.ts`, `scan.test.ts`, `depositLanes.test.ts` and `history.test.ts`; on a
  real pool with real proofs in `packages/evm-contracts/test/integration/WalletRestore.test.ts`.
- `packages/circuits-circom/circuits/lib/spend.circom` (`Authorize`, `InputKey`): the in-circuit half, tested in
  `packages/circuits-circom/test/spend.test.ts` on inputs made by an independent model.
- `packages/circuits/experimental/keytree_parity/`, `keytree_cost/` and `secp256k1_spend/`: Noir crates written for
  the earlier key curve. The gate measurements of sections 9 and 13 come from them.

Experimental crates build with `packages/circuits/experimental/run-isolated.sh`. nargo resolves the shallowest
`Nargo.toml` under the git root, so the script stages a nested crate outside the repository to build it on its own.
`scripts/circuit-guards.sh` leaves these crates out of its counted surface and fails if any of them becomes a
workspace member or a dependency of one.

Those gate numbers are `bb gates -t evm` on nargo 1.0.0 and bb 5.3.0. The circuits the pool verifies are the circom
circuits of `packages/circuits-circom`, whose constraint counts are in `circuits.json` and the test budgets. Numbers
marked [estimate] are arithmetic, shown where they appear.

## 1. Symbols

`G` generates Jubjub's prime-order subgroup, and `k * G` is the public key of scalar `k`. `P` is the BLS12-381 scalar
field modulus (Jubjub's coordinate field) and `Q` is the subgroup's prime order, with `Q < P` (252 bits against 255). `H_X([...])`
is the note format's tagged sponge: Poseidon2 with `IV = len * 2^64 + tag` in the capacity word (SAFE sponge API, eprint
2023/522), where `tag` is the top 8 bytes of `keccak256(label)`. `KDF_X([parent, ...])` is the same sponge under a key
label, used as a PRF keyed by the parent secret.

A key can carry four powers:

- **spend:** authorise moving a note.
- **view:** decrypt the note.
- **find:** compute the note's tag and fetch it through Raven.
- **nullify:** compute the note's nullifier, and so see when it is spent.

## 2. The tree

```
sk_root = KDF_SEED(BIP-39 seed)           or KDF_SIGNER(a deterministic EIP-712 signature), as 31-byte words
 |- k_state = KDF_STATE(sk_root)          PSS storage, outside every viewing key
 |- gck_i   = KDF_GROUP_COPY(sk_root, i)  group copy key i, outside every viewing key (section 8)
 '- account_k = KDF_ACCOUNT(sk_root, k)   one hardened account per k; the auditor unit
     |- ask  = KDF_ASK(account_k)         AK = ask * G        spend authority (device, FROST group)
     |- nk   = KDF_NK(account_k)          NK = nk * G         nullifier key
     |- v    = KDF_IVK(account_k)         V  = v * G          incoming view base
     |- dk   = KDF_DK(account_k)                              address tweaks and blinds (section 3)
     |- int  = KDF_INT(account_k)                             own notes: change and deposits
     |- ovk  = KDF_OVK(account_k)                             sent payments
     '- acc_secret = KDF_KEYSTORE(account_k, chain_id, keystore, n)   keystore account n on one deployment
```

Each branch is a keyed hash of its parent under its own label, and nothing below a node can recover the node. Group
viewing keys live outside this tree (section 8). The labels sit in one registry (`keys/labels.ts`). A derivation
takes a registry entry, never a string. The registry test checks that every label, name and 64-bit tag is distinct
and non-zero, clear of every tag the note format owns (`note/tags.ts`), and under the `hisoka.howl.` prefix. The
tagged sponge puts the input length in the IV, so index 0 needs no special case: `KDF_ACCOUNT(sk_root, 0)` can never
equal a one-word hash.

`SeedRoot` holds `sk_root` and `SpendingKey` holds `account_k` and `ask`, each in `#private` fields that spreading,
`structuredClone` and JSON never reach (both refuse `toJSON`). Signature login asks the signer twice and refuses a
signer whose two signatures differ, since it could never derive a stable account. The login signature is the root
secret, and its EIP-712 domain names no chain, contract or origin, so any page that gets a user to sign the same typed
data holds `sk_root`: a wallet shows this request only inside its own interface, and the domain binding is on the
outside review list.

### Key tiers

| key handed out             | contents                                                    | spend | view                                     | find          | nullify | sent history     |
| -------------------------- | ----------------------------------------------------------- | ----- | ---------------------------------------- | ------------- | ------- | ---------------- |
| spending key               | `account_k` (`ask`, `acc_secret`) plus the full viewing key | yes   | all                                      | all           | all     | yes              |
| full viewing key           | `AK, nk, v, dk, int, ovk`                                   | no    | all                                      | all           | all     | yes              |
| incoming viewing key       | `AK, NK, V, v, dk`                                          | no    | payments to every address of the account | yes           | no      | no               |
| address viewing key        | `v_d` and address `d`                                       | no    | payments to address `d` only             | yes (its tag) | no      | no               |
| address generation key     | `AK, NK, V, dk`                                             | no    | no                                       | no            | no      | no               |
| per-transaction disclosure | `tau_out, tau_int` of one transaction                       | no    | that transaction's outputs               | no            | no      | that transaction |
| per-note disclosure        | the note's CEK and leaf index                               | no    | that note                                | no            | no      | no               |

- The full viewing key matches Orchard's full viewing key and Monero Carrot's View-All tier. It reads everything and
  sees spent status (it holds `nk`), but it cannot sign. This tier costs zero bytes on chain.
- The incoming viewing key is the auditor unit: one account's receipts from a birthday leaf. To revoke it, the user
  moves to a fresh account `k + 1`. The old key keeps what it already covered, as in every viewing-key system. For an
  exact scope, use the per-note disclosure (the ZIP 311 shape) or the per-transaction one.
- The address generation key matches Carrot's Generate-Address tier. A merchant server makes fresh addresses with it
  and cannot read, nullify or spend.
- Change and deposits use `int`, which only the full viewing key carries, so an incoming-viewing auditor never sees
  change (Orchard's internal keys).
- `acc_secret` (a keystore account's secret) derives from `account_k` per chain, keystore deployment and registration
  number: no viewing tier, address tier or guardian record holds it. Every witness of an account-held spend carries
  it, so a prover the wallet does not run (a remote prover, a hardware wallet's host) learns it (section 9).
- What a spend witness gives its prover. Every spend witness carries the input address's nullifier scalar
  `w_d = nk + rn_d mod q` and its handle and self-output blinds. With `dk` (held by the incoming viewing key and the
  address generation key), `w_d` gives `nk` (section 3, known limits), so a party that holds either key and also
  proves for the account gains the nullify power of the full viewing key. An export rule follows: never hand an
  incoming viewing key or an address generation key to a party that also proves for the account.
- Reading account-held notes needs each keystore account's `account_id` (`H(slot, acc_secret)`), which the full
  viewing key cannot derive; a full-viewing export carries the account ids (public to guardians) beside the key.
- The test `each tier holds exactly its listed fields, and none holds ask, acc_secret or an account root` checks every
  tier object, and `no view tier can sign` checks that no scalar a viewing tier holds is a signing key.

## 3. Diversified addresses

Anyone holding the address generation key can make address `d` of account `k` on pool `pool` of chain `chain_id`, in
its key form (`account_id = 0`) or in the form of a keystore account:

```
ra_d = KDF_DIV_AK(dk, chain_id, pool, d, account_id)    AK_d = AK + ra_d * G
rn_d = KDF_DIV_NK(dk, chain_id, pool, d, account_id)    NK_d = NK + rn_d * G
rv_d = KDF_DIV_V(dk, chain_id, pool, d, account_id)     V_d  = V  + rv_d * G
owner_d = H_OWNER([AK_d.x, NK_d.x, R_d])                      the format's owner formula, with the recovery word
```

The chain, the pool and the form enter every tweak, so the key form and each account form of one index, one index on
two chains and one index on two pools of one chain are unrelated addresses: a wallet that counts `d` from 0 on every
deployment never shows one tag on two pools, and two payers given one index in two forms compare strings that share
nothing. `pool` is the pool's address as a field word (`poolWord`), and a derivation refuses the zero address. No
word of an address is a word of the four-word derivation `(dk, chain_id, d, account_id)` of the same index: the
sponge puts the number of words in its IV, so a five-word tweak is never the output of a four-word call under the same
label, and the recovery seed, which absorbed five words in both, has the label `hisoka.howl.div.recovery.2`. The
address string carries version 2, so a payer's wallet refuses a string of the four-word derivation by its version
instead of paying a note no restore finds (`perPool.test.ts`, against an independent model, in
`vectors/addresses-per-pool.json`).

The address string carries `AK_d`, `NK_d.x` and `V_d.x`. The note format already says an address carries AK, NK and V;
this design makes all three per address. An account address (a keystore owner, `docs/design/keystore.md` section 6)
also carries `handle_d = H_HANDLE([account_id, blind_d])` with `blind_d = KDF_DIV_BLIND(dk, chain_id, pool, d, account_id)`, and its owner
commits to the handle instead of `AK_d`; its `AK_d` is the key its payment requests are signed with (section 10). The owner computes `v_d = v + rv_d mod Q` and the nullifier witness of section 4. The
spend circuit sees the witness and `AK_d` exactly as it sees an undiversified key, so **diversification costs zero
gates**.

**The recovery word.** Every address carries one more word, `R_d`, which its owner commits to (the note format's
owner tag, `docs/design/note-format.md` section 4). It comes from a recovery branch beside `ask`, derived by keyed
hashes only, so no curve point and no viewing tier reaches it:

```
rs_root  = KDF_RECOVERY_ROOT(account_k)                         beside ask, nk, v and dk
rs_d     = KDF_DIV_RECOVERY(rs_root, chain_id, pool, d, account_id)   the WOTS+ secret seed of one address
seed_d   = KDF_RECOVERY_SEED(rs_d)                              the WOTS+ public seed
pk_j     = WOTS+ public key j of (rs_d, seed_d), j = 0..3
rk_d     = keccak(keccak(pk_0, pk_1), keccak(pk_2, pk_3)) mod p the address's recovery key
R_d      = H_RECOVERY([rk_d, 0])                                a key owner's tag
W_d      = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R_d])             an account owner's tag
```

In plain words: each address gets four one-time signing keys built from hashes alone, and the address names their
root. The keys follow FIPS 205 section 5 (WOTS+ with n = 32 bytes, w = 16, 67 chains) with keccak256 as the hash, the
key index inside every chain address, and each chain secret `keccak(rs_d, seed_d, j, chain)`. The wallet's
derivation reproduces, byte for byte, known answers from the Solidity reference verifier written for the exit (test
`reproduces the exit contract's public keys, key root, signature and recovery`), and the exit's forge suite pins the
same answers (`HashExit.t.sol`, `test_wots_matches_the_wallet_known_answer`). One key signs one message in its
life (the exit's payout binding); four keys let an owner bind a payout and re-bind it three times. The wallet
records each key's message durably before it signs (`RecoveryKeyUses`) and refuses a second message under that key,
while the same message signs again after a lost transaction.

The index words are those of every other tweak: the key form and each account form of one index, one index on two
chains and one index on two deployments of one chain get unrelated recovery keys. The pool word matters here because
a wallet counts `d` from 0 on every deployment, and a one-time key that signed payouts for two deployments would
reveal enough of its chains for a forger to sign a third. The whole address is per deployment: a wallet issues an
address for the pool it will be paid on, and its restore of that pool derives that pool's points and words. A word
derived for one pool is never handed out under another pool's name: the recovery words, a recovery table and a group's
closed words each refuse an index of another pool. The address string names that pool (item `0x82`, section 10), and a payer pays it only on that pool.
The per-deployment pool word is decided and freezes with the format.

A wallet derives every `R_d` from the seed alone, so a seed-only restore rebuilds every owner. Viewing and generation
tiers hold no recovery secret; an address is made from a `RecoveryWords` source, which the spending key provides per
pool (`SpendingKey.recovery(pool)`). A tier gets its words as a table the spending wallet computes for one pool and
chain (`RecoveryWordTable`, public words only): an address generation tier gets the indexes it may issue, from the
first unused index to one scan gap ahead (`generationRecoveryTable`), and a viewing tier every index a seed-only
restore reaches, every issued index plus one gap (`viewingRecoveryTable`), each in the key form and the form of every
keystore account listed. A tier cannot recompute a word, so each table carries a tag: a keyed chain of Poseidon2 calls
over its pool, chain, range, accounts and words under the account's `dk`, which the spending wallet and both tiers
hold. A tier imports a table only with its own key (`RecoveryWordTable.fromJSON`), which refuses an altered word, a
changed scope, a table tagged for another account or one with no tag (`RecoveryTableAuthError`), so a table can travel
over any channel or sit in any store and a substituted word never reaches an owner check. One table covers at most 4,096
address forms and the bound is checked before any word is derived; a wider scope is split into tables of that size.
The address viewing key carries its one word inside its address. An index outside a table has no word: issuing there
refuses (`RecoveryWordMissingError`), and a viewing restore (`restoreViewing`) holds a note found there apart as
`OWNER_UNCONFIRMED`, never counted, until the wallet hands the tier a refilled table. Its spends are still followed,
since the nullifier needs only `nk` and the address index: the held note shows the action that spent it, its change is
held as `OWNER_UNCONFIRMED` and followed in turn, and every other output of that spend is held as
`UNCONFIRMED_SPEND_OUTPUT`, so every note the seed restore places has a row in the viewing restore. A viewing restore
refuses a table of another pool or chain (`recoveryTable.test.ts`). A group address carries a closed word,
`R_d = H_RECOVERY([KDF_GROUP_RECOVERY(dk_g, chain_id, pool, d, 0), 0])`: a hash output that is no signature key, so the
hash exit does not open for group notes, while anyone holding the group's `dk` rebuilds the owner. Group notes leave
by the main door in this format; before the mainnet format freeze, a group address binds its payout inside `R_d` to
a Safe its members hold. A wallet that logs
in with a signature (`SeedRoot.fromSigner`) derives its seed from that signature, so its recovery keys rest on the
signer's key as well as on hashes; a recovery phrase keeps them on hashes alone. The recovery derivation and the
address word are decided and freeze with the format.

**Why three independent tweaks.** With one shared tweak `r_d`, `AK_d - NK_d = AK - NK` for every address, so two payers
comparing addresses could link them with one subtraction. The test `two addresses share no item` checks, over
indexes, the key form and two account forms of each index, and two chains, that no two addresses share a point, a
handle, a blind, an owner or an `AK_d - NK_d` gap, and that the per-address differences of AK, NK and V never
coincide.

Why this beats the alternatives:

| option                                              |              gates per spend | signer                         | what links addresses           |
| --------------------------------------------------- | ---------------------------: | ------------------------------ | ------------------------------ |
| A: tweak AK, NK, V (this design)                    |                            0 | derives `ask_d` itself (below) | nothing without `dk`           |
| B: constant AK hidden as `H(AK, ra_d)` in the owner | about +75 [estimate: 1 hash] | unchanged                      | nothing without `dk`           |
| format as written: one AK, NK, V per account        |                            0 | unchanged                      | every address shares AK and NK |

The +75 for option B is inferred from the measured cost of one tagged hash of the same size (section 13), not measured
on an owner change.

**Signing under a tweaked key.** The spend rule checks `z * G - e * AK_d == R` with
`e = Poseidon2([SCHNORR_DOMAIN, R.x, R.y, AK_d.x, AK_d.y, m])`. Two signers exist, and each needs its own rule:

- **A single-key signer (a hardware device, and `SpendingKey.sign` in the wallet) signs for an address index, never
  for a public key.** The host sends `d` and `m`. The device holds the seed, so it derives `ra_d` from `dk`, computes `ask_d = ask + ra_d mod Q` and
  `AK_d = ask_d * G` itself, and returns `(AK_d, R, z)`. Its nonce is
  `KDF_SIGN_NONCE([ask_d, AK_d.x, AK_d.y, m, aux_rand, attempt])`: hedged in the BIP 340 sense, since it absorbs the
  secret, every challenge input and fresh randomness. This closes a real attack. If a device accepted a host-supplied
  `AK_d` and derived its nonce from `(ask, m)` alone, two requests for one `m` under two `AK_d` values would give
  `z1 - z2 = (e1 - e2) * ask`, and the host would learn `ask`. This is the Ed25519 double-public-key oracle class
  (2022, catalogued in `MystenLabs/ed25519-unsafe-libs`). The test
  `nonces never repeat across addresses, messages or randomness` runs that attack against the refused composition
  (it recovers `ask`). It then checks that the signer's responses for two addresses never yield `ask`, even to a
  party holding `dk`.
- **A FROST quorum** answers for the group key `gpk` with the challenge computed over `AK_d`, and the aggregator adds
  the public tweak: `z_d = z + e * ra_d mod Q` (the taproot tweak of BIP 341 applied to RFC 9591 FROST). This is
  safe because RFC 9591 round-one nonces are random, committed before the challenge exists and deleted after one
  response, so no nonce ever meets two challenge keys.

`z_d` is a scalar below `Q`, which the circuit reads as its 252-bit word, so a response is never out of range.

**What each party sees of addresses.** A payer holding two of your addresses sees six unrelated points. The address
server (holding the generation key) sees every address and nothing else. Compliance decrypts a note and sees `owner_d`
and `NK_d.x`, which differ per address. Deposits made to fresh self addresses therefore do not cluster, which gives
the effect of a per-note owner blinder at zero cost. Change stays at its input's address (section 6).

**Known limits of additive tweaks** (the BIP-32 non-hardened derivation caveat). Whoever holds `dk` and one address
viewing key `v_d` recovers `v = v_d - rv_d`, the account's incoming viewing key. Whoever holds `dk` and one spend
witness's nullifier scalar `w_d` recovers `nk = w_d - rn_d` (or `-w_d - rn_d`; `NK` tells the two apart), the
account's nullifier key, and with it the spend status of every note the account receives. Keep `dk` on
infrastructure the user controls; never give an auditor scoped to one address `dk` as well, and never give a party
that proves for the account (and so sees `w_d`) an incoming viewing key or an address generation key. A hash exit
publishes `w_d` in its calldata, so after any address of an account takes the hash exit, every holder of that
account's `dk` reads its spends. The rule today: an account with an incoming viewing key outstanding is revoked
(section 15) before any of its addresses takes the hash exit. The fix is scheduled before mainnet: the hash exit proves
knowledge of `w_d` with a Chaum-Pedersen DLEQ proof instead of publishing it. The test `known limits of additive
tweaks` pins both recoveries, and `an incoming export with one published w_d gives nk` pins the hash-exit case.

**Janus check.** A note found under address `d`'s tag counts as a payment to `d` only if its decrypted owner equals
`owner_d` and its word 4 equals `NK_d.x` (`openPayment`, which raises `AddressMismatchError`). This stops a payer from crossing one address's tag with another address's
owner to learn that both belong to one wallet (Monero Carrot's Janus defence). The wallet holds a mismatched note
apart and never acknowledges it, so the payer learns nothing. In form A the mint does not bind the owner to `V_d` in
circuit, so this check is wallet-side only. The owner the wallet compares against is computed with its own `R_d`: a
note whose owner carries a tag the payer planted is held apart the same way, never counted and never spent, since the
wallet never takes an owner tag from a note, a memo or a payer.

**Address index.** The address carries no index. The wallet records issued `d` values in PSS and restores the rest
with a gap-limit scan over `d`, testing each index in its key form and in the form of every keystore account the
restore found. One index space serves every form, and an index counts as used when a note lands on any of its forms.

**What an address viewing key holds.** `v_d = v + rv_d mod q`, a non-zero residue (`xOnlyScalar`): the CEK unwrap
reads only x. `addressViewingKey` refuses an issued
address whose `V_d.x` its key does not produce.

## 4. The nullifier witness

The spend circuit takes the nullifier scalar as a 252-bit word (note format section 2). It derives `NK_d = s * G`
and computes `(s * C_mint).x`. Owner and nullifier read only `NK_d.x` and `(s * C_mint).x`. The address server's
point is `NK + rn_d * G = (nk + rn_d mod Q) * G`. The wallet therefore computes `s = nk + rn_d mod Q` and proves the
word of `s`. `Q` is below `P`, so `s` is the witness as it stands and no sign choice is needed.

The note format treats `Q - nk` as it always has: it yields `-NK` with the same x and the same nullifier, so no second
nullifier exists. `nk`, `rn_d` and every other secret are full-width values reduced mod `Q`, and nothing needs a bound
or rejection sampling. The one trap is reducing `nk + rn_d` mod P instead of mod Q, which names another point, and
those notes could not be spent. The tests `the per-address nullifier witness is below q and its point is the address's
NK_d, through the one witness rule` and `a scalar at or above L is proven by its residue, which is an element of Fr`
pin both cases; the wallet computes it with `addressNullifierScalar`, which is the note library's one witness rule
`accountNullifierScalar` for both owner kinds.

On a real pool, `WalletRestore.test.ts` (evm-contracts) pays an address whose `nk + rn_d` passes Q with a real
transfer proof, then spends that payment with a real withdraw proof whose witness is `nk + rn_d - Q`, the residue; the wallet's spend
assembly (`assembleWithdraw` and the other `assemble*` builders) checks `w * G` against the note's `NK_d.x` and the
owner against the address before it signs, so a witness reduced the wrong way never reaches the prover.

## 5. Discovery tags: one static tag per address

A payment is tagged with the payee address's `V_d.x` (`addressTag`), the value the mint circuit already publishes. A
private address, given to one payer, gives that payer's payments one tag nobody else holds; observers without the
string see unrelated tags across addresses. A published address (a tip jar) stays countable: anyone holding the
string counts and times the payments under its tag.

Per-payment tags in lanes were measured as the alternative: `tag = H_PAY_TAG([V_d.x, lane, k])` in the mint circuit,
+75 gates per payment output (section 13), with a first-contact lane for published addresses, per-lane counters in
PSS, a reply-lane memo type and `1 + W` Raven reads per known lane. Static tags stand; lanes are the measured path if
published addresses need to stop being countable, and they change only the mint's tag, never the leaf.

## 6. Ephemerals, change and sent history

Every transaction other than a deposit spends at least one note, and its first input nullifier `nf_0` is public and
unique among landed transactions. The tree keys each transaction's ephemerals off it:

```
tau_out = KDF_TX_OUT(ovk, nf_0)        payment output j: eph = KDF_OUT_EPH(tau_out, j, V_d.x of its payee)
tau_int = KDF_TX_INT(int, nf_0)        change output j:  eph = KDF_INT_EPH(tau_int, j)
                                       account change j: blind = KDF_INT_BLIND(tau_int, j)
deposit (no input):                    eph = KDF_DEPOSIT_EPH(int, chain_id, pool, device_lane, counter)
adaptor posting, core k:               eph = KDF_ADAPTOR_POSTING_EPH(tau_int, k)
payee posting (no input):              eph = KDF_PAYEE_POSTING_EPH(int, chain_id, pool, device_lane, counter)
```

The two posting derivations are decided and freeze with the format.

`j` is the output's position in its circuit's statement (transfer: payment 0, change 1; split: 0 and 1; withdraw and
join: 0). An account-owned change keeps `NK_d.x` and takes a fresh handle under `blind`; the owner hash hides the
blind, so it derives from the seed and the chain, never from fresh randomness, or a restored wallet could not spend
its change. `assertDistinctCeks` refuses two outputs whose ephemerals are equal or sum to q (one CEK), before the
circuits would.

- **The payee is bound into the payment ephemeral.** A transaction can fail and still be seen: dropped by a relayer,
  reverted, or read from a public mempool by its payee. If the wallet then rebuilds it from the same first input to a
  different payee, an ephemeral keyed by `nf_0` alone would repeat. The CEK `(eph * C_mint).x` would repeat with it,
  and the first payee, who unwrapped that CEK from the failed attempt, could open the landed payment to the second
  payee. Absorbing `V_d.x` gives every payee its own ephemeral and its own CEK. A retry to the same payee repeats the
  ephemeral, and that payee is the recipient of both attempts. The test `ephemerals are keyed by the first nullifier
and the payee` checks both cases.
- **Sent history.** A wallet restored from the seed finds its own notes, computes their nullifiers with `nk`, and for
  each spent note recomputes `tau_out` and `tau_int`. Raven serves the outputs of the transaction that spent `nf_0`
  through a public index keyed by the nullifier, so a phone fetches them privately like any other row. Change outputs
  open from the seed alone. Payment outputs open through the action's sender record (below): it gives the payee's
  `V_d.x`, which with `nf_0` rebuilds the payment ephemeral, its CEK and the note (`recoverSentPayment`), with no
  contact book.
- **Per-transaction disclosure.** Handing over `tau_out`, `tau_int` and the payees' addresses opens every output of
  that one transaction and nothing else.
- **Two devices on one seed.** Two devices derive the same payment ephemeral only if they spend the same `nf_0` to the
  same payee, and only one of those transactions can land. Change ephemerals repeat only across attempts that spend
  the same input, and only the wallet itself unwraps those.
- **Deposits.** A deposit spends nothing, so its ephemeral comes from a counter in a per-device lane. Lanes and
  counters start at 0 on every pool, and the ephemeral absorbs the chain and the pool, so one lane and counter on two
  pools give unrelated self tags, content keys and nullifiers. Each device enrols
  a small lane index once through PSS. It then deposits on its own lane offline, and a restore scans lanes and counters
  up to a gap limit. Two devices that share a lane and reuse a counter publish the same self tag (`eph_pub.x`) on two
  deposits, which links those two deposits for every observer. Lane enrolment is what prevents it.
- **Postings.** A partial note is posted before anyone pays into it, so its ephemeral comes from the seed too. A
  spend through an adaptor names up to four cores; the posting for core `k` is keyed by the spend's own `tau_int`, and
  the spender proves it before the spend, whose inputs it already holds. A restore that finds the spent input tries
  the ephemeral of every core index against each completed note of the spend (the pool skips a core that gained
  nothing, so positions in the log do not give `k`). A payee's posting for a public payer spends nothing, so it takes a
  counter on a posting lane of the device (`DepositLane.openPosting`), under its own label, with lanes, counters, a
  durable store and a restore scan of its own; a restore counts a posting counter used when a completed public payment
  landed under it. A request no payer ever pays burns its counter and holds back no deposit; a posting lane takes up
  to 20 unpaid requests in a row, and the device then moves to its next posting lane. The lane gap of 4 and the
  counter gap of 20 bound a device to 80 outstanding unpaid requests while none of its postings is paid; past that
  `reserve` refuses until a payment lands or the wallet waits out its requests. Every request expires at most
  `MAX_REQUEST_LIFETIME` (7 days) after it is signed (`signPaymentRequest` refuses a later expiry), and the pool
  refuses a posting payment past its expiry. A seed-only restore cannot see a request nobody has paid yet, so with no
  surviving counter store it opens a posting lane only through `DepositLane.openPostingAfterSeedRestore`, from a
  fresh restore scan at least `MAX_REQUEST_LIFETIME` after the first restore: by then every request of the wiped
  device is paid, and so found, or can no longer be paid, and a counter issued again links nothing. Anyone can still prove a core
  for a payee's public keys under an ephemeral of their own; the payee's wallet does not derive it and never counts it.
- **Settlements.** A side publishes its fee's tag, the solver address's `V_d.x`, for a zero fee too. The swap assembler
  therefore refuses a solver address its own spending key issued on the pool (`issuedAddressWithTag`: every index of
  the restore window, in the key form and each account form, one keyed hash and one fixed-base multiplication a form,
  about half a millisecond each), and a trader without a solver pays its zero fee to a `throwawayPayee`, three fresh
  random points nobody holds. The refusal reaches what that one spending key issues inside the window the caller
  states: an address of another account of the same phrase, an address of a group the trader is a member of, and an
  index past a window stated too low are each taken as a solver's, so a client that holds several accounts or groups
  checks the solver address against each of them before it assembles a side. A Kage settlement spends one note of each party and mints six notes in one action:
  each side's change, received and fee note, the first side's three first. Each party proves its own side and derives its own
  notes from the nullifier of the note it spends (`settleSide`): its two self notes
  under its `tau_int`, its fee under its `tau_out` with the solver's `V_d.x`, and a sender record that names the fee's
  payee, which it signs in its bound hash and the module emits. A restore reads the settlement once for each nullifier of it that
  is the wallet's, whichever side was submitted first, so one wallet can be taker, maker and solver at once; the solver finds its fee
  notes under its address's tag through the module's `SolverFeeNote` events. A settlement in which none of a party's
  notes opens (a party that did not derive them) is held apart, so the spent input stays visible.
- **Retries and the keystream.** A retry that repeats an ephemeral repeats the CEK. A stream keyed by the CEK alone,
  `perm([cek, 0, 0, ENC])`, would repeat too, and an observer of both ciphertexts would get the difference of the
  plaintexts. The note format therefore keys a minted note's stream by its leaf commitment as well,
  `perm([cek, leaf, 0, ENC])` (note-format section 8), so two notes that share a CEK share a keystream only if they
  share every field the leaf commits to. In that case those ciphertext words are equal and reveal nothing. Cost:
  **0 gates** (252 against 252, section 13). The leaf commitment is already public, so the decryptor has it before
  decrypting. A partial note is keyed by its public core instead, since its circuit never sees asset or value. The two memo words of a payment are outside the leaf commitment, so a retry
  that changes only the memo leaks the memo difference. The wallet rule is that the memo is part of the persisted
  payment: a different memo means a different first input. The alternative is for the note format to commit a memo
  hash in the leaf (section 11). The decryptor cannot absorb the memo itself, because it learns the memo only by
  decrypting. `PaymentAttemptLog` enforces the rule: a payment from one first input, at one output index, to one
  payee is recorded with its memo, and a later attempt with another memo is refused.
- **The sender record** (note-format section 8) is an event-only 64-byte record `[s0, V_d.x + s1]` with
  `(s0, s1) = perm([ovk, anchor, out_leaf, OUT])`, present on every action (`[s0, s1]` when there is no payee) so
  that it never marks a tier. `writeSenderRecord` keys it by the action's anchor: a spend's first input nullifier
  with the payment leaf, or its first output leaf when it pays no one; a deposit's leaf; a posting's core.
  `readSenderRecord` refuses a half of p or more. It costs about 1.5k gas per action [estimate: 64 bytes at 16 gas
  per calldata byte plus 8 gas per log byte].

The full viewing key holds both `ovk` and `nk`, so the sent-history tier is the full viewing key. An `ovk`-only tier
would need a counter, or trial decryption of the whole pool. This design does not offer one.

## 7. Nullifier-key silos

Each layer that nullifies gets its own label under the account: `KDF_NK` for Howl notes, and separate labels for Kage
orders and for each later pool version. One key therefore never links nullifiers across layers. Done in the wallet,
this costs zero gates, and the full viewing key carries one `nk` per layer it covers. The in-circuit form
`P2(NK_DOM, nk_m, layer)` costs one hash per spend and adds nothing the wallet derivation lacks.

## 8. Group view key and member removal

A group (FROST key `gpk`) is an account whose `ask` is the quorum:

```
s_g        = a fresh uniform secret below P, drawn by the member who creates the group
account_g  = KDF_GROUP_ACCOUNT(s_g, gpk.x, gpk.y)
nk_g, v_g, dk_g, int_g, ovk_g derive from account_g as for a personal account; AK = gpk; AK_d = gpk + ra_d * G
```

- The group secret derives from no one's seed. Handing out a personal viewing key never opens a group. A group's secrets also never depend only on public data plus one member's seed, which
  would let that member read the group for ever.
- Each member stores `s_g` encrypted in its own PSS, and the group's creation posts one copy on chain encrypted to
  each member's group copy key `gck_i = KDF_GROUP_COPY(sk_root, i)` (`SeedRoot.groupCopyKey`), so any member restores
  it from its own seed, through PSS or from the chain alone. `gck_i` sits beside the accounts, under no viewing tier,
  so a viewing key never opens a group's copy. A member uses a fresh index per group, so its copies share no static
  key or tag; a restore scans indexes to a gap limit and tries each against the chain's copies.
- **Removal:** the remaining members run a new DKG for a new `gpk'`, and a member who stays draws a fresh `s_g'` and
  sends it to the remaining members only. The old quorum then sweeps the notes to the new group owner. The departing
  member keeps reading history up to the sweep and sees the sweep's nullifiers, as in any shared-key system. It holds
  neither `s_g'` nor any secret that derives the new account, even if it created the group. It does hold the old
  `ovk_g`, so a sweep whose ephemerals derive from `ovk_g` (section 6) is readable to it, and the sweep's tag is the
  swept-to address's `V_d.x`. A removal sweep therefore draws random ephemerals and a random sender record, and goes
  to a new-group address index that is never handed to a payer, so the departing member learns that a sweep happened
  and nothing that links later payments to the new group. Removal holds only while fewer than `t` old holders
  collude: the departing member plus `t - 1` others can race the sweep, so the sweep lands before the departing
  member is told. The test
  `after a re-key the removed creator derives none of the new group's secrets` checks this. Resharing that keeps `gpk`
  is a later milestone.
- One FROST key serves every group address through the AK tweak (section 3). The quorum never answers for the raw
  `gpk` (`tweakResponse` refuses a zero tweak): it has no address viewing or nullifier key of its own, so a payment
  request, posting or spend under it would strand what a public payer sends. A group is paid like any owner, through
  an issued address and the posting path; no group-specific circuit or contract code exists.

**Creation and the binding.** The members run the per-party GJKR (`frost/gjkrGrumpkin.ts`). GJKR assumes a reliable
broadcast, so each member hashes everything it saw broadcast (`gjkrTranscriptDigest`) and the members compare digests
(`gjkrAssertAgreement`) before the key is used: a dealer that shows two members different commitment vectors passes
every share check and is caught only here. GJKR gives a uniformly random group key when `n >= 2t - 1` (2-of-3, 3-of-5):
`t` honest members then check each reveal, which fixes the dealer's polynomial. A smaller group, such as 2-of-2, keeps
every share secret and signs the same way, and there the member that reveals last can still pick its part of the key
after it sees the others' and so steer the key's value, without learning its secret. A group that wants a key no
member can steer takes `n >= 2t - 1`. Each member also broadcasts its fresh copy key `GCK_i` in that round. The
creator then draws `s_g` and builds one post
(`createGroupPost`): the group key, the threshold, the agreed transcript digest, `H_GROUP_SECRET([s_g, gpk.x, gpk.y])`,
the points `NK_g = nk_g * G` and `V_g = v_g * G`, and one sealed copy per member. The quorum signs, with the group key,

```
H_GROUP_BIND([chain_id, board, gpk.x, gpk.y, t, n, transcript_digest, H(s_g), NK_g.x, NK_g.y, V_g.x, V_g.y, copies])
copies = fold of H_GROUP_COPIES([acc, eph.x, sealed]) over the copies in order, from acc = 0
```

Every member, after the same checks on its own copy (`acknowledgeGroupPost`), signs
`H_GROUP_ACK([binding, i])` with its copy key, a Schnorr signature `ack_i` posted beside the copies. A signer receives
the message to sign only from `messageAfterCopyCheck`, which first opens its own copy, checks it against the
commitment, checks that the secret derives the posted `NK_g` and `V_g`, and checks every member's ack under the copy
key that member broadcast. So a creator and `t - 1` colluders cannot post a bad copy for a member outside the quorum
without an honest signer refusing: creation needs all `n` members' acks. Every member runs the copy and ack checks plus
the signature (`acceptGroupPost`) before it uses the group. A creator that hands one member a different
secret is refused by that member (`NOT_A_MEMBER`), and a second view consistent for one member cannot gather a
quorum, since the other signers' copies refuse it. The group's `nk_g` feeds the nullifier exactly as a personal `nk`
does, so a member that holds the checked `s_g` can prove every spend of the group's notes.

**Copies.** A copy is `(eph.x, s_g + H_GROUP_COPY_PAD([(e * GCK_i).x, eph.x, gpk.x]) mod p)` under a fresh ephemeral
`e` per copy, posted on the group board (`GroupBoard.sol`, an event-only contract outside the pool and every spend
path). It carries no tag: a restore tries each of its copy keys against every post's copies and keeps a copy whose
secret matches the post's commitment and that carries the key's own ack. Anyone can seal a secret to a copy public
key and sign a post with a key of its own, but only the copy key's holder can ack, so such a post is refused
(`UNACKNOWLEDGED`), marks no key used and displaces no group. A copy key acks one creation in its life: the member's
ack record (`GroupAckRecord`, a durable store the caller provides, such as the device's storage or its PSS) stores the binding before the ack is signed, signs the same
binding again for a post that was lost, and refuses another creation's (`ALREADY_ACKNOWLEDGED`); the member then
joins under its next copy key index. The restore still refuses every acknowledged post under a key whose posts carry
two different creations (a record lost with the device), and the member's PSS copy still restores the group. The
event payload names no member; the posting account is public,
so a post goes through a relayer or an account unlinked to any member. The chain shows each group's member count. Each member also keeps its checked
copy in PSS (`GroupSecretStore`), re-checked against the signed post on restore.

**Spending.** A group spends through the standard circuits as a key owner. Group address `d` (`groupAddress`) has
`AK_d = gpk + ra_d * G`, `NK_d = NK_g + rn_d * G` and `V_d = V_g + rv_d * G`, so a payer pays it like any key address and
the members find the payment under `V_d.x` with the group's address viewing key. For a spend message `m` the quorum
runs FROST with the challenge over `AK_d` (`groupSpendSigningMessage`); the coordinator adds `e * ra_d` to the
aggregate and checks the result under `AK_d` (`groupSpendSignature`) before it reaches the prover. Each signer derives
`m` from the transaction it approves (nullifiers, outputs, recipient), never from the coordinator, or a coordinator
could turn a quorum's approval of one spend into another. It also takes the threshold and the member ids from its own
group record: `signShare` refuses a commitment list with an id outside the group, with fewer members than the
threshold, or with a commitment that is no valid group element, and leaves its nonces unused. The proof carries
`nk_g + rn_d` as the nullifier scalar, which every member derives from `s_g`. Fewer than a quorum, or shares of another
group, give an aggregate that fails this check (`BAD_SIGNATURE`).

**Removal on a pool.** `GroupSpend.test.ts` runs the lifecycle with real proofs: a 2-of-3 group is paid and spends with
two signers; a new ceremony without the third member posts a new secret under fresh copy indexes; the old quorum
sweeps the old group's note to the new group's address with a zero change; the removed member opens no copy of the
new post and restores only the old group; the new quorum spends the swept note. The test's sweep uses counter
ephemerals; the group signer seam in the transaction assemblers, the next milestone, carries the `ovk_g` rule above.

**Restoring a group's notes.** The restore rule for a group spend: it derives its outputs and sender record from the
group's viewing secrets exactly as a personal spend derives them from its full viewing key, change under `tau_int` from
the group's `int`, payments and the record under `tau_out` from `ovk_g`, both keyed by the spend's first nullifier. A
member restores every note of a group whose spends follow this rule from its seed plus the chain
(`restoreGroupNotes`): the groups from the board (`restoreGroups`), then each group's payments, change, sent payments
and the removal sweep into the new group from the pool's history under the group's viewing secrets and closed words
(`restoreViewing`, keystore part skipped). A removed member restores the old group and never the new group's notes.
`groups.test.ts` runs this on the in-memory pool, whose group spends follow the rule. The transaction assemblers take a
personal spending key, and the group signer seam that lets a quorum's spend on a real pool build its outputs under the
rule is the next milestone. Until then a group spend built another way, such as with the counter ephemerals of
`GroupSpend.test.ts`, restores as the spent input plus each of its outputs held apart (`DOES_NOT_OPEN`), so a member
sees every output of the spend and counts none of them (`groups.test.ts`).

## 9. Hardware-wallet signing

Ledger and Trezor do not sign the pool's Schnorr scheme on the key curve natively. Measured on the Noir crates
(section 13):

| circuit                         | bb gates | LOG_N |
| ------------------------------- | -------: | ----: |
| ECDSA secp256k1 check, marginal |   37,456 |       |

The Noir transfer measures 13,625 gates at LOG_N 14, and its Schnorr spend check costs about 1,026 gates (an
earlier measurement on the older toolchain). Replacing that check with ECDSA gives about 13,625 - 1,026 + 37,456 =
50,055 gates at LOG_N 16 [estimate], which is two LOG_N steps. Each LOG_N step
costs the verifier about 24k more gas [estimate, from earlier verifier measurements] and roughly doubles proving
time.

Three ways the hardware-signing question can fall:

1. **A device app that signs the key curve's Schnorr** over the action message, following Penumbra's plan, sign, prove and
   assemble flow, with the bound-params hash as the effect hash. Zero extra gates, and spends stay identical for every
   user. Device apps already exist for curves the device does not support natively: the official Ledger Starknet app
   (`LedgerHQ/app-starknet`, Stark curve), the Penumbra Ledger app (`penumbra-zone/ledger-app`, decaf377) and the
   Zcash Ledger app (`Zondax/ledger-zcash`). The app follows the signing rule of section 3: it takes an address index
   and a message, derives `ask_d` and `AK_d` itself, and draws hedged nonces.
2. **An in-circuit secp256k1 check**, so the stock Ethereum app can sign: +37,456 gates per spend. As an optional
   circuit it shows on every spend and splits the crowd by key type, which breaks a fixed rule. As a universal circuit
   it charges every user two LOG_N steps on the transfer [estimate]. This design stops that
   mechanism.
3. **An on-chain ecrecover of the stock app's signature** (a 3,000 gas precompile plus 65 bytes). It is cheap, but the
   recovered address is public on every spend, so spends of one key link. To stay private it needs a fresh device key
   per note, and the same tier split as option 2 applies.

**Recommendation: keep the embedded curve for every user key, as the note format already does, and ship hardware signing as a
device app (option 1).** The host side is ready in this design. The device needs the seed, an address index and the
message, and it returns `(AK_d, R, z)`. The device app is the next milestone, and Ledger's app review is its external
gate.

The host proves, so it holds each witness: the input address's `w_d`, the blinds and, for an account-held note,
`acc_secret`, which only `account_k` on the device derives and which the device therefore hands the host. A host that
keeps `acc_secret` and later sees the account's spend key stolen, or a hostile recovery go live, spends that
account's notes without the 48 h window. The wallet hands a witness to any prover it does not run only through
`assertWitnessDelegable`: a non-zero expiry within the keystore window, and for an account-held note or an account's
registration, whose witness carries `acc_secret` too, an explicit `revealAccountSecret` from the caller. A device that
proves on its own keeps the stolen-key property whole.

## 10. Addresses, registries and inboxes

**hiso address.** `hiso1` followed by bech32m (BIP 350, without BIP 173's length limit, as ZIP 316 does) over
`version || chain_id || items`: version 2 in one byte, the chain id in 8 bytes, then items `type (1 byte) ||
length (1 byte) || value` with types strictly ascending (`encodeAddress`, `decodeAddress`):

| type   | item                                            | bytes |
| ------ | ----------------------------------------------- | ----: |
| `0x01` | `AK_d.x`, the parity of `AK_d.y` in the top bit |    32 |
| `0x02` | `NK_d.x`                                        |    32 |
| `0x03` | `V_d.x`                                         |    32 |
| `0x04` | `handle_d` (account addresses only)             |    32 |
| `0x80` | expiry, seconds (optional)                      |     8 |
| `0x81` | `R_d`, the recovery word (required)             |    32 |
| `0x82` | the pool `R_d` belongs to (required)            |    20 |

Item `0x82` is decided and freezes with the format.

Types `0x80` to `0xff` are must-understand (the ZIP 316 shape): a wallet that meets one it does not know refuses the
address, so an address that asks for a behaviour such as an expiry is never paid by a wallet that would ignore it.
Unknown types below `0x80` are skipped and kept, so the string re-encodes exactly. The decoder accepts only the
string its encoder writes: a wrong prefix, a bad checksum, mixed case, another version (version 1 named addresses
of the four-word derivation of section 3), an `NK.x` or `V.x` that is the
x of no point of the key curve (for both owner kinds), an authority x of p or more, a zero field or chain id, or items out of
order are refused with a typed reason. A string of the removed `hiso_` and `hisopub_` formats is refused by its prefix
before any parse. A payer also refuses an address for another chain, for another pool or past its expiry
(`assertPayable`). The recovery word and the pool are required and must-understand: a payer that ignored the word
would compute an owner nobody can spend, and one that ignored the pool could pay a note the payee's wallet never
counts, since every item of the string is derived for that pool, so a string without either, or with a zero word or
pool, is refused. A group address names its pool the same way, and its points and closed word are that pool's. A key
address is 167 bytes (279 characters), an account address 201 (333).

**Payment requests.** A payee that hands a payer a posted core signs the core and the posting's terms (asset,
minimum value, refund address, expiry) with a request id and the chain under `AK_d` (`signPaymentRequest`), over
`H_REQUEST([chain_id, owner, V_d.x, address expiry or 0, core, asset_id, min_value, refund_to, expiry, id, pool])`; the
message has its own tag (`hisoka.howl.request`), so a request signature is never a spend signature. The address's
owner and `V_d.x` are signed, and both owner kinds commit to `AK_d` (an account owner through `W_d`), so a string
whose authority item is swapped for someone else's names another owner: a payer that pinned the payee's owner refuses
it, and a payer that pinned only `V_d.x` takes the string from a channel it trusts. The address's pool is signed too.
The payer verifies it against the address string and the pool it pays on before completing the core
(`verifyPaymentRequest`): a core the payee did not issue would strand the payment, since only the payee's wallet
knows that core's `psi`. The signer draws each request and invoice id uniformly below p (`newRequestId`), so ids
never count up across addresses.

**Invoices.** A payee asks a private payer for an amount at one of its addresses with an `hisoinv1` string: bech32m
over `version || asset_id || value || id || expiry || R || z || the address payload`, signed under the address's
`AK_d` (`signInvoice`, own tag `hisoka.howl.invoice`) over the chain, the address's owner, `V_d.x`, the address's
expiry, the terms and the address's pool. The owner covers `NK_d.x` and the handle or `AK_d`, so a rewritten string
that swaps any address item no longer verifies. The payer checks the chain, the pool, both expiries and the signature
(`verifyInvoice`) and pays with
the invoice id in memo word 0 (`invoiceMemo`). The payee counts the invoice paid only for a payment to that address,
in its asset, of at least its value, carrying its id and landed before its expiry (`matchInvoice`), so a small payment
that carries the id never marks it paid. The memo is encrypted to the payee and compliance, so nothing on chain links
a payment to an invoice. An open-amount mode, where the payer picks the value, is the next step.

**ERC-6538 registry (parked).** A Howl scheme id in the ERC-6538 stealth meta-address registry would let an ENS name
resolve to a hiso address. A registered address is a published address, so its payments share its static tag
(section 5). The recommended use is to register a first-contact address and answer each new payer with a payment
request carrying a fresh private address. This stays parked until the registry entry is specified.

**Receive inboxes and ghost deposit addresses (parked).** A ghost deposit address is a per-user EVM address that anyone
can fund, swept into the pool for its owner. It derives naturally from an address generation key, so this tree leaves
room for it. It stays parked behind the nullifier review. Receive inboxes add nothing once multi-input spends land.

## 11. Fixed rules, what changes elsewhere

The fixed rules hold:

- One shared crowd: no key type, tier or address kind shows on chain. Options 2 and 3 of section 9 are stopped for
  that reason, and an address's tag is an x coordinate like every other tag.
- Compliance stays inside the proof. Compliance computes `(c * NK_d).x` from ciphertext word 4, as the note format specifies.
- No new service can stop a spend: the address server, PSS and Raven's nullifier index only help find notes.
- Roots, exits and fees are untouched.

Per-address `NK_d` carried in the ciphertext is not a nullifier-key escrow. No `nk` or `nk_d` leaves the wallet, and
compliance sees `NK_d.x` exactly as the note format lets it see `NK.x`.

| item                 | what it asks                                                                                       | of whom                    |
| -------------------- | -------------------------------------------------------------------------------------------------- | -------------------------- |
| per-address points   | the address carries `AK_d, NK_d, V_d`; no circuit change                                           | note format (address)      |
| nullifier witness    | the wallet reduces `nk + rn_d` mod Q and proves its 252-bit word; no circuit change                | note format (spend wallet) |
| discovery tag        | static per address: the mint's `V_d.x` tag, unchanged (lanes measured at +75 gates, section 5)     | note format (mint)         |
| leaf-keyed keystream | `perm([cek, leaf, 0, ENC])` (0 gates, built); optionally commit a memo hash in the leaf            | note format (cipher, leaf) |
| nullifier index      | serve outputs of the transaction that spent `nf`                                                   | Raven                      |
| tag reads            | one tag per issued address, with a since-leaf cursor                                               | Raven                      |
| addresses, groups    | issued `d` set, device lanes, group secrets per member                                             | PSS                        |
| owner pin            | change keeps its input's `owner_d`, so the pin `owner_out == owner_in` holds in its hash form      | version turnstile          |
| keystore owners      | the typed owner slot takes an account id; the tree's `nk` per account is the keystore's fixed `nk` | keystore accounts          |

A reserved keys hash in the owner is not needed: the format gives a later construction a new tag, and outgoing or tagging keys
never enter the owner.

## 12. Recommendation

Adopt the tree of section 2 with:

- diversified addresses in form A;
- the mod-Q nullifier witness;
- one static discovery tag per address (lanes measured, section 5);
- payee-bound, nullifier-keyed ephemerals with the leaf-keyed keystream;
- randomly rooted group accounts;
- a device app for the key curve with address-index signing and hedged nonces for hardware signing.

The in-circuit cost over the note format as written is **zero**. Before freeze,
an outside cryptographer should review the additive tweaks and the device signing rule (section 3), the nullifier
witness (section 4) and the leaf-keyed keystream (section 6), together with the nullifier review.

## 13. Measurements

ECDSA spend path, `packages/circuits/experimental/secp256k1_spend/measure.sh <out_dir>`:

| circuit                                                      | bb gates | LOG_N |
| ------------------------------------------------------------ | -------: | ----: |
| `ecdsa_k1_x1` (one `std::ecdsa_secp256k1::verify_signature`) |   42,891 |    16 |
| `ecdsa_k1_x2` (two)                                          |   80,347 |    17 |
| marginal ECDSA secp256k1 check                               |   37,456 |       |

Key tree pieces, `packages/circuits/experimental/keytree_cost/measure.sh <out_dir>`:

| circuit                                                     | bb gates |
| ----------------------------------------------------------- | -------: |
| `tag_x1` (one tag `H_PAY_TAG([V_d.x, lane, k])`)            |       93 |
| `tag_x2` (two)                                              |      168 |
| marginal per-payment tag                                    |       75 |
| `stream_plain` (7-word keystream, `perm([cek, 0, 0, ENC])`) |      252 |
| `stream_leaf_keyed` (`perm([cek, leaf, 0, ENC])`)           |      252 |
| marginal leaf-keyed keystream                               |        0 |

## 14. Seed-only restore

A wallet wiped of every saved byte, PSS included, rebuilds its state from the seed and the pool's public history
(`restoreSeed`, `restoreAccount`). The history is the rows the circuits publish: per action its nullifiers, its outputs
in statement order and its sender record, plus the compliance key announcements and the keystore's `LeafWritten`
events (`PoolHistory`, with a strict JSON form). `restore.test.ts` runs a recorded history the wallet generated
itself (`src/__tests__/vectors/restore-history.json`, public data only) through a wipe and restore and compares
every category with the live wallet. `restoreKinds.test.ts` restores one note kind per test (adaptor completions,
public payments, each settlement party, the solver, a wallet that is all three, an account maker), and
`KageSettlementRestore.test.ts` (evm-contracts) does the last on a real pool with real proofs, reading the pool's and
the settlement module's logs.

**Restore windows.** The restore cannot know which indexes a wallet used, so each index family is scanned from 0
until `gap` unused indexes in a row (`SCAN_GAP`, `scanToGap`), and every API that takes an index refuses one that
scan could not reach. Both sides read one function, `restoreWindowEnd`, so every index a wallet uses is one a
restore finds. `deriveAddress` is internal to the package; a wallet issues through `issueAddress`, and a deposit
takes only a `DepositReservation`, which a lane's `reserve` alone makes.

| family                     | gap | used when                                                    | refused by                                                               |
| -------------------------- | --: | ------------------------------------------------------------ | ------------------------------------------------------------------------ |
| issued address `d`         |  20 | a payment carries a form's tag, or a note a form's `NK_d.x`  | `issueAddress`: `d` at or past the highest used `d` + 21                 |
| deposit lane               |   4 | any deposit on the lane landed                               | `DepositLane.open`: a lane at or past the highest used lane + 5          |
| deposit counter (per lane) |  20 | a deposit carries its `eph_pub.x`                            | `DepositLane.reserve`: a counter at or past the highest landed + 21      |
| posting lane               |   4 | a completed public payment into a posting on the lane landed | `DepositLane.openPosting`: a lane at or past the highest used lane + 5   |
| posting counter (per lane) |  20 | a completed public payment carries its `eph_pub.x`           | `DepositLane.reserve`: a counter at or past the highest landed + 21      |
| keystore registration `n`  |   4 | a REGISTER event's leaf opens with `acc_secret_n`            | `registerKeystoreAccount`: `n` at or past the highest registered `n` + 5 |
| account `k`                |   1 | the account has any activity                                 | `SeedRoot.account`: `k` at or past the highest active account + 2        |
| group copy key `i`         |   4 | a posted group copy opens under the key                      | `SeedRoot.groupCopyKey`: `i` at or past the highest used `i` + 5         |

A deposit row whose ephemeral matches counts as used even when it does not open (a key the wallet has not synced):
occupancy, not openability, decides a counter's use. A burned counter (reserved, never landed) is never reissued and
sits inside the gap, so `DepositLane` refuses the 21st unlanded counter in a row until one lands. Two deposit rows
under one ephemeral (two devices that took one lane) both restore; they are linked on chain by their shared
`eph_pub.x`, which the lane rule below keeps from happening. A deposit goes only to an address its spending key
re-derives (`assembleDeposit`), so no self note lands where neither side's restore looks.

**What comes from where.**

| item                                                             | from              | how                                                                                                         |
| ---------------------------------------------------------------- | ----------------- | ----------------------------------------------------------------------------------------------------------- |
| `sk_root`                                                        | seed              | BIP-39 phrase or the EIP-712 login signature                                                                |
| account roots, `ask`, `nk`, `v`, `dk`, `int`, `ovk`              | seed              | `SeedRoot.account(k)`                                                                                       |
| which accounts exist                                             | seed + chain      | account scan, gap 1                                                                                         |
| address points, tweaks, blinds, `v_d`, the mod-q witness         | seed + pool       | `deriveAddress`, `addressNullifierScalar`, keyed by the history's chain and pool                            |
| which addresses were used, and their kind (key or account)       | seed + chain      | address scan; the owner names the kind and the account                                                      |
| received payments, value, memo                                   | seed + chain      | tag `V_d.x`, CEK unwrapped with `v_d`, owner checked against the address (Janus)                            |
| crossed or unopenable rows under the wallet's tags               | seed + chain      | held apart (`heldApart`), never a balance                                                                   |
| a settlement party's notes and its sent fee                      | seed + chain      | each own nullifier of the action: `tau_int` at the party's positions, the module's records under `ovk`      |
| solver fee notes                                                 | seed + chain      | tag `V_d.x` on the module's `SolverFeeNote`, CEK unwrapped with `v_d`, owner checked against the address    |
| a settlement in which none of a party's notes opens              | seed + chain      | held apart (`SETTLEMENT_OUTPUT`), so the spent input stays visible                                          |
| adaptor completions                                              | seed + chain      | the spend's `tau_int` and each core index `k`, opened under the core-keyed stream                           |
| public payments into a payee posting                             | seed + chain      | lane and counter scan with the payee posting ephemeral, shared with deposits                                |
| deposits and each lane's next counter                            | seed + chain      | lane and counter scan by `eph_pub.x`; `DepositLane.resume`                                                  |
| change, split, join and withdraw outputs                         | seed + chain      | `tau_int` from the action's first nullifier; account change under `KDF_INT_BLIND`                           |
| sent payments: payee `V_d.x`, owner, `NK_d.x`, value, memo       | seed + chain      | the action's sender record under `ovk`, then `recoverSentPayment`                                           |
| spent or unspent, and by which action                            | seed + chain      | each note's nullifier with `nk + rn_d` and its `C_mint`                                                     |
| keystore accounts (`n`, slot, account id) and their current leaf | seed + chain      | `acc_secret_n` against each REGISTER leaf preimage; the slot's last event                                   |
| a keystore account's live spend key after a rotation or recovery | wherever it lives | `seedKey` marks a stored or scheduled key the seed does not derive; its notes need that key once it is live |
| keystore paths and note Merkle paths                             | chain             | `KeystoreTree.fromEvents`; `LeanIMT` over the output rows' leaves                                           |
| compliance keys                                                  | chain             | `ComplianceKeyRotated` history (`ComplianceKeyRing`)                                                        |
| PSS state key, group copy keys                                   | seed              | `SeedRoot.stateKey`, `SeedRoot.groupCopyKey(i)`                                                             |
| group secrets                                                    | seed + chain      | `restoreGroups`: posts tried under `groupCopyKey(i)` to gap 4, each checked against its signed post         |
| group secrets                                                    | seed + PSS        | `restoreGroupsFromStore`: the stored copy, re-checked against its signed post                               |
| group notes: payments, change, sent payments, the removal sweep  | seed + chain      | `restoreGroupNotes`: each restored group's viewing secrets and closed words through `restoreViewing`        |
| payee names                                                      | PSS only          | the chain holds each payee's address items, never a name                                                    |
| addresses handed out and awaiting their first payment            | PSS only          | derivable; the chain shows an address only once a note lands on it                                          |
| which device holds which deposit lane                            | PSS only          | the chain shows a lane from its first landed deposit on                                                     |
| payment attempts built before the transaction landed             | PSS only          | `PaymentAttemptLog` over a durable `PaymentAttemptStore`; the chain has only what landed                    |
| payment request and invoice ids issued                           | PSS only          | signed off chain; a paid invoice's id comes back in its payment's memo                                      |

A restore reads one pool's history and derives that pool's addresses and lane ephemerals from the seed, so one phrase
restores each pool it was used on from that pool's logs, and a history read under another pool's address finds
nothing (`perPool.test.ts`).

After a restore the wallet resumes each family past what it found: `nextAddress` for addresses and the next `n` past
the highest registration found. Deposit lanes resume only where their counter store survived (PSS reachable, or the
device's own storage): `DepositLane.resume` moves past every counter the chain shows. After a seed-only restore with no
surviving store the device enrols `laneAfterSeedRestore` (one past every restored lane) instead, since a deposit
pending at the wipe may still land on a restored lane's next counter. A lane whose only deposit was still pending at
the wipe shows nothing on chain, so it can be the lane this rule returns; the PSS lane row closes that case, and a
seed-only restore leaves it as a known limit (one shared `eph_pub.x` between the two deposits). Posting lanes take
the stricter rule of section 6 (`openPostingAfterSeedRestore`), since a request nobody has paid leaves nothing on
chain. For the same reason the payment attempt log
opens with `lostThroughLeaf` (the last leaf the restore read): a note that existed by then pays no one until a split
or a join, which carries no memo, has moved it, so a retry of an attempt the wipe forgot never repeats a stream. The
rule covers what the read covered: a note that landed past the finalized block the restore read is outside it, so the
wallet opens the log with the tree size at the chain head when that is larger. The
PSS-only rows lose labels and pending work, never funds.

**From the chain.** `readPoolHistory` reads the history from DarkPool's and the Keystore's logs over a block range,
in pages no wider than a provider allows. Each action emits its `SenderRecord` first, then its nullifiers, then its
outputs in statement order, so a record opens an action and the rows after it belong to it until the next record; the
circuit follows from the action's shape (inputs spent, outputs minted). The keystore's events are read from the
keystore's own deployment block (it takes registrations before the pool exists) and must replay from the empty root,
event by event, to the keystore's root at the last block read. The history carries that root, and the restore replays
to it, so a history served with its newest keystore events cut off fails instead of restoring without them. The reader
refuses what would make a restore silently incomplete: a row before any record, a nullifier after an output, a shape
no note circuit has, a gap in the leaf indexes, a keystore event missing or out of order, a log removed by a
reorganisation, a genesis leaf that is not the chain's, and a pool event it does not name. A keystore
failover (`KeystoreFailover`) and a standby adoption after the kernel freeze (`KeystoreAdopted`) are read: the reader
records each successor's episodes and each adoption, and the restore replays every keystore the pool trusted (the one
set at initialize and each failover or adopted keystore, a seeded one continuing its predecessor's tree), so accounts
registered on such a keystore restore with the rest (`keystoreFailover.test.ts`, `UserPathClient.test.ts`). The last
adoption names the keystore spends read outside a failover (`baseKeystore`). A reinitialization of the pool (the way a
keystore repoint ships before the kernel freeze) is refused with the version it names. The reader decodes a module settlement (its nullifiers, its notes, then `ModuleSettled`), the partial notes
an adaptor spend completes (`NoteCompleted`), and public escrows and refunds (`PostingPaid`, `PostingRefunded`),
which write no leaf and spend no note. The restore opens each of these from the seed: each settlement party's self
notes under its own `tau_int` and its fee through the module's records, a solver's fee notes under their tags,
completed partial notes under the posting ephemeral of each core index, and received public payments under the payee
posting ephemeral of each lane and counter (`restoreKinds.test.ts`, `KageSettlementRestore.test.ts`). The wallet
builds each of these itself: a payee's posting (`assemblePayeePosting`), an adaptor spend with its postings
(`assembleAdaptorSpend`) and each side of a settlement, an account-held side included (`assembleSwapSide`); real-pool
tests land each with real proofs and restore it from the seed (`WalletPostingRestore.test.ts`,
`KageSettlementRestore.test.ts`). A row of one of
these kinds that does not open is held apart by reason (`PARTIAL_NOTE`, `SETTLEMENT_OUTPUT`), so it never reads as a
balance and never goes unseen. A group's own notes restore through the same reader under the group's viewing
secrets (`restoreGroupNotes`, section 8), for spends built under the group output rule of that section. It is a pure read of the range it is given, so a
wallet passes a finalized block as `toBlock` for a result no reorganisation can undo, and a read nearer the head is
redone from the pool's deployment once those blocks finalize. `WalletRestore.test.ts` runs a
history of deposits on two lanes, payments both ways (one to an address past Q), a keystore account and every spend
circuit with real proofs on local anvil, wipes both wallets, restores each from its seed and the logs alone, compares
every category with the live wallets and spends a restored note with a real proof.

## 15. Auditor exports

Scoped keys; after a revoke, the wallet issues addresses of a fresh account. A wallet hands an auditor one of five read keys, each as
its own string, and the auditor reads it with a viewer that takes only that string and the pool's public history
(`@hisoka/wallets/keys` `exports.ts`, `@hisoka/wallets/state` `viewers.ts`, tests in `exports.test.ts`).

| export               | prefix      | carries                                                                                      | the viewer shows                                                                                   |
| -------------------- | ----------- | -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| full viewing key     | `hisofvk`   | `AK, nk, v, dk, int, ovk`, each keystore account `(keystore, n, account_id)`, recovery words | every note, spend, sent payment, address, keystore account and deposit lane: the seed-only restore |
| incoming viewing key | `hisoivk`   | `AK, NK, v, dk`, a start leaf, the keystore account ids, recovery words                      | payments from the start leaf to the account's addresses below the recovery word window             |
| address viewing key  | `hisoavk`   | `v_d` and the address string                                                                 | payments to that address                                                                           |
| one transaction      | `hisotxk`   | the anchor nullifier, `tau_out`, `tau_int`, each payment's position and payee `V_d.x`        | that transaction's change, completed partial notes and each payment whose payee address it knows   |
| one note             | `hisonotek` | the note's content key and leaf index                                                        | that note                                                                                          |

Each string is bech32m over `version || fields` (version 2, which came with the recovery words of section 3) in lower case under its own prefix, so no export decodes as another
kind or as a payment address. Each export has one string: the decoder refuses upper case, another version, a trailing
byte, a field of p or more, a point off the key curve, a zero chain id or pool, a count, window or payee list past its
bound, a repeated account id, a view scalar that does not open its address or is the larger of the two that do, and
an embedded address not written as its encoder writes it. bech32m's error-detection guarantee covers short strings;
a full export runs to thousands of characters, so a wallet hands it over as a file or QR sequence it copies whole.

**Recovery words.** A viewer checks each note's owner against the address (the Janus check of section 3), and the
owner commits to `R_d`, which only the spending key derives. `R_d` is public (every address string carries it) and is
a hash of one-time public keys, so the two account-level exports carry the words of every address a restore of the
account reaches at export time: indexes below `restoreWindowEnd("address", highest used)`, in the key form and in each
keystore account's form. Both viewers scan on past the window the way a seed-only restore does (20 unused indexes
after the highest used one), so a note at an address the account issued after the export makes the viewer fail with
`ExportWindowError` instead of reading it unchecked or leaving it out; the wallet exports again. The incoming viewer
also returns its coverage (start leaf, window and account ids). It sees an address as used only through payments, so
an address the account used for its own deposits alone stays outside its count. The full export also carries each keystore account's id
and registration number, which guardians already see, since the full viewing key cannot derive them.

**What each export reads, and what it does not.** The full viewer is `restoreFromView`, the seed-only restore with the
spending key's three contributions supplied by the export: the account ids, the recovery words and the account
number. It reads no group (group copy keys sit beside the accounts), no other account and no recovery secret. The
incoming viewer reads payments from its start leaf under each address's tag and holds apart a note whose owner is
not the address's; it sees no change, deposit, completed partial note or sent payment (keyed by `int` and `ovk`) and
no spend until a nullifier scalar `w_d` of the account is public (section 3, known limits). The start leaf bounds what the viewer shows: the key itself opens every payment to the
account, so an auditor scoped to a period gets an account opened at its start, or per-note and per-transaction
exports. The address viewer reads payments to one address and never carries `dk`. The transaction viewer reads only
the outputs whose ephemerals its two secrets give; in a settlement that is the exporting party's outputs. A payment's
ephemeral comes from `tau_out`, its position and its payee's `V_d.x`, so a holder who knows
a payee address (a relayer, a known merchant) opens that payment too. To disclose fewer payments, give note exports. The note
viewer opens one leaf with its content key, which gives `psi` but no nullifier (that needs `nk`).

No export carries `ask`, `acc_secret`, the recovery root or any `rs_d`, a group copy key, an account root or the root
secret, and no scalar in any export is the discrete log of `AK`, so none signs; only the full export carries `nk`.
The tests check each of these against the account's real secrets, and that no export opens the group copy sealed to
the account's seed.

**The proving-party rule.** A party that proves for the account sees each spend's `w_d`, which with `dk` gives `nk`
(section 3, known limits). `exportIncomingViewing` takes the recipient as the caller declares it and refuses a
recipient marked as proving for the account; keeping the declaration true is the caller's duty. An address generation
key is not an export. A witness reaches a prover the wallet does not run only through
`assertWitnessDelegable` (section 9); no export carries a witness.

**Revoke.** `planRevocation` opens the next unused account of the seed and lists the unspent notes to sweep to its
address 0. The caller keeps that address for sweeps and issues payer addresses from index 1; enforcing the reserved
index in the wallet runtime's issuance is the next milestone. After the sweep, the old full viewing key reads the
sweep's payments through its sent history (their values and that one address) and the zero-value change each sweep
leaves, and nothing that lands at the fresh account's other addresses or spends from it. Every old export keeps what
it already covered, as in every viewing-key system. A payer who still holds an old address can pay it after the
sweep; the old exports read that payment, and the wallet sweeps it the same way.
