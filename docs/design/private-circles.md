# Private circles, policy accounts, payroll, proof of reserves and multisig gaps

Status: experimental design with a measured prototype. Nothing here is wired into the production circuits,
contracts or SDK. Prototype source: `packages/circuits-experimental/circles/` (a Nargo workspace outside
`packages/circuits`, so the production circuit guards and verifiers are untouched).

Toolchain for every number: nargo 1.0.0, native bb 5.3.0, one AMD Ryzen 7 9800X3D host (16 threads, WSL2) shared
with other builds, so wall times are upper bounds under load.

## 1. Recommendation

1. **Circles for launch-era institutions use typed rules, not recursion.** A typed rule in `conditions_hash` that the
   spend circuit checks itself (payee allowlist, per-payment cap) costs +1,609 gates on today's transfer
   (27,484 -> 29,093, LOG_N 15 stays 15). It runs on a phone, needs no new verifier class and keeps one crowd if the
   rule check sits in the circuit every spend of that shape uses.
2. **Programmable circles (the circle's own logic as its own circuit) work, and one verification key serves every
   circle.** Measured: one recursive policy check inside a transfer costs +700,528 gates (27,484 -> 728,012, LOG_N
   15 -> 20), proves natively in 4.4 to 15.6 s on a loaded host at about 1.07 to 1.10 GB peak RSS, and the outer verification key is
   byte-identical for three different policy circuits (2^13, 2^13 and 2^16). Wrong key hash, foreign circle,
   replayed policy proof and tampered proofs are all rejected.
3. **Programmable circles ship only inside a recursive batch lane, never as their own on-chain
   verifier.** A separate circle-spend verifier marks every circle spend on chain and, with a birth rule, narrows a
   circle spend's possible inputs to circle-born notes: that splits the crowd, which a fixed rule forbids. Inside a
   batch whose slots verify against a set of allowed keys (plain spends and the circle spend alike), the chain sees
   only the batch.
4. **Proof of reserves is cheap and needs no contract change.** Four notes per statement in 28,763 gates (LOG_N 15),
   zero gas, provable in a browser. Ship it as an auditor kit with a gap-tree builder.
5. **Before any of this, every spending circuit must reject a non-zero input `conditions_hash` it does not enforce.**
   Today only the mint side checks (`shared/src/mint.nr:49`); `verify_spend` and `open_multisig_note`
   (`shared/src/spend.nr`) never read the spent note's condition. That is safe only while no note can carry one.

## 2. Measurements

| circuit                         | what it is                                                               | bb gates | LOG_N |   native prove |          peak RSS |
| ------------------------------- | ------------------------------------------------------------------------ | -------: | ----: | -------------: | ----------------: |
| transfer (production, baseline) | 1-in 2-out spend                                                         |   27,484 |    15 |                |                   |
| policy_transfer                 | transfer + typed POLICY rule (allowlist depth 16, cap)                   |   29,093 |    15 |                |                   |
| policy_members                  | example circle policy: payee is a member, asset, cap                     |    4,927 |    13 | 0.54 to 1.94 s |       32 to 35 MB |
| policy_payroll                  | example circle policy: payout equals an approved payroll line (depth 32) |    6,360 |    13 | 0.55 to 1.73 s |             37 MB |
| policy_heavy                    | members policy + 600 Poseidon2 rounds (size variant)                     |   49,385 |    16 | 0.94 to 3.34 s |             95 MB |
| recursion_only                  | circle opening + one recursive policy check, nothing else                |  703,895 |    20 |                |                   |
| circle_transfer                 | transfer + circle opening + one recursive policy check                   |  728,012 |    20 | 4.37 to 15.6 s | 1,063 to 1,098 MB |
| reserves                        | proof of reserves, 4 note slots, pool depth 32, gap tree depth 32        |   28,763 |    15 |                |                   |

LOG_N is the smallest power of two that holds the gate count. Inner policies prove with target `noir-recursive`
(UltraHonk ZK, Poseidon2 transcript); the outer proves with target `evm` and verifies with `bb verify`. Ranges are
three harness runs at host load averages of 16 to 28. Peak RSS matches the repo's memory model (32 MiB plus about 1.4
KiB per gate predicts about 1,027 MiB at 728,012 gates).

Universal key: the outer verification key hash is `0x1dd48449ba320ea2f5ac673dfb2400c85514b80b77d37e071aaa32a7ae33b1c6`
when written from the bytecode alone and after each of the three honest proofs. Policy VK hashes differ
(`0x1deb...4813`, `0x1444...2285`, `0x0b0d...5eee`). VK width 115 fields, proof width 458 fields and the three
public inputs are the same for all three policies, because the UltraHonk ZK flavor fixes them, not the inner
circuit.

Rejections (each must fail, and does; the reason is bb's own log line):

| case                                                                                     | stage that rejects | reason                                          |
| ---------------------------------------------------------------------------------------- | ------------------ | ----------------------------------------------- |
| key hash the VK does not hash to (opening recomputed to match)                           | bb verify          | "Recursive Ultra Verifier: VK Hash Mismatch"    |
| self-consistent foreign policy (its VK, its hash, its params) against this circle's note | nargo execute      | "spent note is not bound to this circle policy" |
| foreign VK and proof under this circle's key hash                                        | bb verify          | VK Hash Mismatch                                |
| policy proof made for another spend (different nullifier)                                | bb verify          | recursive verification fails                    |
| tampered commitment word                                                                 | bb prove aborts    | witness-side field assertion                    |
| tampered sumcheck scalar word                                                            | bb verify          | recursive verification fails                    |

Gas: no contract was touched, so there is no gas delta. A stand-alone circle-spend verifier would be a new LOG_N 20
verifier; its gas was not measured because section 4 stops that mechanism.

## 3. The circle mechanism

- **Condition.** A circle note commits `conditions_hash = P2(COND_DOMAIN, CIRCLE, P2(circle_id, policy_vk_hash,
params_hash))`, the row-362 shape, with `COND_DOMAIN` and `CIRCLE` as keccak-derived tags
  (`circle_lib/src/lib.nr`). The leaf already hashes `conditions_hash`, so the note format is unchanged.
- **Policy interface.** Every circle's policy circuit exposes exactly `[circle_id, params_hash, action_digest]`.
  The circle writes any logic it likes behind that interface (members, payroll, limits, KYC credentials).
- **Binding to one action.** `action_digest = P2(CIRCLE_ACTION_DOMAIN, nullifier, memo_leaf, change_leaf)`. The
  policy circuit takes the output plaintexts as witnesses and recomputes the leaves, so it judges exactly the
  outputs the spend mints; the nullifier makes the proof single-use (the replay case above).
- **Universal check.** The spend circuit opens the spent note's condition to `(circle_id, policy_vk_hash,
params_hash)` and calls `std::verify_proof_with_type(vk, proof, [circle_id, params_hash, digest],
policy_vk_hash, 6)` with the VK and its hash both as witnesses. barretenberg constrains `hash(vk) ==
key_hash` inside the recursive verifier (measured: VK Hash Mismatch), and the note commitment binds the key hash,
  so no registry or allowlist of circle keys exists anywhere.
- **The kernel still decides money.** Conservation, ownership, membership and the nullifier stay in the spend
  circuit. The policy proof is one more AND condition: a buggy circle policy can only make that circle's own notes
  easier or harder to move between its own rules, never mint, never move another owner's note.
- **Birth rule.** Without one, anyone can mint a note that claims circle C's condition and hand a member unscreened
  value as "circle money", which defeats the point of a circle for institutions that must never touch unscreened funds. Rule: plain spend circuits keep minting `conditions_hash == 0` only (today's
  assert); only a circle spend may mint a CIRCLE output, and only when its input is in the same circle (the policy
  saw the output plaintext, condition included) or when the policy proves an admission. The prototype's
  circle_transfer mints plain outputs because `mint_common` forces zero; the birth rule changes that one assert to
  "zero, or equal to the spent note's circle condition", a few gates per output [estimate].
- **Exit.** A circle condition never gates the owner's exit. Withdraw stays its own circuit; it accepts a
  conditioned note under the owner's full spend authority, optionally only to an exit address committed in the
  params. A circle operator therefore cannot hold a member's funds beyond the pool's own 72 h bound.

### Who proves what

| proof                           | size                                                             | prover                                                                 | why                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| circle policy (inner)           | 2^13 to 2^16 measured                                            | the member's device or the institution                                 | ordinary circuit; bb.js can prove it, as Kage's swap_intent does                                                                                                                                                                                                                                                                               |
| circle spend (outer, recursion) | 2^20                                                             | a native prover: the institution's server, or the member's own desktop | the repo's prover states `verify_proof_with_type` is excluded from the bb.js WASM build and proves its recursive circuit on native bb only (`prover/src/provers/kage/settleNative.ts`); an earlier bb.js measurement of a 2^20 recursive circuit peaked at 1,022.6 MiB against the 1,024 MiB WebAssembly cap bb.js sets on iOS. Never a phone. |
| recursive batch                 | per slot about 0.7M gates [estimate from the measured recursion] | a shared aggregator; anyone may run one                                | wraps finished proofs, needs no witness                                                                                                                                                                                                                                                                                                        |

The outer spend takes the spend scalar as a witness (today, delegating a proof hands over the spend scalar). So the
outer prover holds the spend key. That is fine when the institution proves for its own treasury. A third-party
aggregator can prove circle spends for other people only after spend authority moves to an in-circuit signature over the action, where the
prover sees the witness but cannot sign a different action.

## 4. The crowd: what each actor learns

| actor                          | stand-alone circle verifier (stopped)                                                                                                                                                                           | circle spend inside the batch lane (recommended)                          | typed rule in the shape's one circuit (recommended) |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- | --------------------------------------------------- |
| chain observer, Raven, relayer | "this is a circle spend"; its input is one of the circle-born notes                                                                                                                                             | a batch of N spends; nothing per slot                                     | a normal spend                                      |
| shared aggregator              | n/a                                                                                                                                                                                                             | which slots used the circle-spend key; not which circle, policy or params | n/a                                                 |
| institution (circle operator)  | everything about its own circle; nothing about other circles                                                                                                                                                    | same                                                                      | same                                                |
| member                         | its own notes                                                                                                                                                                                                   | same                                                                      | same                                                |
| payee outside the circle       | a normal incoming note                                                                                                                                                                                          | same                                                                      | same                                                |
| compliance                     | decrypts every note's fields, `conditions_hash` included (it is a transmitted DEM field), so it can group one circle's notes by their shared condition; it learns the circle id, policy and params only if told | same                                                                      | same                                                |
| attacker with a foreign policy | rejected (measured)                                                                                                                                                                                             | rejected                                                                  | n/a                                                 |

Why the stand-alone verifier splits the crowd: the verifier address is public, so every circle spend is labelled.
With the birth rule, a circle note is born only from a circle spend or an admission, so a later circle spend's
possible inputs are the outputs of earlier circle transactions, not the whole tree. That is a smaller crowd for
circle members, the split the fixed rules forbid. Hiding which circle (circle_id, policy and params never leave
the proof) does not undo it. Every note of one circle carries the same `conditions_hash`; anyone who can decrypt a note (its owner, compliance) sees that equality, which a per-note blinder inside the condition body would remove at one extra field [not built].

Why the batch lane keeps one crowd: the batch circuit verifies each slot against a key from a fixed set (plain spend
shapes plus the circle spend), proves set membership in circuit and posts only the statements. A circle spend
then looks like any batched spend. Two conditions: plain retail spends ride the same batches (the cost case for 330
makes that the default), and an institution that runs its own circle-only batches knowingly labels them. Exits
never need an aggregator (section 3), so the aggregator is not a point that can hold funds.

## 5. Policy accounts on FROST

Three forms, ranked:

1. **Typed rule checked by the spend circuit (recommended).** `conditions_hash = P2(COND_DOMAIN, POLICY,
P2(allowlist_root, cap))` in the prototype; the production form adds tiers. Measured +1,609 gates on transfer.
   - Tiers: the note owner is the full quorum (for example 3-of-5 FROST); the rule commits a lower-tier group key
     (1-of-n operators). A spend signed by the full quorum is unconditional (including exit); a spend signed by the
     lower tier must satisfy the rule (allowlist, cap, time lock, exit address). Selecting which key verifies is a
     few gates [estimate]; it is one signature check either way.
   - Per-period limits need state. Carry it in the note: the change note re-mints the same rule with an updated
     `spent_in_period`, and the period comes from a contract-checked timestamp input (as Kage's `current_timestamp`)
     or from per-root timestamps. A few dozen gates [estimate].
   - Changing the rule (new allowlist root) is a full-quorum self-transfer that re-mints the notes. No registry.
2. **Recursive policy (the circle mechanism above)** for rules too rich for a fixed menu. Same cost and lane rules as
   circles.
3. **A policy co-signer inside the FROST group** (the institution's own policy engine holds one share). Zero gates.
   Allowed only as the account owners' own choice: the engine is theirs, not a Hisoka service, and the full quorum
   can always act without it. Once spend authority is a Schnorr signature over the action, its signatures are indistinguishable from any other
   spend.

## 6. Payroll and streaming pay

- **Batch payouts from a CSV.** The group signs `P2(PAYROLL_DOMAIN, payroll_root, period)` once (one FROST round
  for the whole CSV). Each payout proves its (payee, amount, asset) line is in `payroll_root`: the measured
  policy_payroll circuit is 6,360 gates at depth 32. As a typed rule in the spend circuit it costs about the same
  as the allowlist rule [estimate]; as a circle policy it takes the recursion lane.
- **Pay each line once.** A root alone lets one line be paid twice. Make the payroll treasury a covenant: the
  change note carries `next_line`, the payout must use `line_index == next_line`, and the change re-mints with
  `next_line + 1`. Payouts become sequential spends of one note chain, so no second nullifier and no contract state.
  With an N-output spend shape one spend pays K lines.
- **Streaming pay.** A STREAM rule `{payer, payee, rate, start, end, claimed}`: the payee may take
  `rate * (now - start) - claimed`, the payer may reclaim the unvested rest. Needs the same trusted `now` as
  per-period limits. A few hundred gates [estimate]. No recursion, so phones can claim.

## 7. Auditor package and proof of reserves

Prototype `reserves` (11 tests, every reject path planted): an auditor builds a sorted gap tree over every
`NullifierSpent` up to block B (adjacent pairs, sentinels 0 and Fr-1, leaf `P2(GAP_DOMAIN, low, high)`). The group
proves, for up to 4 notes: owned by `gpk` (type MULTISIG, `owner == P2(gpk)`), in pool root R (any root up to B),
nullifier strictly inside a gap of the auditor's tree, one asset, distinct leaf indices, sum at least X. Public:
R, gap root, gpk, asset, X, statement_id, and one tag per note `P2(STMT_DOMAIN, psi, statement_id)`.

- **Auditor learns:** the entity (gpk), the asset, that reserves are at least X, how many slots were used (unused
  slots tag 0), and per-note tags that match only across statements with the same statement_id. Not values, leaf
  indices or nullifiers.
- **Others:** compliance and the note's sender can compute psi, so they could recompute a tag; tags go to the
  auditor only. If the nullifier moves to an owner nullifier key, switch the tag to that key so the sender
  drops out.
- **Window dressing:** every historical root stays valid, so the auditor can pick B after the fact; borrowed funds
  must sit in the group at every block the auditor might choose.
- **Cost:** 28,763 gates for 4 slots, about 7k gates per note slot [derived], zero gas, bb.js-provable.
- **Not covered:** liabilities (solvency needs a liabilities proof as in Provisions, ePrint 2015/1008); the TS gap
  tree builder and the per-field disclosure and line statements of the kit are not built.

## 8. Multisig product gaps

Design only. What the code has: FROST signing with one-time in-memory nonce handles
(`wallets/src/frost/frost.ts:5-22`, reuse throws), group notes and scanning; the runtime spend pipeline
(`wallet-runtime/src/spend/pipeline.ts`) handles standard notes only.

- **Approval queue.** A proposal is the exact FROST message inputs (root, nullifier, output leaves, recipient,
  intent hash). Roots stay valid forever, so a queued approval never expires on its own; two proposals over the
  same input note conflict and only one can land (same nullifier), so the queue tracks conflicts per input note.
  Store proposals encrypted under the group view key in PSS.
- **Durable nonces.** Round-1 nonces must stay random (deriving them is key compromise). Persist each nonce pair
  encrypted with a state `committed -> consumed`, write `consumed` durably before releasing the signature share,
  and never restore a consumed pair after a crash. A lost nonce only costs a new round 1.
- **Transport over Nox.** Signers exchange commitments and shares as Nox messages so neither the coordinator nor
  the network links signers to the group.
- **Runtime pipeline.** Add the multisig note path (select by gpk owner, collect the quorum signature, prove the
  `*_multisig` circuit, submit). Member removal with a fresh group view key gates a production queue.

## 9. Fixed rules: what each mechanism is allowed to do

| mechanism                                                   | ruling                           | why                                                                                                     |
| ----------------------------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Stand-alone on-chain circle-spend verifier                  | **stopped**                      | labels circle spends and narrows their inputs: a split by circle                                        |
| Circle spend inside the recursive batch lane with a key set | allowed, waits on the batch lane | one crowd inside batches; exits never need the aggregator                                               |
| Circle-only batches by the institution's own aggregator     | opt-in only                      | labels its own batches; never the default                                                               |
| Circle condition gating withdraw                            | **stopped**                      | an operator could hold a member's funds past 72 h; exit uses the owner's full authority                 |
| On-chain circle member registry                             | **stopped**                      | a registry in the spend path, outside the transaction and its proof; members live in the note's params  |
| Typed rule checked by every circuit of a spend shape        | allowed                          | one verifier, phone-provable                                                                            |
| A separate circuit per rule type                            | **stopped**                      | splits the crowd by rule type; put every rule type in the shape's one circuit with NONE for plain notes |
| Policy co-signer share held by the account's own engine     | allowed as the owners' choice    | not a Hisoka service; full quorum acts without it                                                       |
| Payroll covenant, streaming rule                            | allowed                          | inside the transaction and its proof; needs a trusted time input                                        |
| Proof of reserves                                           | allowed                          | off chain, zero gas, no registry; the gap tree is the auditor's own artifact                            |
| Fees                                                        | none on shield or unshield       | aggregator fees ride in-pool spends only                                                                |
| Historical roots                                            | kept                             | every mechanism proves against any root; reserves use it against window dressing                        |

## 10. What breaks or must land first

1. Input-side condition guard in all spending circuits (transfer, split, join, withdraw, the four multisig
   circuits, swap_intent, swap_settle) before any mint can write a condition. One assert each; it moves 9 to 11
   verifiers and is a reviewed circuit change.
2. The birth rule in `mint_common` (section 3).
3. A trusted time input for limits, streams and timelocks (per-root timestamps or a contract-checked timestamp).
4. The recursive batch lane for programmable circles; signature spend authority before third parties prove circle spends.
5. The recursion widths (`POLICY_VK_LEN` 115, `POLICY_PROOF_LEN` 458) and proof type 6 are tied to bb 5.x; bb 6.x
   changes the transcript (measured on this repo: cross-version verification reverts in both directions) and every policy key with it.
6. A batch aggregator bug is a solvency bug (one batch proof vouches for every slot); the key-set check and statement binding need
   their own adversarial gate.

## 11. Tensions with other planned changes

- **Per-rule-type conditional circuits** conflict with one crowd (section 9). Fold rule types into one circuit per
  spend shape.
- **App-siloed domains with their own verifiers** were rejected earlier over verifier governance and per-app ledgers.
  This design has neither: one universal key, the policy key bound in the note, one tree and one nullifier set.
- **Circuit headroom after a curve change**: the typed rule's +1,609 gates (today's stack) must fit the combined
  next-format spend circuit; measure it there.
- **Owner pin vs unlinkable owners**: tiered policy keys and the payroll covenant pin the change note to the same
  rule, so they need the account or auth commitment the owner format settles.
- **"The one-proof lane always stays open"** holds for plain spends; circle spends use the batch lane, and their
  exits use the one-proof withdraw.

## 12. Under the next note format

That format is not committed yet, so this design targets today's format. Expected deltas: if the nullifier moves to
`P2(NF_DOMAIN, nk*C_mint, psi, leaf_index)`, the reserves tag moves to the nullifier key; signature spend authority
changes who may prove circle spends; on Grumpkin the transfer baseline drops to about 11,783 gates [design
estimate], which leaves room for the typed rule menu; the recursion cost does not change with the curve.

## 13. Reproduce

From `packages/circuits-experimental/circles/`, with nargo 1.0.0 and bb 5.3.0 on PATH:

```
nargo test --workspace                 # circle_lib 11, reserves 11
bash scripts/gates.sh                  # the gate table above
python3 scripts/recursion_harness.py   # real proofs, one outer key, every rejection case
```
