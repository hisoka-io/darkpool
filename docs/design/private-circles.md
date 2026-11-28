# Private circles, policy accounts, payroll, proof of reserves and multisig gaps

Status: experimental design with a measured prototype. Nothing here is wired into the production circuits,
contracts or SDK. Prototype source: `packages/circuits-experimental/circles/` (a Nargo workspace outside
`packages/circuits`, so the production circuit guards and verifiers are untouched).

Toolchain for every number: nargo 1.0.0, native bb 5.3.0, one AMD Ryzen 7 9800X3D host (16 threads, WSL2) shared
with other builds, so wall times are upper bounds under load. Claims that were not measured carry [estimate] or
[inference].

## 1. Recommendation

1. **Circles for launch-era institutions use typed rules, not recursion.** A typed rule in `conditions_hash` that the
   spend circuit checks itself (payee allowlist, per-payment cap, change kept under the same owner and rule, NONE
   branch for plain notes) costs +1,634 gates on today's transfer (27,484 -> 29,118, LOG_N 15 stays 15).
   It is recursion-free at the transfer's size class, so a phone should prove it as it proves today's transfer
   [inference: not proven on a device or with bb.js], needs no new verifier class and keeps one crowd if the rule
   check sits in the circuit every spend of that shape uses. The number covers the scalar-owner transfer; the
   FROST tiered form (section 5) is not measured. Because the owner keeps its exit (point 5), a rule binds only a
   spender who is not the full owner, such as a lower-tier key; the prototype measures the rule's cost, not that
   key separation.
2. **Programmable circles (the circle's own logic as its own circuit) work, and one verification key serves every
   circle.** Measured: one recursive policy check inside a transfer costs +700,531 gates (27,484 -> 728,015,
   LOG_N 15 -> 20), proves natively in 7.4 to 11.4 s on a loaded host at 1,055 to 1,104 MiB peak RSS, and the outer verification
   key is byte-identical for three different policy circuits (2^13, 2^13 and 2^16). Wrong key hash, foreign
   circle, replayed policy proof, a policy proof over another input note, a change that leaves the owner or the
   circle, and tampered proofs are all rejected (section 2 says at which stage).
3. **Programmable circles ship only inside a recursive batch lane that verifies each slot against a set of allowed
   keys, never as their own on-chain verifier.** A separate circle-spend verifier marks every circle spend on chain
   and, with a birth rule, narrows a circle spend's possible inputs to circle-born notes: that splits the crowd,
   which a fixed rule forbids. Inside a batch whose slots verify against a key set (plain spends and the circle
   spend alike), the chain sees only the batch. The measured batch prototype in the circuit-shapes design pins one
   transfer key by hash; a key set is the next step it needs before circle spends can ride it.
4. **Proof of reserves is cheap and needs no contract change.** Four notes per statement plus a FROST signature by
   the group over the statement in 34,407 gates (LOG_N 16), zero gas. The signature check adds 5,644 gates and
   crosses the 2^15 edge (28,763 without it). Recursion-free at 2^16, so a browser should prove it [inference: not
   proven with bb.js]. Ship it as an auditor kit with a gap-tree builder.
5. **Every circle and policy note keeps its owner's exit.** Withdraw (and withdraw_multisig) is the one circuit that
   accepts every condition type under the owner's full spend authority, with no policy proof and no aggregator. So
   circle and policy rules bind in-pool movement only; the owner can always leave the pool (section 3).
6. **Before any of this, every other spending circuit must reject a non-zero input `conditions_hash` it does not
   enforce.** Today only the mint side checks (`shared/src/mint.nr:49`); `verify_spend` and `open_multisig_note`
   (`shared/src/spend.nr`) never read the spent note's condition. That is safe only while no note can carry one.
   The v2 note format design already asserts `conditions_hash == 0` at mint and at spend (section 12).

## 2. Measurements

| circuit                         | what it is                                                                   | bb gates | LOG_N |  native prove |           peak RSS |
| ------------------------------- | ---------------------------------------------------------------------------- | -------: | ----: | ------------: | -----------------: |
| transfer (production, baseline) | 1-in 2-out spend                                                             |   27,484 |    15 |               |                    |
| policy_transfer                 | transfer + typed POLICY rule (allowlist depth 16, cap, change carry, NONE)   |   29,118 |    15 |               |                    |
| policy_members                  | example circle policy: payee is a member, asset, cap                         |    5,160 |    13 |        0.93 s |             36 MiB |
| policy_payroll                  | example circle policy: payout equals an approved payroll line (depth 32)     |    6,592 |    13 |        1.32 s |             33 MiB |
| policy_heavy                    | members policy + 600 Poseidon2 rounds (size variant)                         |   49,619 |    16 |        1.48 s |             95 MiB |
| recursion_only                  | circle opening + one recursive policy check, nothing else                    |  703,895 |    20 |               |                    |
| circle_transfer                 | transfer + circle opening + change carry + one recursive policy check        |  728,015 |    20 | 7.4 to 11.4 s | 1,055 to 1,104 MiB |
| reserves                        | proof of reserves, 4 note slots, pool depth 32, gap tree depth 32, FROST sig |   34,407 |    16 |               |                    |

LOG_N is the smallest power of two that holds the gate count. Inner policies prove with target `noir-recursive`
(UltraHonk ZK, Poseidon2 transcript); the outer proves with target `evm` and verifies with `bb verify`. Times and
RSS (MiB, from GNU time) span the two latest harness runs, at host load about 31 to 33; inner prove times are
from the first of them; each prove time
includes writing the verification key, so it is an upper bound. Peak RSS matches the repo's memory model (32 MiB
plus about 1.4 KiB per gate predicts about 1,030 MiB at 728,015 gates).

Universal key: the outer verification key hash is `0x237248b02488793d5bcc18a0d5d20b791ec775f7b3f68739567ed6202341ac01` when written from the bytecode alone and after each of
the three honest proofs. Policy VK hashes differ. VK width 115 fields, proof width 458 fields and the three public
inputs are the same for all three policies, because the UltraHonk ZK flavor fixes them, not the inner circuit.

Rejections (each must fail, and does; the reason is bb's or nargo's own log line). Only the "bb verify" rows are
evidence about the constraint system; "nargo execute" rows show an assert of the circuit, and the "bb prove aborts"
row shows that an honest prover refuses the input, which a modified prover need not.

| case                                                                                     | stage that rejects | reason                                            |
| ---------------------------------------------------------------------------------------- | ------------------ | ------------------------------------------------- |
| key hash the VK does not hash to (opening and policy proof recomputed to match)          | bb verify          | "Recursive Ultra Verifier: VK Hash Mismatch"      |
| self-consistent foreign policy (its VK, its hash, its params) against this circle's note | nargo execute      | "spent note is not bound to this circle policy"   |
| foreign VK and proof under this circle's key hash                                        | bb verify          | VK Hash Mismatch                                  |
| policy proof made for another spend (different nullifier)                                | bb verify          | recursive verification fails                      |
| policy proof that judged a different input note (value 999 instead of 100)               | bb verify          | recursive verification fails                      |
| change of 100 to another owner, memo 0 (a policy that ignores the change accepts it)     | nargo execute      | "change must stay with the spent note's owner"    |
| change that drops the circle condition                                                   | nargo execute      | "change must carry the spent note's condition"    |
| tampered commitment word                                                                 | bb prove aborts    | witness-side field assertion in the honest prover |
| tampered sumcheck scalar word                                                            | bb verify          | recursive verification fails                      |

Gas: no contract was touched, so there is no gas delta. A stand-alone circle-spend verifier would be a new LOG_N 20
verifier; its gas was not measured because section 4 stops that mechanism.

## 3. The circle mechanism

- **Condition.** A circle note commits `conditions_hash = P2(COND_DOMAIN, CIRCLE, P2(circle_id, policy_vk_hash,
params_hash))`, with `COND_DOMAIN` and `CIRCLE` as keccak-derived tags (`circle_lib/src/lib.nr`). The leaf already
  hashes `conditions_hash`, so today's note format is unchanged. The v2 format reserves `H_RULE([kind, params...])`
  with a CIRCLE kind for the same slot (section 12).
- **Policy interface.** Every circle's policy circuit exposes exactly `[circle_id, params_hash, action_digest]`.
- **Binding to one action.** `action_digest = P2(CIRCLE_ACTION_DOMAIN, nullifier, spent_leaf, memo_leaf,
change_leaf)`. The policy circuit takes the spent note and both output plaintexts as witnesses and recomputes the
  three leaves, so it judges exactly the input the spend consumes (owner commitment, value, condition) and the
  outputs it mints; the nullifier makes the proof single-use. Both are measured rejections above.
- **What a policy can express.** Rules over the payment (payee membership, amount, asset), over the spent note
  (its value, its owner commitment, so a credential issued to that owner) and over state carried in the circle
  condition. It cannot see who proves: spend authority is the outer circuit's spend key, and a credential rule
  checks the owner commitment, not a live signature. Per-period state needs the change to carry an updated
  condition, which the circle form does not do yet (the change carries the condition unchanged); the typed rule is
  where per-period state is designed (section 5).
- **Universal check.** The spend circuit opens the spent note's condition to `(circle_id, policy_vk_hash,
params_hash)` and calls `std::verify_proof_with_type(vk, proof, [circle_id, params_hash, digest],
policy_vk_hash, 6)` with the VK and its hash both as witnesses. barretenberg constrains `hash(vk) == key_hash`
  inside the recursive verifier (measured: a wrong key hash yields a proof that fails `bb verify`), and the note
  commitment binds the key hash, so no registry or allowlist of circle keys exists anywhere.
- **The change stays in the circle.** The outer circuit, for every circle, pins `change.owner == spent.owner` and
  `change.conditions_hash == spent.conditions_hash`, and mints the change with that condition. Without this, a
  policy that judges only the payment (as the two example policies do) lets a spender route the whole value through
  the change to any owner, and even an honest spend drops the circle after one hop. Measured rejections above.
  Mechanism: shared's mint accepts only `conditions_hash == 0`, so the prototype mints the zero-condition twin and
  adds the condition to its ciphertext word; the DEM pad does not depend on the plaintext, so this is the conditioned
  note's ciphertext (pinned against the wallets TS `demEncrypt` in a Noir test). Production would relax the mint
  assert to "zero, or equal to the spent note's condition" instead.
- **The kernel still decides money.** Conservation, ownership, membership, the nullifier and the change carry stay
  in the spend circuit. The policy proof is one more AND condition over the payment: a buggy circle policy can let
  a member pay a wrong payee inside what conservation allows, never mint, never move another owner's note.
- **Birth rule and admission.** Without a birth rule, anyone can mint a note that claims circle C's condition and
  hand a member unscreened value as "circle money", which defeats the point of a circle for institutions that must
  never touch unscreened funds. Rule: plain spend circuits keep minting `conditions_hash == 0` only (today's assert);
  a circle spend's change carries the spent note's circle (built); a payment output (memo) into the circle is a
  second step, not built: it needs the memo minted with the circle condition and the policy to see it. An admission
  (a plain note entering circle C) is a separate action: the input has no condition to open, so the circuit takes the
  target circle's `(circle_id, policy_vk_hash, params_hash)` from the output condition and verifies that policy's
  proof over the admission digest, and the policy must require an operator authorization over that digest (for
  example a signature by a key committed in the params). Not built. Cost of the built part: the change carry
  (owner and condition pins plus the conditioned mint) measured +3 gates in circle_transfer (728,012 before,
  728,015 after; the spent-leaf hash in the digest appears to be shared with the identical hash the spend
  already computes [inference]) and policy_transfer's
  rule with carry and NONE is +25 over the memo-only rule; a conditioned memo output and the admission check are
  [estimate: a few hundred gates each, a Poseidon2 opening plus the signature or proof binding].
- **Exit.** A circle condition never gates the owner's exit. Withdraw and withdraw_multisig are the exception to
  the input-side guard (recommendation 6): they accept every condition type under the owner's full spend authority,
  with no policy proof and no aggregator, to any address the owner names in the withdraw itself. No exit address is
  taken from the params, because the params come from the operator and would let it capture exits. A member can
  therefore always withdraw and redeposit as a plain note, so a circle constrains in-pool movement only, never the
  member's ability to leave. A circle operator cannot hold a member's funds beyond the pool's own 72 h bound.
- **Toolchain moves.** A circle note commits a policy VK hash whose format (VK 115 fields, proof 458 fields, proof
  type 6) belongs to bb 5.x. After a prover move, the outer circuit for the new format cannot verify old policy
  proofs, so live circle notes keep only their exit. Migration is exit-and-readmit, or the batch key set keeps one
  outer circuit per supported proof format until the old notes drain. Both rely on the exit path above.

### Who proves what

| proof                           | size                                                             | prover                                                                    | why                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| circle policy (inner)           | 2^13 to 2^16 measured                                            | the member's device or the institution                                    | ordinary circuit; bb.js can prove it, as Kage's swap_intent does                                                                                                                                                                                                                                                                                                    |
| circle spend (outer, recursion) | 2^20                                                             | the spend key holder's desktop or server (native bb, or bb.js on desktop) | a first-party measurement on this host (bb.js 5.0.0) proved Kage's 2^20 recursive settle in bb.js on desktop at 5.8 s and 1,188 MB, while the repo's Kage prover (`prover/src/provers/kage/settleNative.ts`) routes it to native bb; 1,188 MB is above the 1,024 MiB WebAssembly cap bb.js runs under on iOS, so not a phone [inference for circle_transfer itself] |
| recursive batch                 | per slot about 0.7M gates [estimate from the measured recursion] | a shared aggregator; anyone may run one                                   | wraps finished proofs, needs no witness                                                                                                                                                                                                                                                                                                                             |

Custody: the outer spend takes the spend scalar as a witness, so whoever proves a circle spend holds the spend key.
That scalar opens every note the owner has, withdraw included. So the institution proves circle spends only for its
own treasury notes. A member proves its own circle spends on its own desktop; a phone-only member cannot use a
programmable circle without handing the institution full control of its funds, which this design does not allow.
That is a launch blocker for member circles (typed-rule policy accounts are unaffected). It lifts when spend
authority moves to an in-circuit signature over the action, where a delegated prover sees the witness but cannot
sign a different action.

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
the proof) does not undo it. Every note of one circle carries the same `conditions_hash`; anyone who can decrypt a
note (its owner, compliance) sees that equality, which a per-note blinder inside the condition body would remove at
one extra field [not built].

Why the batch lane keeps one crowd: the batch circuit verifies each slot against a key from a fixed set (plain spend
shapes plus the circle spend), proves set membership in circuit and posts only the statements. A circle spend
then looks like any batched spend. Two conditions: plain retail spends ride the same batches (the batch lane's cost
case makes that the default), and an institution that runs its own circle-only batches knowingly labels them.
Exits never need an aggregator (section 3), so the aggregator is not a point that can hold funds.

## 5. Policy accounts on FROST

Three forms, ranked:

1. **Typed rule checked by the spend circuit (recommended).** `conditions_hash = P2(COND_DOMAIN, POLICY,
P2(allowlist_root, cap))` in the prototype; the production form adds tiers. Measured +1,634 gates on the
   scalar-owner transfer, change carry and NONE branch included; the same rule on `transfer_multisig` with tier
   selection is not measured [estimate: the same rule cost plus a few gates for key selection].
   - Tiers: the note owner is the full quorum (for example 3-of-5 FROST); the rule commits a lower-tier group key
     (1-of-n operators). A spend signed by the full quorum is unconditional (including exit); a spend signed by the
     lower tier must satisfy the rule (allowlist, cap, time lock). Selecting which key verifies is a few gates
     [estimate]; it is one signature check either way. The exit exception in section 3 applies to the full quorum,
     never to the lower tier, so the lower tier cannot withdraw around the rule.
   - Per-period limits need state. Carry it in the note: the change note re-mints the same rule with an updated
     `spent_in_period`, and the period comes from a contract-checked timestamp input (as Kage's `current_timestamp`)
     or from per-root timestamps. A few dozen gates [estimate].
   - Changing the rule (new allowlist root) is a full-quorum self-transfer that re-mints the notes. No registry.
2. **Recursive policy (the circle mechanism above)** for rules too rich for a fixed menu. Same cost and lane rules as
   circles.
3. **A policy co-signer inside the FROST group** (the institution's own policy engine holds one share). Zero gates.
   Allowed only as the account owners' own choice: the engine is theirs, not a Hisoka service, and the full quorum
   can always act without it. Once spend authority is a Schnorr signature over the action, its signatures are
   indistinguishable from any other spend.

## 6. Payroll and streaming pay

- **Batch payouts from a CSV.** The group signs `P2(PAYROLL_DOMAIN, payroll_root, period)` once (one FROST round
  for the whole CSV). Each payout proves its (payee, amount, asset) line is in `payroll_root`: the measured
  policy_payroll circuit is 6,592 gates at depth 32. As a typed rule in the spend circuit it costs about the
  same as the allowlist rule [estimate]; as a circle policy it takes the recursion lane.
- **Pay each line once.** A root alone lets one line be paid twice. Make the payroll treasury a covenant: the
  change note carries `next_line`, the payout must use `line_index == next_line`, and the change re-mints with
  `next_line + 1`. Payouts become sequential spends of one note chain, so no second nullifier and no contract state.
  The covenant counts per note chain, so the payroll root must have exactly one chain: the signed approval binds
  `(payroll_root, period, genesis_leaf)`, and the covenant rule carries `genesis_leaf`, so a second note under the
  same root cannot run its own chain. With an N-output spend shape one spend pays K lines.
- **Streaming pay.** A STREAM rule `{payer, payee, rate, start, end, claimed}`: the payee may take
  `rate * (now - start) - claimed`, the payer may reclaim the unvested rest. Needs the same trusted `now` as
  per-period limits. A few hundred gates [estimate]. No recursion, so phones can claim [inference].

## 7. Auditor package and proof of reserves

Prototype `reserves` (16 tests, every reject path planted): an auditor builds a sorted gap tree over every
`NullifierSpent` up to block B (adjacent pairs, sentinels 0 and Fr-1, leaf `P2(GAP_DOMAIN, low, high)`), the
low-leaf non-membership construction of an indexed Merkle tree (as in Aztec's nullifier tree). The circuit proves,
for up to 4 notes: owned by `gpk` (type MULTISIG, `owner == P2(gpk)`), in pool root R (any root up to B),
nullifier strictly inside a gap of the auditor's tree, one asset, distinct leaf indices, sum at least X, and a FROST
signature by `gpk` over `P2(RESERVES_SIG_DOMAIN, R, gap_root, gpk, asset, X, statement_id)`. Public: R, gap root,
gpk, asset, X, statement_id, and one tag per note `P2(STMT_DOMAIN, psi, statement_id)`.

- **Why the signature.** Existence alone is not control: a note's sender and the compliance key know its
  plaintext, psi and leaf index, so without the signature either could present another group's notes as its own
  reserves. The signature proves the group's quorum made this exact statement (measured rejections: a tampered
  signature and a signature over another threshold). The domain differs from every spend ACTION tag, so a
  reserves signature never authorizes a spend.
- **Auditor learns:** the entity (gpk), the asset, that reserves are at least X, how many slots were used (unused
  slots tag 0), and per-note tags that match only across statements with the same statement_id. Not values, leaf
  indices or nullifiers.
- **Others:** compliance and the note's sender can compute psi, so they could recompute a tag; tags go to the
  auditor only. If the nullifier moves to an owner nullifier key, switch the tag to that key so the sender
  drops out.
- **Window dressing:** every historical root stays valid, so the auditor can pick B after the fact; borrowed funds
  must sit in the group at every block the auditor might choose.
- **Cost:** 34,407 gates for 4 slots (LOG_N 16; 28,763 and LOG_N 15 without the signature), zero gas,
  recursion-free (bb.js proving not measured).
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

| mechanism                                                   | ruling                           | why                                                                                                                                   |
| ----------------------------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Stand-alone on-chain circle-spend verifier                  | **stopped**                      | labels circle spends and narrows their inputs: a split by circle                                                                      |
| Circle spend inside the recursive batch lane with a key set | allowed, waits on the batch lane | one crowd inside batches; exits never need the aggregator; the measured batch prototype pins a single key, so the key set comes first |
| Circle-only batches by the institution's own aggregator     | opt-in only                      | labels its own batches; never the default                                                                                             |
| Circle condition gating withdraw                            | **stopped**                      | an operator could hold a member's funds past 72 h; withdraw accepts every condition under the owner's full authority                  |
| Exit address taken from the circle params                   | **stopped**                      | the operator sets the params, so it could make every member exit pay the operator                                                     |
| Institution proving circle spends for members               | **stopped**                      | the prover holds the member's spend key, which opens all of the member's notes                                                        |
| On-chain circle member registry                             | **stopped**                      | a registry in the spend path, outside the transaction and its proof; members live in the note's params                                |
| Typed rule checked by every circuit of a spend shape        | allowed                          | one verifier, no recursion                                                                                                            |
| A separate circuit per rule type                            | not recommended, open            | labels the action class on chain (as multisig spends do today); fold rule types into the shape's one circuit with NONE once it fits   |
| Policy co-signer share held by the account's own engine     | allowed as the owners' choice    | not a Hisoka service; full quorum acts without it                                                                                     |
| Payroll covenant, streaming rule                            | allowed                          | inside the transaction and its proof; needs a trusted time input                                                                      |
| Proof of reserves                                           | allowed                          | off chain, zero gas, no registry; the gap tree is the auditor's own artifact                                                          |
| Fees                                                        | none on shield or unshield       | aggregator fees ride in-pool spends only                                                                                              |
| Historical roots                                            | kept                             | every mechanism proves against any root; reserves use it against window dressing                                                      |

## 10. What breaks or must land first

1. Input-side condition guard in every spending circuit except withdraw and withdraw_multisig (transfer, split,
   join, the three other multisig circuits, swap_intent, swap_settle) before any mint can write a condition: one
   assert each, a reviewed circuit change that moves most verifiers. Withdraw and withdraw_multisig instead accept
   every condition under the owner's full authority (section 3).
2. The birth rule in `mint_common`: "zero, or equal to the spent note's condition" for the change (the prototype's
   twin-mint shows the cost class), then the admission action.
3. A trusted time input for limits, streams and timelocks (per-root timestamps or a contract-checked timestamp).
4. The recursive batch lane with a verification-key set for programmable circles; signature spend authority before
   anyone but the owner proves circle spends.
5. The recursion widths (`POLICY_VK_LEN` 115, `POLICY_PROOF_LEN` 458) and proof type 6 are tied to bb 5.x; bb 6.x
   changes the transcript (measured on this repo: cross-version verification reverts in both directions) and every
   policy key with it. Migration in section 3.
6. A batch aggregator bug is a solvency bug (one batch proof vouches for every slot); the key-set check and statement
   binding need their own adversarial gate.

## 11. Tensions with other planned changes

- **Per-rule-type conditional circuits.** The programmable-notes design recommends separate conditional circuits
  under v2 (its HTLC prototype) because folding a rule into the v2 transfer may cross the LOG_N 14 edge. This design
  prefers one circuit per spend shape with every rule type and NONE. Both agree a per-rule circuit labels only the
  action class, not which leaf, when rule notes are born through ordinary mints. Needs one call once the combined v2
  circuit is measured.
- **Batch lane.** Recommendation 3 depends on the batch lane from the circuit-shapes design, whose measured
  aggregate pins one transfer key by hash. Circle spends need a key set in that lane.
- **App-siloed domains with their own verifiers** were rejected earlier over verifier governance and per-app ledgers.
  This design has neither: one universal key, the policy key bound in the note, one tree and one nullifier set.
- **Circuit headroom after a curve change**: the typed rule's +1,634 gates (today's stack) must fit the combined
  next-format spend circuit; measure it there.
- **Owner pin vs unlinkable owners**: tiered policy keys, the circle change carry and the payroll covenant pin the
  change note to the same owner and rule, so they need the account or auth commitment the owner format settles.
- **"The one-proof lane always stays open"** holds for plain spends; circle spends use the batch lane, and their
  exits use the one-proof withdraw.

## 12. Under the v2 note format

The v2 note format design (committed alongside this one) changes these points:

- **Encoding.** v2 reserves `conditions_hash = H_RULE([kind, params...])` with POLICY and CIRCLE among the kinds.
  The prototype's `P2(COND_DOMAIN, TYPE, P2(body))` is the same shape (a type tag plus a body); under v2 it becomes
  `H_RULE([CIRCLE, circle_id, policy_vk_hash, params_hash])` and `H_RULE([POLICY, allowlist_root, cap])`.
- **Guard.** v2 circuits assert `conditions_hash == 0` at mint and at spend, so recommendation 6 holds there by
  construction; this design adds the withdraw exception and the rule-enforcing circuits. On today's format the
  guard is still to build.
- **Leaf.** The v2 leaf adds `c_mint_x` as a ninth field; the digest binds leaves, so nothing else changes.
- **Nullifier and tags.** If the nullifier moves to an owner nullifier key, the reserves tag moves to that key.
- **Authority.** Signature spend authority changes who may prove circle spends (section 3).
- **Cost.** On Grumpkin the transfer baseline drops [design estimate in the v2 note], which leaves room for the
  typed rule menu; the recursion cost does not change with the curve.

## 13. Reproduce

From `packages/circuits-experimental/circles/`, with nargo 1.0.0 and bb 5.3.0 on PATH:

```
nargo test --workspace                 # circle_lib 23, policy_transfer 7, reserves 16
bash scripts/gates.sh                  # the gate table above
python3 scripts/recursion_harness.py   # real proofs, one outer key, every rejection case
```
