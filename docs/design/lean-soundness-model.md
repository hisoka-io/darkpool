# Lean soundness model for the transfer circuit

Status: experimental prototype. Code: `packages/circuits/experimental/lean-soundness/`. Run `check.sh` with nargo
1.0.0, noir-inspector 1.0.0, bb 5.3.0 and Lean 4.33.1 on `PATH` (core Lean only, no Mathlib). It ends with
`LEAN CHECK PASS`.

## 1. What this gives

Two layers, both machine-checked by the Lean kernel, using only the standard axioms `propext`, `Quot.sound` and (in
the pool model, through case splits) `Classical.choice`, printed by `scripts/Census.lean` and enforced by `check.sh`.

**Layer A: theorems over the compiled transfer circuit.** `check.sh` copies `standard/transfer/src` into a scratch
package, compiles it with nargo 1.0.0, and requires the artifact's VK hash (`bb write_vk` and
`write_solidity_verifier --optimized`, as the verifier generator runs them) to equal the deployed transfer pin in
`vk-hashes.json`, so the proofs are about the circuit the pool verifies. It then prints the ACIR with
`noir-inspector` and extracts all 17,472 opcodes of `func 0` into Lean data. Every ASSERT, RANGE, POSEIDON2, INIT and
READ line (14,752) is re-printed from its parsed form and must match byte for byte; the 2,720 BRILLIG lines are
matched by a strict pattern only, which is safe because a Brillig call carries no constraint in the semantics. The
opcodes each lemma cites are found by shape (`anchors/transfer.json`, unification over internal witness ids), not by
fixed index. The committed KAT inputs are solved with `nargo execute`, and the solved witness is checked against every
extracted ASSERT and RANGE, and against the permutation calls forming a function (non-vacuity, checked in Python).
Proved for every assignment that satisfies every opcode, and for every width-4 permutation `f`:

| theorem                          | statement                                                                                                            |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `amount_ranges`                  | `old_note.value`, `memo_note.value`, `change_note.value` are below `2^128`                                           |
| `conservation`                   | `memo.value + change.value = old.value` over the naturals (no wrap)                                                  |
| `asset_consistency`              | `memo.asset_id = old.asset_id` and `change.asset_id = old.asset_id`                                                  |
| `ephemerals_distinct`            | `memo_eph != change_eph`                                                                                             |
| `memo_parents_hidden`            | `memo.parents = P - 1` (the hidden sentinel)                                                                         |
| `nullifier_binding`              | public input 2 equals lane 0 of `f([old.psi, old_note_index, 0, 2^65])`, the Poseidon2 sponge of `[psi, leaf_index]` |
| `sum_opcodes_alone_wrap`         | the two conservation opcodes alone allow a wrapping assignment, so `conservation` needs `amount_ranges`              |
| `names`, `nullifier_is_return_0` | witness indices are the ABI fields named above; the nullifier is return value 0                                      |

Because the theorems hold for every `f`, they hold for the real Poseidon2 permutation without modelling its rounds.

`nullifier_binding` ties the public nullifier to the ABI witnesses `old_note.psi` and `old_note_index`. It does not
show that the leaf preimage reads that `psi` or that the inclusion fold reads that index, so together with layer B's
`no_double_spend` it does not exclude a leaf index unbound from the Merkle path (the leaf-index binding bug class).

**Layer B: a pool model over every accepted history.** `HowlLean/Pool/` models deposit, transfer and withdraw with
abstract hashes, the rules each entrypoint checks, and ghost state (the note behind each leaf, the spent indices).
From the empty pool, for every accepted history:

| theorem            | statement                                                                                                                                                                          |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `no_double_spend`  | no leaf index is spent twice                                                                                                                                                       |
| `conservation`     | per asset, the vault holds exactly the value of the unspent notes, so exits never exceed entries                                                                                   |
| `spend_authorized` | an accepted spend presents a key whose owner hash is the spent note's `owner`, restated from the membership and owner premises of `Spend.Valid`; it says nothing about the circuit |

## 2. What is proved, what is assumed, what is left out

Proved: the statements above, by the kernel, with `decide +kernel` (never `native_decide`) for opcode membership.

Assumed (named premises, no extra axioms):

- `NoCollision`, per spend: the note a spend opens and the note at its index do not collide under the leaf hash.
  This is the history-local form EthSystems uses (`CryptoHyp`), weaker than global injectivity.
- Merkle binding: a valid `lean_imt_inclusion_proof` at `idx` against a known root implies the leaf sits at `idx`.
  The model takes the conclusion as the membership rule. This is the leaf-index binding bug class, so it is the first
  thing to prove next.
- Provenance of each `Accepts` conjunct: value conservation and equal assets are proved at ACIR level for transfer
  only (`conservation`, `asset_consistency`); for deposit and withdraw, and for membership, freshness and ownership
  everywhere, they are premises. The two layers are not composed: no Lean statement turns `circuit.Satisfied` into
  `Accepts`.
- The extractor, the semantics and the ABI-to-witness map are trusted code (reviewed, not proved), as in the
  EthSystems kit. Compiler correctness (Noir to ACIR), bb (ACIR to UltraHonk) and the verifier contract are out.

Left out:

- Ownership at the circuit level: the BabyJubJub scalar multiplication behind `owner == Poseidon2(sk * G)` is a long
  chain of wNAF hints and point additions. Layer A does not cover it; layer B assumes the rule holds.
- The leaf preimage binding (`leaf = Poseidon2(8 fields)`) and the inclusion fold, the mint side (psi from the CEK,
  encryption, owner of the memo), and memory reads (treated as no constraint, which is sound for universal
  statements but means a rule that needs a read is out of reach).
- Kernel-checked non-vacuity: the witness check runs in Python. The EthSystems kit replays the witness in the kernel
  in 256-opcode chunks; that is the next step if this becomes a gate.
- The other ten circuits. The pipeline is circuit-generic; each circuit needs its own anchor file and rules.

## 3. Alignment with the EthSystems kit (ethsystems/shielded-pool-model, commit a5e95a0)

Reused: the ACIR semantics shape and the copy and sum lemmas (`circuits-acir/AcirLean`, MIT OR Apache-2.0, used
under MIT with the notice in `THIRD-PARTY-MIT.txt`), the
extractor's re-print discipline, the "only standard axioms" census, negative controls that must fail to compile,
and the core model's theorem shapes (`noDoubleSpend`, `valueConservation`) with a history-local hash premise.

Extended: the beta.21 transfer of spec 2 printed only ASSERT, RANGE and BRILLIG. Howl's transfer under Noir 1.0.0
also prints `BLACKBOX::POSEIDON2_PERMUTATION` (61), memory `INIT` (6) and `READ` (756), and Brillig calls with nested
output arrays. The permutation is an uninterpreted function rather than "no constraint", which is what lets
`nullifier_binding` be proved.

Differences from spec 2 that matter:

- Spec 2 derives the nullifier from the commitment and the spending key; Howl derives it from `psi` and the leaf
  index. The model therefore tracks spent leaf indices, not spent commitments, and two equal commitments at two
  indices are two notes, each spendable once. That is why Merkle binding (index binding) is load-bearing for Howl
  and not for spec 2.
- Spec 2 transfer is 2-in, 2-out; today's Howl transfer is 1-in, 2-out with a memo and a change note.

Spec 2 extension points: the model is laid out so each Howl rule (circle, compliance key, partial notes) adds one
conjunct to `Accepts` and one invariant field. This alignment rests on the kit's SPEC-MAP; the clause-by-clause
mapping to spec 2 itself is the next milestone.

## 4. Cost (measured)

| item                                                                          | number                                                                          | log                    |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | ---------------------- |
| transfer ACIR opcodes (nargo 1.0.0)                                           | 17,472: 13,730 ASSERT, 199 RANGE, 61 POSEIDON2, 2,720 BRILLIG, 6 INIT, 756 READ | `build/extract.json`   |
| `check.sh` from a clean `.lake` (compile, execute, extract, build 14 modules) | 25.6 s wall, 1.40 GB peak RSS (before the VK pin step and the anchors)          | `lean-check-2.log`     |
| `check.sh` with built data modules (adds census and 3 negatives)              | 4.6 s wall, 0.55 GB peak RSS                                                    | `lean-check-final.log` |
| Lean toolchain (`~/.elan`)                                                    | 2.9 GB on disk; no Mathlib, so no 7.5 GB cache                                  | `du -sh ~/.elan`       |

## 5. Planted failures

- Circuit mutations (each run of `check.sh --src <mutant>` must fail): deleting the conservation call, the change
  asset check, or the ephemeral check fails exactly the theorems that cite the missing shape, and the other theorems
  still check. A property-preserving edit (an extra assert ahead of the cited opcodes, which renumbers every later
  opcode and witness) keeps the whole check green. The restored source passes again.
- Model mutations: dropping nullifier freshness from `Spend.Valid`, letting withdraw pay one more than the note, or
  dropping the memo asset check each break the model proofs.
- `Neg/` holds tactic sanity checks: an inflated conservation claim fails `omega`; conservation without the range
  facts fails `omega` (the real wrap counterexample is the positive theorem `sum_opcodes_alone_wrap`); and restating
  `nullifier_binding` with the wrong witness fails to type-check, which shows only that the statement is literal.

## 6. What breaks and what to watch

- Proofs cite opcode shapes, found by the extractor. A circuit change that keeps the cited shapes keeps the check
  green; one that changes a shape (for example a different witness order in the conservation sum) fails the theorems
  that cite it until the anchor file is updated. That is the intended behaviour of a freeze gate.
- The VK pin step fails the check when the extracted artifact differs from the deployed verifier, so a compile-option
  or dependency drift cannot leave the proofs describing another circuit.
- `nargo` resolves the enclosing workspace, so the check builds in a temporary directory outside the circuits tree.

## 7. Fixed rules

No production code, circuit or contract changes. Nothing here touches the anonymity set, exits, roots or fees.

## 8. Recommendation

Adopt layer A as the planned freeze gate ("Lean soundness proof of the spend circuits"), in this order:

1. Prove Merkle binding for the level-hashed LeanIMT fold in layer B (pure Lean, under a node-hash premise), and the
   ACIR-level fold equation for the inclusion proof.
2. Extend layer A to the leaf preimage and the owner check with the uninterpreted permutation, then the curve
   arithmetic of `derive_public_key` (or bound it with the EthSystems Lampe approach over the Noir source).
3. Run the same pipeline on the other spend circuits (split, join, withdraw, the multisig four, swap_intent) and the
   two mint circuits, with kernel-checked non-vacuity.
4. Add the check to CI next to the circuit guards.
