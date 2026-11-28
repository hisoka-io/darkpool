import HowlLean.Acir.Transfer.Data
import HowlLean.Acir.Linear

/-!
# Transfer: rules proved over the compiled constraints

Over the complete printed ACIR of `standard/transfer` (Noir 1.0.0). Every theorem holds for every
assignment that satisfies every opcode, for every permutation `f`, so in particular for the Poseidon2
permutation the prover runs. Witness names come from the flattened ABI (`paramNames`), checked by the
extractor against the printed parameter lists. Public input slot 2 on chain is return value 0 (`w66`),
the nullifier, after the two compliance coordinates (`w0`, `w1`). Opcode positions and internal witness
ids come from `Anchor`, which the extractor finds by shape (`anchors/transfer.json`), so an edit that
keeps a shape keeps its theorem, and an edit that drops one fails only the theorems that cite it.
-/

namespace HowlLean.Acir.Transfer

open HowlLean.Acir

theorem names :
    paramNames[7]? = some "old_note.asset_id" ∧ paramNames[10]? = some "old_note.value" ∧
    paramNames[12]? = some "old_note.psi" ∧ paramNames[15]? = some "old_note_index" ∧
    paramNames[49]? = some "memo_note.asset_id" ∧ paramNames[52]? = some "memo_note.value" ∧
    paramNames[55]? = some "memo_note.parents" ∧ paramNames[56]? = some "memo_eph" ∧
    paramNames[58]? = some "change_note.asset_id" ∧ paramNames[61]? = some "change_note.value" ∧
    paramNames[65]? = some "change_eph" :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem nullifier_is_return_0 : circuit.returnValues[0]? = some 66 ∧ circuit.publicParams = [0, 1] :=
  ⟨rfl, rfl⟩

theorem range_old_value_mem : Opcode.range 10 128 ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.range_old_value) (by decide +kernel)

theorem range_memo_value_mem : Opcode.range 52 128 ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.range_memo_value) (by decide +kernel)

theorem range_change_value_mem : Opcode.range 61 128 ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.range_change_value) (by decide +kernel)

/-- The three note values are below `2^128` in every satisfying assignment. -/
theorem amount_ranges (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (w 10).val < 2 ^ 128 ∧ (w 52).val < 2 ^ 128 ∧ (w 61).val < 2 ^ 128 :=
  ⟨Circuit.range_of_mem h range_old_value_mem, Circuit.range_of_mem h range_memo_value_mem,
   Circuit.range_of_mem h range_change_value_mem⟩

theorem sum_out_mem :
    Opcode.assertZero (some Anchor.w_sum) ⟨[], [(1, 52), (1, 61)], 0⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.sum_out) (by decide +kernel)

theorem sum_eq_in_mem : Opcode.assertZero (some Anchor.w_sum) ⟨[], [(1, 10)], 0⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.sum_eq_in) (by decide +kernel)

/-- Value conservation over the naturals, with no wrap: the spent value equals memo plus change. -/
theorem conservation (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (w 52).val + (w 61).val = (w 10).val := by
  obtain ⟨_, r52, r61⟩ := amount_ranges f w h
  have hP := two_pow_128_add_lt_P
  have e1 := Opcode.holds_add (Circuit.holds_of_mem h sum_out_mem) (by omega)
  have e2 := congrArg Fin.val (Opcode.holds_copy (Circuit.holds_of_mem h sum_eq_in_mem))
  omega

theorem asset_memo_mem : Opcode.assertZero (some 49) ⟨[], [(1, 7)], 0⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.asset_memo) (by decide +kernel)

theorem asset_change_mem : Opcode.assertZero (some 58) ⟨[], [(1, 7)], 0⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.asset_change) (by decide +kernel)

/-- Both outputs carry the spent note's asset. -/
theorem asset_consistency (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    w 49 = w 7 ∧ w 58 = w 7 :=
  ⟨Opcode.holds_copy (Circuit.holds_of_mem h asset_memo_mem),
   Opcode.holds_copy (Circuit.holds_of_mem h asset_change_mem)⟩

theorem eph_ne_mem :
    Opcode.assertZero none ⟨[(1, 56, Anchor.w_inv), (-1, 65, Anchor.w_inv)], [], -1⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.eph_ne) (by decide +kernel)

/-- The two output ephemerals differ, so the two outputs never share a content key. -/
theorem ephemerals_distinct (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) : w 56 ≠ w 65 :=
  Opcode.holds_ne (Circuit.holds_of_mem h eph_ne_mem)

theorem memo_parents_mem : Opcode.assertZero (some 55) ⟨[], [], -1⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.memo_parents) (by decide +kernel)

/-- The memo's `parents` is the hidden sentinel `P - 1`, so the memo never reveals the sender's leaf. -/
theorem memo_parents_hidden (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (w 55).val = P - 1 :=
  Opcode.holds_neg_one (Circuit.holds_of_mem h memo_parents_mem)

theorem zero_mem : Opcode.assertZero (some Anchor.w_zero) ⟨[], [], 0⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.nf_zero) (by decide +kernel)

theorem iv_mem :
    Opcode.assertZero (some Anchor.w_iv) ⟨[], [], 36893488147419103232⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.nf_iv) (by decide +kernel)

theorem nf_perm_mem :
    Opcode.perm [12, 15, Anchor.w_zero, Anchor.w_iv] [Anchor.w_nf, Anchor.w_nf1, Anchor.w_nf2, Anchor.w_nf3]
      ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.nf_perm) (by decide +kernel)

theorem nf_out_mem : Opcode.assertZero (some 66) ⟨[], [(1, Anchor.w_nf)], 0⟩ ∈ circuit.opcodes :=
  List.mem_of_getElem? (l := opcodes) (i := Anchor.nf_out) (by decide +kernel)

/-- Sponge capacity word for a 2-element message: `2 * 2^64` (Noir `Poseidon2::hash(_, 2)`). -/
def iv2 : Fin P := ⟨36893488147419103232, by decide⟩

def zero : Fin P := ⟨0, P_pos⟩

/-- The public nullifier is lane 0 of the permutation of `[w12, w15, 0, iv2]`, where w12 and w15 are the
    ABI witnesses `old_note.psi` and `old_note_index`. Nothing here proves that the leaf preimage reads
    w12 or that the inclusion fold reads w15, so with `no_double_spend` this does not exclude a leaf index
    unbound from the Merkle path. -/
theorem nullifier_binding (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (f [w 12, w 15, zero, iv2])[0]? = some (w 66) := by
  have hz : w Anchor.w_zero = zero := Fin.ext (Opcode.holds_const (c := 0) (Circuit.holds_of_mem h zero_mem) P_pos)
  have hiv : w Anchor.w_iv = iv2 :=
    Fin.ext (Opcode.holds_const (c := 36893488147419103232) (Circuit.holds_of_mem h iv_mem) (by decide))
  have hp := Circuit.holds_of_mem h nf_perm_mem
  have ho := Opcode.holds_copy (Circuit.holds_of_mem h nf_out_mem)
  simp only [Opcode.Holds, List.map] at hp
  rw [hz, hiv] at hp
  rw [← hp, ho]
  rfl

end HowlLean.Acir.Transfer
