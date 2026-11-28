import HowlLean.Acir.Transfer.Rules

/-!
# Why `conservation` needs the range facts

The two conservation opcodes alone allow an assignment that wraps: `memo + change = P`, which is `0` in the
field, so the spent value can be `0` while the outputs carry `P` between them over the naturals.
-/

namespace HowlLean.Acir.Transfer

open HowlLean.Acir

def wrapAssignment : Assignment := fun i =>
  if i = 52 then ⟨P - 1, by decide⟩ else if i = 61 then ⟨1, by decide⟩ else ⟨0, P_pos⟩

theorem sum_opcodes_alone_wrap (f : Perm) :
    (Opcode.assertZero (some Anchor.w_sum) ⟨[], [(1, 52), (1, 61)], 0⟩).Holds f wrapAssignment ∧
    (Opcode.assertZero (some Anchor.w_sum) ⟨[], [(1, 10)], 0⟩).Holds f wrapAssignment ∧
    (wrapAssignment 52).val + (wrapAssignment 61).val ≠ (wrapAssignment 10).val := by
  refine ⟨?_, ?_, by decide +kernel⟩ <;> simp only [Opcode.Holds] <;> decide +kernel

end HowlLean.Acir.Transfer
