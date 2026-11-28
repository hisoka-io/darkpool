import HowlLean.Acir.Transfer.Rules

-- expect: omega could not prove the goal
open HowlLean.Acir HowlLean.Acir.Transfer in
theorem inflated (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (w 52).val + (w 61).val = (w 10).val + 1 := by
  obtain ⟨_, r52, r61⟩ := amount_ranges f w h
  have hP := two_pow_128_add_lt_P
  have e1 := Opcode.holds_add (Circuit.holds_of_mem h sum_out_mem) (by omega)
  have e2 := congrArg Fin.val (Opcode.holds_copy (Circuit.holds_of_mem h sum_eq_in_mem))
  omega
