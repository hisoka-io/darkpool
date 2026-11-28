import HowlLean.Acir.Transfer.Rules

-- expect: omega could not prove the goal
open HowlLean.Acir HowlLean.Acir.Transfer in
theorem no_ranges (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (w 52).val + (w 61).val = (w 10).val := by
  have e1 := Circuit.holds_of_mem h sum_out_mem
  have e2 := congrArg Fin.val (Opcode.holds_copy (Circuit.holds_of_mem h sum_eq_in_mem))
  have h52 := val_lt_P_lit (w 52)
  have h61 := val_lt_P_lit (w 61)
  have h10 := val_lt_P_lit (w 10)
  simp only [Opcode.Holds, lhsVal, Expr.eval, List.foldl, P_int] at e1
  omega
