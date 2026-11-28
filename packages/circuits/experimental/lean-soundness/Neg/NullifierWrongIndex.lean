import HowlLean.Acir.Transfer.Rules

-- expect: Type mismatch
open HowlLean.Acir HowlLean.Acir.Transfer in
theorem wrong_index (f : Perm) (w : Assignment) (h : circuit.Satisfied f w) :
    (f [w 12, w 14, zero, iv2])[0]? = some (w 66) :=
  nullifier_binding f w h
