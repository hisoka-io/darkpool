import HowlLean.Acir.Semantics

/-!
# Facts about the opcode shapes the transfer rules use

A difference that is zero mod `P` and lies strictly between `-P` and `P` is zero, so these field
equations become equations over the naturals. The copy and sum lemmas follow
ethsystems/shielded-pool-model `circuits-acir/AcirLean/Linear.lean` (commit a5e95a0).
-/

namespace HowlLean.Acir

theorem P_int : (P : Int) =
    21888242871839275222246405745257275088548364400416034343698204186575808495617 := rfl

theorem P_pos : 0 < P := by decide

theorem val_lt_P_lit (x : Fin P) :
    x.val < 21888242871839275222246405745257275088548364400416034343698204186575808495617 :=
  x.isLt

theorem two_pow_128_add_lt_P : 2 ^ 128 + 2 ^ 128 < P := by decide

/-- `ASSERT wK = wI`: the two field elements are equal. -/
theorem Opcode.holds_copy {f : Perm} {w : Assignment} {k i : Nat}
    (h : (Opcode.assertZero (some k) ⟨[], [(1, i)], 0⟩).Holds f w) : w k = w i := by
  have hk := val_lt_P_lit (w k)
  have hi := val_lt_P_lit (w i)
  simp only [Opcode.Holds, lhsVal, Expr.eval, List.foldl, P_int] at h
  exact Fin.ext (by omega)

/-- `ASSERT wK = wI + wJ` with `wI + wJ < P`: the sum holds over the naturals. -/
theorem Opcode.holds_add {f : Perm} {w : Assignment} {k i j : Nat}
    (h : (Opcode.assertZero (some k) ⟨[], [(1, i), (1, j)], 0⟩).Holds f w)
    (hlt : (w i).val + (w j).val < P) : (w k).val = (w i).val + (w j).val := by
  have hk := val_lt_P_lit (w k)
  have hlt' : (w i).val + (w j).val <
      21888242871839275222246405745257275088548364400416034343698204186575808495617 := hlt
  simp only [Opcode.Holds, lhsVal, Expr.eval, List.foldl, P_int] at h
  omega

/-- `ASSERT wK = c` for a constant `0 <= c < P`: the canonical value is `c`. -/
theorem Opcode.holds_const {f : Perm} {w : Assignment} {k : Nat} {c : Nat}
    (h : (Opcode.assertZero (some k) ⟨[], [], (c : Int)⟩).Holds f w) (hc : c < P) :
    (w k).val = c := by
  have hk := val_lt_P_lit (w k)
  have hc' : c < 21888242871839275222246405745257275088548364400416034343698204186575808495617 := hc
  simp only [Opcode.Holds, lhsVal, Expr.eval, List.foldl, P_int] at h
  omega

/-- `ASSERT wK = -1`: the canonical value is `P - 1`. -/
theorem Opcode.holds_neg_one {f : Perm} {w : Assignment} {k : Nat}
    (h : (Opcode.assertZero (some k) ⟨[], [], -1⟩).Holds f w) : (w k).val = P - 1 := by
  have hk := val_lt_P_lit (w k)
  simp only [Opcode.Holds, lhsVal, Expr.eval, List.foldl, P_int] at h
  show (w k).val = 21888242871839275222246405745257275088548364400416034343698204186575808495617 - 1
  omega

/-- `ASSERT 0 = wA*wX - wB*wX - 1` forces `wA != wB`: equal values leave `1`, which `P` does not divide.
    This is the shape Noir emits for `assert(a != b)` (an inverse hint `wX` of `a - b`). -/
theorem Opcode.holds_ne {f : Perm} {w : Assignment} {a b x : Nat}
    (h : (Opcode.assertZero none ⟨[(1, a, x), (-1, b, x)], [], -1⟩).Holds f w) : w a ≠ w b := by
  intro hab
  simp only [Opcode.Holds, lhsVal, Expr.eval, List.foldl, P_int, hab, Int.one_mul,
    Int.neg_mul] at h
  omega

end HowlLean.Acir
