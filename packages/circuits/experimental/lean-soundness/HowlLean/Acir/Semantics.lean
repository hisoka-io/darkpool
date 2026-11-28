/-!
# Semantics of printed ACIR (Noir 1.0.0), the opcode kinds of the Howl spend circuits

Derived from ethsystems/shielded-pool-model `circuits-acir/AcirLean/Semantics.lean` (commit a5e95a0,
MIT OR Apache-2.0). Extended with the kinds Noir 1.0.0 emits for Howl:

* `ASSERT lhs = rhs` (AssertZero): `lhs - rhs` is divisible by `P`.
* `BLACKBOX::RANGE input: wK, bits: n`: the canonical value of `wK` is below `2^n`.
* `BLACKBOX::POSEIDON2_PERMUTATION`: the four outputs equal `perm` applied to the four inputs, where
  `perm` is a parameter. Every theorem quantifies over all `perm`, so it holds for the real Poseidon2
  permutation without modelling its rounds; no property of the hash is assumed here.
* `BRILLIG CALL`, memory `INIT` and memory `READ`: no constraint. Treating a constraint as absent only
  enlarges the set of satisfying assignments, so a universal statement proved under these semantics also
  holds under the real ones. Memory is not modelled; a rule that needs a memory read is out of reach here.
-/

namespace HowlLean.Acir

/-- The BN254 scalar field modulus. -/
def P : Nat := 21888242871839275222246405745257275088548364400416034343698204186575808495617

abbrev Assignment := Nat → Fin P

/-- An abstract width-4 permutation on field elements. -/
abbrev Perm := List (Fin P) → List (Fin P)

structure Expr where
  mul : List (Int × Nat × Nat)
  lin : List (Int × Nat)
  const : Int
  deriving Repr, DecidableEq

def Expr.eval (e : Expr) (w : Assignment) : Int :=
  e.mul.foldl (fun acc t => acc + t.1 * ((w t.2.1).val : Int) * ((w t.2.2).val : Int)) 0
  + e.lin.foldl (fun acc t => acc + t.1 * ((w t.2).val : Int)) 0
  + e.const

inductive Opcode where
  | assertZero (lhs : Option Nat) (rhs : Expr)
  | range (input : Nat) (bits : Nat)
  | perm (inputs : List Nat) (outputs : List Nat)
  | brilligCall (func : Nat) (outputs : List Nat)
  | memInit (block : Nat) (init : List Nat)
  | memRead (block : Nat) (out : Nat) (index : Nat)
  deriving Repr, DecidableEq

def lhsVal : Option Nat → Assignment → Int
  | some k, w => ((w k).val : Int)
  | none, _ => 0

def Opcode.Holds (f : Perm) : Opcode → Assignment → Prop
  | .assertZero lhs rhs, w => (lhsVal lhs w - rhs.eval w) % (P : Int) = 0
  | .range i bits, w => (w i).val < 2 ^ bits
  | .perm ins outs, w => outs.map w = f (ins.map w)
  | .brilligCall _ _, _ => True
  | .memInit _ _, _ => True
  | .memRead _ _ _, _ => True

structure Circuit where
  publicParams : List Nat
  returnValues : List Nat
  opcodes : List Opcode

/-- `w` satisfies every opcode of the circuit, for the permutation `f`. -/
def Circuit.Satisfied (c : Circuit) (f : Perm) (w : Assignment) : Prop :=
  ∀ op ∈ c.opcodes, op.Holds f w

theorem Circuit.holds_of_mem {c : Circuit} {f : Perm} {w : Assignment} (h : c.Satisfied f w)
    {op : Opcode} (hm : op ∈ c.opcodes) : op.Holds f w :=
  h op hm

theorem Circuit.range_of_mem {c : Circuit} {f : Perm} {w : Assignment} (h : c.Satisfied f w)
    {i bits : Nat} (hm : Opcode.range i bits ∈ c.opcodes) : (w i).val < 2 ^ bits :=
  h _ hm

end HowlLean.Acir
