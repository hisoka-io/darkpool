/-!
# A pool model for today's deposit, transfer and withdraw

Shape follows ethsystems/shielded-pool-model (commit a5e95a0): an abstract pool, the rules each entrypoint
checks, and invariants over every accepted history from the empty pool. The hashes are abstract functions;
the one collision premise is local to each spend (`NoCollision`), never a global injectivity assumption.

What each rule abstracts, and where it comes from. Every rule is a premise of this model; the layers are not
composed, so no Lean statement derives `Accepts` from a satisfied circuit.
* `ownerOf sk = old.owner`: `verify_spend` (owner == Poseidon2(sk * G)); not covered at ACIR level.
* the membership conclusion `leaf ghost[idx] = leaf old`: `lean_imt_inclusion_proof` against a known root.
  The tree is append-only, so every historical root is a root of a prefix of today's leaves. That a valid
  path at `idx` implies the leaf sits at `idx` (Merkle binding) is a premise of this model, not proved here.
* the nullifier `nullifier old.psi idx` and its freshness: the circuit and `DarkPool._spendNullifier`;
  `nullifier_binding` checks the formula over the compiled transfer only, not that `idx` is the path index.
* value conservation and equal assets: proved at ACIR level for transfer (`conservation`, `asset_consistency`);
  for withdraw they are premises only, since withdraw has no ACIR model.
* deposit pulls `value` into the vault and withdraw pays `out` from it: the contract.
-/

namespace HowlLean.Pool

structure Note (F : Type) where
  version : F
  asset : F
  noteType : F
  conditions : F
  value : Nat
  owner : F
  psi : F
  parents : F

structure Hashes (F : Type) where
  leaf : Note F → F
  nullifier : F → Nat → F
  ownerOf : Nat → F

/-- `ghost` is the note behind each leaf (the chain holds only `ghost.map leaf`); `spentIdx` is ghost too. -/
structure State (F : Type) where
  ghost : List (Note F)
  spent : List F
  spentIdx : List Nat
  vault : F → Nat

def State.empty {F : Type} : State F := ⟨[], [], [], fun _ => 0⟩

structure Spend (F : Type) where
  old : Note F
  sk : Nat
  idx : Nat

variable {F : Type} [DecidableEq F]

def Spend.Valid (H : Hashes F) (s : State F) (sp : Spend F) : Prop :=
  H.ownerOf sp.sk = sp.old.owner ∧
  (∃ h : sp.idx < s.ghost.length, H.leaf s.ghost[sp.idx] = H.leaf sp.old) ∧
  H.nullifier sp.old.psi sp.idx ∉ s.spent

inductive Action (F : Type) where
  | deposit (n : Note F)
  | transfer (sp : Spend F) (memo change : Note F)
  | withdraw (sp : Spend F) (change : Note F) (out : Nat)

def Accepts (H : Hashes F) (s : State F) : Action F → Prop
  | .deposit _ => True
  | .transfer sp memo change =>
      sp.Valid H s ∧ memo.asset = sp.old.asset ∧ change.asset = sp.old.asset ∧
      memo.value + change.value = sp.old.value
  | .withdraw sp change out =>
      sp.Valid H s ∧ change.asset = sp.old.asset ∧ change.value + out = sp.old.value

/-- The one hash premise: the note a spend opens does not collide with the note at its index. -/
def NoCollision (H : Hashes F) (s : State F) : Action F → Prop
  | .deposit _ => True
  | .transfer sp _ _ | .withdraw sp _ _ =>
      ∀ h : sp.idx < s.ghost.length, H.leaf s.ghost[sp.idx] = H.leaf sp.old → s.ghost[sp.idx] = sp.old

def step (H : Hashes F) (s : State F) : Action F → State F
  | .deposit n =>
      { s with ghost := s.ghost ++ [n],
               vault := fun a => if a = n.asset then s.vault a + n.value else s.vault a }
  | .transfer sp memo change =>
      { s with ghost := s.ghost ++ [memo, change],
               spent := H.nullifier sp.old.psi sp.idx :: s.spent,
               spentIdx := sp.idx :: s.spentIdx }
  | .withdraw sp change out =>
      { ghost := s.ghost ++ [change],
        spent := H.nullifier sp.old.psi sp.idx :: s.spent,
        spentIdx := sp.idx :: s.spentIdx,
        vault := fun a => if a = sp.old.asset then s.vault a - out else s.vault a }

inductive Reachable (H : Hashes F) : State F → Prop
  | empty : Reachable H State.empty
  | step {s : State F} {act : Action F} :
      Reachable H s → Accepts H s act → NoCollision H s act → Reachable H (step H s act)

/-- Value of the unspent notes of asset `a`, reading indices from `k`. -/
def liveAux (S : List Nat) (a : F) : Nat → List (Note F) → Nat
  | _, [] => 0
  | k, n :: rest => (if n.asset = a ∧ k ∉ S then n.value else 0) + liveAux S a (k + 1) rest

def liveValue (s : State F) (a : F) : Nat := liveAux s.spentIdx a 0 s.ghost

end HowlLean.Pool
