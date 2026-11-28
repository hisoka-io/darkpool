import HowlLean.Pool.Model

/-!
# Invariants of every accepted history

From the empty pool, under the per-spend `NoCollision` premise:
* `no_double_spend`: no leaf index is spent twice.
* `conservation`: for every asset, the vault holds exactly the value of the unspent notes, so withdrawals can
  never exceed what entered.
* `spend_authorized`: every accepted spend presents the key whose owner hash the spent note carries.
-/

namespace HowlLean.Pool

variable {F : Type} [DecidableEq F]

theorem liveAux_append (S : List Nat) (a : F) :
    ∀ (g : List (Note F)) (k : Nat) (n : Note F),
      liveAux S a k (g ++ [n]) =
        liveAux S a k g + (if n.asset = a ∧ (k + g.length) ∉ S then n.value else 0)
  | [], k, n => by simp [liveAux]
  | m :: g, k, n => by
      simp only [List.cons_append, liveAux, List.length_cons]
      rw [liveAux_append S a g (k + 1) n, show k + 1 + g.length = k + (g.length + 1) by omega]
      omega

theorem liveAux_cons_lt (S : List Nat) (a : F) (x : Nat) :
    ∀ (g : List (Note F)) (k : Nat), x < k → liveAux (x :: S) a k g = liveAux S a k g
  | [], _, _ => rfl
  | n :: g, k, h => by
      simp only [liveAux]
      rw [liveAux_cons_lt S a x g (k + 1) (by omega)]
      simp [List.mem_cons, show k ≠ x by omega]

theorem liveAux_kill (S : List Nat) (a : F) :
    ∀ (g : List (Note F)) (k j : Nat) (hj : j < g.length), k + j ∉ S →
      liveAux S a k g =
        liveAux ((k + j) :: S) a k g + (if g[j].asset = a then g[j].value else 0)
  | [], _, _, hj, _ => absurd hj (Nat.not_lt_zero _)
  | n :: g, k, 0, _, hS => by
      simp only [liveAux, Nat.add_zero, List.getElem_cons_zero] at hS ⊢
      rw [liveAux_cons_lt S a k g (k + 1) (by omega)]
      by_cases ha : n.asset = a <;> simp [ha, hS] <;> omega
  | n :: g, k, j + 1, hj, hS => by
      have hj' : j < g.length := by simp at hj; omega
      have ih := liveAux_kill S a g (k + 1) j hj' (by rw [show k + 1 + j = k + (j + 1) by omega]; exact hS)
      simp only [liveAux, List.getElem_cons_succ]
      rw [ih, show k + 1 + j = k + (j + 1) by omega]
      have hk : (k ∈ (k + (j + 1)) :: S) ↔ k ∈ S := by simp [List.mem_cons]
      simp only [hk]
      omega

structure Inv (H : Hashes F) (s : State F) : Prop where
  idx_lt : ∀ i ∈ s.spentIdx, i < s.ghost.length
  nodup : s.spentIdx.Nodup
  spent_nf : ∀ i (h : i < s.ghost.length), i ∈ s.spentIdx → H.nullifier s.ghost[i].psi i ∈ s.spent
  vault_eq : ∀ a, s.vault a = liveValue s a

theorem inv_empty (H : Hashes F) : Inv H State.empty :=
  ⟨by simp [State.empty], by simp [State.empty], by simp [State.empty],
   by intro a; simp [State.empty, liveValue, liveAux]⟩

/-- A valid, collision-free spend opens the note at its index, and that index is still unspent. -/
theorem spend_fresh {H : Hashes F} {s : State F} {sp : Spend F} (hi : Inv H s) (hv : sp.Valid H s)
    (hc : ∀ h : sp.idx < s.ghost.length, H.leaf s.ghost[sp.idx] = H.leaf sp.old → s.ghost[sp.idx] = sp.old) :
    ∃ h : sp.idx < s.ghost.length, s.ghost[sp.idx] = sp.old ∧ sp.idx ∉ s.spentIdx := by
  obtain ⟨_, ⟨hlt, hleaf⟩, hfresh⟩ := hv
  have heq := hc hlt hleaf
  refine ⟨hlt, heq, fun hmem => hfresh ?_⟩
  have := hi.spent_nf sp.idx hlt hmem
  rwa [heq] at this

omit [DecidableEq F] in
theorem getElem_append_left' {g t : List (Note F)} {i : Nat} (h : i < g.length) (h' : i < (g ++ t).length) :
    (g ++ t)[i] = g[i] := List.getElem_append_left h

theorem inv_spend {H : Hashes F} {s : State F} {sp : Spend F} (outs : List (Note F)) (hi : Inv H s)
    (hlt : sp.idx < s.ghost.length) (hnot : sp.idx ∉ s.spentIdx) (heq : s.ghost[sp.idx] = sp.old) :
    (∀ i ∈ sp.idx :: s.spentIdx, i < (s.ghost ++ outs).length) ∧ (sp.idx :: s.spentIdx).Nodup ∧
    (∀ i (h : i < (s.ghost ++ outs).length), i ∈ sp.idx :: s.spentIdx →
      H.nullifier (s.ghost ++ outs)[i].psi i ∈ H.nullifier sp.old.psi sp.idx :: s.spent) := by
  refine ⟨?_, List.nodup_cons.mpr ⟨hnot, hi.nodup⟩, ?_⟩
  · intro i hm
    simp only [List.length_append]
    rcases List.mem_cons.mp hm with rfl | hm
    · omega
    · have := hi.idx_lt i hm; omega
  · intro i h hm
    rcases List.mem_cons.mp hm with rfl | hm
    · rw [getElem_append_left' hlt h, heq]; exact List.mem_cons_self
    · have hl := hi.idx_lt i hm
      rw [getElem_append_left' hl h]
      exact List.mem_cons_of_mem _ (hi.spent_nf i hl hm)

theorem inv_step {H : Hashes F} {s : State F} {act : Action F} (hi : Inv H s) (ha : Accepts H s act)
    (hc : NoCollision H s act) : Inv H (step H s act) := by
  cases act with
  | deposit n =>
    refine ⟨?_, hi.nodup, ?_, ?_⟩
    · intro i hm; have := hi.idx_lt i hm; simp [step]; omega
    · intro i h hm
      have hl := hi.idx_lt i hm
      simp only [step] at h ⊢
      rw [getElem_append_left' hl h]
      exact hi.spent_nf i hl hm
    · intro a
      have hnin : s.ghost.length ∉ s.spentIdx := fun hm => Nat.lt_irrefl _ (hi.idx_lt _ hm)
      simp only [step, liveValue]
      rw [liveAux_append, Nat.zero_add, ← liveValue, ← hi.vault_eq a]
      by_cases hna : n.asset = a
      · subst hna; simp [hnin]
      · simp [hna, Ne.symm hna]
  | transfer sp memo change =>
    obtain ⟨hv, hma, hca, hval⟩ := ha
    obtain ⟨hlt, heq, hnot⟩ := spend_fresh hi hv hc
    obtain ⟨h1, h2, h3⟩ := inv_spend [memo, change] hi hlt hnot heq
    refine ⟨h1, h2, h3, ?_⟩
    intro a
    have hlen0 : s.ghost.length ≠ sp.idx := by omega
    have hlen1 : s.ghost.length + 1 ≠ sp.idx := by omega
    have hm0 : s.ghost.length ∉ s.spentIdx := fun hm => Nat.lt_irrefl _ (hi.idx_lt _ hm)
    have hm1 : s.ghost.length + 1 ∉ s.spentIdx := fun hm => by have := hi.idx_lt _ hm; omega
    have hkill := liveAux_kill s.spentIdx a s.ghost 0 sp.idx hlt (by simpa using hnot)
    simp only [Nat.zero_add] at hkill
    rw [heq] at hkill
    simp only [step, liveValue]
    rw [hi.vault_eq a, liveValue, hkill,
      show s.ghost ++ [memo, change] = (s.ghost ++ [memo]) ++ [change] by simp, liveAux_append,
      liveAux_append]
    simp only [List.length_append, List.length_singleton, Nat.zero_add, List.mem_cons, hlen0, hlen1, hm0,
      hm1, false_or, not_false_eq_true, and_true, hma, hca]
    by_cases hoa : sp.old.asset = a <;> simp [hoa] <;> omega
  | withdraw sp change out =>
    obtain ⟨hv, hca, hval⟩ := ha
    obtain ⟨hlt, heq, hnot⟩ := spend_fresh hi hv hc
    obtain ⟨h1, h2, h3⟩ := inv_spend [change] hi hlt hnot heq
    refine ⟨h1, h2, h3, ?_⟩
    intro a
    have hn0 : s.ghost.length ∉ sp.idx :: s.spentIdx := by
      intro hm; rcases List.mem_cons.mp hm with h | hm
      · omega
      · exact Nat.lt_irrefl _ (hi.idx_lt _ hm)
    have hkill := liveAux_kill s.spentIdx a s.ghost 0 sp.idx hlt (by simpa using hnot)
    simp only [Nat.zero_add] at hkill
    have hva := hi.vault_eq a
    simp only [liveValue] at hva
    rw [hkill, heq] at hva
    simp only [step, liveValue]
    rw [liveAux_append, Nat.zero_add]
    simp only [hn0, not_false_eq_true, and_true, hca]
    by_cases hoa : sp.old.asset = a
    · subst hoa; simp at hva ⊢; omega
    · simp [hoa, Ne.symm hoa] at hva ⊢; omega

theorem inv_of_reachable {H : Hashes F} {s : State F} (h : Reachable H s) : Inv H s := by
  induction h with
  | empty => exact inv_empty H
  | step _ ha hc ih => exact inv_step ih ha hc

/-- No leaf index is spent twice in any accepted history. -/
theorem no_double_spend {H : Hashes F} {s : State F} (h : Reachable H s) : s.spentIdx.Nodup :=
  (inv_of_reachable h).nodup

/-- Per asset, the vault equals the value of the unspent notes in every accepted history. -/
theorem conservation {H : Hashes F} {s : State F} (h : Reachable H s) (a : F) :
    s.vault a = liveValue s a :=
  (inv_of_reachable h).vault_eq a

omit [DecidableEq F] in
/-- An accepted, collision-free spend presents a key whose owner hash is the spent note's owner. -/
theorem spend_authorized {H : Hashes F} {s : State F} {sp : Spend F} (hv : sp.Valid H s)
    (hc : ∀ h : sp.idx < s.ghost.length, H.leaf s.ghost[sp.idx] = H.leaf sp.old → s.ghost[sp.idx] = sp.old) :
    ∃ h : sp.idx < s.ghost.length, H.ownerOf sp.sk = s.ghost[sp.idx].owner := by
  obtain ⟨hown, ⟨hlt, hleaf⟩, _⟩ := hv
  exact ⟨hlt, by rw [hc hlt hleaf]; exact hown⟩

end HowlLean.Pool
