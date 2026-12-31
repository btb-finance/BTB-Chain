/-!
# Stake-weighted quorums

Model of `ValidatorSet` in `crates/btb-consensus/src/types.rs`. Validators are the indices
`0 .. n-1`; `stake i` is the stake of validator `i`.
-/
namespace BTB.Quorum

open Classical

/-- Total stake of the validators below `n` that satisfy `p`. -/
noncomputable def weight (stake : Nat → Nat) (p : Nat → Prop) : Nat → Nat
  | 0 => 0
  | n + 1 => weight stake p n + if p n then stake n else 0

/-- Total stake of the set. -/
noncomputable def total (stake : Nat → Nat) (n : Nat) : Nat := weight stake (fun _ => True) n

/-- `ValidatorSet::is_quorum`: strictly more than 2/3 of the stake. -/
def IsQuorum (stake : Nat → Nat) (n w : Nat) : Prop := w * 3 > total stake n * 2

/-- The fault assumption: strictly less than 1/3 of the stake is faulty. -/
def FaultBound (stake : Nat → Nat) (n : Nat) (faulty : Nat → Prop) : Prop :=
  weight stake faulty n * 3 < total stake n

theorem weight_mono {stake : Nat → Nat} {p q : Nat → Prop} :
    ∀ {n}, (∀ i, i < n → p i → q i) → weight stake p n ≤ weight stake q n
  | 0, _ => Nat.le_refl _
  | n + 1, h => by
    have ih := weight_mono (stake := stake) (n := n) (fun i hi => h i (by omega))
    have hn := h n (by omega)
    simp only [weight]
    by_cases hp : p n
    · simp [hp, hn hp]; omega
    · simp [hp]; omega

theorem weight_inter (stake : Nat → Nat) (p q : Nat → Prop) :
    ∀ n, weight stake p n + weight stake q n
      ≤ total stake n + weight stake (fun i => p i ∧ q i) n
  | 0 => by simp [weight, total]
  | n + 1 => by
    have ih := weight_inter stake p q n
    simp only [weight, total] at *
    by_cases hp : p n <;> by_cases hq : q n <;> simp [hp, hq] <;> omega

/-- Two quorums overlap in strictly more than 1/3 of the stake. -/
theorem overlap {stake : Nat → Nat} {n : Nat} {p q : Nat → Prop}
    (hp : IsQuorum stake n (weight stake p n)) (hq : IsQuorum stake n (weight stake q n)) :
    weight stake (fun i => p i ∧ q i) n * 3 > total stake n := by
  have := weight_inter stake p q n
  unfold IsQuorum at *
  omega

/-- **Quorum intersection.** With less than 1/3 faulty stake, any two quorums share an honest
validator. -/
theorem honest_overlap {stake : Nat → Nat} {n : Nat} {p q faulty : Nat → Prop}
    (hf : FaultBound stake n faulty)
    (hp : IsQuorum stake n (weight stake p n)) (hq : IsQuorum stake n (weight stake q n)) :
    ∃ i, i < n ∧ ¬ faulty i ∧ p i ∧ q i := by
  apply Classical.byContradiction
  intro hno
  have ho := overlap hp hq
  have : weight stake (fun i => p i ∧ q i) n ≤ weight stake faulty n := by
    apply weight_mono
    intro i hi hpq
    apply Classical.byContradiction
    intro hnf
    exact hno ⟨i, hi, hnf, hpq.1, hpq.2⟩
  unfold FaultBound at hf
  omega

theorem weight_insert (stake : Nat → Nat) (a : Nat) (p : Nat → Prop) (hna : ¬ p a) :
    ∀ n, weight stake (fun i => i = a ∨ p i) n
      = weight stake p n + if a < n then stake a else 0
  | 0 => by simp [weight]
  | n + 1 => by
    have ih := weight_insert stake a p hna n
    simp only [weight, ih]
    by_cases h : n = a
    · subst h; simp [hna]
    · by_cases h2 : a < n
      · simp [h, h2, Nat.lt_succ_of_lt h2]; omega
      · simp [h, h2, show ¬ a < n + 1 by omega]

/-- What `Context::verify_qc` adds up (the stakes of the listed voters, whose indices it
requires to be in range and strictly ascending) is exactly the stake of the *set* of voters:
listing a voter twice cannot inflate a certificate. -/
theorem listed_stake (stake : Nat → Nat) (n : Nat) :
    ∀ l : List Nat, l.Pairwise (· < ·) → (∀ i ∈ l, i < n) →
      (l.map stake).sum = weight stake (fun i => i ∈ l) n
  | [], _, _ => by
    have : ∀ n, weight stake (fun i => i ∈ ([] : List Nat)) n = 0 := by
      intro n; induction n with
      | zero => rfl
      | succ n ih => simp [weight] at *; exact ih
    simp only [this]; rfl
  | a :: l, hs, hr => by
    have hs' := List.pairwise_cons.mp hs
    have ih := listed_stake stake n l hs'.2 (fun i hi => hr i (List.mem_cons_of_mem _ hi))
    have hna : ¬ a ∈ l := fun h => Nat.lt_irrefl _ (hs'.1 a h)
    have han : a < n := hr a List.mem_cons_self
    have := weight_insert stake a (fun i => i ∈ l) hna n
    simp only [List.map_cons, List.sum_cons, ih, List.mem_cons, this, han, ite_true]
    omega

end BTB.Quorum
