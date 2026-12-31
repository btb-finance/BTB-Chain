/-!
# Money: a fixed supply that nothing can change

The chain stores money in buckets (`money()` in `crates/btb-chain/src/state.rs`): account
balances, bonded stake, unbonding stake, channel locks and other escrows and deposits. This file
proves that moving money between buckets conserves the total, and that the total bounds every
bucket, so the `checked_add` overflow errors in `credit` can never fire.
-/
namespace BTB.Ledger

variable {K : Type} [DecidableEq K]

abbrev Money (K : Type) := K → Nat

def set (m : Money K) (k : K) (v : Nat) : Money K := fun j => if j = k then v else m j

def total (ks : List K) (m : Money K) : Nat := (ks.map m).sum

/-- The sum over all buckets is `t`: some finite list without repeats holds every non-empty
bucket, and adds up to `t`. -/
def Supply (m : Money K) (t : Nat) : Prop :=
  ∃ ks : List K, ks.Nodup ∧ (∀ k, k ∉ ks → m k = 0) ∧ total ks m = t

theorem total_set_not_mem {ks : List K} {m : Money K} {k v} (h : k ∉ ks) :
    total ks (set m k v) = total ks m := by
  induction ks with
  | nil => rfl
  | cons a ks ih =>
    simp only [List.mem_cons, not_or] at h
    have := ih h.2
    simp only [total, List.map_cons, List.sum_cons] at *
    rw [this]
    simp [set, Ne.symm h.1]

theorem total_set {ks : List K} {m : Money K} {k v} (hn : ks.Nodup) (h : k ∈ ks) :
    total ks (set m k v) + m k = total ks m + v := by
  induction ks with
  | nil => cases h
  | cons a ks ih =>
    rw [List.nodup_cons] at hn
    rcases List.mem_cons.mp h with rfl | hm
    · have := total_set_not_mem (m := m) (v := v) hn.1
      simp only [total, List.map_cons, List.sum_cons] at *
      rw [this]
      simp [set]; omega
    · have hne : a ≠ k := by rintro rfl; exact hn.1 hm
      have := ih hn.2 hm
      simp only [total, List.map_cons, List.sum_cons] at *
      simp only [set, hne, ite_false] at *
      omega

private theorem total_le {ks : List K} : ∀ {ks' : List K} {m : Money K}, ks.Nodup → ks'.Nodup →
    (∀ k, k ∉ ks' → m k = 0) → total ks m ≤ total ks' m := by
  induction ks with
  | nil => intros; simp [total]
  | cons a ks ih =>
    intro ks' m hn hn' h0
    rw [List.nodup_cons] at hn
    have h1 := total_set_not_mem (m := m) (v := 0) hn.1
    by_cases ha : a ∈ ks'
    · have h2 := total_set (m := m) (v := 0) hn' ha
      have h3 := ih (ks' := ks') (m := set m a 0) hn.2 hn' (by
        intro k hk; simp only [set]; split; rfl; exact h0 k hk)
      simp only [total, List.map_cons, List.sum_cons] at *
      omega
    · have h3 := ih (ks' := ks') (m := m) hn.2 hn' h0
      have := h0 a ha
      simp only [total, List.map_cons, List.sum_cons] at *
      omega

/-- The supply is well defined. -/
theorem Supply.unique {m : Money K} {t t'} (h : Supply m t) (h' : Supply m t') : t = t' := by
  obtain ⟨ks, hn, h0, rfl⟩ := h
  obtain ⟨ks', hn', h0', rfl⟩ := h'
  exact Nat.le_antisymm (total_le hn hn' h0') (total_le hn' hn h0)

/-- No bucket holds more than the supply. -/
theorem Supply.bound {m : Money K} {t} (h : Supply m t) (k : K) : m k ≤ t := by
  obtain ⟨ks, hn, h0, rfl⟩ := h
  by_cases hk : k ∈ ks
  · have := total_set (m := m) (v := 0) hn hk; omega
  · simp [h0 k hk]

/-- `debit` then `credit`: refused (state unchanged) if the source is short. -/
def move (m : Money K) (src dst : K) (amt : Nat) : Option (Money K) :=
  if amt ≤ m src then
    let m1 := set m src (m src - amt)
    some (set m1 dst (m1 dst + amt))
  else none

private theorem Supply.widen {m : Money K} {t} (h : Supply m t) (k : K) :
    ∃ ks : List K, ks.Nodup ∧ k ∈ ks ∧ (∀ k, k ∉ ks → m k = 0) ∧ total ks m = t := by
  obtain ⟨ks, hn, h0, ht⟩ := h
  by_cases hk : k ∈ ks
  · exact ⟨ks, hn, hk, h0, ht⟩
  · refine ⟨k :: ks, List.nodup_cons.mpr ⟨hk, hn⟩, List.mem_cons_self, ?_, ?_⟩
    · intro j hj; exact h0 j (fun h => hj (List.mem_cons_of_mem _ h))
    · have := h0 k hk
      simp only [total, List.map_cons, List.sum_cons] at *; omega

private theorem Supply.set {m : Money K} {t} (h : Supply m t) (k : K) (v : Nat) :
    Supply (set m k v) (t - m k + v) := by
  have hb := h.bound k
  obtain ⟨ks, hn, hk, h0, rfl⟩ := h.widen k
  refine ⟨ks, hn, ?_, ?_⟩
  · intro j hj
    have : j ≠ k := by rintro rfl; exact hj hk
    simp [Ledger.set, this, h0 j hj]
  · have := total_set (m := m) (v := v) hn hk; omega

/-- **Conservation.** A move never changes the supply. -/
theorem Supply.move {m m' : Money K} {t src dst amt} (h : Supply m t)
    (hm : Ledger.move m src dst amt = some m') : Supply m' t := by
  unfold Ledger.move at hm
  split at hm
  · rename_i hle
    cases hm
    have hb := h.bound src
    have h1 := h.set src (m src - amt)
    have hb1 := h1.bound dst
    have h2 := h1.set dst (Ledger.set m src (m src - amt) dst + amt)
    have e : t - m src + (m src - amt) - Ledger.set m src (m src - amt) dst
        + (Ledger.set m src (m src - amt) dst + amt) = t := by omega
    rw [e] at h2
    exact h2
  · cases hm

/-- `move` as written in Rust, with `u64` balances and `checked_add`. -/
def moveU64 (m : Money K) (src dst : K) (amt : Nat) : Option (Money K) :=
  if amt ≤ m src then
    let m1 := set m src (m src - amt)
    if m1 dst + amt < 2 ^ 64 then some (set m1 dst (m1 dst + amt)) else none
  else none

/-- 1,000,000,000 BTB with 9 decimals (`TOTAL_SUPPLY`). -/
def TOTAL_SUPPLY : Nat := 1000000000 * 1000000000

/-- **Balances cannot overflow.** With the fixed supply, 64-bit checked arithmetic and exact
arithmetic agree, so "balance overflow" is unreachable. -/
theorem no_overflow {m : Money K} (h : Supply m TOTAL_SUPPLY) (src dst : K) (amt : Nat) :
    moveU64 m src dst amt = move m src dst amt := by
  unfold moveU64 move
  split
  · rename_i hle
    have h2 : Ledger.move m src dst amt =
        some (set (set m src (m src - amt)) dst (set m src (m src - amt) dst + amt)) := by
      simp [move, hle]
    have hb := (h.move h2).bound dst
    have : set m src (m src - amt) dst + amt < 2 ^ 64 := by
      simp only [set, ite_true] at hb ⊢
      unfold TOTAL_SUPPLY at hb
      omega
    simp [this]
  · rfl

theorem move_some {m m' : Money K} {src dst amt} (h : move m src dst amt = some m') :
    amt ≤ m src ∧ m' = set (set m src (m src - amt)) dst (set m src (m src - amt) dst + amt) := by
  unfold move at h
  split at h
  · exact ⟨by assumption, by cases h; rfl⟩
  · cases h

theorem move_isSome {m : Money K} {src dst amt} (h : amt ≤ m src) :
    (move m src dst amt).isSome := by simp [move, h]

/-- A bucket that is not the source never shrinks. -/
theorem move_ge {m m' : Money K} {src dst amt k} (h : move m src dst amt = some m')
    (hk : k ≠ src) : m k ≤ m' k := by
  obtain ⟨_, rfl⟩ := move_some h
  by_cases hd : k = dst
  · subst hd; simp [set, hk]
  · simp [set, hk, hd]

/-- Several moves; the first refusal refuses the whole operation. -/
def moves (m : Money K) : List (K × K × Nat) → Option (Money K)
  | [] => some m
  | (s, d, a) :: l => (move m s d a).bind (moves · l)

theorem Supply.moves {t} : ∀ {l : List (K × K × Nat)} {m m' : Money K}, Supply m t →
    Ledger.moves m l = some m' → Supply m' t
  | [], _, _, h, hm => by cases hm; exact h
  | (s, d, a) :: l, _, _, h, hm => by
    simp only [Ledger.moves, Option.bind_eq_some_iff] at hm
    obtain ⟨m1, h1, h2⟩ := hm
    exact Supply.moves (h.move h1) h2

theorem moves_ge {k : K} : ∀ {l : List (K × K × Nat)} {m m' : Money K},
    moves m l = some m' → (∀ x ∈ l, k ≠ x.1) → m k ≤ m' k
  | [], _, _, h, _ => by cases h; exact Nat.le_refl _
  | (s, d, a) :: l, _, _, h, hk => by
    simp only [Ledger.moves, Option.bind_eq_some_iff] at h
    obtain ⟨m1, h1, h2⟩ := h
    exact Nat.le_trans (move_ge h1 (hk _ List.mem_cons_self))
      (moves_ge h2 fun x hx => hk x (List.mem_cons_of_mem _ hx))

end BTB.Ledger
