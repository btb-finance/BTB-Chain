/-!
# Pro rata payouts

Model of `split_pro_rata` (`crates/btb-chain/src/lib.rs`), which pays the validator pool to the
validators at the end of an epoch (`staking::pay_rewards`) and price-feed fees to the reporters
(`feeds::pay_reporters`). Everybody gets their share rounded down; the units lost to rounding go
one each to the first in the list.
-/
namespace BTB.Share

/-- Shares rounded down, out of a total weight `t`. -/
def floors (pool t : Nat) (ws : List Nat) : List Nat := ws.map fun w => pool * w / t

/-- One more unit for the first `r` entries. -/
def bump : Nat → List Nat → List Nat
  | _, [] => []
  | 0, l => l
  | r + 1, x :: l => (x + 1) :: bump r l

/-- `split_pro_rata`: nobody is paid when the total weight is zero. -/
def split (pool : Nat) (ws : List Nat) : List Nat :=
  if ws.sum = 0 then ws.map fun _ => 0
  else
    let f := floors pool ws.sum ws
    bump (pool - f.sum) f

theorem bump_length : ∀ (r : Nat) (l : List Nat), (bump r l).length = l.length
  | _, [] => by simp [bump]
  | 0, _ :: _ => by simp [bump]
  | r + 1, _ :: l => by simp [bump, bump_length r l]

theorem bump_sum : ∀ (r : Nat) (l : List Nat), r ≤ l.length → (bump r l).sum = l.sum + r
  | 0, [], _ => by simp [bump]
  | 0, _ :: _, _ => by simp [bump]
  | r + 1, x :: l, h => by
    have := bump_sum r l (by simpa using h)
    simp only [bump, List.sum_cons, this]; omega

theorem bump_get : ∀ (r : Nat) (l : List Nat) (i : Nat) (h : i < l.length),
    (bump r l)[i]'(by rw [bump_length]; exact h) = l[i] + if i < r then 1 else 0
  | 0, x :: l, i, h => by simp [bump]
  | r + 1, x :: l, 0, h => by simp [bump]
  | r + 1, x :: l, i + 1, h => by
    have := bump_get r l i (by simpa using h)
    simp [bump, this]

theorem floors_le (pool t : Nat) (ws : List Nat) :
    t * (floors pool t ws).sum ≤ pool * ws.sum := by
  induction ws with
  | nil => simp [floors]
  | cons w ws ih =>
    simp only [floors, List.map_cons, List.sum_cons, Nat.mul_add] at *
    have := Nat.mul_div_le (pool * w) t
    omega

theorem floors_ge (pool t : Nat) (ht : 0 < t) (ws : List Nat) :
    pool * ws.sum ≤ t * ((floors pool t ws).sum + ws.length) := by
  induction ws with
  | nil => simp [floors]
  | cons w ws ih =>
    simp only [floors, List.map_cons, List.sum_cons, List.length_cons, Nat.mul_add] at *
    have := Nat.lt_mul_div_succ (pool * w) ht
    simp only [Nat.mul_add] at this
    omega

/-- The rounded-down shares never add up to more than the pool, so `pool - paid` in Rust cannot
underflow. -/
theorem paid_le_pool (pool : Nat) (ws : List Nat) (h : ws.sum ≠ 0) :
    (floors pool ws.sum ws).sum ≤ pool := by
  have := floors_le pool ws.sum ws
  rw [Nat.mul_comm pool] at this
  exact Nat.le_of_mul_le_mul_left this (by omega)

/-- What rounding leaves over is at most one unit per person. -/
theorem remainder_le (pool : Nat) (ws : List Nat) (h : ws.sum ≠ 0) :
    pool - (floors pool ws.sum ws).sum ≤ ws.length := by
  have := floors_ge pool ws.sum (by omega) ws
  rw [Nat.mul_comm pool] at this
  have := Nat.le_of_mul_le_mul_left this (by omega)
  omega

/-- **The payout is exact**: the shares add up to the pool, to the last unit. -/
theorem split_exact (pool : Nat) (ws : List Nat) (h : ws.sum ≠ 0) :
    (split pool ws).sum = pool := by
  have h1 := paid_le_pool pool ws h
  have h2 := remainder_le pool ws h
  simp only [split, h, ite_false]
  rw [bump_sum _ _ (by simpa [floors] using h2)]
  omega

theorem split_length (pool : Nat) (ws : List Nat) : (split pool ws).length = ws.length := by
  unfold split; split <;> simp [bump_length, floors]

private theorem one_more (x : Nat) (p : Prop) [Decidable p] :
    (x + if p then 1 else 0) = x ∨ (x + if p then 1 else 0) = x + 1 := by
  by_cases h : p <;> simp [h]

/-- **The payout is fair**: everybody gets their proportional share rounded down, or one unit
more. -/
theorem split_fair (pool : Nat) (ws : List Nat) (h : ws.sum ≠ 0) (i : Nat) (hi : i < ws.length) :
    (split pool ws)[i]'(by rw [split_length]; exact hi) = pool * ws[i] / ws.sum ∨
    (split pool ws)[i]'(by rw [split_length]; exact hi) = pool * ws[i] / ws.sum + 1 := by
  simp only [split, h, ite_false]
  rw [bump_get _ _ i (by simpa [floors] using hi)]
  simp only [floors, List.getElem_map]
  exact one_more _ _

end BTB.Share
