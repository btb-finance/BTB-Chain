/-!
# 256-bit intermediate arithmetic

Model of `mul_wide` and `mul_div` in `crates/btb-chain/src/dex.rs`. The DEX multiplies two
`u128` values and divides by a third; Rust has no `u256`, so it is done by hand with 64-bit limbs
and a bit-by-bit long division. Every wrapping operation is written out as `% 2^128`.
-/
namespace BTB.Wide

def B : Nat := 2 ^ 64
def W : Nat := 2 ^ 128

/-- `mul_wide`: `(hi, lo)`. `u128` operations are taken modulo `W`. -/
def mulWide (a b : Nat) : Nat × Nat :=
  let a1 := a / B; let a0 := a % B
  let b1 := b / B; let b0 := b % B
  let p00 := a0 * b0; let p01 := a0 * b1; let p10 := a1 * b0; let p11 := a1 * b1
  let mid := (p00 / B + p01 % B + p10 % B) % W
  let lo := p00 % B + (mid * B) % W
  let hi := (p11 + p01 / B + p10 / B + mid / B) % W
  (hi, lo)

/-- **`mul_wide` is exact.** -/
theorem mulWide_exact {a b : Nat} (ha : a < W) (hb : b < W) :
    (mulWide a b).1 * W + (mulWide a b).2 = a * b ∧ (mulWide a b).2 < W := by
  have ha1 : a / B < B := by unfold B W at *; omega
  have hb1 : b / B < B := by unfold B W at *; omega
  have ha0 : a % B < B := Nat.mod_lt _ (by decide)
  have hb0 : b % B < B := Nat.mod_lt _ (by decide)
  have hab : a * b = (a / B) * (b / B) * W + ((a % B) * (b / B) + (a / B) * (b % B)) * B
      + (a % B) * (b % B) := by
    have h1 : a = (a / B) * B + a % B := by rw [Nat.mul_comm]; exact (Nat.div_add_mod a B).symm
    have h2 : b = (b / B) * B + b % B := by rw [Nat.mul_comm]; exact (Nat.div_add_mod b B).symm
    have hW : W = B * B := by decide
    generalize a / B = x1 at *; generalize a % B = x0 at *
    generalize b / B = y1 at *; generalize b % B = y0 at *
    subst h1 h2
    rw [hW]
    simp only [Nat.add_mul, Nat.mul_add]
    have e1 : x1 * B * (y1 * B) = x1 * y1 * (B * B) := by ac_rfl
    have e2 : x1 * B * y0 = x1 * y0 * B := by ac_rfl
    have e3 : x0 * (y1 * B) = x0 * y1 * B := by ac_rfl
    omega
  have hlt : a * b < W * W := Nat.mul_lt_mul_of_lt_of_lt ha hb
  have b2 : (a % B) * (b % B) < B * B := Nat.mul_lt_mul_of_lt_of_lt ha0 hb0
  simp only [mulWide]
  rw [hab] at hlt ⊢
  generalize (a / B) * (b / B) = p11 at *
  generalize (a % B) * (b / B) = p01 at *
  generalize (a / B) * (b % B) = p10 at *
  generalize (a % B) * (b % B) = p00 at *
  unfold B W at *
  omega

/-- One round of the long division: shift in a bit, subtract if it fits. `carry` catches the
bit that `rem << 1` loses. -/
def divStep (c : Nat) (st : Nat × Nat) (bit : Nat) : Nat × Nat :=
  let (q, rem) := st
  let carry := rem / 2 ^ 127
  let rem' := (rem * 2) % W + bit
  let q' := (q * 2) % W
  if carry = 1 ∨ c ≤ rem' then (q' + 1, (rem' + W - c) % W) else (q', rem')

/-- The loop over bits `n-1 .. 0` of the product `x`. -/
def longDiv (c x : Nat) : Nat → Nat × Nat
  | 0 => (0, 0)
  | n + 1 => divStep c (longDiv c (x / 2) n) (x % 2)

theorem divStep_spec {c y bit : Nat} (hc : 0 < c) (hcW : c < W) (hbit : bit < 2)
    (hq : (2 * y + bit) / c < W) :
    divStep c (y / c, y % c) bit = ((2 * y + bit) / c, (2 * y + bit) % c) := by
  have hr : y % c < c := Nat.mod_lt _ hc
  have hy : c * (y / c) + y % c = y := Nat.div_add_mod y c
  generalize hQ : y / c = q at *
  generalize hR : y % c = r at *
  have expand : ∀ q' r', r' < c → 2 * y + bit = c * q' + r' →
      (2 * y + bit) / c = q' ∧ (2 * y + bit) % c = r' := by
    intro q' r' h1 h2
    rw [h2]
    constructor
    · rw [Nat.mul_add_div hc, Nat.div_eq_of_lt h1, Nat.add_zero]
    · rw [Nat.mul_add_mod, Nat.mod_eq_of_lt h1]
  have hm : c * (2 * q) = 2 * (c * q) := by ac_rfl
  have hm1 : c * (2 * q + 1) = 2 * (c * q) + c := by rw [Nat.mul_add, hm, Nat.mul_one]
  simp only [divStep]
  by_cases hge : c ≤ 2 * r + bit
  · obtain ⟨h1, h2⟩ := expand (2 * q + 1) (2 * r + bit - c) (by omega) (by omega)
    rw [h1] at hq ⊢
    rw [h2]
    have hcond : r / 2 ^ 127 = 1 ∨ c ≤ (r * 2) % W + bit := by
      unfold W at *; omega
    rw [ite_eq_left hcond]
    refine Prod.ext ?_ ?_ <;> simp only <;> unfold W at * <;> omega
  · obtain ⟨h1, h2⟩ := expand (2 * q) (2 * r + bit) (by omega) (by omega)
    rw [h1] at hq ⊢
    rw [h2]
    have hcond : ¬ (r / 2 ^ 127 = 1 ∨ c ≤ (r * 2) % W + bit) := by
      unfold W at *; omega
    rw [ite_eq_right hcond]
    refine Prod.ext ?_ ?_ <;> simp only <;> unfold W at * <;> omega

/-- **The long division is exact** whenever the quotient fits in 128 bits. -/
theorem longDiv_exact {c : Nat} (hc : 0 < c) (hcW : c < W) :
    ∀ n x, x < 2 ^ n → x / c < W → longDiv c x n = (x / c, x % c)
  | 0, x, hx, _ => by simp at hx; simp [longDiv, hx]
  | n + 1, x, hx, hq => by
    have hle : x / 2 / c ≤ x / c := Nat.div_le_div_right (by omega)
    have ih := longDiv_exact hc hcW n (x / 2) (by rw [Nat.pow_succ] at hx; omega) (by omega)
    have hx2 : 2 * (x / 2) + x % 2 = x := Nat.div_add_mod x 2
    rw [longDiv, ih, divStep_spec hc hcW (by omega) (by rw [hx2]; exact hq), hx2]

/-- `mul_div` -/
def mulDiv (a b c : Nat) : Nat × Nat :=
  if a * b < W then (a * b / c, a * b % c)
  else longDiv c ((mulWide a b).1 * W + (mulWide a b).2) 256

/-- **`mul_div` is exact**: the quotient and remainder of the true product. -/
theorem mulDiv_exact {a b c : Nat} (ha : a < W) (hb : b < W) (hc : 0 < c) (hcW : c < W)
    (hq : a * b / c < W) : mulDiv a b c = (a * b / c, a * b % c) := by
  unfold mulDiv
  split
  · rfl
  · rw [(mulWide_exact ha hb).1]
    refine longDiv_exact hc hcW 256 _ ?_ hq
    have := Nat.mul_lt_mul_of_lt_of_lt ha hb
    have e : W * W = 2 ^ 256 := by decide
    omega

/-- `mul_div_checked` refuses exactly the quotients that do not fit: `hi < c`. -/
theorem checked_iff {a b c : Nat} (ha : a < W) (hb : b < W) (hc : 0 < c) :
    (mulWide a b).1 < c ↔ a * b / c < W := by
  obtain ⟨h1, h2⟩ := mulWide_exact ha hb
  rw [Nat.div_lt_iff_lt_mul hc, ← h1]
  generalize (mulWide a b).1 = hi at *
  generalize (mulWide a b).2 = lo at *
  constructor
  · intro h
    have := Nat.mul_le_mul_right W (show hi + 1 ≤ c from h)
    rw [Nat.add_mul, Nat.mul_comm c W] at this
    omega
  · intro h
    apply Classical.byContradiction
    intro hn
    have := Nat.mul_le_mul_right W (show c ≤ hi by omega)
    rw [Nat.mul_comm c W] at this
    omega

end BTB.Wide
