/-!
# Order-preserving index keys

Model of `IndexValue::encode_into` in `crates/btb-runtime/src/layout.rs`. The store compares raw
bytes, so range queries are right only if byte order equals value order. The theorems are
stated with arbitrary suffixes (`enc x ++ s < enc y ++ t`), which is what the store sees: the
row id follows the value. That form also implies no encoding is a prefix of another.
-/
namespace BTB.Index

abbrev Bytes := List UInt8

/-- `to_be_bytes` of a `w`-byte integer. -/
def beBytes : Nat → Nat → Bytes
  | 0, _ => []
  | w + 1, n => UInt8.ofNat (n / 256 ^ w) :: beBytes w (n % 256 ^ w)

private theorem byte_lt {a b : Nat} (hb : b < 256) (h : a < b) :
    UInt8.ofNat a < UInt8.ofNat b := by
  rw [UInt8.lt_iff_toNat_lt]
  simp only [UInt8.toNat_ofNat']
  omega

/-- **Unsigned order.** `u64` (`w = 8`) and `u128` (`w = 16`). -/
theorem beBytes_lt : ∀ w {x y : Nat} (s t : Bytes), y < 256 ^ w → x < y →
    beBytes w x ++ s < beBytes w y ++ t
  | 0, x, y, s, t, hy, h => by simp at hy; omega
  | w + 1, x, y, s, t, hy, h => by
    have hpos : 0 < 256 ^ w := Nat.pow_pos (by decide)
    have hq : y / 256 ^ w < 256 := by
      rw [Nat.div_lt_iff_lt_mul hpos, Nat.mul_comm, ← Nat.pow_succ]; exact hy
    simp only [beBytes, List.cons_append]
    rw [List.cons_lt_cons_iff]
    rcases Nat.lt_or_eq_of_le (Nat.div_le_div_right (c := 256 ^ w) (Nat.le_of_lt h)) with hd | hd
    · exact .inl (byte_lt hq hd)
    · refine .inr ⟨by rw [hd], beBytes_lt w s t (Nat.mod_lt _ hpos) ?_⟩
      have h1 := Nat.div_add_mod x (256 ^ w)
      have h2 := Nat.div_add_mod y (256 ^ w)
      rw [hd] at h1
      omega

/-- `(v as u64) ^ (1 << 63)`: on two's complement, adding `2^63` modulo `2^64`. -/
def flipSign (x : Int) : Nat := ((x % 2 ^ 64).toNat + 2 ^ 63) % 2 ^ 64

/-- **Signed order.** Negative `i64` values sort before positive ones. -/
theorem i64_lt {x y : Int} (s t : Bytes) (hx : -2 ^ 63 ≤ x) (hy : y < 2 ^ 63) (h : x < y) :
    beBytes 8 (flipSign x) ++ s < beBytes 8 (flipSign y) ++ t := by
  apply beBytes_lt
  · unfold flipSign; omega
  · unfold flipSign; omega

/-- `encode_bytes`: `0x00` becomes `0x00 0xFF`; the value ends with `0x00 0x00`. -/
def escBytes : Bytes → Bytes
  | [] => [0, 0]
  | x :: xs => if x = 0 then 0 :: 0xFF :: escBytes xs else x :: escBytes xs

/-- **Byte-string order.** Strings and bytes sort as themselves, shorter prefix first. -/
theorem escBytes_lt : ∀ {x y : Bytes} (s t : Bytes), x < y → escBytes x ++ s < escBytes y ++ t
  | [], [], _, _, h => absurd h (List.lt_irrefl _)
  | [], y :: ys, s, t, _ => by
    simp only [escBytes]
    split
    · simp only [List.cons_append]
      rw [List.cons_lt_cons_iff]
      refine .inr ⟨rfl, ?_⟩
      rw [List.cons_lt_cons_iff]
      exact .inl (by decide)
    · rename_i hy
      simp only [List.cons_append]
      rw [List.cons_lt_cons_iff]
      refine .inl ?_
      rw [UInt8.lt_iff_toNat_lt]
      have : y.toNat ≠ 0 := fun h => hy (UInt8.toNat_inj.mp (by simpa using h))
      simp; omega
  | x :: xs, [], _, _, h => absurd h (List.not_lt_nil _)
  | x :: xs, y :: ys, s, t, h => by
    rw [List.cons_lt_cons_iff] at h
    have hz : ∀ {b : UInt8}, 0 < b → b ≠ 0 := fun h e => by subst e; exact absurd h (by decide)
    rcases h with h | ⟨rfl, h⟩
    · have hy0 : y ≠ 0 := by
        rintro rfl
        rw [UInt8.lt_iff_toNat_lt] at h
        simp at h
      by_cases hx0 : x = 0
      · subst hx0
        simp only [escBytes, hy0, ite_true, ite_false, List.cons_append]
        rw [List.cons_lt_cons_iff]
        exact .inl h
      · simp only [escBytes, hy0, hx0, ite_false, List.cons_append]
        rw [List.cons_lt_cons_iff]
        exact .inl h
    · have ih := escBytes_lt s t h
      by_cases hx0 : x = 0
      · subst hx0
        simp only [escBytes, ite_true, List.cons_append]
        rw [List.cons_lt_cons_iff]
        refine .inr ⟨rfl, ?_⟩
        rw [List.cons_lt_cons_iff]
        exact .inr ⟨rfl, ih⟩
      · simp only [escBytes, hx0, ite_false, List.cons_append]
        rw [List.cons_lt_cons_iff]
        exact .inr ⟨rfl, ih⟩

/-- **Rows of different values never interleave**, and rows of one value sort by id: the key
of `(x, i)` is below the key of `(y, j)` exactly when `x < y`, or `x = y` and `i < j`. -/
theorem index_entry_order {x y : Bytes} {i j : Nat} (hi : i < 256 ^ 8) (hj : j < 256 ^ 8) :
    escBytes x ++ beBytes 8 i < escBytes y ++ beBytes 8 j ↔ x < y ∨ (x = y ∧ i < j) := by
  have fwd : ∀ {x y : Bytes} {i j : Nat}, i < 256 ^ 8 → j < 256 ^ 8 → (x < y ∨ (x = y ∧ i < j)) →
      escBytes x ++ beBytes 8 i < escBytes y ++ beBytes 8 j := by
    intro x y i j _ hj h
    rcases h with h | ⟨rfl, h⟩
    · exact escBytes_lt _ _ h
    · have := beBytes_lt 8 [] [] hj h
      simp only [List.append_nil] at this
      exact List.append_left_lt this
  refine ⟨fun h => ?_, fwd hi hj⟩
  apply Classical.byContradiction
  intro hn
  have hyx : y ≤ x := by
    apply List.not_lt.mp
    exact fun h' => hn (.inl h')
  rcases Classical.em (x = y) with rfl | hne
  · rcases Nat.lt_trichotomy i j with h1 | rfl | h1
    · exact hn (.inr ⟨rfl, h1⟩)
    · exact List.lt_irrefl _ h
    · exact List.lt_asymm h (fwd hj hi (.inr ⟨rfl, h1⟩))
  · have : y < x := by
      rcases List.le_iff_lt_or_eq.mp hyx with h' | h'
      · exact h'
      · exact absurd h'.symm hne
    exact List.lt_asymm h (fwd hj hi (.inl this))

end BTB.Index
