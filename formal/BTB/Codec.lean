/-!
# Canonical encoding

Model of `crates/btb-codec/src/lib.rs`: little-endian integers, `u32` length prefixes, one-byte
tags. Every codec is built from combinators that carry their own proofs, so any type assembled
from them (as the Rust derives and macros do) inherits both laws:

* `roundtrip`: decoding an encoding gives the value back and leaves the rest of the input alone;
* `canonical`: if some bytes decode to a value, they *are* that value's encoding. A value has
  exactly one valid byte string, so transactions and blocks cannot be re-encoded into a
  different hash (no malleability), and no input can make decoding ambiguous.
-/
namespace BTB.Codec

abbrev Bytes := List UInt8

/-- A codec with its correctness proofs. `ok` is the set of encodable values (range and length
limits; in Rust the integer types and `max_len` enforce it). -/
structure Codec (α : Type) where
  enc : α → Bytes
  dec : Bytes → Option (α × Bytes)
  ok : α → Prop
  roundtrip : ∀ a rest, ok a → dec (enc a ++ rest) = some (a, rest)
  canonical : ∀ bs a rest, dec bs = some (a, rest) → ok a ∧ bs = enc a ++ rest

namespace Codec

/-- `Decode::decode`: the whole buffer, trailing bytes rejected. -/
def decodeAll (c : Codec α) (bs : Bytes) : Option α :=
  match c.dec bs with
  | some (a, []) => some a
  | _ => none

theorem decodeAll_enc (c : Codec α) {a} (h : c.ok a) : c.decodeAll (c.enc a) = some a := by
  have := c.roundtrip a [] h
  simp only [List.append_nil] at this
  simp [decodeAll, this]

/-- **One value, one encoding.** -/
theorem decodeAll_eq_some (c : Codec α) {bs a} (h : c.decodeAll bs = some a) : bs = c.enc a := by
  unfold decodeAll at h
  split at h
  · rename_i a' he
    cases h
    simpa using (c.canonical _ _ _ he).2
  · cases h

/-- No encoding is a prefix of a different value's encoding. -/
theorem prefix_free (c : Codec α) {a b r s} (ha : c.ok a) (hb : c.ok b)
    (h : c.enc a ++ r = c.enc b ++ s) : a = b ∧ r = s := by
  have h1 := c.roundtrip a r ha
  rw [h, c.roundtrip b s hb] at h1
  simp only [Option.some.injEq, Prod.mk.injEq] at h1
  exact ⟨h1.1.symm, h1.2.symm⟩

theorem enc_injective (c : Codec α) {a b} (ha : c.ok a) (hb : c.ok b)
    (h : c.enc a = c.enc b) : a = b :=
  (c.prefix_free (r := []) (s := []) ha hb (by simp [h])).1

end Codec

/-! ## Integers -/

/-- `to_le_bytes` for a `w`-byte unsigned integer. -/
def leBytes : Nat → Nat → Bytes
  | 0, _ => []
  | w + 1, n => UInt8.ofNat (n % 256) :: leBytes w (n / 256)

/-- `Reader::take(w)` followed by `from_le_bytes`. -/
def readLE : Nat → Bytes → Option (Nat × Bytes)
  | 0, bs => some (0, bs)
  | _ + 1, [] => none
  | w + 1, b :: bs => (readLE w bs).map fun (n, r) => (b.toNat + 256 * n, r)

theorem readLE_leBytes : ∀ w n rest, n < 256 ^ w → readLE w (leBytes w n ++ rest) = some (n, rest)
  | 0, n, rest, h => by simp at h; simp [readLE, leBytes, h]
  | w + 1, n, rest, h => by
    have : n / 256 < 256 ^ w := by
      rw [Nat.div_lt_iff_lt_mul (by decide)]; rw [Nat.pow_succ] at h; exact h
    simp only [leBytes, List.cons_append, readLE, readLE_leBytes w _ rest this, Option.map_some]
    have : (UInt8.ofNat (n % 256)).toNat = n % 256 := by simp
    rw [this, Nat.mod_add_div]

theorem readLE_canonical : ∀ w bs n rest, readLE w bs = some (n, rest) →
    n < 256 ^ w ∧ bs = leBytes w n ++ rest
  | 0, bs, n, rest, h => by simp [readLE] at h; simp [← h.1, ← h.2, leBytes]
  | w + 1, [], n, rest, h => by simp [readLE] at h
  | w + 1, b :: bs, n, rest, h => by
    simp only [readLE, Option.map_eq_some_iff] at h
    obtain ⟨⟨m, r⟩, hm, he⟩ := h
    simp only [Prod.mk.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    obtain ⟨hlt, rfl⟩ := readLE_canonical w bs m r hm
    have hb : b.toNat < 256 := b.toNat_lt
    refine ⟨by rw [Nat.pow_succ]; omega, ?_⟩
    have h1 : (b.toNat + 256 * m) % 256 = b.toNat := by omega
    have h2 : (b.toNat + 256 * m) / 256 = m := by omega
    simp [leBytes, h1, h2]

/-- `uint w`: `u8`, `u16`, `u32`, `u64`, `u128` for `w = 1, 2, 4, 8, 16`. -/
def uint (w : Nat) : Codec Nat where
  enc := leBytes w
  dec := readLE w
  ok n := n < 256 ^ w
  roundtrip n rest h := readLE_leBytes w n rest h
  canonical := readLE_canonical w

/-! ## Combinators -/

/-- `()` -/
def unit : Codec Unit where
  enc _ := []
  dec bs := some ((), bs)
  ok _ := True
  roundtrip _ _ _ := rfl
  canonical bs a rest h := by simp at h; simp [h]

/-- Tuples and structs: fields one after another. -/
def pair (c : Codec α) (d : Codec β) : Codec (α × β) where
  enc p := c.enc p.1 ++ d.enc p.2
  dec bs := (c.dec bs).bind fun (a, r) => (d.dec r).map fun (b, r) => ((a, b), r)
  ok p := c.ok p.1 ∧ d.ok p.2
  roundtrip p rest h := by
    simp [List.append_assoc, c.roundtrip _ _ h.1, d.roundtrip _ _ h.2]
  canonical bs p rest h := by
    simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨⟨a, r⟩, ha, ⟨b, r'⟩, hb, he⟩ := h
    simp only [Prod.mk.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    obtain ⟨oa, rfl⟩ := c.canonical _ _ _ ha
    obtain ⟨ob, rfl⟩ := d.canonical _ _ _ hb
    exact ⟨⟨oa, ob⟩, by simp [List.append_assoc]⟩

/-- Newtypes and structs: the same bytes under another type. -/
def iso (c : Codec α) (f : α → β) (g : β → α) (hfg : ∀ b, f (g b) = b) (hgf : ∀ a, g (f a) = a) :
    Codec β where
  enc b := c.enc (g b)
  dec bs := (c.dec bs).map fun (a, r) => (f a, r)
  ok b := c.ok (g b)
  roundtrip b rest h := by simp [c.roundtrip _ _ h, hfg]
  canonical bs b rest h := by
    simp only [Option.map_eq_some_iff] at h
    obtain ⟨⟨a, r⟩, ha, he⟩ := h
    simp only [Prod.mk.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    rw [hgf]
    exact c.canonical _ _ _ ha

/-- A decoder-side check (UTF-8 validity, for instance). -/
def guard (c : Codec α) (p : α → Bool) : Codec α where
  enc := c.enc
  dec bs := (c.dec bs).bind fun (a, r) => if p a then some (a, r) else none
  ok a := c.ok a ∧ p a = true
  roundtrip a rest h := by simp [c.roundtrip _ _ h.1, h.2]
  canonical bs a rest h := by
    simp only [Option.bind_eq_some_iff] at h
    obtain ⟨⟨a', r⟩, ha, he⟩ := h
    dsimp only at he
    split at he
    · simp only [Option.some.injEq, Prod.mk.injEq] at he
      obtain ⟨rfl, rfl⟩ := he
      have := c.canonical _ _ _ ha
      exact ⟨⟨this.1, by assumption⟩, this.2⟩
    · cases he

/-- `bool`: tag 0 or 1, anything else is an error. -/
def bool : Codec Bool where
  enc b := [if b then 1 else 0]
  dec
    | [] => none
    | t :: r => if t = 0 then some (false, r) else if t = 1 then some (true, r) else none
  ok _ := True
  roundtrip b rest _ := by cases b <;> simp
  canonical bs b rest h := by
    cases bs with
    | nil => simp at h
    | cons t r =>
      dsimp only at h
      split at h
      · rename_i ht; simp at h; simp [← h.1, ← h.2, ht]
      · split at h
        · rename_i ht; simp at h; simp [← h.1, ← h.2, ht]
        · cases h

/-- `Option<T>`: tag 0, or tag 1 and the value. -/
def option (c : Codec α) : Codec (Option α) where
  enc
    | none => [0]
    | some a => 1 :: c.enc a
  dec
    | [] => none
    | t :: r =>
      if t = 0 then some (none, r)
      else if t = 1 then (c.dec r).map fun (a, r) => (some a, r)
      else none
  ok
    | none => True
    | some a => c.ok a
  roundtrip a rest h := by
    cases a with
    | none => simp
    | some a => simp [c.roundtrip a rest h]
  canonical bs a rest h := by
    cases bs with
    | nil => simp at h
    | cons t r =>
      dsimp only at h
      split at h
      · rename_i ht; simp at h; simp [← h.1, ← h.2, ht]
      · split at h
        · rename_i ht
          simp only [Option.map_eq_some_iff] at h
          obtain ⟨⟨a', r'⟩, ha, he⟩ := h
          simp only [Prod.mk.injEq] at he
          obtain ⟨rfl, rfl⟩ := he
          obtain ⟨o, rfl⟩ := c.canonical _ _ _ ha
          exact ⟨o, by simp [ht]⟩
        · cases h

def decN (c : Codec α) : Nat → Bytes → Option (List α × Bytes)
  | 0, bs => some ([], bs)
  | n + 1, bs => (c.dec bs).bind fun (a, r) => (decN c n r).map fun (l, r) => (a :: l, r)

theorem decN_enc (c : Codec α) : ∀ (l : List α) rest, (∀ a ∈ l, c.ok a) →
    decN c l.length ((l.map c.enc).flatten ++ rest) = some (l, rest)
  | [], rest, _ => by simp [decN]
  | a :: l, rest, h => by
    simp [decN, List.append_assoc, c.roundtrip a _ (h a (by simp)),
      decN_enc c l rest (fun b hb => h b (by simp [hb]))]

theorem decN_canonical (c : Codec α) : ∀ n bs l rest, decN c n bs = some (l, rest) →
    l.length = n ∧ (∀ a ∈ l, c.ok a) ∧ bs = (l.map c.enc).flatten ++ rest
  | 0, bs, l, rest, h => by simp [decN] at h; obtain ⟨rfl, rfl⟩ := h; simp
  | n + 1, bs, l, rest, h => by
    simp only [decN, Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨⟨a, r⟩, ha, ⟨l', r'⟩, hl, he⟩ := h
    simp only [Prod.mk.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    obtain ⟨oa, rfl⟩ := c.canonical _ _ _ ha
    obtain ⟨hn, ol, rfl⟩ := decN_canonical c n r l' r' hl
    refine ⟨by simp [hn], ?_, by simp [List.append_assoc]⟩
    intro b hb
    rcases List.mem_cons.mp hb with rfl | hb
    · exact oa
    · exact ol b hb

/-- `[T; N]`: `N` elements, no prefix. `Address` is `array 32 (uint 1)`. -/
def array (n : Nat) (c : Codec α) : Codec (List α) where
  enc l := (l.map c.enc).flatten
  dec := decN c n
  ok l := l.length = n ∧ ∀ a ∈ l, c.ok a
  roundtrip l rest h := h.1 ▸ decN_enc c l rest h.2
  canonical bs l rest h := by
    obtain ⟨h1, h2, h3⟩ := decN_canonical c n bs l rest h
    exact ⟨⟨h1, h2⟩, h3⟩

/-- `Vec<T>` (and the bytes of `String`): `u32` length prefix, at most `maxLen` elements. -/
def vec (maxLen : Nat) (c : Codec α) : Codec (List α) where
  enc l := leBytes 4 l.length ++ (l.map c.enc).flatten
  dec bs := (readLE 4 bs).bind fun (n, r) => if n ≤ maxLen then decN c n r else none
  ok l := l.length < 256 ^ 4 ∧ l.length ≤ maxLen ∧ ∀ a ∈ l, c.ok a
  roundtrip l rest h := by
    simp [List.append_assoc, readLE_leBytes 4 l.length _ h.1, h.2.1, decN_enc c l rest h.2.2]
  canonical bs l rest h := by
    simp only [Option.bind_eq_some_iff] at h
    obtain ⟨⟨n, r⟩, hn, hl⟩ := h
    dsimp only at hl
    split at hl
    · obtain ⟨hlt, rfl⟩ := readLE_canonical _ _ _ _ hn
      obtain ⟨rfl, ho, rfl⟩ := decN_canonical _ _ _ _ _ hl
      exact ⟨⟨hlt, by assumption, ho⟩, by simp [List.append_assoc]⟩
    · cases hl

/-- An enum: one tag byte selects the codec of the fields. Used by `ChannelOp`, `DexOp`, ... -/
def tagged (β : UInt8 → Type) (c : (t : UInt8) → Option (Codec (β t))) :
    Codec ((t : UInt8) × β t) where
  enc x := x.1 :: match c x.1 with
    | some d => d.enc x.2
    | none => []
  dec
    | [] => none
    | t :: r => (c t).bind fun d => (d.dec r).map fun (b, r) => (⟨t, b⟩, r)
  ok x := ∃ d, c x.1 = some d ∧ d.ok x.2
  roundtrip x rest h := by
    obtain ⟨d, hd, ho⟩ := h
    simp [hd, d.roundtrip _ _ ho]
  canonical bs x rest h := by
    cases bs with
    | nil => simp at h
    | cons t r =>
      simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
      obtain ⟨d, hd, ⟨b, r'⟩, hb, he⟩ := h
      simp only [Prod.mk.injEq] at he
      obtain ⟨rfl, rfl⟩ := he
      obtain ⟨o, rfl⟩ := d.canonical _ _ _ hb
      exact ⟨⟨d, hd, o⟩, by simp [hd]⟩

/-! ## A real message: the payment-channel operation -/

def u64 := uint 8
def hash := array 32 (uint 1)
/-- `SignedVoucher::to_bytes` is a fixed-size byte string. -/
def voucher (size : Nat) := array size (uint 1)

/-- `ChannelOp::decode_from`: Open, TopUp, Close, StartClose, Finalize. -/
def channelFields : UInt8 → Type
  | 0 => List Nat × Nat × Nat
  | 1 => List Nat × Nat
  | 2 => List Nat
  | 3 => List Nat × Option (List Nat)
  | 4 => List Nat
  | _ => Empty

def channelOp (size : Nat) : Codec ((t : UInt8) × channelFields t) :=
  tagged channelFields fun t => match t with
    | 0 => some (pair hash (pair u64 u64))
    | 1 => some (pair hash u64)
    | 2 => some (voucher size)
    | 3 => some (pair hash (option (voucher size)))
    | 4 => some hash
    | _ => none

/-- Two byte strings that decode to the same channel operation are the same byte string. -/
theorem channelOp_not_malleable (size : Nat) {x y : Bytes} {op}
    (hx : (channelOp size).decodeAll x = some op) (hy : (channelOp size).decodeAll y = some op) :
    x = y :=
  ((channelOp size).decodeAll_eq_some hx).trans ((channelOp size).decodeAll_eq_some hy).symm

end BTB.Codec
