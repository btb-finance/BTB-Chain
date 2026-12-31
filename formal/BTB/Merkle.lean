/-!
# State proofs

Model of `verify`, `get_with_proof` and the tree of `crates/btb-runtime/src/merkle.rs`: a 16-ary
sparse Merkle tree over the nibbles of `SHA-256(key)`. A light client holding only a finalized
state root checks answers from hosting nodes it does not trust with `verify`.

The hash is an arbitrary function `H`. Assuming "`H` has no collisions" would be wrong: every
function to 32 bytes has some, so theorems under that assumption would say nothing. Instead the
soundness theorems are explicit: either the answer is right, or two different strings *among the
ones hashed while checking these very proofs* collide (or one hashes to all zeros). A forger
therefore has to exhibit an actual SHA-256 break.
-/
namespace BTB.Merkle

/-- A 32-byte digest. -/
abbrev Digest := { l : List UInt8 // l.length = 32 }

section
variable (H : List UInt8 → Digest)

/-- The listed strings contain a break of the hash: a collision, or a preimage of zero. -/
def Broken (S : List (List UInt8)) : Prop :=
  (∃ x ∈ S, ∃ y ∈ S, x ≠ y ∧ H x = H y) ∨ ∃ x ∈ S, (H x).val = List.replicate 32 0

def EMPTY : Digest := ⟨List.replicate 32 0, by simp⟩

def leafPre (k v : Digest) : List UInt8 := 0 :: (k.val ++ v.val)
def nodePre (ch : List Digest) : List UInt8 := 1 :: (ch.map (·.val)).flatten

def leafHash (k v : Digest) : Digest := H (leafPre k v)
def nodeHash (ch : List Digest) : Digest := H (nodePre ch)

/-- Nibble `d` of a key hash, high half of each byte first. -/
def nibble (k : Digest) (d : Nat) : Nat :=
  let b := (k.val.getD (d / 2) 0).toNat
  if d % 2 = 0 then b / 16 else b % 16

theorem nibble_lt (k : Digest) (d : Nat) : nibble k d < 16 := by
  have : (k.val.getD (d / 2) 0).toNat < 256 := UInt8.toNat_lt _
  simp only [nibble]; split <;> omega

/-- Put the path's child back between its 15 siblings. -/
def insertAt (i : Nat) (x : Digest) (s : List Digest) : List Digest := s.take i ++ x :: s.drop i

/-- The root computed from depth `d` down: siblings root first, `cur` at the bottom. -/
def climb (k : Digest) (cur : Digest) : Nat → List (List Digest) → Digest
  | _, [] => cur
  | d, s :: ss => nodeHash H (insertAt (nibble k d) (climb k cur (d + 1) ss) s)

structure Proof where
  siblings : List (List Digest)
  leaf : Option (Digest × Digest)

/-- Every string `climb` hashes. -/
def climbInputs (k : Digest) (cur : Digest) : Nat → List (List Digest) → List (List UInt8)
  | _, [] => []
  | d, s :: ss => nodePre (insertAt (nibble k d) (climb H k cur (d + 1) ss) s)
      :: climbInputs k cur (d + 1) ss

def bottomHash : Option (Digest × Digest) → Digest
  | some (k, v) => leafHash H k v
  | none => EMPTY

/-- Every string hashed while checking proof `p` of `value` for `key`. -/
def inputs (key : List UInt8) (value : Option (List UInt8)) (p : Proof) : List (List UInt8) :=
  key :: (value.toList ++ (p.leaf.toList.map fun (k, v) => leafPre k v)
    ++ climbInputs H (H key) (bottomHash H p.leaf) 0 p.siblings)

/-- `merkle::verify`; `none` claims absence. -/
def verify (root : Digest) (key : List UInt8) (value : Option (List UInt8)) (p : Proof) : Prop :=
  p.siblings.length ≤ 64 ∧ (∀ s ∈ p.siblings, s.length = 15) ∧
  match p.leaf, value with
  | some (lk, lv), some v => lk = H key ∧ lv = H v ∧
      climb H (H key) (leafHash H lk lv) 0 p.siblings = root
  | some (lk, lv), none => lk ≠ H key ∧
      (∀ d, d < p.siblings.length → nibble lk d = nibble (H key) d) ∧
      climb H (H key) (leafHash H lk lv) 0 p.siblings = root
  | none, none => climb H (H key) EMPTY 0 p.siblings = root
  | none, some _ => False

/-! ## Injectivity of the preimages -/

variable {H} {S : List (List UInt8)}

theorem hash_inj (hb : ¬ Broken H S) {x y} (hx : x ∈ S) (hy : y ∈ S) (h : H x = H y) : x = y :=
  Classical.byContradiction fun hne => hb (.inl ⟨x, hx, y, hy, hne, h⟩)

theorem leafPre_inj {k v k' v'} (h : leafPre k v = leafPre k' v') : k = k' ∧ v = v' := by
  simp only [leafPre, List.cons.injEq, true_and] at h
  have := List.append_inj h (by rw [k.2, k'.2])
  exact ⟨Subtype.ext this.1, Subtype.ext this.2⟩

theorem nodePre_inj : ∀ {a b : List Digest}, nodePre a = nodePre b → a = b := by
  intro a b h
  simp only [nodePre, List.cons.injEq, true_and] at h
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons y b =>
      have := congrArg List.length h
      simp [y.2] at this
      omega
  | cons x a ih =>
    cases b with
    | nil =>
      have := congrArg List.length h
      simp [x.2] at this
    | cons y b =>
      simp only [List.map_cons, List.flatten_cons] at h
      have := List.append_inj h (by rw [x.2, y.2])
      rw [Subtype.ext this.1, ih this.2]

theorem insertAt_inj {i x y s t} (hs : s.length = 15) (ht : t.length = 15)
    (h : insertAt i x s = insertAt i y t) : x = y ∧ s = t := by
  have := List.append_inj h (by simp [hs, ht])
  have h2 := List.cons.inj this.2
  refine ⟨h2.1, ?_⟩
  rw [← List.take_append_drop i s, ← List.take_append_drop i t, this.1, h2.2]

/-- What can sit at the bottom of a proof. -/
def Bottom (H : List UInt8 → Digest) (S : List (List UInt8)) (c : Digest) : Prop :=
  c = EMPTY ∨ ∃ k v, leafPre k v ∈ S ∧ c = leafHash H k v

theorem bottom_ne_node (hb : ¬ Broken H S) {c ch} (hc : Bottom H S c) (hn : nodePre ch ∈ S) :
    c ≠ nodeHash H ch := by
  rintro rfl
  rcases hc with h | ⟨k, v, hm, h⟩
  · exact hb (.inr ⟨nodePre ch, hn, congrArg Subtype.val h⟩)
  · have := hash_inj hb hn hm h
    simp [nodePre, leafPre] at this

theorem climb_inj (hb : ¬ Broken H S) {k c c'} (hc : Bottom H S c) (hc' : Bottom H S c') :
    ∀ {s t : List (List Digest)} {d}, (∀ x ∈ s, x.length = 15) → (∀ x ∈ t, x.length = 15) →
      (∀ x ∈ climbInputs H k c d s, x ∈ S) → (∀ x ∈ climbInputs H k c' d t, x ∈ S) →
      climb H k c d s = climb H k c' d t → c = c'
  | [], [], _, _, _, _, _, h => h
  | [], _ :: _, _, _, _, _, i2, h =>
    absurd h (bottom_ne_node hb hc (i2 _ List.mem_cons_self))
  | _ :: _, [], _, _, _, i1, _, h =>
    absurd h.symm (bottom_ne_node hb hc' (i1 _ List.mem_cons_self))
  | x :: s, y :: t, d, hs, ht, i1, i2, h => by
    have h1 := nodePre_inj (hash_inj hb (i1 _ List.mem_cons_self) (i2 _ List.mem_cons_self) h)
    have h2 := insertAt_inj (hs x List.mem_cons_self) (ht y List.mem_cons_self) h1
    exact climb_inj hb hc hc' (fun z hz => hs z (List.mem_cons_of_mem _ hz))
      (fun z hz => ht z (List.mem_cons_of_mem _ hz))
      (fun z hz => i1 z (List.mem_cons_of_mem _ hz))
      (fun z hz => i2 z (List.mem_cons_of_mem _ hz)) h2.1

/-- **Soundness.** Under one root a key has one answer: two accepted proofs for the same key
claim the same value (or both absence), or the strings hashed to check them break the hash. -/
theorem verify_sound {root key v v'} {p q : Proof}
    (h : verify H root key v p) (h' : verify H root key v' q) :
    v = v' ∨ Broken H (inputs H key v p ++ inputs H key v' q) := by
  refine Classical.or_iff_not_imp_right.mpr fun hb => ?_
  obtain ⟨_, hs, h⟩ := h
  obtain ⟨_, ht, h'⟩ := h'
  rcases p with ⟨s, lp⟩
  rcases q with ⟨t, lq⟩
  generalize hS : inputs H key v ⟨s, lp⟩ ++ inputs H key v' ⟨t, lq⟩ = S at hb
  have i1 : ∀ x ∈ climbInputs H (H key) (bottomHash H lp) 0 s, x ∈ S := by
    intro x hx; subst hS; simp [inputs, hx]
  have i2 : ∀ x ∈ climbInputs H (H key) (bottomHash H lq) 0 t, x ∈ S := by
    intro x hx; subst hS; simp [inputs, hx]
  have b1 : Bottom H S (bottomHash H lp) := by
    rcases lp with _ | ⟨k, w⟩
    · exact .inl rfl
    · exact .inr ⟨k, w, by subst hS; simp [inputs], rfl⟩
  have b2 : Bottom H S (bottomHash H lq) := by
    rcases lq with _ | ⟨k, w⟩
    · exact .inl rfl
    · exact .inr ⟨k, w, by subst hS; simp [inputs], rfl⟩
  have key_eq : climb H (H key) (bottomHash H lp) 0 s = climb H (H key) (bottomHash H lq) 0 t →
      bottomHash H lp = bottomHash H lq := climb_inj hb b1 b2 hs ht i1 i2
  have leafne : ∀ k w, leafPre k w ∈ S → leafHash H k w ≠ EMPTY := fun k w hm he =>
    hb (.inr ⟨leafPre k w, hm, congrArg Subtype.val he⟩)
  rcases lp with _ | ⟨lk, lv⟩ <;> rcases lq with _ | ⟨lk', lv'⟩
  · cases v <;> cases v' <;> first | rfl | exact h.elim | exact h'.elim
  · have hm : leafPre lk' lv' ∈ S := by subst hS; simp [inputs]
    cases v <;> cases v' <;> first | rfl | exact h.elim | skip
    exact absurd (key_eq (h.trans h'.2.2.symm)).symm (leafne _ _ hm)
  · have hm : leafPre lk lv ∈ S := by subst hS; simp [inputs]
    cases v <;> cases v' <;> first | rfl | exact h'.elim | skip
    exact absurd (key_eq (h.2.2.trans h'.symm)) (leafne _ _ hm)
  · have hm : leafPre lk lv ∈ S := by subst hS; simp [inputs]
    have hm' : leafPre lk' lv' ∈ S := by subst hS; simp [inputs]
    cases v with
    | none =>
      cases v' with
      | none => rfl
      | some w' =>
        have := leafPre_inj (hash_inj hb hm hm' (key_eq (h.2.2.trans h'.2.2.symm)))
        exact absurd (this.1.trans h'.1) h.1
    | some w =>
      cases v' with
      | none =>
        have := leafPre_inj (hash_inj hb hm hm' (key_eq (h.2.2.trans h'.2.2.symm)))
        exact absurd (this.1.symm.trans h.1) h'.1
      | some w' =>
        have := (leafPre_inj (hash_inj hb hm hm' (key_eq (h.2.2.trans h'.2.2.symm)))).2
        rw [h.2.1, h'.2.1] at this
        rw [hash_inj hb (by subst hS; simp [inputs]) (by subst hS; simp [inputs]) this]

/-! ## The tree -/

inductive Tree where
  | empty
  | leaf (key value : List UInt8)
  | node (ch : Fin 16 → Tree)

namespace Tree

def root (H : List UInt8 → Digest) : Tree → Digest
  | empty => EMPTY
  | leaf k v => leafHash H (H k) (H v)
  | node ch => nodeHash H (List.ofFn fun i => root H (ch i))

def nib (H : List UInt8 → Digest) (key : List UInt8) (d : Nat) : Fin 16 :=
  ⟨nibble (H key) d, nibble_lt _ _⟩

/-- `get_with_proof`, the value part. -/
def get (H : List UInt8 → Digest) (key : List UInt8) : Nat → Tree → Option (List UInt8)
  | _, empty => none
  | _, leaf k v => if H k = H key then some v else none
  | d, node ch => get H key (d + 1) (ch (nib H key d))

/-- `get_with_proof`, the sibling lists: all children but the one on the path. -/
def siblings (H : List UInt8 → Digest) (key : List UInt8) : Nat → Tree → List (List Digest)
  | _, empty => []
  | _, leaf _ _ => []
  | d, node ch => (List.ofFn fun i => root H (ch i)).eraseIdx (nib H key d)
      :: siblings H key (d + 1) (ch (nib H key d))

/-- `get_with_proof`, the leaf the path ends at. -/
def bottom (H : List UInt8 → Digest) (key : List UInt8) : Nat → Tree → Option (Digest × Digest)
  | _, empty => none
  | _, leaf k v => some (H k, H v)
  | d, node ch => bottom H key (d + 1) (ch (nib H key d))

/-- Every leaf sits on the path its key hash spells, starting at depth `d`. -/
def Placed (H : List UInt8 → Digest) : Nat → Tree → Prop
  | _, empty => True
  | _, leaf _ _ => True
  | d, node ch => ∀ i, Placed H (d + 1) (ch i) ∧ Below (ch i) d i
where
  /-- All leaves of the subtree have nibble `i` at depth `d`. -/
  Below : Tree → Nat → Fin 16 → Prop
  | empty, _, _ => True
  | leaf k _, d, i => nib H k d = i
  | node ch, d, i => ∀ j, Below (ch j) d i

/-- No path is longer than `n`. -/
def Depth : Nat → Tree → Prop
  | _, empty => True
  | _, leaf _ _ => True
  | 0, node _ => False
  | n + 1, node ch => ∀ i, Depth n (ch i)

theorem insert_erase (l : List Digest) (i : Nat) (h : i < l.length) :
    insertAt i l[i] (l.eraseIdx i) = l := by
  rw [insertAt, List.eraseIdx_eq_take_drop_succ]
  have hl : (l.take i).length = i := by simp; omega
  rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega),
    List.drop_append_of_le_length (by omega), List.drop_of_length_le (by omega), List.nil_append,
    List.getElem_cons_drop, List.take_append_drop]

/-- Climbing an honest proof gives the root. -/
theorem climb_root (key : List UInt8) : ∀ (t : Tree) (d : Nat),
    climb H (H key) (match bottom H key d t with
      | some (k, v) => leafHash H k v
      | none => EMPTY) d (siblings H key d t) = root H t
  | empty, _ => rfl
  | leaf _ _, _ => rfl
  | node ch, d => by
    simp only [bottom, siblings, climb, climb_root key (ch (nib H key d)) (d + 1), root]
    congr 1
    have h := insert_erase (List.ofFn fun i => root H (ch i)) (nib H key d) (by simp)
    simp only [List.getElem_ofFn] at h
    exact h

theorem siblings_length (key : List UInt8) : ∀ (t : Tree) (d : Nat),
    ∀ s ∈ siblings H key d t, s.length = 15
  | empty, _, s, hs => by simp [siblings] at hs
  | leaf _ _, _, s, hs => by simp [siblings] at hs
  | node ch, d, s, hs => by
    simp only [siblings, List.mem_cons] at hs
    rcases hs with rfl | hs
    · rw [List.length_eraseIdx_of_lt (by simp)]; simp
    · exact siblings_length key _ _ s hs

theorem siblings_depth (key : List UInt8) : ∀ (t : Tree) (d n : Nat), Depth n t →
    (siblings H key d t).length ≤ n
  | empty, _, _, _ => by simp [siblings]
  | leaf _ _, _, _, _ => by simp [siblings]
  | node _, _, 0, h => h.elim
  | node ch, d, n + 1, h => by
    have := siblings_depth key (ch (nib H key d)) (d + 1) n (h _)
    simp only [siblings, List.length_cons]; omega

theorem bottom_get (key : List UInt8) : ∀ (t : Tree) (d : Nat),
    match get H key d t with
    | some v => bottom H key d t = some (H key, H v)
    | none => ∀ k v, bottom H key d t = some (k, v) → k ≠ H key
  | empty, _ => by simp [get, bottom]
  | leaf k v, _ => by
    by_cases h : H k = H key
    · simp [get, bottom, h]
    · simp only [get, bottom, h, ite_false]
      intro k' v' he
      simp only [Option.some.injEq, Prod.mk.injEq] at he
      exact he.1 ▸ h
  | node ch, d => bottom_get key (ch (nib H key d)) (d + 1)

theorem below_bottom (key : List UInt8) (e : Nat) (i : Fin 16) : ∀ (t : Tree) (d : Nat),
    Placed.Below H t e i → ∀ k v, bottom H key d t = some (k, v) → nibble k e = i
  | empty, _, _, _, _, h => by simp [bottom] at h
  | leaf k v, _, hb, k', v', h => by
    simp only [bottom, Option.some.injEq, Prod.mk.injEq] at h
    simp only [Placed.Below] at hb
    rw [← h.1, ← hb]; rfl
  | node ch, d, hb, k, v, h => below_bottom key e i (ch (nib H key d)) (d + 1) (hb _) k v h

theorem bottom_path (key : List UInt8) : ∀ (t : Tree) (d : Nat), Placed H d t →
    ∀ k v, bottom H key d t = some (k, v) →
      ∀ e, d ≤ e → e < d + (siblings H key d t).length → nibble k e = nibble (H key) e
  | empty, _, _, _, _, h => by simp [bottom] at h
  | leaf _ _, d, _, _, _, _ => by simp [siblings]; omega
  | node ch, d, hp, k, v, h => by
    intro e he1 he2
    simp only [siblings, List.length_cons] at he2
    have hpc := hp (nib H key d)
    by_cases hed : e = d
    · subst hed
      exact below_bottom key e _ _ _ hpc.2 k v h
    · exact bottom_path key _ (d + 1) hpc.1 k v h e (by omega) (by omega)

/-- **Completeness.** The proof an honest node builds for any key, present or absent, is
accepted. -/
theorem prove_verifies (t : Tree) (hp : Placed H 0 t) (hd : Depth 64 t)
    (key : List UInt8) :
    verify H (root H t) key (get H key 0 t) ⟨siblings H key 0 t, bottom H key 0 t⟩ := by
  refine ⟨siblings_depth key t 0 64 hd, siblings_length key t 0, ?_⟩
  have hc := climb_root (H := H) key t 0
  have hg := bottom_get (H := H) key t 0
  have hpath := bottom_path key t 0 hp
  cases hgv : get H key 0 t with
  | some v =>
    simp only [hgv] at hg
    simp only [hg] at hc ⊢
    exact ⟨trivial, trivial, hc⟩
  | none =>
    simp only [hgv] at hg
    cases hbv : bottom H key 0 t with
    | none => simp only [hbv] at hc ⊢; exact hc
    | some kv =>
      obtain ⟨k, v⟩ := kv
      simp only [hbv] at hc ⊢
      exact ⟨hg k v hbv, fun d hd => hpath k v hbv d (by omega) (by simpa using hd), hc⟩

/-- The honest proof for `key`. -/
def prove (H : List UInt8 → Digest) (t : Tree) (key : List UInt8) : Proof :=
  ⟨siblings H key 0 t, bottom H key 0 t⟩

/-- **A hosting node cannot lie.** Any accepted answer under the root of a tree is the value
that tree really holds for the key (no invented, altered or withheld values), or comparing it
with the honest proof exhibits a break of the hash. -/
theorem no_lies (t : Tree) (hp : Placed H 0 t) (hd : Depth 64 t) {key claim} {p : Proof}
    (h : verify H (root H t) key claim p) :
    claim = get H key 0 t ∨
      Broken H (inputs H key claim p ++ inputs H key (get H key 0 t) (prove H t key)) :=
  verify_sound h (prove_verifies t hp hd key)

end Tree
end
end BTB.Merkle
