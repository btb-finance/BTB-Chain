/-!
# The native DEX: one price, no front-running, nothing lost

Model of `clear`, `ration` and `clear_pair` in `crates/btb-chain/src/dex.rs`. Everything here is
executable; `Vectors.lean` runs it and the Rust tests compare. Amounts are exact naturals;
`BTB/Wide.lean` proves the Rust 256-bit helpers compute the same numbers.
-/
namespace BTB.Dex

/-- `Lim`: an order as the clearing sees it, `base` units at limit price `n / d`. -/
structure Lim where
  id : Nat
  base : Nat
  n : Nat
  d : Nat
  hbase : 0 < base
  hd : 0 < d

/-- `cmp_price(x, y) != Greater`: `x.n / x.d <= y.n / y.d`, cross-multiplied. -/
def pLe (x y : Lim) : Bool := x.n * y.d ≤ y.n * x.d

/-- The sort order of `clear`: by price, then by id. -/
def ordLe (x y : Lim) : Bool := pLe x y && (!pLe y x || x.id ≤ y.id)

theorem pLe_total (x y : Lim) : pLe x y = true ∨ pLe y x = true := by
  simp only [pLe, decide_eq_true_eq]; exact Nat.le_total _ _

theorem pLe_trans {x y z : Lim} (h1 : pLe x y = true) (h2 : pLe y z = true) :
    pLe x z = true := by
  simp only [pLe, decide_eq_true_eq] at *
  apply Nat.le_of_mul_le_mul_left _ y.hd
  calc y.d * (x.n * z.d) = (x.n * y.d) * z.d := by ac_rfl
    _ ≤ (y.n * x.d) * z.d := Nat.mul_le_mul_right _ h1
    _ = (y.n * z.d) * x.d := by ac_rfl
    _ ≤ (z.n * y.d) * x.d := Nat.mul_le_mul_right _ h2
    _ = y.d * (z.n * x.d) := by ac_rfl

theorem ordLe_iff {x y : Lim} :
    ordLe x y = true ↔ pLe x y = true ∧ (pLe y x = true → x.id ≤ y.id) := by
  simp only [ordLe, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq]
  cases pLe y x <;> simp

theorem ordLe_trans (x y z : Lim) (h1 : ordLe x y = true) (h2 : ordLe y z = true) :
    ordLe x z = true := by
  rw [ordLe_iff] at *
  refine ⟨pLe_trans h1.1 h2.1, fun h => ?_⟩
  have a := h1.2 (pLe_trans h2.1 h)
  have b := h2.2 (pLe_trans h h1.1)
  omega

theorem ordLe_total (x y : Lim) : (ordLe x y || ordLe y x) = true := by
  rw [Bool.or_eq_true, ordLe_iff, ordLe_iff]
  rcases pLe_total x y with h | h
  · by_cases h' : pLe y x = true
    · rcases Nat.le_total x.id y.id with hi | hi
      · exact .inl ⟨h, fun _ => hi⟩
      · exact .inr ⟨h', fun _ => hi⟩
    · exact .inl ⟨h, fun h2 => absurd h2 h'⟩
  · by_cases h' : pLe x y = true
    · rcases Nat.le_total x.id y.id with hi | hi
      · exact .inl ⟨h', fun _ => hi⟩
      · exact .inr ⟨h, fun _ => hi⟩
    · exact .inr ⟨h, fun h2 => absurd h2 h'⟩

/-! ## Choosing the price -/

def sumBase (l : List Lim) : Nat := (l.map (·.base)).sum

/-- Asks that accept price `p` (limit at or below it). -/
def eligAsks (a : List Lim) (p : Lim) : List Lim := a.filter fun x => pLe x p
/-- Bids that accept price `p` (limit at or above it). -/
def eligBids (b : List Lim) (p : Lim) : List Lim := b.filter fun x => pLe p x

def supply (a : List Lim) (p : Lim) : Nat := sumBase (eligAsks a p)
def demand (b : List Lim) (p : Lim) : Nat := sumBase (eligBids b p)
def volume (a b : List Lim) (p : Lim) : Nat := min (supply a p) (demand b p)
/-- `s.abs_diff(d)` -/
def imbalance (a b : List Lim) (p : Lim) : Nat :=
  max (supply a p) (demand b p) - min (supply a p) (demand b p)

/-- `better`: more volume, or the same volume and less imbalance. -/
def better (a b : List Lim) (p q : Lim) : Bool :=
  volume a b q < volume a b p ||
    (volume a b p == volume a b q && imbalance a b p < imbalance a b q)

def pickStep (a b : List Lim) (best : Option Lim) (p : Lim) : Option Lim :=
  if volume a b p = 0 then best
  else match best with
    | none => some p
    | some q => if better a b p q then some p else some q

/-- The candidate loop. Rust drops repeated prices first; a repeat is never strictly better than
its first occurrence, so skipping that step changes nothing. -/
def pick (a b cands : List Lim) : Option Lim := cands.foldl (pickStep a b) none

/-- What the chosen price satisfies with respect to the candidates seen so far. -/
def Best (a b seen : List Lim) : Option Lim → Prop
  | none => ∀ q ∈ seen, volume a b q = 0
  | some p => p ∈ seen ∧ 0 < volume a b p ∧
      ∀ q ∈ seen, 0 < volume a b q → better a b q p = false ∧
        (better a b p q = false → pLe p q = true)

theorem better_iff {a b p q} : better a b p q = true ↔
    volume a b q < volume a b p ∨
      (volume a b p = volume a b q ∧ imbalance a b p < imbalance a b q) := by
  simp [better]

theorem better_false_iff {a b p q} : better a b p q = false ↔
    ¬ (volume a b q < volume a b p ∨
      (volume a b p = volume a b q ∧ imbalance a b p < imbalance a b q)) := by
  rw [← better_iff]; simp

theorem pick_spec (a b : List Lim) : ∀ (l seen : List Lim) (best : Option Lim),
    (seen ++ l).Pairwise (fun x y => pLe x y = true) → Best a b seen best →
      Best a b (seen ++ l) (l.foldl (pickStep a b) best)
  | [], seen, best, _, h => by simpa using h
  | p :: l, seen, best, hs, h => by
    have hs' : ((seen ++ [p]) ++ l).Pairwise (fun x y => pLe x y = true) := by simpa using hs
    have hlast : ∀ q ∈ seen, pLe q p = true := fun q hq =>
      (List.pairwise_append.mp hs).2.2 q hq p List.mem_cons_self
    have hself : pLe p p = true := by simp [pLe]
    have : Best a b (seen ++ [p]) (pickStep a b best p) := by
      unfold pickStep
      by_cases hv : volume a b p = 0
      · rw [ite_eq_left hv]
        cases best with
        | none =>
          intro q hq
          rcases List.mem_append.mp hq with hq | hq
          · exact h q hq
          · rw [List.mem_singleton.mp hq]; exact hv
        | some b0 =>
          refine ⟨List.mem_append_left _ h.1, h.2.1, fun q hq hqv => ?_⟩
          rcases List.mem_append.mp hq with hq | hq
          · exact h.2.2 q hq hqv
          · rw [List.mem_singleton.mp hq] at hqv; omega
      · rw [ite_eq_right hv]
        cases best with
        | none =>
          refine ⟨by simp, by omega, fun q hq hqv => ?_⟩
          rcases List.mem_append.mp hq with hq | hq
          · have := h q hq; omega
          · rw [List.mem_singleton.mp hq]
            exact ⟨by rw [better_false_iff]; omega, fun _ => hself⟩
        | some b0 =>
          by_cases hb : better a b p b0 = true
          · simp only [hb, ite_true]
            refine ⟨by simp, by omega, fun q hq hqv => ?_⟩
            rcases List.mem_append.mp hq with hq | hq
            · have h1 := (h.2.2 q hq hqv).1
              rw [better_false_iff] at h1
              rw [better_iff] at hb
              refine ⟨by rw [better_false_iff]; omega, fun h2 => ?_⟩
              rw [better_false_iff] at h2
              omega
            · rw [List.mem_singleton.mp hq]
              exact ⟨by rw [better_false_iff]; omega, fun _ => hself⟩
          · simp only [hb]
            refine ⟨List.mem_append_left _ h.1, h.2.1, fun q hq hqv => ?_⟩
            rcases List.mem_append.mp hq with hq | hq
            · exact h.2.2 q hq hqv
            · rw [List.mem_singleton.mp hq]
              exact ⟨by simpa using hb, fun _ => hlast b0 h.1⟩
    have := pick_spec a b l (seen ++ [p]) _ hs' this
    simpa using this

/-! ## Rationing -/

/-- Order of the leftover units: largest remainder first, then lowest id. -/
def remLe (v t : Nat) (x y : Lim) : Bool :=
  y.base * v % t < x.base * v % t || (x.base * v % t == y.base * v % t && x.id ≤ y.id)

/-- `ration`: split `v` over the orders pro rata, largest remainder first. -/
def ration (items : List Lim) (v : Nat) : List (Lim × Nat) :=
  let t := sumBase items
  if t ≤ v then items.map fun l => (l, l.base)
  else
    let s := items.mergeSort (remLe v t)
    let given := (s.map fun l => l.base * v / t).sum
    (s.take (v - given)).map (fun l => (l, l.base * v / t + 1)) ++
      (s.drop (v - given)).map fun l => (l, l.base * v / t)

def sumFill (l : List (Lim × Nat)) : Nat := (l.map (·.2)).sum

theorem sumBase_perm {l l' : List Lim} (h : l.Perm l') : sumBase l = sumBase l' :=
  (h.map _).sum_nat

private theorem sum_succ (f : Lim → Nat) : ∀ l : List Lim,
    (l.map fun x => f x + 1).sum = (l.map f).sum + l.length
  | [] => rfl
  | a :: l => by simp only [List.map_cons, List.sum_cons, sum_succ f l, List.length_cons]; omega

/-- The floors fall short of `v` by less than one unit per order. -/
private theorem floors (v t : Nat) (ht : 0 < t) : ∀ l : List Lim,
    (l.map fun x => x.base * v / t).sum * t ≤ sumBase l * v ∧
    sumBase l * v ≤ ((l.map fun x => x.base * v / t).sum + l.length) * t
  | [] => by simp [sumBase]
  | a :: l => by
    have ih := floors v t ht l
    have h1 := Nat.div_add_mod (a.base * v) t
    have h2 := Nat.mod_lt (a.base * v) ht
    simp only [sumBase, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul,
      Nat.one_mul] at *
    rw [Nat.mul_comm t] at h1
    omega

/-- **Rationing hands out exactly the matched volume.** -/
theorem ration_sum {items : List Lim} {v : Nat} (hv : v ≤ sumBase items) :
    sumFill (ration items v) = v := by
  unfold ration
  dsimp only
  split
  · have : sumFill (items.map fun l => (l, l.base)) = sumBase items := by
      simp [sumFill, sumBase, List.map_map, Function.comp_def]
    rw [this]; omega
  · rename_i hlt
    have hperm := List.mergeSort_perm items (remLe v (sumBase items))
    generalize items.mergeSort (remLe v (sumBase items)) = s at hperm ⊢
    have ht : 0 < sumBase items := by omega
    have hf := floors v (sumBase items) ht s
    rw [sumBase_perm hperm] at hf
    generalize sumBase items = t at *
    generalize hg : (s.map fun x => x.base * v / t).sum = g at *
    rw [Nat.mul_comm t v] at hf
    have h1 : g ≤ v := Nat.le_of_mul_le_mul_right hf.1 ht
    have h2 : v ≤ g + s.length := Nat.le_of_mul_le_mul_right hf.2 ht
    have hsplit : ((s.take (v - g)).map fun x => x.base * v / t).sum
        + ((s.drop (v - g)).map fun x => x.base * v / t).sum = g := by
      rw [← List.sum_append_nat, ← List.map_append, List.take_append_drop, hg]
    simp only [sumFill, List.map_append, List.map_map, Function.comp_def, List.sum_append_nat,
      sum_succ, List.length_take]
    omega

/-- **Nobody is filled beyond their order**, and only listed orders are filled. -/
theorem ration_le {items : List Lim} {v : Nat} :
    ∀ x ∈ ration items v, x.1 ∈ items ∧ x.2 ≤ x.1.base := by
  intro x hx
  unfold ration at hx
  dsimp only at hx
  split at hx
  · obtain ⟨l, hl, rfl⟩ := List.mem_map.mp hx
    exact ⟨hl, Nat.le_refl _⟩
  · rename_i hlt
    have ht : 0 < sumBase items := by omega
    have hq : ∀ l : Lim, l.base * v / sumBase items < l.base := by
      intro l
      rw [Nat.div_lt_iff_lt_mul ht]
      exact (Nat.mul_lt_mul_left l.hbase).mpr (by omega)
    have hm : ∀ l, l ∈ items.mergeSort (remLe v (sumBase items)) → l ∈ items := fun l h =>
      (List.mergeSort_perm _ _).mem_iff.mp h
    rcases List.mem_append.mp hx with hx | hx
    · obtain ⟨l, hl, rfl⟩ := List.mem_map.mp hx
      exact ⟨hm l (List.mem_of_mem_take hl), hq l⟩
    · obtain ⟨l, hl, rfl⟩ := List.mem_map.mp hx
      exact ⟨hm l (List.mem_of_mem_drop hl), Nat.le_of_lt (hq l)⟩

/-- **Pro rata.** When a side is rationed, each order gets its exact proportional share rounded
down, or one unit more. -/
theorem ration_fair {items : List Lim} {v : Nat} (h : v < sumBase items) :
    ∀ x ∈ ration items v, x.2 = x.1.base * v / sumBase items ∨
      x.2 = x.1.base * v / sumBase items + 1 := by
  intro x hx
  unfold ration at hx
  dsimp only at hx
  rw [ite_eq_right (by omega)] at hx
  rcases List.mem_append.mp hx with hx | hx <;> obtain ⟨l, _, rfl⟩ := List.mem_map.mp hx
  · exact .inr rfl
  · exact .inl rfl

/-! ## The clearing -/

structure Cleared where
  /-- The clearing price, as the order whose limit it is. -/
  price : Lim
  volume : Nat
  asks : List (Lim × Nat)
  bids : List (Lim × Nat)

def clearSorted (a b : List Lim) : Option Cleared :=
  (pick a b ((a ++ b).mergeSort pLe)).map fun p =>
    let v := volume a b p
    ⟨p, v, ration (eligAsks a p) v, ration (eligBids b p) v⟩

/-- `clear` -/
def clear (asks bids : List Lim) : Option Cleared :=
  clearSorted (asks.mergeSort ordLe) (bids.mergeSort ordLe)

theorem sort_perm_eq {l l' : List Lim} (h : l.Perm l')
    (hid : ∀ x ∈ l, ∀ y ∈ l, x.id = y.id → x = y) :
    l.mergeSort ordLe = l'.mergeSort ordLe := by
  refine List.Perm.eq_of_pairwise (le := fun x y => ordLe x y = true) ?_
    (List.pairwise_mergeSort ordLe_trans ordLe_total _)
    (List.pairwise_mergeSort ordLe_trans ordLe_total _)
    (((List.mergeSort_perm _ _).trans h).trans (List.mergeSort_perm _ _).symm)
  intro x y hx hy h1 h2
  rw [ordLe_iff] at h1 h2
  refine hid x ((List.mergeSort_perm _ _).mem_iff.mp hx) y
    (h.mem_iff.mpr ((List.mergeSort_perm _ _).mem_iff.mp hy)) ?_
  have := h1.2 h2.1
  have := h2.2 h1.1
  omega

/-- **No front-running.** The result depends only on the *set* of orders. Whatever order a block
producer puts them in, price and fills are identical. (Order ids are unique: they are
`SHA256(owner || nonce)`.) -/
theorem clear_order_independent {asks asks' bids bids' : List Lim}
    (ha : asks.Perm asks') (hb : bids.Perm bids')
    (ida : ∀ x ∈ asks, ∀ y ∈ asks, x.id = y.id → x = y)
    (idb : ∀ x ∈ bids, ∀ y ∈ bids, x.id = y.id → x = y) :
    clear asks bids = clear asks' bids' := by
  unfold clear
  rw [sort_perm_eq ha ida, sort_perm_eq hb idb]

theorem sumBase_mono {p q : Lim → Bool} : ∀ {l : List Lim}, (∀ x ∈ l, p x = true → q x = true) →
    sumBase (l.filter p) ≤ sumBase (l.filter q)
  | [], _ => Nat.le_refl _
  | a :: l, h => by
    have ih := sumBase_mono (l := l) (fun x hx => h x (List.mem_cons_of_mem _ hx))
    have ha := h a List.mem_cons_self
    simp only [sumBase] at *
    by_cases hp : p a = true
    · simp [hp, ha hp]; omega
    · by_cases hq : q a = true
      · simp [hp, hq]; omega
      · simp [hp, hq]; omega

/-- The highest limit among orders satisfying `q`. -/
private theorem exists_max (q : Lim → Bool) : ∀ l : List Lim, (∃ x ∈ l, q x = true) →
    ∃ m ∈ l, q m = true ∧ ∀ x ∈ l, q x = true → pLe x m = true
  | [], h => by obtain ⟨_, h, _⟩ := h; cases h
  | a :: l, h => by
    by_cases ht : ∃ x ∈ l, q x = true
    · obtain ⟨m, hm, hqm, hmax⟩ := exists_max q l ht
      by_cases ha : q a = true ∧ pLe m a = true
      · refine ⟨a, List.mem_cons_self, ha.1, fun x hx hqx => ?_⟩
        rcases List.mem_cons.mp hx with rfl | hx
        · simp [pLe]
        · exact pLe_trans (hmax x hx hqx) ha.2
      · refine ⟨m, List.mem_cons_of_mem _ hm, hqm, fun x hx hqx => ?_⟩
        rcases List.mem_cons.mp hx with rfl | hx
        · rcases pLe_total x m with h | h
          · exact h
          · exact absurd ⟨hqx, h⟩ ha
        · exact hmax x hx hqx
    · obtain ⟨x, hx, hqx⟩ := h
      rcases List.mem_cons.mp hx with rfl | hx
      · refine ⟨x, List.mem_cons_self, hqx, fun y hy hqy => ?_⟩
        rcases List.mem_cons.mp hy with rfl | hy
        · simp [pLe]
        · exact absurd ⟨y, hy, hqy⟩ ht
      · exact absurd ⟨x, hx, hqx⟩ ht

/-- Trying only the orders' own limit prices loses nothing: any price at all is matched or
beaten by the limit of some ask. -/
theorem candidate_suffices (a b : List Lim) (p : Lim) (hv : 0 < volume a b p) :
    ∃ c ∈ a, volume a b p ≤ volume a b c := by
  have hne : ∃ x ∈ a, pLe x p = true := by
    apply Classical.byContradiction
    intro hn
    have : eligAsks a p = [] := by
      rw [eligAsks, List.filter_eq_nil_iff]
      exact fun x hx h => hn ⟨x, hx, h⟩
    simp [volume, supply, this, sumBase] at hv
  obtain ⟨m, hm, hmp, hmax⟩ := exists_max (fun x => pLe x p) a hne
  refine ⟨m, hm, ?_⟩
  have h1 : supply a p ≤ supply a m := sumBase_mono hmax
  have h2 : demand b p ≤ demand b m := sumBase_mono fun x _ hx => pLe_trans hmp hx
  unfold volume; omega

theorem pLe_sorted (l : List Lim) : (l.mergeSort pLe).Pairwise (fun x y => pLe x y = true) :=
  List.pairwise_mergeSort (le := pLe) (fun _ _ _ => pLe_trans)
    (fun x y => by rw [Bool.or_eq_true]; exact pLe_total x y) l

theorem volume_perm {a a' b b' : List Lim} (ha : a.Perm a') (hb : b.Perm b') (p : Lim) :
    volume a b p = volume a' b' p := by
  have h1 : supply a p = supply a' p := sumBase_perm (ha.filter _)
  have h2 : demand b p = demand b' p := sumBase_perm (hb.filter _)
  simp [volume, h1, h2]

/-- The invariants of a successful clearing, collected. -/
theorem clear_spec {asks bids : List Lim} {c : Cleared} (h : clear asks bids = some c) :
    c.volume = volume asks bids c.price ∧ 0 < c.volume ∧
    (∀ p : Lim, volume asks bids p ≤ c.volume) ∧
    sumFill c.asks = c.volume ∧ sumFill c.bids = c.volume ∧
    (∀ x ∈ c.asks, x.1 ∈ asks ∧ x.2 ≤ x.1.base ∧ pLe x.1 c.price = true) ∧
    (∀ x ∈ c.bids, x.1 ∈ bids ∧ x.2 ≤ x.1.base ∧ pLe c.price x.1 = true) := by
  have pa := List.mergeSort_perm asks ordLe
  have pb := List.mergeSort_perm bids ordLe
  simp only [clear, clearSorted, Option.map_eq_some_iff] at h
  generalize asks.mergeSort ordLe = a at *
  generalize bids.mergeSort ordLe = b at *
  obtain ⟨p, hp, rfl⟩ := h
  have hspec := pick_spec a b ((a ++ b).mergeSort pLe) [] none (by simpa using pLe_sorted _)
    (by intro q hq; cases hq)
  rw [List.nil_append, show List.foldl (pickStep a b) none ((a ++ b).mergeSort pLe) = some p
    from hp] at hspec
  obtain ⟨_, hpos, hbest⟩ := hspec
  dsimp only
  refine ⟨volume_perm pa pb p, hpos, ?_, ?_, ?_, ?_, ?_⟩
  · intro q
    rw [← volume_perm pa pb q]
    by_cases hq : volume a b q = 0
    · omega
    obtain ⟨c, hc, hqc⟩ := candidate_suffices a b q (by omega)
    have := (hbest c ((List.mergeSort_perm _ _).mem_iff.mpr (List.mem_append_left _ hc))
      (by omega)).1
    rw [better_false_iff] at this
    omega
  · exact ration_sum (Nat.min_le_left _ _)
  · exact ration_sum (Nat.min_le_right _ _)
  · intro x hx
    have h1 := ration_le x hx
    have h2 := List.mem_filter.mp h1.1
    exact ⟨pa.mem_iff.mp h2.1, h1.2, h2.2⟩
  · intro x hx
    have h1 := ration_le x hx
    have h2 := List.mem_filter.mp h1.1
    exact ⟨pb.mem_iff.mp h2.1, h1.2, h2.2⟩

/-- **Best price.** No price whatsoever, not just the ones tried, would trade more. -/
theorem clear_maximizes_volume {asks bids c} (h : clear asks bids = some c) (p : Lim) :
    volume asks bids p ≤ c.volume := (clear_spec h).2.2.1 p

/-- **Limits are respected.** Every filled ask wanted at most the clearing price, every filled
bid offered at least it. -/
theorem clear_respects_limits {asks bids c} (h : clear asks bids = some c) :
    (∀ x ∈ c.asks, pLe x.1 c.price = true) ∧ (∀ x ∈ c.bids, pLe c.price x.1 = true) :=
  ⟨fun x hx => ((clear_spec h).2.2.2.2.2.1 x hx).2.2,
   fun x hx => ((clear_spec h).2.2.2.2.2.2 x hx).2.2⟩

/-- What is bought is what is sold. -/
theorem clear_balances {asks bids c} (h : clear asks bids = some c) :
    sumFill c.asks = sumFill c.bids :=
  (clear_spec h).2.2.2.1.trans (clear_spec h).2.2.2.2.1.symm

/-! ## Settlement -/

/-- `mul_div(x, dex_fee_bps, BPS).0` -/
def fee (bps x : Nat) : Nat := x * bps / 10000

/-- Quote an ask is owed for `f` base, before the fee: `floor(f n / d)`. -/
def quoteFloor (p : Lim) (f : Nat) : Nat := f * p.n / p.d
/-- Quote a bid pays for `f` base: `floor + (rem != 0)`. -/
def quoteCeil (p : Lim) (f : Nat) : Nat := f * p.n / p.d + if f * p.n % p.d ≠ 0 then 1 else 0

theorem quoteCeil_spec (p : Lim) (f : Nat) :
    f * p.n ≤ quoteCeil p f * p.d ∧ quoteFloor p f ≤ quoteCeil p f := by
  have h1 := Nat.div_add_mod (f * p.n) p.d
  have h2 := Nat.mod_lt (f * p.n) p.hd
  rw [Nat.mul_comm p.d] at h1
  unfold quoteCeil quoteFloor
  split
  · rw [Nat.add_mul]; omega
  · refine ⟨?_, by omega⟩
    rename_i h; simp only [ne_eq, Decidable.not_not] at h
    rw [Nat.add_zero]; omega

theorem quoteCeil_le {p : Lim} {f e : Nat} (h : f * p.n ≤ e * p.d) : quoteCeil p f ≤ e := by
  have h1 := Nat.div_add_mod (f * p.n) p.d
  rw [Nat.mul_comm p.d] at h1
  have h2 : f * p.n / p.d ≤ e := Nat.div_le_of_le_mul (by rw [Nat.mul_comm p.d]; exact h)
  unfold quoteCeil
  split
  · rcases Nat.lt_or_eq_of_le h2 with h3 | h3
    · omega
    · rw [h3] at h1; omega
  · omega

/-- **A bid never pays more than it escrowed**, so the "bid pays more than its escrow" error,
which would stop the chain, is unreachable. A resting bid's limit is always
`escrow / base_rem`: `Place` sets it so and every partial fill restores it. -/
theorem bid_within_escrow {asks bids c} (h : clear asks bids = some c)
    {b : Lim} {f : Nat} (hb : (b, f) ∈ c.bids) {escrow : Nat}
    (hn : b.n = escrow) (hd : b.d = b.base) : quoteCeil c.price f ≤ escrow := by
  obtain ⟨_, hf, hp⟩ := (clear_spec h).2.2.2.2.2.2 _ hb
  simp only [pLe, decide_eq_true_eq] at hp
  apply quoteCeil_le
  dsimp only at hf hp
  rw [hn, hd] at hp
  calc f * c.price.n ≤ b.base * c.price.n := Nat.mul_le_mul_right _ hf
    _ = c.price.n * b.base := Nat.mul_comm _ _
    _ ≤ escrow * c.price.d := hp

/-- `sum floor(x_i) <= (sum x_i) / d <= sum ceil(x_i)` -/
private theorem sum_floor (p : Lim) : ∀ l : List (Lim × Nat),
    (l.map fun x => quoteFloor p x.2).sum * p.d ≤ sumFill l * p.n
  | [] => by simp
  | a :: l => by
    have ih := sum_floor p l
    have := Nat.div_mul_le_self (a.2 * p.n) p.d
    simp only [sumFill, quoteFloor, List.map_cons, List.sum_cons, Nat.add_mul] at *
    omega

private theorem sum_ceil (p : Lim) : ∀ l : List (Lim × Nat),
    sumFill l * p.n ≤ (l.map fun x => quoteCeil p x.2).sum * p.d
  | [] => by simp [sumFill]
  | a :: l => by
    have ih := sum_ceil p l
    have := (quoteCeil_spec p a.2).1
    simp only [sumFill, List.map_cons, List.sum_cons, Nat.add_mul] at *
    omega

private theorem sum_le {f g : Lim × Nat → Nat} (h : ∀ x, f x ≤ g x) :
    ∀ l : List (Lim × Nat), (l.map f).sum ≤ (l.map g).sum
  | [] => Nat.le_refl _
  | a :: l => by
    have := sum_le h l
    have := h a
    simp only [List.map_cons, List.sum_cons]; omega

def quotePaid (c : Cleared) : Nat := (c.bids.map fun x => quoteCeil c.price x.2).sum
/-- `quote_out`: what the asks receive after the fee. -/
def quoteOut (bps : Nat) (c : Cleared) : Nat :=
  (c.asks.map fun x => quoteFloor c.price x.2 - fee bps (quoteFloor c.price x.2)).sum

/-- **The venue is always solvent.** The bids pay at least what the asks receive, so the
subtraction for the fee sink never fails, and paid = received + sink exactly. -/
theorem quote_conserved {asks bids c} (h : clear asks bids = some c) (bps : Nat) :
    quoteOut bps c ≤ quotePaid c ∧
      quotePaid c = quoteOut bps c + (quotePaid c - quoteOut bps c) := by
  have h1 := sum_floor c.price c.asks
  have h2 := sum_ceil c.price c.bids
  rw [clear_balances h] at h1
  have h3 := Nat.le_of_mul_le_mul_right (Nat.le_trans h1 h2) c.price.hd
  have h4 := sum_le (f := fun x => quoteFloor c.price x.2 - fee bps (quoteFloor c.price x.2))
    (g := fun x => quoteFloor c.price x.2) (fun x => Nat.sub_le _ _) c.asks
  unfold quoteOut quotePaid
  omega

/-- **The base side is conserved.** What the asks deliver equals what the bids receive plus
the base fees. -/
theorem base_conserved {asks bids c} (h : clear asks bids = some c) {bps : Nat}
    (hb : bps ≤ 10000) :
    sumFill c.asks = (c.bids.map fun x => x.2 - fee bps x.2).sum
      + (c.bids.map fun x => fee bps x.2).sum := by
  rw [clear_balances h]
  have hfee : ∀ x, fee bps x ≤ x := by
    intro x
    unfold fee
    apply Nat.div_le_of_le_mul
    rw [Nat.mul_comm 10000]
    exact Nat.mul_le_mul_left _ hb
  generalize c.bids = l
  induction l with
  | nil => rfl
  | cons a l ih =>
    have := hfee a.2
    simp only [sumFill, List.map_cons, List.sum_cons] at *
    omega

/-- **No overflow in settlement.** An ask is never owed more quote than all bids paid together,
so if the escrows add up within 128 bits every intermediate amount does too. -/
theorem ask_owed_bounded {asks bids c} (h : clear asks bids = some c) {x} (hx : x ∈ c.asks) :
    quoteFloor c.price x.2 ≤ quotePaid c := by
  have h1 := sum_floor c.price c.asks
  have h2 := sum_ceil c.price c.bids
  rw [clear_balances h] at h1
  have h3 := Nat.le_of_mul_le_mul_right (Nat.le_trans h1 h2) c.price.hd
  refine Nat.le_trans ?_ h3
  generalize c.asks = l at hx
  clear h h1 h2 h3
  induction l with
  | nil => cases hx
  | cons a l ih =>
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp hx with rfl | hx
    · omega
    · have := ih hx; omega

end BTB.Dex
