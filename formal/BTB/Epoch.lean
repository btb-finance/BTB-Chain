import BTB.Consensus
import BTB.Chain
/-!
# Epoch changes

`Consensus.lean` proves safety for one validator set. Here every node moves through epochs at
its own pace, takes each epoch's validator set from the chain *it* has finalized, and no two
nodes are assumed to agree on anything. That they do agree is the theorem.

What is modelled, and where it comes from:

* an epoch is a fresh consensus instance with its own rounds and safety state
  (`Replica::new_epoch`), a `Consensus.Sys` here;
* the validator set of an epoch is a function of the chain finalized before it
  (`staking::end_block`, `ChainState::epoch_record`): `Params.setOf`, any function at all;
* a node leaves an epoch when it sees the block at `end_height` finalized under the set it
  derived itself (`epoch_ended`, `check_epoch_switch`, and `sync::verify` for block sync);
* blocks above `end_height` may be certified but are never committed: `Committed` stops there;
* nodes switch at different times, and an old epoch's instance goes on while the next runs.

Signatures are separated by epoch number only. The Rust also binds the set's digest, and blocks
name their anchor. Leaving both out gives the attacker *more* valid certificates, so the
theorems are stronger than the protocol needs.

`Params.faulty e` holds everyone who *ever* signs dishonestly for epoch `e`, also years later:
a node that still has to follow epoch `e` trusts that set (weak subjectivity).

Assumptions, beyond those of `Consensus.lean`: executing the same blocks gives the same set
(`setOf` is a function), and in each epoch that some node reaches, less than 1/3 of the stake
is faulty.
-/
namespace BTB.Epoch

open BTB.Quorum BTB.Consensus

/-- What a node has finished: the last block of each past epoch, newest first. A block contains
its ancestors, so this is the whole finalized chain. Its length is the node's epoch. -/
abbrev History := List Block

structure Params where
  /-- Validators are numbered globally, `0 .. n-1`; who is not in a set has stake 0 in it. -/
  n : Nat
  /-- `epoch_len` -/
  len : Nat
  hlen : 0 < len
  setOf : History → Nat → Nat
  faulty : Nat → Nat → Prop

structure Net where
  hist : Nat → History
  inst : Nat → Sys

def init : Net := { hist := fun _ => [], inst := fun _ => Consensus.init }

def Net.setInst (s : Net) (e : Nat) (x : Sys) : Net :=
  { s with inst := fun k => if k = e then x else s.inst k }

def Net.push (s : Net) (i : Nat) (b : Block) : Net :=
  { s with hist := fun j => if j = i then b :: s.hist i else s.hist j }

/-- What an honest replica `i` may do in an instance (the honest cases of `Consensus.Step`). -/
inductive Moves (stake : Nat → Nat) (n i : Nat) : Sys → Sys → Prop where
  | absorb {s r b} : Certified stake n s r b →
      Moves stake n i s (s.setLoc i { s.loc i with locked := max (s.loc i).locked r })
  | timeout {s} (r) :
      Moves stake n i s (s.setLoc i { s.loc i with lastVoted := max (s.loc i).lastVoted r })
  | vote {s r payload parent} :
      Certified stake n s parent.round parent →
      parent.round < r →
      (s.loc i).lastVoted < r →
      (s.loc i).locked ≤ parent.round →
      Moves stake n i s ((s.setLoc i ⟨r, parent.round⟩).addVote i r (.node r payload parent))

theorem Moves.step {stake n i s t} {faulty : Nat → Prop} (hi : ¬ faulty i)
    (h : Moves stake n i s t) : Consensus.Step stake n faulty s t := by
  cases h with
  | absorb h => exact .absorb hi h
  | timeout r => exact .timeout r hi
  | vote h1 h2 h3 h4 => exact .vote hi h1 h2 h3 h4

section
variable (P : Params)

inductive Step : Net → Net → Prop where
  /-- Faulty validators sign anything, for any epoch: past, present or future. -/
  | byzantine {s e i} (r b) : P.faulty e i → Step s (s.setInst e ((s.inst e).addVote i r b))
  /-- An honest validator acts in its own current epoch, checking certificates against the set
  it derived from its own chain. -/
  | act {s i x} : ¬ P.faulty (s.hist i).length i →
      Moves (P.setOf (s.hist i)) P.n i (s.inst (s.hist i).length) x →
      Step s (s.setInst (s.hist i).length x)
  /-- A node (validator or not) sees the last block of its epoch finalized and moves on. -/
  | finish {s i b} : Final (P.setOf (s.hist i)) P.n (s.inst (s.hist i).length) b →
      b.height = P.len → Step s (s.push i b)

inductive Reach : Net → Net → Prop where
  | refl (s) : Reach s s
  | tail {a b c} : Reach a b → Step P b c → Reach a c

/-- Less than 1/3 faulty stake in every epoch that some node has reached. -/
def Bounded (s : Net) : Prop :=
  ∀ i H, H <:+ s.hist i → FaultBound (P.setOf H) P.n (P.faulty H.length)

/-- Node `i` can commit `b` at chain height `h`: `b` is final in an epoch `i` has reached, under
the set `i` derived for it, and is not above that epoch's last height. -/
def Committed (s : Net) (i h : Nat) (b : Block) : Prop :=
  ∃ H, H <:+ s.hist i ∧ Final (P.setOf H) P.n (s.inst H.length) b ∧
    0 < b.height ∧ b.height ≤ P.len ∧ h = H.length * P.len + b.height

variable {P}

theorem final_mono {stake n} {s t : Sys} (h : ∀ i r b, s.votes i r b → t.votes i r b) {b}
    (hb : Final stake n s b) : Final stake n t b := by
  obtain ⟨d, ⟨p, hc⟩, he⟩ := hb
  exact ⟨d, ⟨p, hc.mono h⟩, he⟩

theorem setInst_votes {s : Net} {e : Nat} {x : Sys}
    (h : ∀ i r b, (s.inst e).votes i r b → x.votes i r b) (k i r b) :
    (s.inst k).votes i r b → ((s.setInst e x).inst k).votes i r b := by
  by_cases hk : k = e
  · subst hk; simpa [Net.setInst] using h i r b
  · simp [Net.setInst, hk]

theorem Step.votes_mono {s t : Net} (h : Step P s t) :
    ∀ k i r b, (s.inst k).votes i r b → (t.inst k).votes i r b := by
  cases h with
  | byzantine r b hf => exact setInst_votes (fun _ _ _ hv => Or.inl hv)
  | act hi hm => exact setInst_votes (hm.step hi).votes_mono
  | finish _ _ => exact fun _ _ _ _ hv => hv

theorem Step.hist_mono {s t : Net} (h : Step P s t) {i H} (hs : H <:+ s.hist i) :
    H <:+ t.hist i := by
  cases h with
  | byzantine | act => exact hs
  | @finish j b _ _ =>
    simp only [Net.push]
    split
    · next h => subst h; exact hs.trans (List.suffix_cons _ _)
    · exact hs

theorem Step.bounded {s t : Net} (h : Step P s t) (hb : Bounded P t) : Bounded P s :=
  fun i H hs => hb i H (h.hist_mono hs)

/-- `H` is the only history of its length that any node has gone through. -/
def Only (s : Net) (H : History) : Prop :=
  ∀ i H', H' <:+ s.hist i → H'.length = H.length → H' = H

structure Inv (P : Params) (s : Net) : Prop where
  /-- Nodes have gone through the same epochs. -/
  agree : ∀ i H, H <:+ s.hist i → Only s H
  /-- Each instance is a run of the single-epoch protocol under that epoch's one set. -/
  runs : ∀ H, Only s H →
    Consensus.Reach (P.setOf H) P.n (P.faulty H.length) Consensus.init (s.inst H.length)
  /-- Every history step was finalized. -/
  ended : ∀ i b H, b :: H <:+ s.hist i →
    Final (P.setOf H) P.n (s.inst H.length) b ∧ b.height = P.len

theorem inv_init : Inv P init := by
  refine ⟨?_, fun _ _ => .refl _, ?_⟩
  · intro i H h j H' h' _
    simp only [init, List.suffix_nil] at h h'
    rw [h, h']
  · intro i b H h
    simp [init] at h

theorem inv_step {s t : Net} (h : Inv P s) (hs : Step P s t) (hb : Bounded P s) : Inv P t := by
  have mono := hs.votes_mono
  cases hs with
  | @byzantine e i r b hf =>
    refine ⟨h.agree, ?_, fun j b' H hh =>
      ⟨final_mono (mono _) (h.ended j b' H hh).1, (h.ended j b' H hh).2⟩⟩
    intro H ho
    have := h.runs H ho
    by_cases he : H.length = e
    · subst he
      simpa [Net.setInst] using this.tail (.byzantine r b hf)
    · simpa [Net.setInst, he] using this
  | @act i x hi hm =>
    refine ⟨h.agree, ?_, fun j b' H hh =>
      ⟨final_mono (mono _) (h.ended j b' H hh).1, (h.ended j b' H hh).2⟩⟩
    intro H ho
    have hr := h.runs H ho
    by_cases he : H.length = (s.hist i).length
    · obtain rfl : s.hist i = H := ho i _ (List.suffix_refl _) he.symm
      simpa [Net.setInst] using hr.tail (hm.step hi)
    · simpa [Net.setInst, he] using hr
  | @finish i b hfin hlen =>
    -- A suffix in the new state is an old one, or the whole new history of `i`.
    have cases_of : ∀ j H, H <:+ (s.push i b).hist j → H <:+ s.hist j ∨ H = b :: s.hist i := by
      intro j H hh
      simp only [Net.push] at hh
      split at hh
      · next hj =>
        subst hj
        rcases List.suffix_cons_iff.mp hh with hh | hh
        · exact .inr hh
        · exact .inl hh
      · exact .inl hh
    -- Anyone who already went through this epoch finished it with the same block.
    have same : ∀ j H, H <:+ s.hist j → H.length = (s.hist i).length + 1 → H = b :: s.hist i := by
      intro j H hh hl
      cases H with
      | nil => simp at hl
      | cons c H =>
        have e : H = s.hist i := h.agree i _ (List.suffix_refl _) j H
          ((List.suffix_cons c H).trans hh) (by simpa using hl)
        subst e
        obtain ⟨hc, hcl⟩ := h.ended j c _ hh
        rw [no_forks (hb i _ (List.suffix_refl _))
          (h.runs _ (h.agree i _ (List.suffix_refl _))) hc hfin (by omega)]
    refine ⟨?_, ?_, ?_⟩
    · intro j H hh j' H' hh' hl
      rcases cases_of j H hh with h1 | rfl <;> rcases cases_of j' H' hh' with h2 | rfl
      · exact h.agree j H h1 j' H' h2 hl
      · exact (same j H h1 (by simpa using hl.symm)).symm
      · exact same j' H' h2 (by simpa using hl)
      · rfl
    · intro H ho
      refine h.runs H fun j H' hh hl => ho j H' ?_ hl
      simp only [Net.push]
      split
      · next hj => subst hj; exact hh.trans (List.suffix_cons _ _)
      · exact hh
    · intro j c H hh
      rcases cases_of j _ hh with h1 | h1
      · exact h.ended j c H h1
      · injection h1 with h1 h2
        subst h1; subst h2
        exact ⟨hfin, hlen⟩

theorem inv_reach {s : Net} (hr : Reach P init s) (hb : Bounded P s) : Inv P s := by
  induction hr with
  | refl => exact inv_init
  | tail _ hs ih => exact inv_step (ih (hs.bounded hb)) hs (hs.bounded hb)

theorem suffix_drop {α} {l : List α} {k : Nat} (h : k ≤ l.length) :
    ∃ H, H <:+ l ∧ H.length = k :=
  ⟨l.drop (l.length - k), List.drop_suffix _ _, by simp; omega⟩

/-- **One history.** Of any two nodes, one has gone through a prefix of the other's epochs. -/
theorem one_history {s : Net} (hr : Reach P init s) (hb : Bounded P s) (i j : Nat)
    (hl : (s.hist i).length ≤ (s.hist j).length) : s.hist i <:+ s.hist j := by
  obtain ⟨H, hh, he⟩ := suffix_drop hl
  exact (inv_reach hr hb).agree i _ (List.suffix_refl _) j H hh he ▸ hh

/-- **One validator set per epoch.** Two nodes in the same epoch use the same set, and extend
the same last block of the epoch before. -/
theorem one_set_per_epoch {s : Net} (hr : Reach P init s) (hb : Bounded P s) {i j : Nat}
    (hl : (s.hist i).length = (s.hist j).length) :
    s.hist i = s.hist j ∧ P.setOf (s.hist i) = P.setOf (s.hist j) := by
  have := (inv_reach hr hb).agree j _ (List.suffix_refl _) i _ (List.suffix_refl _) hl
  exact ⟨this, by rw [this]⟩

/-- A chain height belongs to one epoch and one height in it (`epoch_of_block`). -/
theorem height_split {E e e' a a' : Nat} (ha : 0 < a) (ha' : 0 < a') (hE : a ≤ E) (hE' : a' ≤ E)
    (h : e * E + a = e' * E + a') : e = e' ∧ a = a' := by
  have key : ∀ {x y u v : Nat}, 0 < v → u ≤ E → x * E + u = y * E + v → ¬ x < y := by
    intro x y u v hv hu h hlt
    have : (x + 1) * E ≤ y * E := Nat.mul_le_mul_right _ hlt
    rw [Nat.add_mul] at this
    omega
  have : e = e' := by
    have := key ha' hE h
    have := key ha hE' h.symm
    omega
  subst this
  exact ⟨rfl, by omega⟩

/-- **No forks across epochs.** Any two nodes that commit a block at the same chain height
commit the same block, whatever epochs they are in and however often the set has changed. -/
theorem no_forks_across_epochs {s : Net} (hr : Reach P init s) (hb : Bounded P s)
    {i j h : Nat} {a b : Block} (ha : Committed P s i h a) (hc : Committed P s j h b) : a = b := by
  obtain ⟨H, hH, fa, a0, a1, rfl⟩ := ha
  obtain ⟨H', hH', fb, b0, b1, he⟩ := hc
  obtain ⟨hl, hh⟩ := height_split a0 b0 a1 b1 he
  have I := inv_reach hr hb
  obtain rfl := I.agree j H' hH' i H hH hl
  exact no_forks (hb i _ hH) (I.runs _ (I.agree i _ hH)) fa fb hh

theorem Reach.committed_mono {s t : Net} (hr : Reach P s t) {i h b}
    (hc : Committed P s i h b) : Committed P t i h b := by
  induction hr with
  | refl => exact hc
  | tail _ hs ih =>
    obtain ⟨H, hH, hf, rest⟩ := ih
    exact ⟨H, hs.hist_mono hH, final_mono (hs.votes_mono _) hf, rest⟩

theorem Reach.trans {a b c : Net} (h1 : Reach P a b) (h2 : Reach P b c) : Reach P a c := by
  induction h2 with
  | refl => exact h1
  | tail _ hs ih => exact .tail ih hs

/-- **Finality survives epoch changes.** What a node committed is never contradicted later, by
any node in any later epoch. -/
theorem no_reorgs_across_epochs {s t : Net} (h0 : Reach P init s) (hr : Reach P s t)
    (hb : Bounded P t) {i j h : Nat} {a b : Block}
    (ha : Committed P s i h a) (hc : Committed P t j h b) : a = b :=
  no_forks_across_epochs (h0.trans hr) hb (hr.committed_mono ha) hc

/-! ### Honest validators are never slashable, whatever the others do -/

theorem votes_once {s : Net} (hr : Reach P init s) : ∀ e i, ¬ P.faulty e i →
    (∀ r b, (s.inst e).votes i r b → r ≤ ((s.inst e).loc i).lastVoted) ∧
    (∀ r b b', (s.inst e).votes i r b → (s.inst e).votes i r b' → b = b') := by
  intro e i hi
  induction hr with
  | refl => exact (fun e i _ => ⟨fun _ _ h => h.elim, fun _ _ _ h => h.elim⟩) e i hi
  | @tail s _ _ hs ih =>
    obtain ⟨h1, h2⟩ := ih
    cases hs with
    | finish => exact ⟨h1, h2⟩
    | @byzantine e' j r b hf =>
      by_cases he : e = e'
      · subst he
        have hne : i ≠ j := fun h => hi (h ▸ hf)
        simpa [Net.setInst, Sys.addVote, hne] using And.intro h1 h2
      · simpa [Net.setInst, he] using And.intro h1 h2
    | @act j x hj hm =>
      by_cases he : e = (s.hist j).length
      · subst he
        simp only [Net.setInst, ite_true]
        cases hm with
        | absorb _ =>
          refine ⟨fun r b hv => ?_, h2⟩
          have := h1 r b hv
          simp only [Sys.setLoc]; split
          · next h => subst h; exact this
          · exact this
        | timeout r' =>
          refine ⟨fun r b hv => ?_, h2⟩
          have := h1 r b hv
          simp only [Sys.setLoc]; split
          · next h => subst h; exact Nat.le_trans this (Nat.le_max_left _ _)
          · exact this
        | @vote r' p par _ _ hl _ =>
          refine ⟨fun r b hv => ?_, fun r b b' hv hv' => ?_⟩
          · simp only [Sys.setLoc, Sys.addVote] at hv ⊢
            split
            · next h =>
              subst h
              rcases hv with hv | ⟨_, rfl, _⟩
              · exact Nat.le_of_lt (Nat.lt_of_le_of_lt (h1 r b hv) hl)
              · exact Nat.le_refl _
            · next h =>
              rcases hv with hv | ⟨h', _⟩
              · exact h1 r b hv
              · exact absurd h' h
          · rcases hv with hv | ⟨rfl, rfl, rfl⟩ <;> rcases hv' with hv' | ⟨ha, hb, hc⟩
            · exact h2 r b b' hv hv'
            · subst ha; subst hb; have := h1 _ _ hv; omega
            · have := h1 _ _ hv'; omega
            · exact hc.symm
      · simpa [Net.setInst, he] using And.intro h1 h2

/-- An honest validator signs at most one block per epoch and round, through any number of
epoch changes. No fault bound is assumed. -/
theorem honest_never_slashable {s : Net} (hr : Reach P init s) {e i r b b'}
    (hi : ¬ P.faulty e i) (h1 : (s.inst e).votes i r b) (h2 : (s.inst e).votes i r b') :
    b = b' :=
  (votes_once hr e i hi).2 r b b' h1 h2

end

/-! ### Stake stays slashable: the set must not be fixed early

`fixedAt` is the height at which the set of epoch `e + 1` is fixed. Without a beacon DKG it is
the last block of epoch `e` (`end_block`). With one, `dkg::open_session` fixes it `dkg_window`
blocks earlier. -/
section Slashing
open BTB.Chain

variable (c : StakingConfig)

/-- Without a DKG: whoever unstakes after the set is fixed does so in epoch `e + 1` or later,
so `unstake_cannot_outrun_evidence` covers the whole epoch they serve. -/
theorem fixed_at_end_is_slashable (hE : 0 < c.epochLen) {e h now : Nat} (hh : c.epochEnd e < h)
    (hnow : now < c.evidenceDeadline (e + 1)) : now < c.maturity h := by
  refine unstake_cannot_outrun_evidence c ?_ hnow
  simp only [StakingConfig.epochOf, StakingConfig.epochEnd] at *
  exact (Nat.le_div_iff_mul_le hE).mpr (by omega)

/-- **The gap.** Stake withdrawn in epoch `e` is released exactly one epoch length before
evidence about epoch `e + 1` stops being accepted. If the set of `e + 1` was already fixed, its
owner still votes in `e + 1`. -/
theorem early_fix_gap {e h : Nat} (hh : c.epochOf h = e) :
    c.maturity h + c.epochLen = c.evidenceDeadline (e + 1) := by
  simp only [StakingConfig.maturity, StakingConfig.evidenceDeadline, StakingConfig.epochEnd, hh,
    Nat.add_mul]
  omega

/-- How bad: stake stays slashable for at least `unbonding - epochLen` blocks after any offence
in epoch `e + 1`, instead of `unbonding`. -/
theorem early_fix_window {e h t : Nat} (hh : c.epochOf h = e) (ht : t ≤ c.epochEnd (e + 1)) :
    t + c.unbonding ≤ c.maturity h + c.epochLen := by
  rw [early_fix_gap c hh]
  simp only [StakingConfig.evidenceDeadline]
  omega

/-- A repair: hold such stake one epoch longer. -/
theorem early_fix_repair {e h now : Nat} (hh : e ≤ c.epochOf h)
    (hnow : now < c.evidenceDeadline (e + 1)) : now < c.evidenceDeadline (c.epochOf h + 1) := by
  have : (e + 2) * c.epochLen ≤ (c.epochOf h + 2) * c.epochLen :=
    Nat.mul_le_mul_right _ (by omega)
  simp only [StakingConfig.evidenceDeadline, StakingConfig.epochEnd] at *
  have e1 : e + 1 + 1 = e + 2 := rfl
  have e2 : c.epochOf h + 1 + 1 = c.epochOf h + 2 := rfl
  rw [e1] at hnow; rw [e2]
  omega

end Slashing

/-! ### The model is not vacuous

Epochs of one block. Validators 0, 1, 2, 3 run epoch 0; then 0 leaves and 4 joins. Validator 3
is faulty throughout. The chain finalizes a block in both epochs. -/
section Example

private def P : Params where
  n := 5
  len := 1
  hlen := by decide
  setOf H i := if H.length = 0 then (if i < 4 then 1 else 0) else (if 0 < i then 1 else 0)
  faulty _ i := i = 3

private def x1 : Block := .node 1 0 .genesis
private def x2 : Block := .node 2 0 x1

private def cast (s : Sys) (i r : Nat) (par : Block) : Sys :=
  (s.setLoc i ⟨r, par.round⟩).addVote i r (.node r 0 par)

/-- Validators `a`, `b`, `c` vote for `x1`, then for `x2`. -/
private def play (a b c : Nat) : Sys :=
  cast (cast (cast (cast (cast (cast Consensus.init a 1 .genesis) b 1 .genesis) c 1 .genesis)
    a 2 x1) b 2 x1) c 2 x1

private theorem setInst_same (s : Net) (e : Nat) (x y : Sys) :
    (s.setInst e x).setInst e y = s.setInst e y := by
  simp only [Net.setInst, Net.mk.injEq, true_and]
  funext k; split <;> rfl

private theorem reach_play {s : Net} {e a b c : Nat} (hs : Reach P init s)
    (h0 : s.inst e = Consensus.init)
    (ha : (s.hist a).length = e) (hb : (s.hist b).length = e) (hc : (s.hist c).length = e)
    (fa : a ≠ 3) (fb : b ≠ 3) (fc : c ≠ 3) (hab : a ≠ b) (hac : a ≠ c) (hbc : b ≠ c)
    (q : ∀ i, (s.hist i).length = e → ∀ y : Sys, y.votes a 1 x1 → y.votes b 1 x1 →
      y.votes c 1 x1 → Certified (P.setOf (s.hist i)) 5 y 1 x1) :
    Reach P init (s.setInst e (play a b c)) := by
  have go : ∀ {x : Sys} {i r par}, Reach P init (s.setInst e x) → (s.hist i).length = e → i ≠ 3 →
      Certified (P.setOf (s.hist i)) 5 x par.round par → par.round < r →
      (x.loc i).lastVoted < r → (x.loc i).locked ≤ par.round →
      Reach P init (s.setInst e (cast x i r par)) := by
    intro x i r par hx hi fi h1 h2 h3 h4
    have st := Step.act (P := P) (s := s.setInst e x) (i := i) (x := cast x i r par) fi
      (by
        subst hi
        simp only [Net.setInst, ite_true]
        exact Moves.vote (payload := 0) h1 h2 h3 h4)
    have e2 : ((s.setInst e x).hist i).length = e := hi
    rw [e2, setInst_same] at st
    exact hx.tail st
  have base : Reach P init (s.setInst e Consensus.init) := by
    have : s.setInst e Consensus.init = s := by
      cases s; simp only [Net.setInst, Net.mk.injEq, true_and]
      funext k; split
      · next h => subst h; exact h0.symm
      · rfl
    rw [this]; exact hs
  have g : ∀ i y, Certified (P.setOf (s.hist i)) 5 y Block.genesis.round .genesis :=
    fun _ _ => .inl ⟨rfl, rfl⟩
  have r1 := go (r := 1) base ha fa (g _ _) (by decide) (by simp [Consensus.init])
    (by simp [Consensus.init])
  have r2 := go (r := 1) r1 hb fb (g _ _) (by decide)
    (by simp [Consensus.init, cast, Sys.setLoc, Sys.addVote, hab.symm])
    (by simp [Consensus.init, cast, Sys.setLoc, Sys.addVote, hab.symm])
  have r3 := go (r := 1) r2 hc fc (g _ _) (by decide)
    (by simp [Consensus.init, cast, Sys.setLoc, Sys.addVote, hac.symm, hbc.symm])
    (by simp [Consensus.init, cast, Sys.setLoc, Sys.addVote, hac.symm, hbc.symm])
  have r4 := go (r := 2) (par := x1) r3 ha fa
    (q a ha _ (by simp [cast, Sys.addVote, Sys.setLoc, x1])
      (by simp [cast, Sys.addVote, Sys.setLoc, x1]) (by simp [cast, Sys.addVote, Sys.setLoc, x1]))
    (by decide)
    (by simp [cast, Sys.setLoc, Sys.addVote, hab, hac])
    (by simp [cast, Sys.setLoc, Sys.addVote, hab, hac, Block.round])
  have r5 := go (r := 2) (par := x1) r4 hb fb
    (q b hb _ (by simp [cast, Sys.addVote, Sys.setLoc, x1])
      (by simp [cast, Sys.addVote, Sys.setLoc, x1]) (by simp [cast, Sys.addVote, Sys.setLoc, x1]))
    (by decide)
    (by simp [cast, Sys.setLoc, Sys.addVote, hab.symm, hbc])
    (by simp [cast, Sys.setLoc, Sys.addVote, hab.symm, hbc, Block.round])
  exact go (r := 2) (par := x1) r5 hc fc
    (q c hc _ (by simp [cast, Sys.addVote, Sys.setLoc, x1])
      (by simp [cast, Sys.addVote, Sys.setLoc, x1]) (by simp [cast, Sys.addVote, Sys.setLoc, x1]))
    (by decide)
    (by simp [cast, Sys.setLoc, Sys.addVote, hac.symm, hbc.symm])
    (by simp [cast, Sys.setLoc, Sys.addVote, hac.symm, hbc.symm, Block.round])

/-- A quorum of epoch 0 (`0, 1, 2`) or of epoch 1 (`1, 2, 4`). -/
private theorem quorum0 {y : Sys} {r b} (hr : 0 < r) (h0 : y.votes 0 r b) (h1 : y.votes 1 r b)
    (h2 : y.votes 2 r b) : Certified (P.setOf []) 5 y r b := by
  refine .inr ⟨hr, ?_⟩
  simp [IsQuorum, weight, total, P, h0, h1, h2]
  try split <;> omega

private theorem quorum1 {y : Sys} {r b c H} (hr : 0 < r) (h1 : y.votes 1 r b) (h2 : y.votes 2 r b)
    (h4 : y.votes 4 r b) : Certified (P.setOf (c :: H)) 5 y r b := by
  refine .inr ⟨hr, ?_⟩
  simp [IsQuorum, weight, total, P, h1, h2, h4]
  try split <;> omega

private theorem play_votes (a b c i : Nat) (hi : i = a ∨ i = b ∨ i = c) :
    (play a b c).votes i 2 x2 := by
  rcases hi with rfl | rfl | rfl <;> simp [play, cast, Sys.addVote, Sys.setLoc, x2]

/-- The chain finalizes a block in epoch 0, changes its validator set, and finalizes another
in epoch 1, with the fault bound holding throughout. -/
theorem epoch_change_happens : ∃ s, Reach P init s ∧ Bounded P s ∧
    P.setOf (s.hist 1) ≠ P.setOf [] ∧
    Committed P s 1 1 x1 ∧ Committed P s 1 2 x1 := by
  have r1 := reach_play (e := 0) (a := 0) (b := 1) (c := 2) (.refl init) rfl rfl rfl rfl
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (fun i _ y h0 h1 h2 => quorum0 (by decide) h0 h1 h2)
  have f0 : Final (P.setOf []) 5 (play 0 1 2) x1 :=
    ⟨x1, ⟨0, quorum0 (by decide) (play_votes _ _ _ _ (by simp)) (play_votes _ _ _ _ (by simp))
      (play_votes _ _ _ _ (by simp))⟩, .refl _⟩
  have r2 := r1.tail (.finish (i := 1) (b := x1) f0 rfl)
  have r3 := r2.tail (.finish (i := 2) (b := x1) f0 rfl)
  have r4 := r3.tail (.finish (i := 4) (b := x1) f0 rfl)
  have r5 := reach_play (e := 1) (a := 1) (b := 2) (c := 4) r4 rfl rfl rfl rfl
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (fun i hi y h1 h2 h4 => by
      revert hi
      generalize Net.hist _ i = H
      intro hi
      cases H with
      | nil => simp at hi
      | cons _ _ => exact quorum1 (by decide) h1 h2 h4)
  refine ⟨_, r5, ?_, ?_, ?_, ?_⟩
  · intro i H _
    cases H <;> simp [FaultBound, weight, total, P]
  · intro h
    have := congrFun h 0
    simp [P, Net.setInst, Net.push, init] at this
  · exact ⟨[], List.nil_suffix, f0, by decide, by decide, rfl⟩
  · exact ⟨[x1], List.suffix_refl _,
      ⟨x1, ⟨0, quorum1 (by decide) (play_votes _ _ _ _ (by simp)) (play_votes _ _ _ _ (by simp))
        (play_votes _ _ _ _ (by simp))⟩, .refl _⟩, by decide, by decide, rfl⟩

end Example
end BTB.Epoch
