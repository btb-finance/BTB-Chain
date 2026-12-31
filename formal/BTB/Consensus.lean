import BTB.Quorum
/-!
# Consensus safety

A state-machine model of `crates/btb-consensus/src/replica.rs` and the proof that finalized
blocks never conflict while less than 1/3 of the stake is faulty.

What is modelled, and where it comes from:

* a block names its parent; the certificate it carries certifies that parent, and
  `insert_linked` rejects a block unless `justify.round == parent.round < round`;
* `process_qc` raises `locked_round` to the round of every valid certificate seen;
* `try_vote` votes only if `round > last_voted_round` and `justify.round >= locked_round`
  (the extra "sequential" and payload checks only *remove* votes, so leaving them out makes the
  theorem stronger);
* `send_timeout` raises `last_voted_round`;
* `try_commit` finalizes `b` (and its ancestors) once a child of `b` made in the very next round
  is certified.

Faulty validators may sign anything, at any time, for any block. The network is fully
asynchronous: a replica may learn a certificate at any later step, or never. A crash and
restart is the identity here because the replica persists `SafetyState` before it sends.

Assumptions (cryptography): signatures cannot be forged (only `i` adds votes of `i`) and block
ids do not collide (a block *is* its contents, parent included).
-/
namespace BTB.Consensus

open BTB.Quorum

/-- `payload` stands for everything else the block id covers. -/
inductive Block where
  | genesis
  | node (round : Nat) (payload : Nat) (parent : Block)

namespace Block

def round : Block → Nat
  | genesis => 0
  | node r _ _ => r

def height : Block → Nat
  | genesis => 0
  | node _ _ p => p.height + 1

end Block

/-- `Extends c b`: `b` is `c` or an ancestor of `c`. -/
inductive Extends : Block → Block → Prop where
  | refl (b) : Extends b b
  | step {r p par b} : Extends par b → Extends (.node r p par) b

/-- The part of `SafetyState` the voting rule reads. -/
structure Local where
  lastVoted : Nat
  locked : Nat

/-- Global state: every replica's safety state and every vote ever signed. -/
structure Sys where
  loc : Nat → Local
  votes : Nat → Nat → Block → Prop

def init : Sys := { loc := fun _ => ⟨0, 0⟩, votes := fun _ _ _ => False }

def Sys.setLoc (s : Sys) (i : Nat) (l : Local) : Sys :=
  { s with loc := fun j => if j = i then l else s.loc j }

def Sys.addVote (s : Sys) (i r : Nat) (b : Block) : Sys :=
  { s with votes := fun j r' b' => s.votes j r' b' ∨ (j = i ∧ r' = r ∧ b' = b) }

section
variable (stake : Nat → Nat) (n : Nat) (faulty : Nat → Prop)

/-- `Context::verify_qc`: a certificate for `(r, b)` exists. Round 0 certifies the root only. -/
def Certified (s : Sys) (r : Nat) (b : Block) : Prop :=
  (r = 0 ∧ b = .genesis) ∨ (0 < r ∧ IsQuorum stake n (weight stake (fun i => s.votes i r b) n))

inductive Step : Sys → Sys → Prop where
  /-- A faulty validator signs anything. -/
  | byzantine {s i} (r b) : faulty i → Step s (s.addVote i r b)
  /-- `process_qc` -/
  | absorb {s i r b} : ¬ faulty i → Certified stake n s r b →
      Step s (s.setLoc i { s.loc i with locked := max (s.loc i).locked r })
  /-- `send_timeout` -/
  | timeout {s i} (r) : ¬ faulty i →
      Step s (s.setLoc i { s.loc i with lastVoted := max (s.loc i).lastVoted r })
  /-- `on_proposal` + `insert_linked` + `try_vote` -/
  | vote {s i r payload parent} : ¬ faulty i →
      Certified stake n s parent.round parent →
      parent.round < r →
      (s.loc i).lastVoted < r →
      (s.loc i).locked ≤ parent.round →
      Step s ((s.setLoc i ⟨r, parent.round⟩).addVote i r (.node r payload parent))

inductive Reach : Sys → Sys → Prop where
  | refl (s) : Reach s s
  | tail {a b c} : Reach a b → Step stake n faulty b c → Reach a c

/-- `try_commit`: `b` is finalized directly by a certified child from the next round. -/
def Direct (s : Sys) (b : Block) : Prop :=
  ∃ p, Certified stake n s (b.round + 1) (.node (b.round + 1) p b)

/-- A finalized block: committed directly, or as an ancestor of such a block. -/
def Final (s : Sys) (b : Block) : Prop := ∃ d, Direct stake n s d ∧ Extends d b

/-- What the protocol maintains about honest validators. -/
structure Inv (s : Sys) : Prop where
  shape : ∀ i r b, ¬ faulty i → s.votes i r b →
    r ≤ (s.loc i).lastVoted ∧ ∃ p par, b = .node r p par ∧ par.round < r ∧
      par.round ≤ (s.loc i).locked ∧ Certified stake n s par.round par
  once : ∀ i r b b', ¬ faulty i → s.votes i r b → s.votes i r b' → b = b'
  lock : ∀ i r r' p p' par par', ¬ faulty i → s.votes i r (.node r p par) →
    s.votes i r' (.node r' p' par') → r < r' → par.round ≤ par'.round

variable {stake n faulty}

theorem Certified.mono {s t : Sys} (h : ∀ i r b, s.votes i r b → t.votes i r b) {r b}
    (hc : Certified stake n s r b) : Certified stake n t r b := by
  rcases hc with h0 | ⟨hr, hq⟩
  · exact .inl h0
  · refine .inr ⟨hr, ?_⟩
    have := weight_mono (stake := stake) (n := n) (fun i _ => h i r b)
    unfold IsQuorum at *
    omega

theorem Step.votes_mono {s t : Sys} (h : Step stake n faulty s t) :
    ∀ i r b, s.votes i r b → t.votes i r b := by
  intro i r b hv
  cases h with
  | byzantine => exact .inl hv
  | absorb => exact hv
  | timeout => exact hv
  | vote => exact .inl hv

theorem Reach.votes_mono {s t : Sys} (h : Reach stake n faulty s t) :
    ∀ i r b, s.votes i r b → t.votes i r b := by
  induction h with
  | refl => exact fun _ _ _ h => h
  | tail _ hs ih => exact fun i r b hv => hs.votes_mono i r b (ih i r b hv)

theorem inv_init : Inv stake n faulty init :=
  ⟨fun _ _ _ _ h => h.elim, fun _ _ _ _ _ h => h.elim, fun _ _ _ _ _ _ _ _ h => h.elim⟩

/-- Raising an honest replica's counters keeps the invariant. -/
theorem inv_raise {s : Sys} {i : Nat} {l : Local} (h : Inv stake n faulty s)
    (h1 : (s.loc i).lastVoted ≤ l.lastVoted) (h2 : (s.loc i).locked ≤ l.locked) :
    Inv stake n faulty (s.setLoc i l) := by
  refine ⟨?_, h.once, h.lock⟩
  intro j r b hj hv
  obtain ⟨ha, p, par, hb, hc, hd, he⟩ := h.shape j r b hj hv
  by_cases hji : j = i
  · subst hji
    exact ⟨by simp [Sys.setLoc]; omega, p, par, hb, hc, by simp [Sys.setLoc]; omega, he⟩
  · exact ⟨by simp [Sys.setLoc, hji]; omega, p, par, hb, hc, by simp [Sys.setLoc, hji]; omega, he⟩

theorem inv_step {s t : Sys} (h : Inv stake n faulty s) (hs : Step stake n faulty s t) :
    Inv stake n faulty t := by
  cases hs with
  | @byzantine i r b hf =>
    have old : ∀ j r' b', ¬ faulty j → (s.addVote i r b).votes j r' b' → s.votes j r' b' := by
      intro j r' b' hj hv
      rcases hv with hv | ⟨rfl, _⟩
      · exact hv
      · exact absurd hf hj
    refine ⟨?_, ?_, ?_⟩
    · intro j r' b' hj hv
      obtain ⟨ha, p, par, hb, hc, hd, he⟩ := h.shape j r' b' hj (old _ _ _ hj hv)
      exact ⟨ha, p, par, hb, hc, hd, he.mono (fun _ _ _ hv => Or.inl hv)⟩
    · intro j r' b1 b2 hj h1 h2
      exact h.once j r' b1 b2 hj (old _ _ _ hj h1) (old _ _ _ hj h2)
    · intro j r1 r2 p1 p2 q1 q2 hj h1 h2
      exact h.lock j r1 r2 p1 p2 q1 q2 hj (old _ _ _ hj h1) (old _ _ _ hj h2)
  | absorb _ _ => exact inv_raise h (Nat.le_refl _) (Nat.le_max_left _ _)
  | timeout r _ => exact inv_raise h (Nat.le_max_left _ _) (Nat.le_refl _)
  | @vote i r payload parent hi hcert hlt hlast hlock =>
    have h' : Inv stake n faulty (s.setLoc i ⟨r, parent.round⟩) :=
      inv_raise h (Nat.le_of_lt hlast) hlock
    refine ⟨?_, ?_, ?_⟩
    · intro j r' b' hj hv
      rcases hv with hv | ⟨rfl, rfl, rfl⟩
      · obtain ⟨ha, p, par, hb, hc, hd, he⟩ := h'.shape j r' b' hj hv
        exact ⟨ha, p, par, hb, hc, hd, he.mono (fun _ _ _ hv => Or.inl hv)⟩
      · exact ⟨by simp [Sys.addVote, Sys.setLoc], payload, parent, rfl, hlt,
          by simp [Sys.addVote, Sys.setLoc], hcert.mono (fun _ _ _ hv => Or.inl hv)⟩
    · intro j r' b1 b2 hj h1 h2
      rcases h1 with h1 | ⟨rfl, rfl, rfl⟩ <;> rcases h2 with h2 | ⟨h2a, h2b, h2c⟩
      · exact h.once j r' b1 b2 hj h1 h2
      · subst h2a; subst h2b
        have := (h.shape _ _ _ hj h1).1
        omega
      · have := (h.shape _ _ _ hj h2).1
        omega
      · exact h2c.symm
    · intro j r1 r2 p1 p2 q1 q2 hj h1 h2 hr
      rcases h1 with h1 | ⟨h1a, h1b, h1c⟩ <;> rcases h2 with h2 | ⟨h2a, h2b, h2c⟩
      · exact h.lock j r1 r2 p1 p2 q1 q2 hj h1 h2 hr
      · subst h2a
        obtain ⟨_, p, par, hb, _, hd, _⟩ := h.shape _ _ _ hj h1
        injection hb with _ _ hb; injection h2c with _ _ hc
        subst hb; subst hc
        omega
      · subst h1a
        have := (h.shape _ _ _ hj h2).1
        omega
      · omega

theorem inv_reach {s t : Sys} (h : Inv stake n faulty s) (hr : Reach stake n faulty s t) :
    Inv stake n faulty t := by
  induction hr with
  | refl => exact h
  | tail _ hs ih => exact inv_step ih hs

/-- Every certificate is for a block of that round, whose parent is itself certified. -/
theorem certified_shape {s : Sys} (hf : FaultBound stake n faulty) (h : Inv stake n faulty s)
    {r b} (hr : 0 < r) (hc : Certified stake n s r b) :
    ∃ p par, b = .node r p par ∧ par.round < r ∧ Certified stake n s par.round par := by
  rcases hc with ⟨h0, _⟩ | ⟨_, hq⟩
  · omega
  · obtain ⟨i, _, hi, hv, _⟩ := honest_overlap hf hq hq
    obtain ⟨_, p, par, hb, hc, _, he⟩ := h.shape i r b hi hv
    exact ⟨p, par, hb, hc, he⟩

/-- At most one block is certified per round. -/
theorem certified_unique {s : Sys} (hf : FaultBound stake n faulty) (h : Inv stake n faulty s)
    {r b b'} (h1 : Certified stake n s r b) (h2 : Certified stake n s r b') : b = b' := by
  rcases h1 with ⟨h0, rfl⟩ | ⟨hr, h1⟩ <;> rcases h2 with ⟨h0', rfl⟩ | ⟨hr', h2⟩
  · rfl
  · omega
  · omega
  · obtain ⟨i, _, hi, hv, hv'⟩ := honest_overlap hf h1 h2
    exact h.once i r b b' hi hv hv'

/-- Key lemma: once `b` is finalized, every certified block from its round on extends it. -/
theorem certified_extends {s : Sys} (hf : FaultBound stake n faulty) (h : Inv stake n faulty s)
    {b : Block} (hb : Direct stake n s b) :
    ∀ r c, b.round ≤ r → Certified stake n s r c → Extends c b := by
  obtain ⟨p, hchild⟩ := hb
  have hbc : Certified stake n s b.round b := by
    obtain ⟨_, _, he, _, hc⟩ := certified_shape hf h (by omega) hchild
    injection he with _ _ he
    exact he ▸ hc
  intro r
  induction r using Nat.strongRecOn with
  | ind r ih =>
    intro c hr hc
    by_cases h0 : r = b.round
    · subst h0
      exact certified_unique hf h hbc hc ▸ .refl _
    by_cases h1 : r = b.round + 1
    · subst h1
      exact certified_unique hf h hchild hc ▸ .step (.refl _)
    obtain ⟨pc, par, rfl, hlt, hpar⟩ := certified_shape hf h (by omega) hc
    refine .step (ih par.round hlt par ?_ hpar)
    rcases hchild with ⟨h2, _⟩ | ⟨_, hq1⟩
    · omega
    rcases hc with ⟨h2, _⟩ | ⟨_, hq2⟩
    · omega
    obtain ⟨i, _, hi, hv1, hv2⟩ := honest_overlap hf hq1 hq2
    exact h.lock i _ _ _ _ _ _ hi hv1 hv2 (by omega)

theorem Extends.trans {a b c : Block} (h1 : Extends a b) (h2 : Extends b c) : Extends a c := by
  induction h1 with
  | refl => exact h2
  | step _ ih => exact .step (ih h2)

theorem Extends.height_le {a b : Block} (h : Extends a b) : b.height ≤ a.height := by
  induction h with
  | refl => exact Nat.le_refl _
  | step _ ih => simp only [Block.height]; omega

/-- A chain has one block per height. -/
theorem Extends.unique {a b c : Block} (h1 : Extends a b) (h2 : Extends a c)
    (hh : b.height = c.height) : b = c := by
  induction h1 with
  | refl =>
    cases h2 with
    | refl => rfl
    | step h => have := h.height_le; simp only [Block.height] at hh; omega
  | step h ih =>
    cases h2 with
    | refl => have := h.height_le; simp only [Block.height] at hh; omega
    | step h' => exact ih h' hh

/-- Two directly finalized blocks are on one chain. -/
theorem direct_comparable {s : Sys} (hf : FaultBound stake n faulty) (h : Inv stake n faulty s)
    {a b : Block} (ha : Direct stake n s a) (hb : Direct stake n s b) :
    Extends a b ∨ Extends b a := by
  have cert : ∀ {x : Block}, Direct stake n s x → Certified stake n s x.round x := by
    intro x ⟨p, hx⟩
    obtain ⟨_, _, he, _, hc⟩ := certified_shape hf h (by omega) hx
    injection he with _ _ he
    exact he ▸ hc
  rcases Nat.le_total b.round a.round with hr | hr
  · exact .inl (certified_extends hf h hb _ _ hr (cert ha))
  · exact .inr (certified_extends hf h ha _ _ hr (cert hb))

/-- **No forks.** In every state reachable from genesis, with less than 1/3 of the stake
faulty, two finalized blocks at the same height are the same block. -/
theorem no_forks {s : Sys} (hf : FaultBound stake n faulty) (hr : Reach stake n faulty init s)
    {a b : Block} (ha : Final stake n s a) (hb : Final stake n s b)
    (hh : a.height = b.height) : a = b := by
  have h := inv_reach inv_init hr
  obtain ⟨da, hda, ea⟩ := ha
  obtain ⟨db, hdb, eb⟩ := hb
  rcases direct_comparable hf h hda hdb with hc | hc
  · exact ea.unique (hc.trans eb) hh
  · exact (hc.trans ea).unique eb hh

theorem Final.mono {s t : Sys} (hr : Reach stake n faulty s t) {b}
    (h : Final stake n s b) : Final stake n t b := by
  obtain ⟨d, ⟨p, hc⟩, he⟩ := h
  exact ⟨d, ⟨p, hc.mono hr.votes_mono⟩, he⟩

/-- **Finality is permanent.** A block finalized now is never contradicted later: whatever is
finalized at that height in any future state is the same block. No reorgs. -/
theorem no_reorgs {s t : Sys} (hf : FaultBound stake n faulty)
    (h0 : Reach stake n faulty init s) (hr : Reach stake n faulty s t)
    {a b : Block} (ha : Final stake n s a) (hb : Final stake n t b)
    (hh : a.height = b.height) : a = b := by
  have h1 : Reach stake n faulty init t := by
    clear ha hb
    induction hr with
    | refl => exact h0
    | tail _ hs ih => exact .tail ih hs
  exact no_forks hf h1 (ha.mono hr) hb hh

/-- **Honest validators are never slashable for voting.** They sign at most one block per
round, so no `Evidence::DoubleVote` against them can exist. Holds for any amount of faults. -/
theorem honest_never_double_votes {s : Sys} (hr : Reach stake n faulty init s) {i r b b'}
    (hi : ¬ faulty i) (h1 : s.votes i r b) (h2 : s.votes i r b') : b = b' :=
  (inv_reach inv_init hr).once i r b b' hi h1 h2

/-- **Accountability.** If two different blocks are ever certified in one round, validators
holding strictly more than 1/3 of the stake signed both, and each such pair of votes is
slashing evidence. No fault bound is assumed. -/
theorem conflicting_certificates_expose_a_third {s : Sys} {r : Nat} {b b' : Block} (hr : 0 < r)
    (h1 : Certified stake n s r b) (h2 : Certified stake n s r b') :
    weight stake (fun i => s.votes i r b ∧ s.votes i r b') n * 3 > total stake n := by
  rcases h1 with ⟨h, _⟩ | ⟨_, h1⟩
  · omega
  rcases h2 with ⟨h, _⟩ | ⟨_, h2⟩
  · omega
  exact overlap h1 h2

end

/-! ### The model is not vacuous

With four equal validators, one of them faulty and silent, the other three finalize a block. -/
section Example

private def b1 : Block := .node 1 0 .genesis
private def b2 : Block := .node 2 0 b1
private def st : Nat → Nat := fun _ => 1
private def bad : Nat → Prop := fun i => i = 3

private def cast (s : Sys) (r p : Nat) (par : Block) (i : Nat) : Sys :=
  (s.setLoc i ⟨r, par.round⟩).addVote i r (.node r p par)

private def voteAll (s : Sys) (r p : Nat) (par : Block) : Sys :=
  cast (cast (cast s r p par 0) r p par 1) r p par 2

private theorem reach_voteAll {s : Sys} {r p : Nat} {par : Block}
    (hs : Reach st 4 bad init s) (hc : Certified st 4 s par.round par) (hr : par.round < r)
    (hl : ∀ i, i < 3 → (s.loc i).lastVoted < r ∧ (s.loc i).locked ≤ par.round) :
    Reach st 4 bad init (voteAll s r p par) := by
  have h0 := hl 0 (by omega)
  have h1 := hl 1 (by omega)
  have h2 := hl 2 (by omega)
  have e0 : Step st 4 bad s (cast s r p par 0) := .vote (by simp [bad]) hc hr h0.1 h0.2
  have e1 : Step st 4 bad (cast s r p par 0) (cast (cast s r p par 0) r p par 1) :=
    .vote (by simp [bad]) (hc.mono e0.votes_mono) hr h1.1 h1.2
  have e2 : Step st 4 bad (cast (cast s r p par 0) r p par 1) (voteAll s r p par) :=
    .vote (by simp [bad]) ((hc.mono e0.votes_mono).mono e1.votes_mono) hr h2.1 h2.2
  exact .tail (.tail (.tail hs e0) e1) e2

example : FaultBound st 4 bad := by
  simp [FaultBound, weight, total, st, bad]

theorem finalization_happens :
    ∃ s, Reach st 4 bad init s ∧ Final st 4 s b1 := by
  have cg : ∀ s, Certified st 4 s Block.genesis.round .genesis := fun _ => .inl ⟨rfl, rfl⟩
  have q : ∀ s r p par, 0 < r → Certified st 4 (voteAll s r p par) r (.node r p par) := by
    intro s r p par hr
    refine .inr ⟨hr, ?_⟩
    have hle : weight st (fun i => i < 3) 4 ≤
        weight st (fun i => (voteAll s r p par).votes i r (.node r p par)) 4 := by
      apply weight_mono
      intro i _ hi
      have : i = 0 ∨ i = 1 ∨ i = 2 := by omega
      rcases this with rfl | rfl | rfl <;> simp [voteAll, cast, Sys.addVote, Sys.setLoc]
    simp [IsQuorum, weight, total, st] at *
    omega
  have r1 : Reach st 4 bad init (voteAll init 1 0 .genesis) :=
    reach_voteAll (.refl _) (cg _) (by decide) (fun i _ => by simp [init])
  refine ⟨voteAll (voteAll init 1 0 .genesis) 2 0 b1, ?_, b1, ⟨0, q _ 2 0 b1 (by omega)⟩, .refl _⟩
  refine reach_voteAll r1 (q init 1 0 .genesis (by omega)) (by decide) ?_
  intro i hi
  have : i = 0 ∨ i = 1 ∨ i = 2 := by omega
  rcases this with rfl | rfl | rfl <;>
    simp [voteAll, cast, init, Sys.addVote, Sys.setLoc, b1, Block.round]

end Example
end BTB.Consensus
