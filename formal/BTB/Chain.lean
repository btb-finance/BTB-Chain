import BTB.Ledger
/-!
# Transactions that move BTB

Model of the money side of `crates/btb-chain`: transfers and fees (`exec.rs`), staking, unbonding
and slashing (`staking.rs`), payment channels (`channel.rs`). Every guard that refuses an
operation in Rust is a guard here.

Accounts are numbers instead of 32-byte hashes, and a channel id is fresh when a channel is
opened: in Rust it is `SHA256(payer || nonce)` and a nonce is used once, so this is the
collision-resistance assumption.
-/
namespace BTB.Chain

open BTB.Ledger

/-- The buckets of `money()`. `other` covers the deposits, bonds and escrows of the modules not
modelled in detail; money still only gets there by a `move`. -/
inductive Key where
  | bal (a : Nat)
  | stake (a : Nat)
  | unbond (a mature : Nat)
  | chan (id : Nat)
  | other (tag id : Nat)
deriving DecidableEq

def CHALLENGE : Nat := 600
def RELAY_SHARE_BPS : Nat := 2000

/-- `Channel` without the deposit, which is the money in `Key.chan id`. `closing` is
`(deadline, offered)`. -/
structure Chan where
  payer : Nat
  payee : Nat
  expiry : Nat
  closing : Option (Nat × Nat)

structure State where
  m : Money Key
  ch : Nat → Option Chan

def State.setCh (s : State) (id : Nat) (c : Option Chan) : State :=
  { s with ch := fun j => if j = id then c else s.ch j }

/-! ## Fees -/

/-- `relay_share` -/
def relayShare (fee : Nat) : Nat := fee * RELAY_SHARE_BPS / 10000

theorem relayShare_le (fee : Nat) : relayShare fee ≤ fee := by
  unfold relayShare RELAY_SHARE_BPS; omega

/-- The relay part and the validator part add up to the fee: nothing is lost or created. -/
theorem fee_split (fee : Nat) : relayShare fee + (fee - relayShare fee) = fee := by
  have := relayShare_le fee; omega

/-- `Ctx::charge` -/
def charge (pool : Nat) (s : State) (payer fee : Nat) (relayer : Option Nat) : Option State :=
  let part := if relayer.isSome then relayShare fee else 0
  (moves s.m [(.bal payer, .bal (relayer.getD pool), part), (.bal payer, .bal pool, fee - part)]).map
    fun m => { s with m }

/-! ## Transfers and staking -/

def transfer (s : State) (src dst amt : Nat) : Option State :=
  (move s.m (.bal src) (.bal dst) amt).map fun m => { s with m }

def stake (s : State) (a amt : Nat) : Option State :=
  if amt = 0 then none else (move s.m (.bal a) (.stake a) amt).map fun m => { s with m }

structure StakingConfig where
  epochLen : Nat
  unbonding : Nat
  slashBps : Nat
  rewardBps : Nat
  hSlash : slashBps ≤ 10000
  hReward : rewardBps ≤ 10000

namespace StakingConfig
variable (c : StakingConfig)
def epochOf (h : Nat) : Nat := (h - 1) / c.epochLen
def epochEnd (e : Nat) : Nat := (e + 1) * c.epochLen
def evidenceDeadline (e : Nat) : Nat := c.epochEnd e + c.unbonding
/-- `inNext`: the owner is in the next epoch's set, which a beacon DKG has already locked. -/
def maturity (h : Nat) (inNext : Bool) : Nat := c.evidenceDeadline (c.epochOf h + inNext.toNat)
end StakingConfig

def unstake (c : StakingConfig) (s : State) (a amt height : Nat) (inNext : Bool) : Option State :=
  if amt = 0 then none
  else (move s.m (.stake a) (.unbond a (c.maturity height inNext)) amt).map fun m => { s with m }

/-- `begin_block`: matured stake returns to its owner. -/
def release (s : State) (a mature height : Nat) : Option State :=
  if mature ≤ height then
    (move s.m (.unbond a mature) (.bal a) (s.m (.unbond a mature))).map fun m => { s with m }
  else none

/-- **No escape from slashing.** Stake withdrawn at any height from epoch `e` on is still
locked at every height at which evidence about epoch `e` is accepted. -/
theorem unstake_cannot_outrun_evidence (c : StakingConfig) {e h now : Nat} {inNext : Bool}
    (he : e ≤ c.epochOf h) (hnow : now < c.evidenceDeadline e) : now < c.maturity h inNext := by
  have : (e + 1) * c.epochLen ≤ (c.epochOf h + inNext.toNat + 1) * c.epochLen :=
    Nat.mul_le_mul_right _ (by omega)
  simp only [StakingConfig.maturity, StakingConfig.evidenceDeadline, StakingConfig.epochEnd] at *
  omega

/-- The `cut` closure of `submit_evidence`. -/
def cut (bps x : Nat) : Nat := x * bps / 10000

theorem cut_le {bps : Nat} (h : bps ≤ 10000) (x : Nat) : cut bps x ≤ x := by
  unfold cut
  apply Nat.div_le_of_le_mul
  rw [Nat.mul_comm 10000]
  exact Nat.mul_le_mul_left _ h

/-- The buckets a slash cuts: the bond and every unbonding entry (`matures`). -/
def slashSources (a : Nat) (matures : List Nat) : List Key := .stake a :: matures.map (.unbond a)

def slashed (c : StakingConfig) (s : State) (a : Nat) (matures : List Nat) : Nat :=
  ((slashSources a matures).map fun k => cut c.slashBps (s.m k)).sum

/-- `submit_evidence`: every cut goes to the vault, then the reporter's reward leaves it. (Rust
adds the cuts up first and pays both parts at once; the end state is the same.) -/
def slash (c : StakingConfig) (vault : Nat) (s : State) (a reporter : Nat) (matures : List Nat) :
    Option State :=
  let reward := cut c.rewardBps (slashed c s a matures)
  let payee := if reporter = a then vault else reporter
  (moves s.m ((slashSources a matures).map (fun k => (k, .bal vault, cut c.slashBps (s.m k)))
    ++ [(.bal vault, .bal payee, reward)])).map fun m => { s with m }

/-- A reporter never earns more than was slashed. -/
theorem reward_le_slashed (c : StakingConfig) (s : State) (a : Nat) (ms : List Nat) :
    cut c.rewardBps (slashed c s a ms) ≤ slashed c s a ms := cut_le c.hReward _

/-! ## Payment channels -/

def openCh (s : State) (id payer payee deposit expiryBlocks height : Nat) : Option State :=
  if deposit = 0 ∨ payee = payer ∨ expiryBlocks = 0 ∨ (s.ch id).isSome then none
  else (move s.m (.bal payer) (.chan id) deposit).map fun m =>
    { s with m }.setCh id (some ⟨payer, payee, height + expiryBlocks, none⟩)

def topUp (s : State) (id sender amt : Nat) : Option State :=
  match s.ch id with
  | some c => if c.payer ≠ sender ∨ amt = 0 ∨ c.closing.isSome then none
    else (move s.m (.bal sender) (.chan id) amt).map fun m => { s with m }
  | none => none

/-- `settle`: `claim` to the payee, the rest to the payer, the channel is deleted. -/
def settle (s : State) (id : Nat) (c : Chan) (claim : Nat) : Option State :=
  (moves s.m [(.chan id, .bal c.payee, claim),
              (.chan id, .bal c.payer, s.m (.chan id) - claim)]).map fun m =>
    { s with m }.setCh id none

def offered (c : Chan) : Nat := (c.closing.map (·.2)).getD 0

/-- The challenge period is over (`height >= deadline`). -/
def challengeOver (c : Chan) (height : Nat) : Bool :=
  match c.closing with
  | some (d, _) => d ≤ height
  | none => false

/-- `Close` by the payee with a voucher for `amt` (its signature already checked). -/
def close (s : State) (id sender amt height : Nat) : Option State :=
  match s.ch id with
  | some c =>
    if c.payee ≠ sender ∨ challengeOver c height = true ∨ s.m (.chan id) < amt then none
    else settle s id c (max amt (offered c))
  | none => none

def startClose (s : State) (id sender offer height : Nat) : Option State :=
  match s.ch id with
  | some c =>
    if c.payer ≠ sender ∨ height < c.expiry ∨ c.closing.isSome ∨ s.m (.chan id) < offer then none
    else some (s.setCh id (some { c with closing := some (height + CHALLENGE, offer) }))
  | none => none

def finalize (s : State) (id sender height : Nat) : Option State :=
  match s.ch id with
  | some c =>
    match c.closing with
    | some (deadline, o) =>
      if (c.payer ≠ sender ∧ c.payee ≠ sender) ∨ height < deadline then none
      else settle s id c o
    | none => none
  | none => none

/-! ## The chain as a whole -/

inductive Step (c : StakingConfig) (pool vault : Nat) : State → State → Prop where
  | charge {s t payer fee relayer} : charge pool s payer fee relayer = some t → Step c pool vault s t
  | transfer {s t src dst amt} : transfer s src dst amt = some t → Step c pool vault s t
  | stake {s t a amt} : stake s a amt = some t → Step c pool vault s t
  | unstake {s t a amt h inNext} : unstake c s a amt h inNext = some t → Step c pool vault s t
  | release {s t a mature h} : release s a mature h = some t → Step c pool vault s t
  | slash {s t a reporter ms} : slash c vault s a reporter ms = some t → Step c pool vault s t
  | openCh {s t id p q d e h} : openCh s id p q d e h = some t → Step c pool vault s t
  | topUp {s t id p amt} : topUp s id p amt = some t → Step c pool vault s t
  | close {s t id q amt h} : close s id q amt h = some t → Step c pool vault s t
  | startClose {s t id p o h} : startClose s id p o h = some t → Step c pool vault s t
  | finalize {s t id p h} : finalize s id p h = some t → Step c pool vault s t
  /-- Any other module (contract transfers, deposits, bonds, escrows): a move that does not
  take from a channel. That these modules only move money is checked in Rust by the supply
  assertion after each block, not proved here. -/
  | module {s src dst amt m} : (∀ id, src ≠ .chan id) → move s.m src dst amt = some m →
      Step c pool vault s { s with m }

inductive Reach (c : StakingConfig) (pool vault : Nat) : State → State → Prop where
  | refl (s) : Reach c pool vault s s
  | tail {a b d} : Reach c pool vault a b → Step c pool vault b d → Reach c pool vault a d

private theorem settle_moves {s t id c claim} (h : settle s id c claim = some t) :
    ∃ l, moves s.m l = some t.m := by
  simp only [settle, Option.map_eq_some_iff] at h
  obtain ⟨m, hm, rfl⟩ := h
  exact ⟨_, hm⟩

private theorem one {m m' : Money Key} {a b n} (h : move m a b n = some m') :
    ∃ l, moves m l = some m' := ⟨[(a, b, n)], by simp [moves, h]⟩

/-- Every operation is a list of moves. -/
theorem Step.is_moves {c pool vault s t} (h : Step c pool vault s t) :
    ∃ l, moves s.m l = some t.m := by
  cases h with
  | charge h | slash h =>
    simp only [Chain.charge, Chain.slash, Option.map_eq_some_iff] at h
    obtain ⟨m, hm, rfl⟩ := h
    exact ⟨_, hm⟩
  | transfer h =>
    simp only [Chain.transfer, Option.map_eq_some_iff] at h
    obtain ⟨m, hm, rfl⟩ := h
    exact one hm
  | stake h | unstake h =>
    simp only [Chain.stake, Chain.unstake] at h
    split at h
    · cases h
    · simp only [Option.map_eq_some_iff] at h
      obtain ⟨m, hm, rfl⟩ := h
      exact one hm
  | release h | openCh h =>
    simp only [Chain.release, Chain.openCh] at h
    split at h
    · first
      | cases h
      | simp only [Option.map_eq_some_iff] at h
        obtain ⟨m, hm, rfl⟩ := h
        exact one hm
    · first
      | cases h
      | simp only [Option.map_eq_some_iff] at h
        obtain ⟨m, hm, rfl⟩ := h
        exact one hm
  | topUp h =>
    simp only [Chain.topUp] at h
    split at h
    · split at h
      · cases h
      · simp only [Option.map_eq_some_iff] at h
        obtain ⟨m, hm, rfl⟩ := h
        exact one hm
    · cases h
  | close h =>
    simp only [Chain.close] at h
    split at h
    · split at h
      · cases h
      · exact settle_moves h
    · cases h
  | startClose h =>
    simp only [Chain.startClose] at h
    split at h
    · split at h
      · cases h
      · cases h; exact ⟨[], rfl⟩
    · cases h
  | finalize h =>
    simp only [Chain.finalize] at h
    split at h
    · split at h
      · split at h
        · cases h
        · exact settle_moves h
      · cases h
    · cases h
  | module _ h => exact one h

/-- **Fixed supply.** Whatever sequence of operations runs, the sum of all buckets stays what it
was at genesis. No transaction mints and none burns. -/
theorem supply_is_fixed {c pool vault s t T} (h : Reach c pool vault s t) (h0 : Supply s.m T) :
    Supply t.m T := by
  induction h with
  | refl => exact h0
  | tail _ hs ih =>
    obtain ⟨l, hl⟩ := hs.is_moves
    exact ih.moves hl

/-- No account ever holds more than 1,000,000,000 BTB, so 64-bit balances never overflow. -/
theorem balances_fit_u64 {c pool vault s t} (h : Reach c pool vault s t)
    (h0 : Supply s.m TOTAL_SUPPLY) (k : Key) : t.m k < 2 ^ 64 := by
  have := (supply_is_fixed h h0).bound k
  unfold TOTAL_SUPPLY at this; omega

/-! ## Channel guarantees -/

/-- What holds of every open channel. -/
def ChanInv (s : State) : Prop :=
  ∀ id c, s.ch id = some c → c.payer ≠ c.payee ∧ offered c ≤ s.m (.chan id)

private theorem inv_keep {s : State} {m : Money Key} (h : ChanInv s)
    (hm : ∀ id, s.m (.chan id) ≤ m (.chan id)) : ChanInv { s with m } :=
  fun id c hc => ⟨(h id c hc).1, Nat.le_trans (h id c hc).2 (hm id)⟩

private theorem inv_settle {s t : State} {id c claim} (h : ChanInv s)
    (ht : settle s id c claim = some t) : ChanInv t := by
  simp only [settle, Option.map_eq_some_iff] at ht
  obtain ⟨m, hm, rfl⟩ := ht
  intro id' c' hc'
  by_cases he : id' = id
  · simp [State.setCh, he] at hc'
  · simp only [State.setCh, he, ite_false] at hc'
    refine ⟨(h id' c' hc').1, Nat.le_trans (h id' c' hc').2 ?_⟩
    apply moves_ge hm
    intro x hx
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl <;> simp [he]

theorem ChanInv.step {c pool vault s t} (h : ChanInv s) (hs : Step c pool vault s t) :
    ChanInv t := by
  cases hs with
  | charge hs | slash hs =>
    simp only [Chain.charge, Chain.slash, Option.map_eq_some_iff] at hs
    obtain ⟨m, hm, rfl⟩ := hs
    refine inv_keep h fun id => moves_ge hm ?_
    intro x hx
    simp only [slashSources, List.map_cons, List.map_map, List.cons_append, List.mem_cons,
      List.mem_append, List.mem_map, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | hx
    · simp
    · rcases hx with hx | rfl <;> first | (obtain ⟨_, _, rfl⟩ := hx; simp) | (subst hx; simp) | simp
  | transfer hs =>
    simp only [Chain.transfer, Option.map_eq_some_iff] at hs
    obtain ⟨m, hm, rfl⟩ := hs
    exact inv_keep h fun id => move_ge hm (by simp)
  | stake hs | unstake hs =>
    simp only [Chain.stake, Chain.unstake] at hs
    split at hs
    · cases hs
    · simp only [Option.map_eq_some_iff] at hs
      obtain ⟨m, hm, rfl⟩ := hs
      exact inv_keep h fun id => move_ge hm (by simp)
  | release hs =>
    simp only [Chain.release] at hs
    split at hs
    · simp only [Option.map_eq_some_iff] at hs
      obtain ⟨m, hm, rfl⟩ := hs
      exact inv_keep h fun id => move_ge hm (by simp)
    · cases hs
  | @openCh _ id p q d e ht hs =>
    simp only [Chain.openCh] at hs
    split at hs
    · cases hs
    · rename_i hg
      simp only [not_or] at hg
      simp only [Option.map_eq_some_iff] at hs
      obtain ⟨m, hm, rfl⟩ := hs
      intro id' c' hc'
      by_cases he : id' = id
      · simp only [State.setCh, he, ite_true, Option.some.injEq] at hc'
        subst hc'
        exact ⟨fun e => hg.2.1 e.symm, by simp [offered]⟩
      · simp only [State.setCh, he, ite_false] at hc'
        exact inv_keep h (fun id => move_ge hm (by simp)) id' c' hc'
  | topUp hs =>
    simp only [Chain.topUp] at hs
    split at hs
    · split at hs
      · cases hs
      · simp only [Option.map_eq_some_iff] at hs
        obtain ⟨m, hm, rfl⟩ := hs
        exact inv_keep h fun id => move_ge hm (by simp)
    · cases hs
  | close hs =>
    simp only [Chain.close] at hs
    split at hs
    · split at hs
      · cases hs
      · exact inv_settle h hs
    · cases hs
  | @startClose _ id p o ht hs =>
    simp only [Chain.startClose] at hs
    split at hs
    · rename_i c hc
      split at hs
      · cases hs
      · rename_i hg
        simp only [not_or] at hg
        cases hs
        intro id' c' hc'
        by_cases he : id' = id
        · subst he
          simp only [State.setCh, ite_true, Option.some.injEq] at hc'
          subst hc'
          exact ⟨(h _ c hc).1, by simp [offered, State.setCh]; omega⟩
        · simp only [State.setCh, he, ite_false] at hc'
          exact h id' c' hc'
    · cases hs
  | finalize hs =>
    simp only [Chain.finalize] at hs
    split at hs
    · split at hs
      · split at hs
        · cases hs
        · exact inv_settle h hs
      · cases hs
    · cases hs
  | module hsrc hm => exact inv_keep h fun id => move_ge hm (fun e => hsrc id e.symm)

theorem ChanInv.reach {c pool vault s t} (h : ChanInv s) (hr : Reach c pool vault s t) :
    ChanInv t := by
  induction hr with
  | refl => exact h
  | tail _ hs ih => exact ih.step hs

/-- **Exact settlement.** The payee gets the claim, the payer gets all the rest, the channel's
bucket is empty and the channel is gone (so it can never be settled twice). -/
theorem settle_exact {s t : State} {id c claim} (hne : c.payer ≠ c.payee)
    (h : settle s id c claim = some t) :
    claim ≤ s.m (.chan id) ∧
    t.m (.bal c.payee) = s.m (.bal c.payee) + claim ∧
    t.m (.bal c.payer) = s.m (.bal c.payer) + (s.m (.chan id) - claim) ∧
    t.m (.chan id) = 0 ∧ t.ch id = none := by
  simp only [settle, moves, Option.map_eq_some_iff, Option.bind_eq_some_iff] at h
  obtain ⟨m, ⟨m1, h1, m2, h2, h3⟩, rfl⟩ := h
  cases h3
  obtain ⟨hle, rfl⟩ := move_some h1
  obtain ⟨_, rfl⟩ := move_some h2
  refine ⟨hle, ?_, ?_, ?_, by simp [State.setCh]⟩ <;>
    simp [State.setCh, Ledger.set, hne, Ne.symm hne]

/-- **The payee can always collect.** Until the challenge period ends, a valid voucher within
the deposit closes the channel, and pays at least the voucher's amount. -/
theorem payee_can_claim {s : State} {id c amt height} (hinv : ChanInv s)
    (hc : s.ch id = some c) (hopen : challengeOver c height = false)
    (hamt : amt ≤ s.m (.chan id)) :
    ∃ t, close s id c.payee amt height = some t ∧
      s.m (.bal c.payee) + amt ≤ t.m (.bal c.payee) := by
  obtain ⟨hne, hoff⟩ := hinv id c hc
  have hcl : max amt (offered c) ≤ s.m (.chan id) := by omega
  have hsome : (settle s id c (max amt (offered c))).isSome := by
    simp [settle, moves, move, hcl, Ledger.set]
  obtain ⟨t, ht⟩ := Option.isSome_iff_exists.mp hsome
  refine ⟨t, ?_, ?_⟩
  · have : ¬ s.m (.chan id) < amt := by omega
    simp [close, hc, hopen, this, ht]
  · have := (settle_exact hne ht).2.1
    omega

/-- **The payer cannot rush the payee.** A timeout close can be finalized only at least
`CHALLENGE` blocks after it started. -/
theorem finalize_waits {s t u : State} {id p o q h h'} (h1 : startClose s id p o h = some t)
    (h2 : finalize t id q h' = some u) : h + CHALLENGE ≤ h' := by
  simp only [startClose] at h1
  split at h1
  · split at h1
    · cases h1
    · cases h1
      simp only [finalize, State.setCh, ite_true] at h2
      split at h2
      · cases h2
      · rename_i hg; simp only [not_or] at hg; omega
  · cases h1

/-- **The payer always gets out.** After the challenge period the payer can finalize. -/
theorem payer_can_exit {s : State} {id c d o height} (hinv : ChanInv s) (hc : s.ch id = some c)
    (hcl : c.closing = some (d, o)) (hh : d ≤ height) :
    (finalize s id c.payer height).isSome := by
  have hoff := (hinv id c hc).2
  simp [offered, hcl] at hoff
  have : ¬ height < d := by omega
  simp [finalize, hc, hcl, this, settle, moves, move, hoff, Ledger.set]

end BTB.Chain
