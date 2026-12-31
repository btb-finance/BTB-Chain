import Lean
import BTB.Consensus
import BTB.Epoch
import BTB.Chain
import BTB.Wide
import BTB.Dex
import BTB.Codec
import BTB.Index
import BTB.Merkle
import BTB.Vm
/-!
# Audit

The build fails here if anything under `BTB` depends on an axiom outside Lean's three standard
ones. `sorry` (an unfinished proof), hand-written axioms and compiler-trusting shortcuts
(`native_decide`) all show up as extra axioms. It also fails if a headline theorem is renamed
or removed, so the list in `docs/FORMAL.md` cannot go stale silently.
-/
open Lean Elab Command

private def allowed : List Name := [``propext, ``Classical.choice, ``Quot.sound]

run_cmd do
  let env ← getEnv
  let mut seen : Nat := 0
  for (n, _) in env.constants.toList do
    let some idx := env.getModuleIdxFor? n | continue
    unless (`BTB).isPrefixOf env.header.moduleNames[idx.toNat]! do continue
    for a in ← liftCoreM (collectAxioms n) do
      unless allowed.contains a do throwError "{n} depends on the axiom {a}"
    seen := seen + 1
  if seen < 300 then throwError "audit saw only {seen} declarations: is it looking at BTB?"
  logInfo m!"audited {seen} declarations (generated ones included): standard axioms only"

private def headline : List Name := [
  ``BTB.Quorum.honest_overlap, ``BTB.Quorum.listed_stake,
  ``BTB.Consensus.no_forks, ``BTB.Consensus.no_reorgs,
  ``BTB.Consensus.honest_never_double_votes,
  ``BTB.Consensus.conflicting_certificates_expose_a_third,
  ``BTB.Consensus.finalization_happens,
  ``BTB.Epoch.one_history, ``BTB.Epoch.one_set_per_epoch,
  ``BTB.Epoch.no_forks_across_epochs, ``BTB.Epoch.no_reorgs_across_epochs,
  ``BTB.Epoch.honest_never_slashable, ``BTB.Epoch.fixed_at_end_is_slashable,
  ``BTB.Epoch.early_fix_gap, ``BTB.Epoch.early_fix_window, ``BTB.Epoch.early_fix_repair,
  ``BTB.Epoch.epoch_change_happens,
  ``BTB.Ledger.no_overflow, ``BTB.Chain.supply_is_fixed, ``BTB.Chain.balances_fit_u64,
  ``BTB.Chain.fee_split, ``BTB.Chain.unstake_cannot_outrun_evidence,
  ``BTB.Chain.reward_le_slashed, ``BTB.Chain.settle_exact, ``BTB.Chain.payee_can_claim,
  ``BTB.Chain.finalize_waits, ``BTB.Chain.payer_can_exit,
  ``BTB.Wide.mulWide_exact, ``BTB.Wide.mulDiv_exact, ``BTB.Wide.checked_iff,
  ``BTB.Dex.clear_order_independent, ``BTB.Dex.clear_maximizes_volume,
  ``BTB.Dex.clear_respects_limits, ``BTB.Dex.clear_balances, ``BTB.Dex.ration_fair,
  ``BTB.Dex.bid_within_escrow, ``BTB.Dex.quote_conserved, ``BTB.Dex.base_conserved,
  ``BTB.Codec.Codec.decodeAll_enc, ``BTB.Codec.Codec.decodeAll_eq_some,
  ``BTB.Codec.Codec.prefix_free, ``BTB.Codec.channelOp_not_malleable,
  ``BTB.Index.beBytes_lt, ``BTB.Index.i64_lt, ``BTB.Index.index_entry_order,
  ``BTB.Merkle.verify_sound, ``BTB.Merkle.Tree.prove_verifies, ``BTB.Merkle.Tree.no_lies,
  ``BTB.Vm.run_terminates, ``BTB.Vm.run_frame, ``BTB.Vm.step_trap, ``BTB.Vm.store_isolated,
  ``BTB.Vm.mulhu_mul, ``BTB.Vm.divu_remu]
