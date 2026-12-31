//! Crash-safety persistence hook. The replica calls `save` *before* any message that
//! depends on the new state is returned, so a restart can never double vote or double propose.

use crate::types::*;
use std::sync::{Arc, Mutex};

/// The minimum state that must survive a crash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyState {
    pub last_voted_round: Round,
    pub locked_round: Round,
    pub last_proposed_round: Round,
    pub high_qc: QuorumCert,
    pub committed_height: Height,
    pub committed_round: Round,
    pub committed_id: Hash,
}

/// The voting rules, apart from everything else a replica does. Every change to
/// `last_voted_round` and `locked_round` goes through here. Proved with Kani below; the protocol
/// that follows from these rules is proved in `formal/BTB/Consensus.lean`.
impl SafetyState {
    /// Whether the rules allow a vote in `round` for a block that carries a certificate of round
    /// `justify`. `tc` is `(round, high QC round)` of the proposal's timeout certificate.
    pub(crate) fn may_vote(
        &self,
        round: Round,
        justify: Round,
        tc: Option<(Round, Round)>,
    ) -> bool {
        // Lock: never vote for a block that does not extend a QC at least as high as our lock.
        let sequential = justify + 1 == round
            || tc.is_some_and(|(tc_round, high)| tc_round + 1 == round && justify >= high);
        round > self.last_voted_round && justify >= self.locked_round && sequential
    }

    /// A vote or a timeout in `round`: never vote in it, or in an earlier one, again. Returns
    /// whether anything changed (and must be saved).
    pub(crate) fn close_round(&mut self, round: Round) -> bool {
        let new = round > self.last_voted_round;
        if new {
            self.last_voted_round = round;
        }
        new
    }

    /// A valid certificate of `round` was seen: lock on it if it is the highest.
    pub(crate) fn lock(&mut self, round: Round) -> bool {
        let new = round > self.locked_round;
        if new {
            self.locked_round = round;
        }
        new
    }
}

pub trait SafetyStorage {
    fn load(&self) -> Option<SafetyState>;
    fn save(&mut self, state: &SafetyState);
}

/// In-memory storage; clones share state (so it survives a simulated restart).
#[derive(Clone, Default)]
pub struct MemoryStorage(Arc<Mutex<Option<SafetyState>>>);

impl SafetyStorage for MemoryStorage {
    fn load(&self) -> Option<SafetyState> {
        self.0.lock().ok().and_then(|g| g.clone())
    }
    fn save(&mut self, state: &SafetyState) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(state.clone());
        }
    }
}

/// Kani proofs about the rules above (`scripts/kani.sh`, `docs/FORMAL.md`).
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_state() -> SafetyState {
        SafetyState {
            last_voted_round: kani::any(),
            locked_round: kani::any(),
            last_proposed_round: 0,
            high_qc: QuorumCert {
                round: 0,
                block_id: [0; 32],
                votes: Vec::new(),
            },
            committed_height: 0,
            committed_round: 0,
            committed_id: [0; 32],
        }
    }

    /// Rounds above `MAX_ROUND` are refused before the rules are asked.
    fn any_round() -> Round {
        let r = kani::any();
        kani::assume(r <= MAX_ROUND);
        r
    }

    /// Whatever happens in whatever order, a replica votes in strictly growing rounds (so never
    /// twice in one), never below its lock, and neither its lock nor its last round ever falls.
    #[kani::proof]
    #[kani::unwind(6)]
    fn votes_only_move_forward() {
        let mut s = any_state();
        let mut last_vote: Option<Round> = None;
        let mut votes = 0;
        for _ in 0..5 {
            let before = (s.last_voted_round, s.locked_round);
            let round = any_round();
            match kani::any::<u8>() {
                0 => {
                    let justify = any_round();
                    let tc = kani::any::<bool>().then(|| (any_round(), any_round()));
                    if s.may_vote(round, justify, tc) {
                        assert!(last_vote.is_none_or(|v| v < round));
                        assert!(justify >= s.locked_round);
                        assert!(s.close_round(round));
                        last_vote = Some(round);
                        votes += 1;
                    }
                }
                1 => {
                    s.close_round(round);
                    assert!(s.last_voted_round >= round);
                }
                _ => {
                    s.lock(round);
                    assert!(s.locked_round >= round);
                }
            }
            assert!(s.last_voted_round >= before.0 && s.locked_round >= before.1);
        }
        kani::cover!(votes == 5);
    }
}
