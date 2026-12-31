//! Canonical binary encoding of messages. Decoding is total: any byte string yields
//! `None` or a structurally valid value, never a panic, and allocation is bounded by input size.

use crate::types::*;

const MAX_PAYLOAD: usize = 32 * 1024 * 1024;

struct W(Vec<u8>);
impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn hash(&mut self, h: &Hash) {
        self.0.extend_from_slice(h);
    }
    fn sig(&mut self, s: &Sig) {
        self.0.extend_from_slice(&s.0);
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
}

struct R<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn left(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn hash(&mut self) -> Option<Hash> {
        self.take(32)?.try_into().ok()
    }
    fn sig(&mut self) -> Option<Sig> {
        Some(Sig(self.take(64)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        if n > MAX_PAYLOAD {
            return None;
        }
        Some(self.take(n)?.to_vec())
    }
    /// Element count that cannot exceed what the remaining input could hold.
    fn count(&mut self, min_elem: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        if n > MAX_VALIDATORS * 4 || n.checked_mul(min_elem)? > self.left() {
            return None;
        }
        Some(n)
    }
    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

fn put_qc(w: &mut W, q: &QuorumCert) {
    w.u64(q.round);
    w.hash(&q.block_id);
    w.u32(q.votes.len() as u32);
    for (i, s) in &q.votes {
        w.u32(*i);
        w.sig(s);
    }
}
fn get_qc(r: &mut R) -> Option<QuorumCert> {
    let round = r.u64()?;
    let block_id = r.hash()?;
    let n = r.count(68)?;
    let mut votes = Vec::with_capacity(n);
    for _ in 0..n {
        votes.push((r.u32()?, r.sig()?));
    }
    Some(QuorumCert {
        round,
        block_id,
        votes,
    })
}
fn put_tc(w: &mut W, t: &TimeoutCert) {
    w.u64(t.round);
    w.u32(t.entries.len() as u32);
    for e in &t.entries {
        w.u32(e.voter);
        w.u64(e.qc_round);
        w.sig(&e.sig);
    }
    put_qc(w, &t.high_qc);
}
fn get_tc(r: &mut R) -> Option<TimeoutCert> {
    let round = r.u64()?;
    let n = r.count(76)?;
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        entries.push(TcEntry {
            voter: r.u32()?,
            qc_round: r.u64()?,
            sig: r.sig()?,
        });
    }
    Some(TimeoutCert {
        round,
        entries,
        high_qc: get_qc(r)?,
    })
}
fn put_block(w: &mut W, b: &Block) {
    w.u64(b.round);
    w.u64(b.height);
    w.hash(&b.parent);
    put_qc(w, &b.justify);
    w.u32(b.proposer);
    w.hash(&b.payload_hash);
    w.bytes(&b.payload);
    w.bytes(&b.exec);
}
fn get_block(r: &mut R) -> Option<Block> {
    Some(Block {
        round: r.u64()?,
        height: r.u64()?,
        parent: r.hash()?,
        justify: get_qc(r)?,
        proposer: r.u32()?,
        payload_hash: r.hash()?,
        payload: r.bytes()?,
        exec: r.bytes().filter(|e| e.len() <= MAX_EXEC_BYTES)?,
    })
}
fn put_opt_tc(w: &mut W, t: &Option<TimeoutCert>) {
    match t {
        Some(t) => {
            w.u8(1);
            put_tc(w, t)
        }
        None => w.u8(0),
    }
}
fn get_opt_tc(r: &mut R) -> Option<Option<TimeoutCert>> {
    Some(if r.flag()? { Some(get_tc(r)?) } else { None })
}
fn put_vote(w: &mut W, v: &Vote) {
    w.u64(v.round);
    w.hash(&v.block_id);
    w.u32(v.voter);
    w.sig(&v.sig);
    w.sig(&v.proposal_sig);
}
fn get_vote(r: &mut R) -> Option<Vote> {
    Some(Vote {
        round: r.u64()?,
        block_id: r.hash()?,
        voter: r.u32()?,
        sig: r.sig()?,
        proposal_sig: r.sig()?,
    })
}
fn put_ev(w: &mut W, e: &Evidence) {
    let (kind, who, round, a, b) = match e {
        Evidence::DoubleVote { voter, round, a, b } => (0, voter, round, a, b),
        Evidence::DoubleProposal {
            proposer,
            round,
            a,
            b,
        } => (1, proposer, round, a, b),
    };
    w.u8(kind);
    w.u32(*who);
    w.u64(*round);
    w.hash(&a.0);
    w.sig(&a.1);
    w.hash(&b.0);
    w.sig(&b.1);
}
fn get_ev(r: &mut R) -> Option<Evidence> {
    let kind = r.u8()?;
    let who = r.u32()?;
    let round = r.u64()?;
    let a = (r.hash()?, r.sig()?);
    let b = (r.hash()?, r.sig()?);
    match kind {
        0 => Some(Evidence::DoubleVote {
            voter: who,
            round,
            a,
            b,
        }),
        1 => Some(Evidence::DoubleProposal {
            proposer: who,
            round,
            a,
            b,
        }),
        _ => None,
    }
}

pub(crate) fn encode_qc(q: &QuorumCert) -> Vec<u8> {
    let mut w = W(Vec::new());
    put_qc(&mut w, q);
    w.0
}
pub(crate) fn encode_tc(t: &TimeoutCert) -> Vec<u8> {
    let mut w = W(Vec::new());
    put_tc(&mut w, t);
    w.0
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W(Vec::new());
        match self {
            Message::Propose(p) => {
                w.u8(0);
                put_block(&mut w, &p.block);
                put_opt_tc(&mut w, &p.tc);
                w.sig(&p.sig);
            }
            Message::Vote(v) => {
                w.u8(1);
                put_vote(&mut w, v);
            }
            Message::Timeout(t) => {
                w.u8(2);
                w.u64(t.round);
                put_qc(&mut w, &t.high_qc);
                w.u32(t.voter);
                w.sig(&t.sig);
                match &t.seen_proposal {
                    Some((h, s)) => {
                        w.u8(1);
                        w.hash(h);
                        w.sig(s);
                    }
                    None => w.u8(0),
                }
            }
            Message::Catchup { qc, tc } => {
                w.u8(3);
                put_qc(&mut w, qc);
                put_opt_tc(&mut w, tc);
            }
            Message::SyncRequest { from, block_id } => {
                w.u8(4);
                w.u32(*from);
                w.hash(block_id);
            }
            Message::SyncResponse { blocks } => {
                w.u8(5);
                w.u32(blocks.len() as u32);
                for b in blocks {
                    put_block(&mut w, b);
                }
            }
            Message::Evidence(e) => {
                w.u8(6);
                put_ev(&mut w, e);
            }
        }
        w.0
    }

    /// Total decoder: `None` on any malformed input (including trailing bytes).
    pub fn decode(buf: &[u8]) -> Option<Message> {
        let mut r = R { buf, pos: 0 };
        let m = match r.u8()? {
            0 => Message::Propose(Proposal {
                block: get_block(&mut r)?,
                tc: get_opt_tc(&mut r)?,
                sig: r.sig()?,
            }),
            1 => Message::Vote(get_vote(&mut r)?),
            2 => Message::Timeout(Timeout {
                round: r.u64()?,
                high_qc: get_qc(&mut r)?,
                voter: r.u32()?,
                sig: r.sig()?,
                seen_proposal: if r.flag()? {
                    Some((r.hash()?, r.sig()?))
                } else {
                    None
                },
            }),
            3 => Message::Catchup {
                qc: get_qc(&mut r)?,
                tc: get_opt_tc(&mut r)?,
            },
            4 => Message::SyncRequest {
                from: r.u32()?,
                block_id: r.hash()?,
            },
            5 => {
                let n = r.count(132)?;
                let mut blocks = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    blocks.push(get_block(&mut r)?);
                }
                Message::SyncResponse { blocks }
            }
            6 => Message::Evidence(get_ev(&mut r)?),
            _ => return None,
        };
        if r.left() != 0 {
            return None;
        }
        Some(m)
    }
}

/// The real decoder against the proved Lean model (`formal/BTB/Wire.lean`, `docs/FORMAL.md`).
#[cfg(test)]
mod formal {
    use super::*;

    #[test]
    fn messages_match_the_lean_model() {
        let vectors = include_str!("../../../formal/vectors.txt");
        let mut seen = std::collections::BTreeMap::new();
        for line in vectors.lines().filter(|l| l.starts_with("wire ")) {
            let f: Vec<&str> = line.split(' ').collect();
            let hex = if f[1] == "-" { "" } else { f[1] };
            let input: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let got = Message::decode(&input);
            assert_eq!(got.is_some(), f[2] == "ok", "{line}");
            if let Some(m) = &got {
                assert!(m.encode() == input, "{line}");
            }
            let kind = got.map(|m| std::mem::discriminant(&m));
            *seen.entry(format!("{kind:?}")).or_insert(0) += 1;
        }
        // Every kind of message was accepted, and many inputs were refused.
        assert_eq!(seen.len(), 8, "{seen:?}");
        assert!(seen.values().all(|n| *n >= 10), "{seen:?}");
    }
}

/// Kani proofs about the decoder every peer can send bytes to (`scripts/kani.sh`,
/// `docs/FORMAL.md`), for the parts of fixed
/// size. `formal/BTB/Wire.lean` covers whole messages with lists of any length, on a model.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every input of up to `N` bytes: reading a part never panics or runs past the end, and
    /// what was read is written back as the very same bytes, so no part has two forms.
    fn canonical<T, const N: usize>(get: fn(&mut R) -> Option<T>, put: fn(&mut W, &T)) {
        let len: usize = kani::any();
        kani::assume(len <= N);
        let input: [u8; N] = kani::any();
        let mut r = R {
            buf: &input[..len],
            pos: 0,
        };
        let v = get(&mut r);
        kani::cover!(v.is_some());
        assert!(r.pos <= len);
        if let Some(v) = &v {
            let mut w = W(Vec::with_capacity(N));
            put(&mut w, v);
            assert!(w.0.len() == r.pos);
            let i: usize = kani::any();
            kani::assume(i < r.pos);
            assert!(w.0[i] == input[i]);
            core::mem::forget(w);
        }
        core::mem::forget(v); // freeing it is not what is proved here
    }

    #[kani::proof]
    fn votes_are_canonical() {
        canonical::<_, 172>(get_vote, put_vote);
    }

    #[kani::proof]
    fn evidence_is_canonical() {
        canonical::<_, 205>(get_ev, put_ev);
    }

    /// The byte that says whether an optional part follows is 0 or 1, nothing else.
    #[kani::proof]
    fn flags_are_canonical() {
        canonical::<_, 1>(|r| r.flag(), |w, f| w.u8(*f as u8));
    }

    /// A length prefix is never trusted: no request on any input reads past the end or asks for
    /// more elements than the input could hold.
    #[kani::proof]
    fn reader_never_reads_past_the_end() {
        let input: [u8; 8] = kani::any();
        let pos: usize = kani::any();
        kani::assume(pos <= 8);
        let (n, min): (usize, usize) = (kani::any(), kani::any());
        let mut r = R { buf: &input, pos };
        match r.take(n) {
            Some(b) => assert!(b.len() == n && r.pos == pos + n && r.pos <= 8),
            None => assert!(n > 8 - pos && r.pos == pos),
        }
        let mut r = R { buf: &input, pos };
        if let Some(n) = r.count(min) {
            assert!(n <= MAX_VALIDATORS * 4 && n * min <= r.left());
        }
    }
}
