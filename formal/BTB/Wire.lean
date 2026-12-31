import BTB.Codec
/-!
# Consensus messages on the wire

The whole format of `Message::encode` / `Message::decode` in `crates/btb-consensus/src/codec.rs`,
built from the proved codecs, for lists of any length the decoder allows. These are the bytes any
peer on the internet can send to a validator.

Kani proves on the Rust itself that the fixed-size parts are read and written the same way
(`codec.rs`, `proofs`); the `wire` vectors compare the real decoder with this model.
-/
namespace BTB.Wire

open BTB.Codec

def u32 := uint 4
def sig := array 64 (uint 1)
/-- `R::count`: at most `MAX_VALIDATORS * 4` elements. (Rust also refuses a count that the rest
of the input cannot hold; here such an input fails when the elements run out.) -/
def list (c : Codec α) := vec 40000 c
/-- `R::bytes` with `MAX_PAYLOAD`; `exec` allows only `MAX_EXEC_BYTES`. -/
def bytes (max : Nat) := vec max (uint 1)

/-- round, block id, votes -/
def qc := pair u64 (pair hash (list (pair u32 sig)))
/-- round, entries (voter, QC round, signature), highest QC -/
def tc := pair u64 (pair (list (pair u32 (pair u64 sig))) qc)
/-- round, height, parent, justify, proposer, payload hash, payload, exec -/
def block := pair u64 (pair u64 (pair hash (pair qc (pair u32 (pair hash
  (pair (bytes (32 * 1024 * 1024)) (bytes 128)))))))
/-- round, block id, voter, signature, proposal signature -/
def vote := pair u64 (pair hash (pair u32 (pair sig sig)))
/-- kind (0 vote, 1 proposal), offender, round, and the two signed ids -/
def evidence := pair (guard (uint 1) (· < 2)) (pair u32 (pair u64 (pair (pair hash sig) (pair hash sig))))

abbrev B := List Nat
abbrev Qc := Nat × B × List (Nat × B)
abbrev Tc := Nat × List (Nat × Nat × B) × Qc
abbrev Blk := Nat × Nat × B × Qc × Nat × B × B × B
abbrev Ev := Nat × Nat × Nat × (B × B) × (B × B)

/-- Propose, Vote, Timeout, Catchup, SyncRequest, SyncResponse, Evidence -/
def fields : UInt8 → Type
  | 0 => Blk × Option Tc × B
  | 1 => Nat × B × Nat × B × B
  | 2 => Nat × Qc × Nat × B × Option (B × B)
  | 3 => Qc × Option Tc
  | 4 => Nat × B
  | 5 => List Blk
  | 6 => Ev
  | _ => Empty

def message : Codec ((t : UInt8) × fields t) :=
  tagged fields fun t => match t with
    | 0 => some (pair block (pair (option tc) sig))
    | 1 => some vote
    | 2 => some (pair u64 (pair qc (pair u32 (pair sig (option (pair hash sig))))))
    | 3 => some (pair qc (option tc))
    | 4 => some (pair u32 hash)
    | 5 => some (list block)
    | 6 => some evidence
    | _ => none

/-- **Consensus messages are not malleable**: nobody can change a single byte of a valid message
and have it still mean the same thing. -/
theorem message_not_malleable {x y : Bytes} {m}
    (hx : message.decodeAll x = some m) (hy : message.decodeAll y = some m) : x = y :=
  (message.decodeAll_eq_some hx).trans (message.decodeAll_eq_some hy).symm

/-- What a validator encodes, every other validator decodes to the same message. -/
theorem message_roundtrip {m} (h : message.ok m) : message.decodeAll (message.enc m) = some m :=
  message.decodeAll_enc h

end BTB.Wire
