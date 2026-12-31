import BTB.Chain
import BTB.Share
import BTB.Dex
import BTB.Wide
import BTB.Codec
import BTB.Wire
import BTB.Index
import BTB.Vm
/-!
# Test vectors

Runs the proved models on pseudo-random inputs and prints inputs and answers. The Rust test
`crates/btb-tests/tests/formal.rs` feeds the same inputs to the real code and compares, which ties
the proofs to the implementation. Regenerate with `scripts/formal.sh`.
-/
open BTB

abbrev Gen := StateM Nat

/-- splitmix64 -/
def next : Gen Nat := do
  let m := 2 ^ 64
  let s := (← get) + 0x9e3779b97f4a7c15
  set (s % m)
  let z := s % m
  let z := ((z ^^^ (z >>> 30)) * 0xbf58476d1ce4e5b9) % m
  let z := ((z ^^^ (z >>> 27)) * 0x94d049bb133111eb) % m
  return z ^^^ (z >>> 31)

def below (n : Nat) : Gen Nat := return (← next) % n

/-- A number of random bit length up to `bits`. -/
def wide (bits : Nat) : Gen Nat := do
  let k ← below (bits + 1)
  let x := (← next) * 2 ^ 64 + (← next)
  return x % 2 ^ k

def times (n : Nat) (g : Gen String) : Gen (List String) := (List.range n).mapM fun _ => g

def hexByte (b : UInt8) : String :=
  let d (n : Nat) := (Nat.digitChar n).toString
  d (b.toNat / 16) ++ d (b.toNat % 16)
/-- `-` stands for no bytes, so that every field is non-empty. -/
def hex (l : List UInt8) : String := if l.isEmpty then "-" else String.join (l.map hexByte)

def words (l : List String) : String := " ".intercalate l

/-! ## muldiv: `a b c q r`, `q` is `-` when the quotient does not fit -/
def mulDivLine : Gen String := do
  let a ← wide 128
  let b ← wide 128
  let c := (← wide 128) + 1
  let c := if c = Wide.W then 1 else c
  let r := if (Wide.mulWide a b).1 < c then
      let (q, r) := Wide.mulDiv a b c
      [toString q, toString r]
    else ["-", "-"]
  return words ("muldiv" :: [a, b, c].map toString ++ r)

/-! ## clear -/
def lim (id bits : Nat) : Gen Dex.Lim := do
  let base ← wide bits
  let n ← wide bits
  let d ← wide bits
  return ⟨id, base + 1, n + 1, d + 1, by omega, by omega⟩

def limStr (l : Dex.Lim) : String := s!"{l.id}:{l.base}:{l.n}:{l.d}"
def fills (l : List (Dex.Lim × Nat)) : String :=
  let l := l.mergeSort fun x y => x.1.id ≤ y.1.id
  ",".intercalate (l.map fun x => s!"{x.1.id}:{x.2}")
def orNone (s : String) : String := if s.isEmpty then "-" else s

/-- `clear asks bids n d volume ask_fills bid_fills`; `none` when nothing trades. Small bit
widths make ties in price, volume and remainder common. -/
def clearLine : Gen String := do
  let bits ← match ← below 4 with
    | 0 => pure 2 | 1 => pure 4 | 2 => pure 12 | _ => pure 99
  let na ← below 7
  let nb ← below 7
  let asks ← (List.range na).mapM fun i => lim (2 * i + 1) bits
  let bids ← (List.range nb).mapM fun i => lim (2 * i + 2) bits
  let show' (l : List Dex.Lim) := orNone (",".intercalate (l.map limStr))
  let res := match Dex.clear asks bids with
    | none => ["none"]
    | some c =>
      let g := Nat.gcd c.price.n c.price.d
      [toString (c.price.n / g), toString (c.price.d / g), toString c.volume,
        fills c.asks, fills c.bids]
  return words (["clear", show' asks, show' bids] ++ res)

/-! ## Index keys -/
def someBytes (n : Nat) : Gen (List UInt8) := do
  let n ← below n
  (List.range n).mapM fun _ => do
    -- many zeros, ones and 0xff: the interesting bytes of the escaping
    match ← below 4 with
    | 0 => return 0
    | 1 => return 0xff
    | 2 => return 1
    | _ => return UInt8.ofNat (← below 256)

def indexLine : Gen String := do
  match ← below 4 with
  | 0 => let x ← wide 64; return words ["index", "u64", toString x, hex (Index.beBytes 8 x)]
  | 1 => let x ← wide 128; return words ["index", "u128", toString x, hex (Index.beBytes 16 x)]
  | 2 =>
    let x : Int := (← wide 64 : Nat)
    let x := if x ≥ 2 ^ 63 then x - 2 ^ 64 else x
    let x := if (← below 2) = 0 ∧ x ≠ -2 ^ 63 then -x else x
    return words ["index", "i64", toString x, hex (Index.beBytes 8 (Index.flipSign x))]
  | _ => let b ← someBytes 9; return words ["index", "bytes", hex b, hex (Index.escBytes b)]

/-! ## Codec: does this input decode, and to what? The type is `Vec<Option<(u16, bool)>>`. -/
def sample : Codec.Codec (List (Option (Nat × Bool))) :=
  Codec.vec (2 ^ 24) (Codec.option (Codec.pair (Codec.uint 2) Codec.bool))

def codecLine : Gen String := do
  let n ← below 5
  let v ← (List.range n).mapM fun _ => do
    if (← below 3) = 0 then return none
    return some ((← below 65536), (← below 2) == 0)
  let mut bs := sample.enc v
  -- Half of the inputs are damaged: a changed byte, a missing tail or an extra byte.
  match ← below 6 with
  | 0 =>
    let i ← below bs.length
    bs := bs.set i (UInt8.ofNat (← below 4))
  | 1 => bs := bs.take (← below bs.length)
  | 2 => bs := bs ++ [UInt8.ofNat (← below 256)]
  | _ => pure ()
  let one : Option (Nat × Bool) → String
    | none => "n"
    | some (a, b) => s!"{a}{if b then "t" else "f"}"
  let res := match sample.decodeAll bs with
    | none => "bad"
    | some v => "ok:" ++ ",".intercalate (v.map one)
  return words ["codec", hex bs, res]

/-! ## VM: one instruction from a random state -/
def memSize : Nat := 256
def memAt (i : Nat) : UInt8 := UInt8.ofNat (i * 37 + 11)
def pcStart : Nat := 64

def instrWord : Gen Nat := do
  let r ← below (2 ^ 32)
  if (← below 16) = 0 then return r
  let ops := [0x37, 0x17, 0x6f, 0x67, 0x63, 0x03, 0x23, 0x13, 0x1b, 0x33, 0x3b, 0x33, 0x3b, 0x0f]
  let op := ops.getD (← below ops.length) 0x13
  let w := r / 128 * 128 + op
  if (← below 40) = 0 then return 0x73
  if (← below 40) = 0 then return 0x100073
  -- funct7 is only meaningful as 0, 1 or 0x20 for most opcodes
  if op = 0x33 ∨ op = 0x3b ∨ ((op = 0x13 ∨ op = 0x1b) ∧ (w / 4096 % 4 = 1)) then
    let f7 := [0, 1, 1, 0x20].getD (← below 4) 0
    return w % 2 ^ 25 + f7 * 2 ^ 25
  -- small offsets keep jumps and memory accesses near the memory
  if op = 0x03 ∨ op = 0x23 ∨ op = 0x67 ∨ op = 0x63 then
    return w % 2 ^ 26 + (← below 2) * (2 ^ 32 - 2 ^ 26)
  return w

def regValue : Gen Nat := do
  match ← below 8 with
  | 0 => return 0
  | 1 => return 1
  | 2 => return 2 ^ 64 - 1
  | 3 => return 2 ^ 63
  | 4 => return 2 ^ 31
  | 5 => return 2 ^ 32 - 1
  | 6 => below 300
  | _ => wide 64

def vmLine : Gen String := do
  let w ← instrWord
  let rs1 := w / 2 ^ 15 % 32
  let rs2 := w / 2 ^ 20 % 32
  let a ← regValue
  let b ← regValue
  let limit := if (← below 20) = 0 then 1 else 100
  let pc := match ← below 40 with | 0 => 66 | 1 => 256 | _ => pcStart
  let regs : Vm.Reg → Vm.Word := fun r =>
    if r = 0 then 0 else if r.toNat = rs1 then BitVec.ofNat 64 a
    else if r.toNat = rs2 then BitVec.ofNat 64 b else 0
  let mem (i : Nat) : UInt8 :=
    if pcStart ≤ i ∧ i < pcStart + 4 then UInt8.ofNat (w / 256 ^ (i - pcStart)) else memAt i
  let s : Vm.Vm := { regs, pc := BitVec.ofNat 64 pc, mem, size := memSize, gasLimit := limit, gasUsed := 0 }
  let (o, t) := Vm.step s
  let out := match o with
    | .ok none => "next" | .ok (some .ecall) => "ecall" | .ok (some .halt) => "halt"
    | .error .illegal => "illegal" | .error .misaligned => "misaligned"
    | .error .oob => "oob" | .error .outOfGas => "gas"
  let rd := (List.range 32).filterMap fun i =>
    let r := BitVec.ofNat 5 i
    if t.regs r = regs r then none else some s!"{i}:{(t.regs r).toNat}"
  let md := (List.range memSize).filterMap fun i =>
    if t.mem i = mem i then none else some s!"{i}:{(t.mem i).toNat}"
  return words ["vm", toString w, toString a, toString b, toString pc, toString limit, out,
    toString t.pc.toNat, toString t.gasUsed, orNone (",".intercalate rd), orNone (",".intercalate md)]

/-! ## epoch: `len unbonding height | epoch last_block evidence_deadline maturity maturity_if_locked` -/
def epochLine : Gen String := do
  let len := (← wide 20) + 1
  let unbonding := (← wide 30) + len
  -- half of the heights are at an epoch boundary
  let k ← wide 20
  let near ← below 3
  let far ← wide 40
  let height := max 1 (if (← below 2) = 0 then k * len + near else far)
  let c : Chain.StakingConfig := ⟨len, unbonding, 0, 0, by omega, by omega⟩
  let e := c.epochOf height
  return words ("epoch" :: [len, unbonding, height, e, c.epochEnd e, c.evidenceDeadline e,
    c.maturity height false, c.maturity height true].map toString)

/-! ## share: `pool weights shares` -/
def shareLine : Gen String := do
  let bits ← match ← below 3 with | 0 => pure 3 | 1 => pure 20 | _ => pure 64
  let pool ← wide bits
  let n ← below 9
  let ws ← (List.range n).mapM fun _ => do if (← below 5) = 0 then return 0 else wide bits
  let str (l : List Nat) := orNone (",".intercalate (l.map toString))
  return words ["share", toString pool, str ws, str (Share.split pool ws)]

/-! ## bps: `amount rate cut relay_share` -/
def bpsLine : Gen String := do
  let x ← wide 64
  let r ← below 10001
  return words ["bps", toString x, toString r, toString (Chain.cut r x), toString (Chain.relayShare x)]

/-! ## channel: a random history of three accounts. Each operation is
`name:sender:arguments:height` followed by `x` (refused) or the three balances and the deposits
of all channels opened so far (`-` when closed). The number of an operation is the nonce, and so
the id, of a channel it opens. -/
def channelLine : Gen String := do
  let start ← (List.range 3).mapM fun _ => below 60
  let m : Ledger.Money Chain.Key := fun
    | .bal a => start.getD a 0
    | _ => 0
  let mut s : Chain.State := { m, ch := fun _ => none }
  let mut ids : List Nat := []
  let mut height := 1
  let mut out : List String := []
  for i in List.range 14 do
    height := height + (← (do return [0, 1, 2, 599, 600].getD (← below 5) 0))
    let who ← below 3
    -- mostly the first or the last channel, now and then one that does not exist
    let id := match ← below 8 with
      | 0 => 99
      | 1 | 2 => ids.head?.getD 99
      | _ => ids.getLast?.getD 99
    let amt ← below 40
    let pick ← below 12
    let kind := if ids.isEmpty then 0 else [0, 1, 1, 2, 2, 3, 3, 3, 3, 4, 4, 4].getD pick 0
    let (name, r) ← match kind with
      | 0 => do
        let payee ← below 3
        let expiry ← below 4
        pure (s!"open:{who}:{payee}:{amt}:{expiry}", Chain.openCh s i who payee amt expiry height)
      | 1 => pure (s!"topup:{who}:{id}:{amt}", Chain.topUp s id who amt)
      | 2 => pure (s!"close:{who}:{id}:{amt}", Chain.close s id who amt height)
      | 3 => pure (s!"start:{who}:{id}:{amt}", Chain.startClose s id who amt height)
      | _ => pure (s!"final:{who}:{id}", Chain.finalize s id who height)
    match r with
    | none => out := out ++ [s!"{name}:{height}", "x"]
    | some t =>
      s := t
      if kind = 0 then ids := ids ++ [i]
      let bals := (List.range 3).map fun a => toString (s.m (.bal a))
      let deps := ids.map fun c => if (s.ch c).isSome then toString (s.m (.chan c)) else "-"
      out := out ++ [s!"{name}:{height}", ",".intercalate (bals ++ deps)]
  return words ("channel" :: ",".intercalate (start.map toString) :: out)

/-! ## wire: does the consensus message decode? -/
/-- `n` equal bytes: ids and signatures need no variety here, and the file stays small. -/
def same (n : Nat) : Gen (List Nat) := return List.replicate n (← below 256)
def some' (n : Nat) (g : Gen α) : Gen (List α) := do (List.range (← below n)).mapM fun _ => g
def maybe (g : Gen α) : Gen (Option α) := do if (← below 2) = 0 then return none else return some (← g)

def qcG : Gen Wire.Qc :=
  return (← wide 64, ← same 32, ← some' 3 (return (← wide 32, ← same 64)))
def tcG : Gen Wire.Tc :=
  return (← wide 64, ← some' 3 (return (← wide 32, ← wide 64, ← same 64)), ← qcG)
def blockG : Gen Wire.Blk :=
  return (← wide 64, ← wide 64, ← same 32, ← qcG, ← wide 32, ← same 32, ← some' 6 (below 256),
    -- now and then an attestation at or above the limit of 128 bytes
    ← match ← below 6 with
      | 0 => pure (List.replicate 128 7)
      | 1 => pure (List.replicate 129 7)
      | _ => some' 4 (below 256))

def wireLine : Gen String := do
  let mut flagAt := 0
  let q ← qcG
  let kind ← below 8
  if kind = 3 then flagAt := 1 + (Wire.qc.enc q).length
  let m : (t : UInt8) × Wire.fields t ← match kind with
    | 0 => pure ⟨0, (← blockG, ← maybe tcG, ← same 64)⟩
    | 1 => pure ⟨1, (← wide 64, ← same 32, ← wide 32, ← same 64, ← same 64)⟩
    | 2 => pure ⟨2, (← wide 64, ← qcG, ← wide 32, ← same 64, ← maybe (return (← same 32, ← same 64)))⟩
    | 3 => pure ⟨3, (q, ← maybe tcG)⟩
    | 4 => pure ⟨4, (← wide 32, ← same 32)⟩
    | 5 => pure ⟨5, ← some' 3 blockG⟩
    | _ => pure ⟨6, (← below 3, ← wide 32, ← wide 64, (← same 32, ← same 64), (← same 32, ← same 64))⟩
  let mut bs := Wire.message.enc m
  -- Half of the inputs are damaged.
  match ← below 8 with
  | 0 => bs := bs.set (← below bs.length) (UInt8.ofNat (← below 4))
  | 1 => bs := bs.take (← below bs.length)
  | 2 => bs := bs ++ [UInt8.ofNat (← below 256)]
  | 3 => bs := bs.set 0 (UInt8.ofNat (← below 9))
  -- the flag before an optional part is neither 0 nor 1, but the part is there
  | 4 => if flagAt > 0 then bs := bs.set flagAt 2
  | _ => pure ()
  return words ["wire", hex bs, if (Wire.message.decodeAll bs).isSome then "ok" else "bad"]

def main : IO Unit := do
  let gens := [(200, mulDivLine), (400, clearLine), (200, indexLine), (200, codecLine), (3000, vmLine),
    (200, epochLine), (300, shareLine), (200, bpsLine), (600, channelLine), (600, wireLine)]
  let lines := (gens.mapM fun (n, g) => times n g).run' 20090103 |>.flatten
  IO.println "# Generated by formal/Vectors.lean (scripts/formal.sh). Do not edit."
  for l in lines do IO.println l
