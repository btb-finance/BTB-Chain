/-!
# The virtual machine

An executable specification of `crates/btb-vm` (`decode.rs`, `gas.rs`, `vm.rs`): RV64IM decoding,
gas costs, arithmetic and `step`. Being a function, it is deterministic by construction; the
theorems cover what a function can still get wrong: running forever, spending more than the
limit, growing memory, writing `x0`, or leaving a mess after a trap.
-/
namespace BTB.Vm

inductive Trap | illegal | misaligned | oob | outOfGas
deriving DecidableEq, Repr

inductive Exit | ecall | halt
deriving DecidableEq, Repr

inductive Alu
  | add | sub | sll | slt | sltu | xor | srl | sra | or | and
  | mul | mulh | mulhsu | mulhu | div | divu | rem | remu
deriving DecidableEq, Repr

inductive Br | beq | bne | blt | bge | bltu | bgeu
deriving DecidableEq, Repr
inductive Ld | lb | lh | lw | ld | lbu | lhu | lwu
deriving DecidableEq, Repr
inductive St | sb | sh | sw | sd
deriving DecidableEq, Repr

abbrev Reg := BitVec 5
abbrev Word := BitVec 64

inductive Instr
  | lui (rd : Reg) (imm : Word)
  | auipc (rd : Reg) (imm : Word)
  | jal (rd : Reg) (imm : Word)
  | jalr (rd rs1 : Reg) (imm : Word)
  | branch (op : Br) (rs1 rs2 : Reg) (imm : Word)
  | load (op : Ld) (rd rs1 : Reg) (imm : Word)
  | store (op : St) (rs1 rs2 : Reg) (imm : Word)
  | opImm (op : Alu) (rd rs1 : Reg) (imm : Word)
  | opImmW (op : Alu) (rd rs1 : Reg) (imm : Word)
  | op (op : Alu) (rd rs1 rs2 : Reg)
  | opW (op : Alu) (rd rs1 rs2 : Reg)
  | fence
  | ecall
  | ebreak
deriving DecidableEq, Repr

/-! ## Decoding -/

def decode (w : BitVec 32) : Option Instr :=
  let rd := w.extractLsb' 7 5
  let rs1 := w.extractLsb' 15 5
  let rs2 := w.extractLsb' 20 5
  let f3 := (w.extractLsb' 12 3).toNat
  let f7 := (w.extractLsb' 25 7).toNat
  let hi6 := (w.extractLsb' 26 6).toNat
  let immI : Word := (w.extractLsb' 20 12).signExtend 64
  let immU : Word := (w.extractLsb' 12 20 ++ (0 : BitVec 12)).signExtend 64
  let sh6 : Word := (w.extractLsb' 20 6).setWidth 64
  let sh5 : Word := (w.extractLsb' 20 5).setWidth 64
  match (w.extractLsb' 0 7).toNat with
  | 0x37 => some (.lui rd immU)
  | 0x17 => some (.auipc rd immU)
  | 0x6f => some (.jal rd ((w.extractLsb' 31 1 ++ w.extractLsb' 12 8 ++ w.extractLsb' 20 1
      ++ w.extractLsb' 21 10 ++ (0 : BitVec 1)).signExtend 64))
  | 0x67 => if f3 = 0 then some (.jalr rd rs1 immI) else none
  | 0x63 =>
    let imm : Word := (w.extractLsb' 31 1 ++ w.extractLsb' 7 1 ++ w.extractLsb' 25 6
      ++ w.extractLsb' 8 4 ++ (0 : BitVec 1)).signExtend 64
    (match f3 with
      | 0 => some Br.beq | 1 => some .bne | 4 => some .blt
      | 5 => some .bge | 6 => some .bltu | 7 => some .bgeu | _ => none).map
      (.branch · rs1 rs2 imm)
  | 0x03 =>
    (match f3 with
      | 0 => some Ld.lb | 1 => some .lh | 2 => some .lw | 3 => some .ld
      | 4 => some .lbu | 5 => some .lhu | 6 => some .lwu | _ => none).map
      (.load · rd rs1 immI)
  | 0x23 =>
    let imm : Word := (w.extractLsb' 25 7 ++ w.extractLsb' 7 5).signExtend 64
    (match f3 with
      | 0 => some St.sb | 1 => some .sh | 2 => some .sw | 3 => some .sd | _ => none).map
      (.store · rs1 rs2 imm)
  | 0x13 =>
    match f3 with
    | 0 => some (.opImm .add rd rs1 immI)
    | 2 => some (.opImm .slt rd rs1 immI)
    | 3 => some (.opImm .sltu rd rs1 immI)
    | 4 => some (.opImm .xor rd rs1 immI)
    | 6 => some (.opImm .or rd rs1 immI)
    | 7 => some (.opImm .and rd rs1 immI)
    | 1 => if hi6 = 0 then some (.opImm .sll rd rs1 sh6) else none
    | 5 => if hi6 = 0 then some (.opImm .srl rd rs1 sh6)
           else if hi6 = 0x10 then some (.opImm .sra rd rs1 sh6) else none
    | _ => none
  | 0x1b =>
    match f3, f7 with
    | 0, _ => some (.opImmW .add rd rs1 immI)
    | 1, 0 => some (.opImmW .sll rd rs1 sh5)
    | 5, 0 => some (.opImmW .srl rd rs1 sh5)
    | 5, 0x20 => some (.opImmW .sra rd rs1 sh5)
    | _, _ => none
  | 0x33 =>
    (match f7, f3 with
      | 0, 0 => some Alu.add | 0x20, 0 => some .sub | 0, 1 => some .sll | 0, 2 => some .slt
      | 0, 3 => some .sltu | 0, 4 => some .xor | 0, 5 => some .srl | 0x20, 5 => some .sra
      | 0, 6 => some .or | 0, 7 => some .and
      | 1, 0 => some .mul | 1, 1 => some .mulh | 1, 2 => some .mulhsu | 1, 3 => some .mulhu
      | 1, 4 => some .div | 1, 5 => some .divu | 1, 6 => some .rem | 1, 7 => some .remu
      | _, _ => none).map (.op · rd rs1 rs2)
  | 0x3b =>
    (match f7, f3 with
      | 0, 0 => some Alu.add | 0x20, 0 => some .sub | 0, 1 => some .sll | 0, 5 => some .srl
      | 0x20, 5 => some .sra | 1, 0 => some .mul | 1, 4 => some .div | 1, 5 => some .divu
      | 1, 6 => some .rem | 1, 7 => some .remu | _, _ => none).map (.opW · rd rs1 rs2)
  | 0x0f => if f3 = 0 then some .fence else none
  | 0x73 => if w = 0x73#32 then some .ecall else if w = 0x100073#32 then some .ebreak else none
  | _ => none

/-! ## Gas (`gas::cost`) -/

def aluCost : Alu → Nat
  | .mul | .mulh | .mulhsu | .mulhu => 3
  | .div | .divu | .rem | .remu => 5
  | _ => 1

def cost : Instr → Nat
  | .load .. | .store .. => 2
  | .op o .. | .opW o .. | .opImm o .. | .opImmW o .. => aluCost o
  | _ => 1

/-! ## Arithmetic -/

def alu (o : Alu) (a b : Word) : Word :=
  match o with
  | .add => a + b
  | .sub => a - b
  | .sll => a <<< (b.toNat % 64)
  | .slt => if a.slt b then 1 else 0
  | .sltu => if a.ult b then 1 else 0
  | .xor => a ^^^ b
  | .srl => a >>> (b.toNat % 64)
  | .sra => a.sshiftRight (b.toNat % 64)
  | .or => a ||| b
  | .and => a &&& b
  | .mul => a * b
  | .mulh => (a.signExtend 128 * b.signExtend 128).extractLsb' 64 64
  | .mulhsu => (a.signExtend 128 * b.setWidth 128).extractLsb' 64 64
  | .mulhu => (a.setWidth 128 * b.setWidth 128).extractLsb' 64 64
  | .div => if b = 0 then BitVec.allOnes 64 else a.sdiv b
  | .divu => if b = 0 then BitVec.allOnes 64 else a / b
  | .rem => if b = 0 then a else a.srem b
  | .remu => if b = 0 then a else a % b

def aluW (o : Alu) (a b : Word) : Word :=
  let x := a.setWidth 32
  let y := b.setWidth 32
  let r : BitVec 32 := match o with
    | .add => x + y
    | .sub => x - y
    | .sll => x <<< (y.toNat % 32)
    | .srl => x >>> (y.toNat % 32)
    | .sra => x.sshiftRight (y.toNat % 32)
    | .mul => x * y
    | .div => if y = 0 then BitVec.allOnes 32 else x.sdiv y
    | .divu => if y = 0 then BitVec.allOnes 32 else x / y
    | .rem => if y = 0 then x else x.srem y
    | .remu => if y = 0 then x else x % y
    | _ => 0
  r.signExtend 64

/-- `mulhu : mul` is the full 128-bit product. -/
theorem mulhu_mul (a b : Word) :
    (alu .mulhu a b).toNat * 2 ^ 64 + (alu .mul a b).toNat = a.toNat * b.toNat := by
  have ha := a.isLt
  have hb := b.isLt
  have : a.toNat * b.toNat < 2 ^ 64 * 2 ^ 64 := Nat.mul_lt_mul_of_lt_of_lt ha hb
  simp only [alu, BitVec.extractLsb'_toNat, BitVec.toNat_mul, BitVec.toNat_setWidth,
    Nat.shiftRight_eq_div_pow]
  rw [Nat.mod_eq_of_lt (a := a.toNat) (by omega), Nat.mod_eq_of_lt (a := b.toNat) (by omega)]
  generalize a.toNat * b.toNat = p at *
  omega

/-- Unsigned division satisfies the division identity. -/
theorem divu_remu (a b : Word) (hb : b ≠ 0) :
    b.toNat * (alu .divu a b).toNat + (alu .remu a b).toNat = a.toNat ∧
      (alu .remu a b).toNat < b.toNat := by
  have : 0 < b.toNat := Nat.pos_of_ne_zero fun h => hb (BitVec.eq_of_toNat_eq (by simpa using h))
  simp only [alu, hb, ite_false, BitVec.toNat_udiv, BitVec.toNat_umod]
  exact ⟨Nat.div_add_mod _ _, Nat.mod_lt _ this⟩

/-- Division by zero does not trap: RISC-V defines the results. -/
theorem div_by_zero (a : Word) :
    alu .div a 0 = BitVec.allOnes 64 ∧ alu .divu a 0 = BitVec.allOnes 64 ∧
      alu .rem a 0 = a ∧ alu .remu a 0 = a := by simp [alu]

/-- The one signed overflow, `MIN / -1`, wraps instead of trapping. -/
theorem div_overflow :
    alu .div (BitVec.intMin 64) (BitVec.allOnes 64) = BitVec.intMin 64 ∧
      alu .rem (BitVec.intMin 64) (BitVec.allOnes 64) = 0 := by decide

/-! ## The machine -/

structure Vm where
  regs : Reg → Word
  pc : Word
  mem : Nat → UInt8
  size : Nat
  gasLimit : Nat
  gasUsed : Nat

abbrev Outcome := Except Trap (Option Exit)

/-- `n` little-endian bytes at `addr`, zero-extended. -/
def Vm.read (s : Vm) (addr : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => (s.mem addr).toNat + 256 * s.read (addr + 1) n

def Vm.loadN (s : Vm) (addr : Word) (n : Nat) : Option Word :=
  if addr.toNat + n ≤ s.size then some (BitVec.ofNat 64 (s.read addr.toNat n)) else none

def Vm.storeN (s : Vm) (addr v : Word) (n : Nat) : Option Vm :=
  if addr.toNat + n ≤ s.size then
    some { s with mem := fun i =>
      if addr.toNat ≤ i ∧ i < addr.toNat + n
      then UInt8.ofNat (v.toNat / 256 ^ (i - addr.toNat)) else s.mem i }
  else none

def Vm.wr (s : Vm) (rd : Reg) (v : Word) : Vm :=
  if rd = 0 then s else { s with regs := fun r => if r = rd then v else s.regs r }

def loadSize : Ld → Nat
  | .lb | .lbu => 1
  | .lh | .lhu => 2
  | .lw | .lwu => 4
  | .ld => 8

def loadExt (o : Ld) (v : Word) : Word :=
  match o with
  | .lb => (v.setWidth 8).signExtend 64
  | .lh => (v.setWidth 16).signExtend 64
  | .lw => (v.setWidth 32).signExtend 64
  | _ => v

def storeSize : St → Nat
  | .sb => 1 | .sh => 2 | .sw => 4 | .sd => 8

def taken (o : Br) (a b : Word) : Bool :=
  match o with
  | .beq => a == b
  | .bne => a != b
  | .blt => a.slt b
  | .bge => !a.slt b
  | .bltu => a.ult b
  | .bgeu => !a.ult b

def aligned (t : Word) : Bool := t.toNat % 4 = 0

/-- Execute a decoded instruction whose gas is already paid. -/
def exec (i : Instr) (s : Vm) : Outcome × Vm :=
  let next := s.pc + 4
  let go (s : Vm) (pc : Word) : Outcome × Vm := (.ok none, { s with pc })
  match i with
  | .lui rd imm => go (s.wr rd imm) next
  | .auipc rd imm => go (s.wr rd (s.pc + imm)) next
  | .jal rd imm =>
    let t := s.pc + imm
    if aligned t then go (s.wr rd next) t else (.error .misaligned, s)
  | .jalr rd rs1 imm =>
    let t := (s.regs rs1 + imm) &&& ~~~(1#64)
    if aligned t then go (s.wr rd next) t else (.error .misaligned, s)
  | .branch o rs1 rs2 imm =>
    if taken o (s.regs rs1) (s.regs rs2) then
      let t := s.pc + imm
      if aligned t then go s t else (.error .misaligned, s)
    else go s next
  | .load o rd rs1 imm =>
    match s.loadN (s.regs rs1 + imm) (loadSize o) with
    | some v => go (s.wr rd (loadExt o v)) next
    | none => (.error .oob, s)
  | .store o rs1 rs2 imm =>
    match s.storeN (s.regs rs1 + imm) (s.regs rs2) (storeSize o) with
    | some s' => go s' next
    | none => (.error .oob, s)
  | .opImm o rd rs1 imm => go (s.wr rd (alu o (s.regs rs1) imm)) next
  | .opImmW o rd rs1 imm => go (s.wr rd (aluW o (s.regs rs1) imm)) next
  | .op o rd rs1 rs2 => go (s.wr rd (alu o (s.regs rs1) (s.regs rs2))) next
  | .opW o rd rs1 rs2 => go (s.wr rd (aluW o (s.regs rs1) (s.regs rs2))) next
  | .fence => go s next
  | .ecall => (.ok (some .ecall), { s with pc := next })
  | .ebreak => (.ok (some .halt), { s with pc := next })

/-- The instruction at `pc`, or why there is none. -/
def fetch (s : Vm) : Except Trap Instr :=
  if aligned s.pc = false then .error .misaligned
  else match s.loadN s.pc 4 with
    | none => .error .oob
    | some w => match decode (w.setWidth 32) with
      | none => .error .illegal
      | some i => .ok i

/-- `Vm::step`: fetch, decode, charge gas, execute. -/
def step (s : Vm) : Outcome × Vm :=
  match fetch s with
  | .error t => (.error t, s)
  | .ok i =>
    if s.gasUsed + cost i ≤ s.gasLimit then exec i { s with gasUsed := s.gasUsed + cost i }
    else (.error .outOfGas, s)

/-! ## Theorems -/

theorem cost_pos (i : Instr) : 1 ≤ cost i := by
  cases i <;> simp only [cost] <;> try omega
  all_goals (rename_i o _ _ _; cases o <;> simp [aluCost])

private theorem wr_frame (s : Vm) (rd : Reg) (v : Word) :
    (s.wr rd v).gasUsed = s.gasUsed ∧ (s.wr rd v).gasLimit = s.gasLimit ∧
      (s.wr rd v).size = s.size ∧ (s.wr rd v).mem = s.mem ∧ (s.wr rd v).regs 0#5 = s.regs 0#5 := by
  unfold Vm.wr
  split
  · simp
  · rename_i h; simp only [true_and]; exact ite_eq_right fun h' => h h'.symm

/-- What no instruction can touch: the gas counters, the memory size and `x0`. -/
theorem exec_frame (i : Instr) (s : Vm) :
    (exec i s).2.gasUsed = s.gasUsed ∧ (exec i s).2.gasLimit = s.gasLimit ∧
      (exec i s).2.size = s.size ∧ (exec i s).2.regs 0#5 = s.regs 0#5 := by
  have hw := wr_frame s
  cases i <;> simp only [exec]
  case store =>
    split
    · rename_i h; unfold Vm.storeN at h; split at h <;> cases h; simp
    · simp
  all_goals (repeat' split) <;> simp [hw]

/-- **A trap changes nothing**: registers, memory and `pc` are as before the instruction. -/
theorem exec_trap (i : Instr) (s : Vm) {t} (h : (exec i s).1 = .error t) : (exec i s).2 = s := by
  cases i <;> simp only [exec] at h ⊢ <;> (repeat' split at h) <;> simp_all

theorem step_trap {s : Vm} {t} (h : (step s).1 = .error t) :
    (step s).2.regs = s.regs ∧ (step s).2.mem = s.mem ∧ (step s).2.pc = s.pc := by
  unfold step at h ⊢
  split
  · simp
  · rename_i i hf
    simp only [hf] at h
    split
    · rename_i hg
      rw [ite_eq_left hg] at h
      rw [exec_trap i _ h]; simp
    · simp

/-- **The gas limit is never exceeded**, and neither the limit nor the memory size nor `x0`
can be changed by a program. -/
theorem step_frame (s : Vm) (h : s.gasUsed ≤ s.gasLimit) :
    (step s).2.gasUsed ≤ (step s).2.gasLimit ∧ (step s).2.gasLimit = s.gasLimit ∧
      (step s).2.size = s.size ∧ (step s).2.regs 0#5 = s.regs 0#5 := by
  unfold step
  split
  · exact ⟨h, rfl, rfl, rfl⟩
  · rename_i i _
    split
    · have := exec_frame i { s with gasUsed := s.gasUsed + cost i }
      simp only at this
      refine ⟨by omega, this.2.1, this.2.2.1, this.2.2.2⟩
    · exact ⟨h, rfl, rfl, rfl⟩

/-- Every executed instruction costs at least one gas. -/
theorem step_costs {s : Vm} {e} (h : (step s).1 = .ok e) :
    s.gasUsed + 1 ≤ (step s).2.gasUsed := by
  unfold step at h ⊢
  split
  · rename_i hf; simp [hf] at h
  · rename_i i hf
    simp only [hf] at h
    split
    · have := (exec_frame i { s with gasUsed := s.gasUsed + cost i }).1
      have := cost_pos i
      simp only at *; omega
    · rename_i hg; simp [hg] at h

/-- `Vm::run`, with a bound on the number of steps; `none` means the bound was hit. -/
def run : Nat → Vm → Option (Except Trap Exit × Vm)
  | 0, _ => none
  | n + 1, s =>
    match step s with
    | (.error t, s') => some (.error t, s')
    | (.ok (some e), s') => some (.ok e, s')
    | (.ok none, s') => run n s'

/-- **Every program stops.** Whatever the code, `run` ends after at most `gasLimit - gasUsed + 1`
instructions: by halting, a host call or a trap. After a host call the same bound applies to what
is left, because the `ecall` itself cost gas. -/
theorem run_terminates : ∀ (n : Nat) (s : Vm), s.gasUsed ≤ s.gasLimit →
    s.gasLimit - s.gasUsed < n → (run n s).isSome
  | 0, _, _, h => by omega
  | n + 1, s, hg, h => by
    have hf := step_frame s hg
    have hc := @step_costs s
    rw [run]
    generalize step s = r at *
    obtain ⟨o, s'⟩ := r
    match o with
    | .error _ => rfl
    | .ok (some _) => rfl
    | .ok none =>
      have := hc rfl
      simp only at *
      exact run_terminates n s' (by omega) (by omega)

/-- **The limit holds for whole runs too.** -/
theorem run_frame : ∀ (n : Nat) (s : Vm) {o s'}, s.gasUsed ≤ s.gasLimit → run n s = some (o, s') →
    s'.gasUsed ≤ s.gasLimit ∧ s'.size = s.size ∧ s'.regs 0#5 = s.regs 0#5
  | 0, _, _, _, _, h => by simp [run] at h
  | n + 1, s, o, s', hg, h => by
    have hf := step_frame s hg
    rw [run] at h
    generalize step s = r at *
    obtain ⟨o1, s1⟩ := r
    match o1, h with
    | .error _, h => cases h; simp only at hf; exact ⟨by omega, hf.2.2⟩
    | .ok (some _), h => cases h; simp only at hf; exact ⟨by omega, hf.2.2⟩
    | .ok none, h =>
      simp only at hf h
      have := run_frame n s1 (by omega) h
      exact ⟨by omega, this.2.1.trans hf.2.2.1, this.2.2.trans hf.2.2.2⟩

/-- A store changes only the bytes it addresses, all of them inside the memory. -/
theorem store_isolated {s s' : Vm} {addr v : Word} {n i} (h : s.storeN addr v n = some s')
    (hi : i < addr.toNat ∨ addr.toNat + n ≤ i) :
    s'.mem i = s.mem i ∧ addr.toNat + n ≤ s.size := by
  unfold Vm.storeN at h
  split at h
  · cases h
    refine ⟨?_, by assumption⟩
    have : ¬ (addr.toNat ≤ i ∧ i < addr.toNat + n) := by omega
    simp [this]
  · cases h

end BTB.Vm
