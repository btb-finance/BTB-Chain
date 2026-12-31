//! Kani proofs about the real VM code (`scripts/kani.sh`, `docs/FORMAL.md`).
//!
//! `kani::any()` is *every* value of its type, not a sample. Besides the assertions, Kani checks
//! that nothing panics, overflows or indexes out of bounds.

use crate::decode::{decode, AluOp, Instr};
use crate::{gas, vm::Vm};

/// All 2^32 instruction words: the decoder never panics, names only real registers, produces
/// `*W` operations only where the interpreter implements them, and every instruction costs gas.
#[kani::proof]
fn decode_is_total_and_well_formed() {
    let Ok(i) = decode(kani::any()) else {
        return;
    };
    let cost = gas::cost(&i);
    assert!((1..=5).contains(&cost));
    let regs = match i {
        Instr::Lui { rd, .. } | Instr::Auipc { rd, .. } | Instr::Jal { rd, .. } => [rd, 0, 0],
        Instr::Jalr { rd, rs1, .. }
        | Instr::Load { rd, rs1, .. }
        | Instr::OpImm { rd, rs1, .. }
        | Instr::OpImmW { rd, rs1, .. } => [rd, rs1, 0],
        Instr::Branch { rs1, rs2, .. } | Instr::Store { rs1, rs2, .. } => [rs1, rs2, 0],
        Instr::Op { rd, rs1, rs2, .. } | Instr::OpW { rd, rs1, rs2, .. } => [rd, rs1, rs2],
        Instr::Fence | Instr::Ecall | Instr::Ebreak => [0; 3],
    };
    assert!(regs[0] < 32 && regs[1] < 32 && regs[2] < 32);
    if let Instr::OpW { op, .. } | Instr::OpImmW { op, .. } = i {
        assert!(!matches!(
            op,
            AluOp::Slt
                | AluOp::Sltu
                | AluOp::Xor
                | AluOp::Or
                | AluOp::And
                | AluOp::Mulh
                | AluOp::Mulhsu
                | AluOp::Mulhu
        ));
    }
    kani::cover!(matches!(
        i,
        Instr::OpW {
            op: AluOp::Remu,
            ..
        }
    ));
}

const MEM: usize = 16;

fn any_vm() -> Vm {
    let limit = kani::any();
    let used = kani::any();
    kani::assume(used <= limit);
    let mut vm = Vm::new(MEM, limit);
    vm.charge_gas(used).unwrap();
    let mem: [u8; MEM] = kani::any();
    vm.write_mem(0, &mem).unwrap();
    vm.set_pc(kani::any());
    let mut i = 1;
    while i < 32 {
        vm.set_reg(i, kani::any());
        i += 1;
    }
    vm
}

/// One step from any state (16 bytes of memory): never panics; gas never passes the limit and
/// an executed instruction always costs some; `x0` stays 0; memory keeps its size; a trap leaves
/// registers, memory and `pc` alone.
#[kani::proof]
#[kani::unwind(34)]
fn step_is_safe() {
    let mut vm = any_vm();
    let before = vm.clone();
    let out = vm.step();
    assert!(vm.gas_used() <= vm.gas_limit());
    assert!(vm.gas_used() >= before.gas_used());
    assert!(vm.reg(0) == 0);
    assert!(vm.memory().len() == MEM);
    if out.is_ok() {
        assert!(vm.gas_used() > before.gas_used());
    } else {
        assert!(vm.pc() == before.pc());
        let r: usize = kani::any();
        assert!(vm.reg(r) == before.reg(r));
        let a: usize = kani::any();
        kani::assume(a < MEM);
        assert!(vm.memory()[a] == before.memory()[a]);
    }
    kani::cover!(out.is_ok());
    kani::cover!(out.is_err() && vm.gas_used() > before.gas_used());
}

/// Any charge from any state: all or nothing, never past the limit, no overflow.
#[kani::proof]
#[kani::unwind(3)]
fn charge_gas_is_safe() {
    let mut vm = Vm::new(0, kani::any());
    let used = kani::any();
    kani::assume(vm.charge_gas(used).is_ok());
    let n: u64 = kani::any();
    let fits = u128::from(used) + u128::from(n) <= u128::from(vm.gas_limit());
    let ok = vm.charge_gas(n).is_ok();
    assert!(ok == fits);
    assert!(vm.gas_used() == if ok { used + n } else { used });
}

/// A guest pointer and length can be anything: a read succeeds exactly when it lies inside
/// memory, and never reaches outside it.
#[kani::proof]
#[kani::unwind(3)]
fn guest_reads_stay_inside() {
    let vm = Vm::new(MEM, 0);
    let (addr, len): (u64, usize) = (kani::any(), kani::any());
    let inside = u128::from(addr) + len as u128 <= MEM as u128;
    match vm.read_mem(addr, len) {
        Ok(b) => assert!(inside && b.len() == len),
        Err(_) => assert!(!inside),
    }
}
