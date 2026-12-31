//! The Rust code against the proved Lean models (`formal/`, `docs/FORMAL.md`).
//!
//! `formal/vectors.txt` holds inputs and the answers the Lean models gave. The theorems are about
//! those models; this test is what ties them to the code that runs. A mismatch means one of the
//! two changed: fix the bug, or update the model, its proofs and the vectors
//! (`scripts/formal.sh`).

use btb_chain::dex::{clear, mul_div, mul_div_checked, Lim};
use btb_chain::{bps_of, split_pro_rata, StakingConfig, RELAY_SHARE_BPS};
use btb_codec::{Decode, Encode};
use btb_runtime::layout::IndexValue;
use btb_vm::decode::Trap;
use btb_vm::vm::{Exit, Vm};

const VECTORS: &str = include_str!("../../../formal/vectors.txt");

/// The fields of every line of one kind; fails if there are fewer than `min` (a truncated file
/// must not pass).
fn lines(kind: &str, min: usize) -> Vec<Vec<&'static str>> {
    let v: Vec<Vec<&str>> = VECTORS
        .lines()
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == kind)
        .map(|f| f[1..].to_vec())
        .collect();
    assert!(v.len() >= min, "only {} `{kind}` vectors", v.len());
    v
}

fn num(s: &str) -> u128 {
    s.parse().unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `-` or comma-separated items.
fn items(s: &'static str) -> Vec<&'static str> {
    if s == "-" {
        Vec::new()
    } else {
        s.split(',').collect()
    }
}

#[test]
fn wide_arithmetic() {
    for f in lines("muldiv", 200) {
        let (a, b, c) = (num(f[0]), num(f[1]), num(f[2]));
        let want = (f[3] != "-").then(|| (num(f[3]), num(f[4])));
        assert_eq!(mul_div_checked(a, b, c), want, "{f:?}");
        if let Some(w) = want {
            assert_eq!(mul_div(a, b, c), w, "{f:?}");
        }
    }
}

#[test]
fn epoch_arithmetic() {
    for f in lines("epoch", 200) {
        let v: Vec<u64> = f.iter().map(|s| s.parse().unwrap()).collect();
        let cfg = StakingConfig {
            epoch_len: v[0],
            unbonding_blocks: v[1],
            ..StakingConfig::default()
        };
        let (height, epoch) = (v[2], v[3]);
        assert_eq!(cfg.epoch_of_block(height), epoch, "{f:?}");
        assert_eq!(cfg.epoch_end(epoch), v[4], "{f:?}");
        assert_eq!(cfg.evidence_deadline(epoch), v[5], "{f:?}");
        assert_eq!(cfg.maturity(height, false), v[6], "{f:?}");
        assert_eq!(cfg.maturity(height, true), v[7], "{f:?}");
    }
}

#[test]
fn pro_rata_payouts() {
    let list = |s| -> Vec<u64> { items(s).iter().map(|x| x.parse().unwrap()).collect() };
    for f in lines("share", 300) {
        assert_eq!(
            split_pro_rata(f[0].parse().unwrap(), &list(f[1])),
            list(f[2]),
            "{f:?}"
        );
    }
}

#[test]
fn fee_and_slash_cuts() {
    for f in lines("bps", 200) {
        let v: Vec<u64> = f.iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(bps_of(v[0], v[1]), v[2], "{f:?}");
        assert_eq!(bps_of(v[0], RELAY_SHARE_BPS), v[3], "{f:?}");
    }
}

/// Order ids compare like the model's numbers.
fn id(n: u128) -> [u8; 32] {
    let mut h = [0; 32];
    h[16..].copy_from_slice(&n.to_be_bytes());
    h
}

fn lims(s: &'static str) -> Vec<Lim> {
    items(s)
        .iter()
        .map(|o| {
            let p: Vec<u128> = o.split(':').map(num).collect();
            Lim {
                id: id(p[0]),
                base: p[1],
                n: p[2],
                d: p[3],
            }
        })
        .collect()
}

fn fills(s: &'static str) -> Vec<([u8; 32], u128)> {
    items(s)
        .iter()
        .map(|o| {
            let (i, v) = o.split_once(':').unwrap();
            (id(num(i)), num(v))
        })
        .collect()
}

#[test]
fn dex_clearing() {
    let mut traded = 0;
    for f in lines("clear", 400) {
        let got = clear(&lims(f[0]), &lims(f[1]));
        if f[2] == "none" {
            assert_eq!(got, None, "{f:?}");
            continue;
        }
        traded += 1;
        let c = got.unwrap_or_else(|| panic!("no trade: {f:?}"));
        assert_eq!((c.n, c.d, c.volume), (num(f[2]), num(f[3]), num(f[4])));
        assert_eq!(c.ask_fills, fills(f[5]), "{f:?}");
        assert_eq!(c.bid_fills, fills(f[6]), "{f:?}");
    }
    assert!(traded > 100);
}

#[test]
fn index_encoding() {
    for f in lines("index", 200) {
        let v = match f[0] {
            "u64" => IndexValue::U64(f[1].parse().unwrap()),
            "u128" => IndexValue::U128(num(f[1])),
            "i64" => IndexValue::I64(f[1].parse().unwrap()),
            "bytes" => IndexValue::Bytes(unhex(f[1])),
            t => panic!("unknown type {t}"),
        };
        assert_eq!(v.encode(), unhex(f[2]), "{f:?}");
    }
}

#[test]
fn canonical_codec() {
    let (mut good, mut bad) = (0, 0);
    for f in lines("codec", 200) {
        let bytes = unhex(f[0]);
        let got = Vec::<Option<(u16, bool)>>::decode(&bytes);
        let Some(want) = f[1].strip_prefix("ok:") else {
            assert!(got.is_err(), "accepted {f:?}");
            bad += 1;
            continue;
        };
        let want: Vec<Option<(u16, bool)>> = want
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| {
                (s != "n").then(|| {
                    let (n, b) = s.split_at(s.len() - 1);
                    (n.parse().unwrap(), b == "t")
                })
            })
            .collect();
        assert_eq!(got.as_ref(), Ok(&want), "{f:?}");
        assert_eq!(want.encode(), bytes, "{f:?}");
        good += 1;
    }
    assert!(good > 50 && bad > 20);
}

#[test]
fn vm_steps() {
    const SIZE: usize = 256;
    for f in lines("vm", 3000) {
        let n: Vec<u64> = f[..5].iter().map(|s| s.parse().unwrap()).collect();
        let (word, a, b, pc, limit) = (n[0] as u32, n[1], n[2], n[3], n[4]);
        let mut mem: Vec<u8> = (0..SIZE).map(|i| (i * 37 + 11) as u8).collect();
        mem[64..68].copy_from_slice(&word.to_le_bytes());
        let mut regs = [0u64; 32];
        regs[(word >> 20 & 31) as usize] = b;
        regs[(word >> 15 & 31) as usize] = a;
        regs[0] = 0;

        let mut vm = Vm::new(SIZE, limit);
        vm.write_mem(0, &mem).unwrap();
        for (i, r) in regs.iter().enumerate() {
            vm.set_reg(i, *r);
        }
        vm.set_pc(pc);
        let out = match vm.step() {
            Ok(None) => "next",
            Ok(Some(Exit::Ecall)) => "ecall",
            Ok(Some(Exit::Halt)) => "halt",
            Err(Trap::IllegalInstruction) => "illegal",
            Err(Trap::MisalignedFetch) => "misaligned",
            Err(Trap::MemoryOutOfBounds { .. }) => "oob",
            Err(Trap::OutOfGas) => "gas",
            other => panic!("unexpected {other:?}"),
        };

        // Apply the model's changes to the start state and compare the whole machine.
        let change = |s: &str| {
            let (i, v) = s.split_once(':').unwrap();
            (i.parse::<usize>().unwrap(), v.parse::<u64>().unwrap())
        };
        for (i, v) in items(f[8]).into_iter().map(change) {
            regs[i] = v;
        }
        for (i, v) in items(f[9]).into_iter().map(change) {
            mem[i] = v as u8;
        }
        assert_eq!(out, f[5], "{f:?}");
        assert_eq!(vm.pc().to_string(), f[6], "{f:?}");
        assert_eq!(vm.gas_used().to_string(), f[7], "{f:?}");
        let got: Vec<u64> = (0..32).map(|i| vm.reg(i)).collect();
        assert_eq!(got, regs, "{f:?}");
        assert_eq!(vm.memory(), mem, "{f:?}");
    }
}
