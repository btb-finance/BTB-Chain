//! Post-quantum (ML-DSA-44) keys in account slots.

mod support;
use btb_chain::account::{
    key_commitment, scheme_commitment, AccountAuth, AccountInvalid, AccountOp, Slot, SCHEME_MLDSA44,
};
use btb_chain::channel::ChannelOp;
use btb_chain::feeds::FeedOp;
use btb_chain::pq::{PqSigningKey, MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SIGNATURE_BYTES};
use btb_chain::*;
use btb_codec::Encode;
use btb_runtime::MemKv;
use support::*;

type Addr = [u8; 32];
const FUND: u64 = 1_000_000 * UNITS_PER_BTB;

fn pq(seed: u8) -> PqSigningKey {
    PqSigningKey::from_seed(&[seed; 32])
}

fn commit(k: &PqSigningKey) -> [u8; 32] {
    scheme_commitment(SCHEME_MLDSA44, &k.public_key())
}

fn slot(k: &PqSigningKey, admin: bool, rotate: bool) -> Slot {
    Slot {
        commitment: commit(k),
        admin,
        rotate,
    }
}

fn body(net: &Net<MemKv>, account: Addr, slot: u8, next: Option<[u8; 32]>, kind: TxKind) -> TxBody {
    TxBody {
        chain_id: CHAIN_ID,
        nonce: net.state.nonce(&account).unwrap(),
        relayer: None,
        session: None,
        account: Some(AccountAuth {
            account,
            slot,
            scheme: SCHEME_MLDSA44,
            next,
        }),
        kind,
    }
}

fn as_pq(
    net: &Net<MemKv>,
    k: &PqSigningKey,
    account: Addr,
    slot: u8,
    next: Option<[u8; 32]>,
    kind: TxKind,
) -> Transaction {
    Transaction::sign_pq(body(net, account, slot, next, kind), k)
}

struct W {
    net: Net<MemKv>,
    alice: Wallet,
    bob: Wallet,
}

fn world() -> W {
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let net = Net::new(MemKv::new(), &genesis(&[&alice, &bob], FUND));
    W { net, alice, bob }
}

/// Alice (an Ed25519 key) creates an account whose only slots are post-quantum.
fn create(w: &mut W, slots: Vec<Slot>, fund: u64) -> Addr {
    let tx = w
        .alice
        .sign(TxKind::Account(AccountOp::Create { slots, fund }));
    let r = w.net.run(vec![tx]);
    ok(&r[0]);
    r[0].output.clone().try_into().unwrap()
}

fn status(r: &[Receipt]) -> &Status {
    &r[0].status
}

#[test]
fn a_post_quantum_account_spends_and_pays_the_extra_gas() {
    let mut w = world();
    let k = pq(10);
    let id = create(&mut w, vec![slot(&k, true, false)], 1_000 * UNITS_PER_BTB);
    let to = w.bob.addr();
    let (before_to, before_id) = (w.net.bal(&to), w.net.bal(&id));

    let tx = as_pq(&w.net, &k, id, 0, None, TxKind::Transfer { to, amount: 5 });
    assert!(tx.verify_signature());
    assert_eq!(tx.intrinsic_gas(), TRANSFER_GAS + PQ_SIG_GAS);
    let r = w.net.run(vec![tx]);
    ok(&r[0]);
    assert_eq!(r[0].gas_used, TRANSFER_GAS + PQ_SIG_GAS);
    assert_eq!(w.net.bal(&to), before_to + 5);
    assert_eq!(w.net.bal(&id), before_id - 5 - r[0].fee);
    assert_eq!(w.net.state.nonce(&id).unwrap(), 1);
    assert_eq!(
        w.net.state.total_supply().unwrap(),
        u128::from(TOTAL_SUPPLY)
    );
}

#[test]
fn wire_format_round_trips_and_ed25519_is_unchanged() {
    let w = world();
    let k = pq(10);
    let tx = as_pq(
        &w.net,
        &k,
        [9; 32],
        3,
        Some([8; 32]),
        TxKind::Transfer {
            to: [1; 32],
            amount: 2,
        },
    );
    let bytes = tx.encode();
    let body_len = tx.body.encode().len();
    assert_eq!(
        bytes.len(),
        body_len + MLDSA44_PUBLIC_KEY_BYTES + MLDSA44_SIGNATURE_BYTES
    );
    let back = Transaction::decode(&bytes).unwrap();
    assert_eq!(back, tx);
    assert!(back.verify_signature());
    assert_eq!(back.id(), tx.id());

    // The slot byte carries the scheme in its high nibble; slot 3 with scheme 1 is 0x13.
    let mut ed = tx.body.clone();
    ed.account.as_mut().unwrap().scheme = 0;
    let (pq_body, ed_body) = (tx.body.encode(), ed.encode());
    let diff: Vec<usize> = (0..pq_body.len())
        .filter(|&i| pq_body[i] != ed_body[i])
        .collect();
    assert_eq!(diff.len(), 1);
    assert_eq!((pq_body[diff[0]], ed_body[diff[0]]), (0x13, 0x03));

    // An unknown scheme cannot be sized, so it does not decode.
    let mut bad = bytes.clone();
    bad[diff[0]] = 0x23;
    assert_eq!(Transaction::decode(&bad), Err(TxError::BadScheme(2)));
    // Truncated signature.
    assert!(Transaction::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn forged_or_mismatched_signatures_are_invalid() {
    let mut w = world();
    let k = pq(10);
    let id = create(&mut w, vec![slot(&k, true, false)], 1_000 * UNITS_PER_BTB);
    let to = w.bob.addr();

    // A flipped signature bit.
    let mut tx = as_pq(&w.net, &k, id, 0, None, TxKind::Transfer { to, amount: 1 });
    tx.pq.as_mut().unwrap().signature[50] ^= 1;
    assert_eq!(
        status(&w.net.run(vec![tx])),
        &Status::Invalid(Invalid::BadSignature)
    );
    assert_eq!(
        w.net.state.nonce(&id).unwrap(),
        0,
        "an invalid transaction uses no nonce"
    );

    // Another post-quantum key: signs fine but is not the slot's key.
    let tx = as_pq(
        &w.net,
        &pq(11),
        id,
        0,
        None,
        TxKind::Transfer { to, amount: 1 },
    );
    assert!(tx.verify_signature());
    assert_eq!(
        status(&w.net.run(vec![tx])),
        &Status::Invalid(Invalid::Account(AccountInvalid::WrongKey))
    );

    // A shown key id that does not belong to the key is refused.
    let mut tx = as_pq(&w.net, &k, id, 0, None, TxKind::Transfer { to, amount: 1 });
    tx.public_key = [7; 32];
    assert!(!tx.verify_signature());

    // An Ed25519 key cannot pose as scheme 1, and vice versa: the scheme is part of the
    // commitment and of the signed body.
    let ed = SigningKey::from_bytes(&[10; 32]);
    let id2 = create(
        &mut w,
        vec![Slot {
            commitment: key_commitment(&ed.verifying_key().to_bytes()),
            admin: true,
            rotate: false,
        }],
        UNITS_PER_BTB,
    );
    let tx = as_pq(&w.net, &k, id2, 0, None, TxKind::Transfer { to, amount: 1 });
    assert_eq!(
        status(&w.net.run(vec![tx])),
        &Status::Invalid(Invalid::Account(AccountInvalid::WrongKey))
    );
    let mut b = body(&w.net, id, 0, None, TxKind::Transfer { to, amount: 1 });
    b.account.as_mut().unwrap().scheme = 0;
    let tx = Transaction::sign(b, &ed);
    assert_eq!(
        status(&w.net.run(vec![tx])),
        &Status::Invalid(Invalid::Account(AccountInvalid::WrongKey))
    );
}

#[test]
fn a_rotating_post_quantum_key_signs_once() {
    let mut w = world();
    let (k0, k1, k2) = (pq(10), pq(11), pq(12));
    let id = create(&mut w, vec![slot(&k0, true, true)], 1_000 * UNITS_PER_BTB);
    let to = w.bob.addr();

    let tx = as_pq(
        &w.net,
        &k0,
        id,
        0,
        Some(commit(&k1)),
        TxKind::Transfer { to, amount: 1 },
    );
    ok(&w.net.run(vec![tx])[0]);
    assert_eq!(
        w.net.state.account(&id).unwrap().unwrap().slots[0].commitment,
        commit(&k1)
    );

    let again = as_pq(
        &w.net,
        &k0,
        id,
        0,
        Some(commit(&k2)),
        TxKind::Transfer { to, amount: 1 },
    );
    assert_eq!(
        status(&w.net.run(vec![again])),
        &Status::Invalid(Invalid::Account(AccountInvalid::WrongKey))
    );
    let tx = as_pq(
        &w.net,
        &k1,
        id,
        0,
        Some(commit(&k2)),
        TxKind::Transfer { to, amount: 1 },
    );
    ok(&w.net.run(vec![tx])[0]);
}

#[test]
fn ed25519_only_operations_are_refused() {
    let mut w = world();
    let k = pq(10);
    let id = create(&mut w, vec![slot(&k, true, false)], 1_000 * UNITS_PER_BTB);
    for kind in [
        TxKind::Channel(ChannelOp::Open {
            payee: [4; 32],
            deposit: 5,
            expiry_blocks: 9,
        }),
        TxKind::Feed(FeedOp::Join { feed: 0 }),
        TxKind::RegisterValidator {
            consensus_key: [1; 32],
            network_addr: vec![],
        },
        TxKind::Stake {
            validator: [1; 32],
            amount: 1,
        },
    ] {
        let tx = as_pq(&w.net, &k, id, 0, None, kind);
        assert_eq!(
            status(&w.net.run(vec![tx])),
            &Status::Invalid(Invalid::Account(AccountInvalid::SchemeNotAllowed))
        );
    }
    // The account can still manage itself, for example move to a new post-quantum key.
    let k2 = pq(11);
    let tx = as_pq(
        &w.net,
        &k,
        id,
        0,
        None,
        TxKind::Account(AccountOp::SetSlots {
            slots: vec![slot(&k2, true, false)],
        }),
    );
    ok(&w.net.run(vec![tx])[0]);
    let tx = as_pq(
        &w.net,
        &k2,
        id,
        0,
        None,
        TxKind::Transfer {
            to: w.bob.addr(),
            amount: 1,
        },
    );
    ok(&w.net.run(vec![tx])[0]);
    let _ = &w.alice;
}

#[test]
fn state_holds_only_the_commitment() {
    let mut w = world();
    let k = pq(10);
    let pk = k.public_key();
    let id = create(&mut w, vec![slot(&k, true, false)], UNITS_PER_BTB);
    let rec = w.net.state.account(&id).unwrap().unwrap();
    assert_eq!(rec.slots[0].commitment, commit(&k));
    assert_ne!(rec.slots[0].commitment.to_vec(), pk[..32].to_vec());
}
