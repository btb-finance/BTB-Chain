//! Post-quantum signatures for account key slots: ML-DSA-44 (FIPS 204).
//!
//! Ed25519 (scheme 0) falls to a large enough quantum computer; ML-DSA does not. An account
//! (`account.rs`) may hold ML-DSA-44 slots: the slot stores
//! `SHA256("btb.key.v1" || 1 || public_key)`, exactly like an Ed25519 slot with scheme byte 1,
//! so the key stays hidden until it first signs. A transaction signed this way sets the scheme in
//! its [`crate::account::AccountAuth`] (the high nibble of the slot byte), and after the body
//! carries `public_key[1312] || signature[2420]` instead of Ed25519's `public_key[32] ||
//! signature[64]`.
//!
//! The signature is ML-DSA-44 over the same `SHA256("btb.tx.sig.v1" || body)` as Ed25519, with
//! the FIPS 204 context string `btb.tx`. Signing is deterministic.
//!
//! Only accounts can use it: validator, channel and feed keys stay Ed25519 (consensus and the
//! threshold keys have no standard post-quantum replacement yet).

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, Seed, Signature, SigningKey, VerifyingKey,
};

use crate::tx::Hash;

/// Scheme byte of ML-DSA-44 in key commitments and [`crate::account::AccountAuth`].
pub const SCHEME_MLDSA44: u8 = 1;
/// Encoded ML-DSA-44 public key.
pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
/// Encoded ML-DSA-44 signature.
pub const MLDSA44_SIGNATURE_BYTES: usize = 2420;
/// FIPS 204 context string of transaction signatures.
const CONTEXT: &[u8] = b"btb.tx";
const KEY_ID_DOMAIN: &[u8] = b"btb.key.pq.v1";

/// An ML-DSA-44 signing key, derived from a 32-byte seed (keep the seed secret).
pub struct PqSigningKey(SigningKey<MlDsa44>);

impl PqSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        PqSigningKey(SigningKey::from_seed(&Seed::from(*seed)))
    }

    /// The encoded public key ([`MLDSA44_PUBLIC_KEY_BYTES`] bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.0.expanded_key().verifying_key().encode().to_vec()
    }

    /// Sign a transaction's signing hash.
    pub fn sign(&self, hash: &Hash) -> Vec<u8> {
        self.0
            .expanded_key()
            .sign_deterministic(hash, CONTEXT)
            .expect("context is shorter than 256 bytes")
            .encode()
            .to_vec()
    }
}

/// Whether `signature` is a valid ML-DSA-44 signature of `hash` by `public_key`.
pub fn verify(public_key: &[u8], hash: &Hash, signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa44>::try_from(public_key),
        EncodedSignature::<MlDsa44>::try_from(signature),
    ) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa44>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(&pk).verify_with_context(hash, CONTEXT, &sig)
}

/// The 32-byte id of a post-quantum key: what a post-quantum transaction shows where an Ed25519
/// one shows its public key (`Transaction::public_key`). It is never an Ed25519 point.
pub fn key_id(scheme: u8, public_key: &[u8]) -> Hash {
    crate::sha256(&[KEY_ID_DOMAIN, &[scheme], public_key])
}

/// The wire sizes of a post-quantum scheme's key and signature, `None` for Ed25519 or unknown.
pub fn sizes(scheme: u8) -> Option<(usize, usize)> {
    (scheme == SCHEME_MLDSA44).then_some((MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SIGNATURE_BYTES))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies() {
        let k = PqSigningKey::from_seed(&[7; 32]);
        let pk = k.public_key();
        assert_eq!(pk.len(), MLDSA44_PUBLIC_KEY_BYTES);
        let h = [1u8; 32];
        let sig = k.sign(&h);
        assert_eq!(sig.len(), MLDSA44_SIGNATURE_BYTES);
        assert!(verify(&pk, &h, &sig));
        assert_eq!(sig, k.sign(&h), "deterministic");
        assert!(!verify(&pk, &[2u8; 32], &sig), "other message");
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&pk, &h, &bad), "flipped bit");
        let other = PqSigningKey::from_seed(&[8; 32]).public_key();
        assert!(!verify(&other, &h, &sig), "other key");
        assert!(!verify(&pk[..100], &h, &sig), "short key");
        assert!(!verify(&pk, &h, &sig[..100]), "short signature");
    }
}

#[cfg(test)]
mod pinned {
    use super::*;

    /// Consensus-critical: every validator must derive the same key and signature bytes. A
    /// library upgrade that changes them fails here instead of splitting the network.
    #[test]
    fn output_is_pinned() {
        let k = PqSigningKey::from_seed(&[7; 32]);
        let pk = k.public_key();
        let sig = k.sign(&[1; 32]);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&crate::sha256(&[&pk])), PK_HASH);
        assert_eq!(hex(&crate::sha256(&[&sig])), SIG_HASH);
    }

    const PK_HASH: &str = "86c769d3b468de487eb9a09f242f7fa0b997a07ef4ded49627e7bf9539f28b62";
    const SIG_HASH: &str = "248b82905ff5438a985d2546396da04ae5daec044fdebb30f55b96a2e8e154b4";
}
