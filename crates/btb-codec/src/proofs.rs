//! Kani proofs about the real codec (`scripts/kani.sh`, `docs/FORMAL.md`).
//!
//! `kani::any()` is *every* value of its type, not a sample. Decoders are fed every input up to
//! a small length; `formal/BTB/Codec.lean` covers all lengths for the model.

use crate::{Address, Decode, Encode, Reader};
use alloc::vec::Vec;

/// Every buffer of at most `N` bytes.
fn any_input<const N: usize>(store: &mut [u8; N]) -> &[u8] {
    *store = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    &store[..n]
}

/// Decoding never panics, and whatever decodes re-encodes to the very same bytes: no value has
/// two encodings.
fn canonical<T: Encode + Decode, const N: usize>() {
    let mut store = [0; N];
    let input = any_input(&mut store);
    let v = T::decode(input);
    kani::cover!(v.is_ok());
    if let Ok(v) = v {
        let again = v.encode();
        assert!(again.len() == input.len());
        let i: usize = kani::any();
        kani::assume(i < input.len());
        assert!(again[i] == input[i]);
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn integers_are_canonical() {
    canonical::<u8, 2>();
    canonical::<u32, 5>();
    canonical::<u64, 9>();
    canonical::<i64, 9>();
    canonical::<u128, 17>();
}

#[kani::proof]
#[kani::unwind(36)]
fn addresses_are_canonical() {
    canonical::<Address, 33>();
}

#[kani::proof]
#[kani::unwind(9)]
fn options_and_bools_are_canonical() {
    canonical::<Option<(u16, bool)>, 5>();
}

#[kani::proof]
#[kani::unwind(8)]
fn vectors_are_canonical() {
    canonical::<Vec<bool>, 7>();
}

/// A length prefix is never trusted: `take` and `read_len` accept any request on any input.
#[kani::proof]
#[kani::unwind(9)]
fn reader_never_reads_past_the_end() {
    let mut store = [0; 8];
    let input = any_input(&mut store);
    let max = kani::any();
    let mut r = Reader::new(input, max);
    let n: usize = kani::any();
    match r.take(n) {
        Ok(b) => assert!(b.len() == n && r.remaining() == input.len() - n),
        Err(_) => assert!(n > input.len() && r.remaining() == input.len()),
    }
    if let Ok(len) = r.read_len() {
        assert!(len <= max);
    }
}
