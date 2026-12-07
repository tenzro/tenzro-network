//! Signers for tests that submit transactions to a node.
//!
//! An account is spent by its ML-DSA-65 key alone until it enrolls an
//! SLH-DSA key, so a sender needs nothing in chain state before its first
//! transaction.

// Each test crate that includes this module uses only part of it.
#![allow(dead_code)]

use tenzro_crypto::account_signature::testing::TestAccountSigner;

/// A signer from a seed that differs between calls.
pub fn fresh_signer() -> TestAccountSigner {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    TestAccountSigner::new((nanos.wrapping_add(n.wrapping_mul(97)) % 255) as u8 + 1)
}
