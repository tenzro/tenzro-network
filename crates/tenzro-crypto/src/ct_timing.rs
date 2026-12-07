//! Statistical timing tests for the secret-dependent code this crate owns.
//!
//! The method is dudect's (Reparaz, Balasch and Verbauwhede, "dude, is my code
//! constant time?", 2017): run an operation on inputs of two classes that
//! differ only in the secret, in random order, time each run, and compare the
//! two sets of timings with Welch's t-test. Code whose time does not depend
//! on the secret gives a t statistic near zero. dudect reads |t| above 10 as
//! a leak; so do these tests.
//!
//! A statistic is evidence, not proof, and only for the machine and build it
//! was measured on: the tests are ignored by default and run, in release
//! mode on a quiet machine, by `scripts/verify/ct-crypto.sh`.
//!
//! The harness is in the tree because `dudect-bencher` 0.7.0 (2026-03)
//! depends on `clap` 2, which is unmaintained and brings `atty`
//! (RUSTSEC-2021-0145).
//!
//! ML-DSA and SLH-DSA signing are not measured this way. ML-DSA signing
//! repeats until a candidate passes its rejection checks, so its time varies
//! with the message by design, and a fixed-against-random test reports that
//! variation as a leak.

use std::hint::black_box;
use std::time::Instant;

use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

/// dudect's bound: above it the two classes' timings differ.
const LEAK: f64 = 10.0;

/// Welch's t statistic of two samples.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |x: &[f64]| {
        let n = x.len() as f64;
        let mean = x.iter().sum::<f64>() / n;
        let variance = x.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (mean, variance / n)
    };
    let ((mean_a, var_a), (mean_b, var_b)) = (stats(a), stats(b));
    let spread = (var_a + var_b).sqrt();
    if spread == 0.0 {
        return 0.0;
    }
    (mean_a - mean_b) / spread
}

/// Time `run` on `samples` inputs, each made by `input` for a class chosen at
/// random, and return Welch's t between the classes. One timing covers
/// `repeat` runs, so an operation of a few nanoseconds is not lost in the
/// clock. The slowest twentieth of the timings is dropped: those are
/// interrupts and scheduling, not the operation.
fn measure<I>(
    name: &str,
    samples: usize,
    repeat: usize,
    mut input: impl FnMut(bool, &mut StdRng) -> I,
    mut run: impl FnMut(&I),
) -> f64 {
    let mut rng = StdRng::seed_from_u64(0x7465_6e7a_726f);
    let inputs: Vec<(bool, I)> = (0..samples)
        .map(|_| {
            let class = rng.r#gen::<bool>();
            (class, input(class, &mut rng))
        })
        .collect();
    for (_, i) in inputs.iter().take(samples / 20 + 1) {
        run(i);
    }
    let mut timings: Vec<(bool, f64)> = Vec::with_capacity(samples);
    for (class, i) in &inputs {
        let start = Instant::now();
        for _ in 0..repeat {
            run(black_box(i));
        }
        timings.push((*class, start.elapsed().as_nanos() as f64));
    }
    let mut sorted: Vec<f64> = timings.iter().map(|t| t.1).collect();
    sorted.sort_by(f64::total_cmp);
    let cut = sorted[sorted.len() * 95 / 100];
    let of = |class: bool| -> Vec<f64> {
        timings
            .iter()
            .filter(|t| t.0 == class && t.1 <= cut)
            .map(|t| t.1)
            .collect()
    };
    let (a, b) = (of(false), of(true));
    let t = welch(&a, &b);
    println!(
        "ct-timing {name}: t = {t:+.2} (n = {} + {}, {repeat} runs per timing)",
        a.len(),
        b.len()
    );
    t
}

fn random<const N: usize>(rng: &mut StdRng) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

fn assert_constant(name: &str, t: f64) {
    assert!(
        t.abs() < LEAK,
        "{name}: |t| = {:.2} is at or above {LEAK}: its time depends on the secret",
        t.abs()
    );
}

#[test]
fn welch_is_zero_for_equal_samples_and_large_for_shifted_ones() {
    let a: Vec<f64> = (0..1000).map(|i| 100.0 + (i % 7) as f64).collect();
    let b: Vec<f64> = a.iter().map(|v| v + 5.0).collect();
    assert_eq!(welch(&a, &a), 0.0);
    assert!(welch(&a, &b) < -LEAK);
    assert_eq!(welch(&[1.0, 1.0], &[1.0, 1.0]), 0.0);
}

/// The harness has to be able to see a leak, or a quiet result means nothing:
/// `==` on byte strings stops at the first difference, and that shows.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn the_harness_sees_a_comparison_that_stops_at_the_first_difference() {
    let secret = [0x5Au8; 4096];
    let t = measure(
        "control: == on 4096 bytes, equal against first byte differs",
        20_000,
        8,
        |differs, _| {
            let mut guess = secret;
            if differs {
                guess[0] ^= 1;
            }
            guess
        },
        |guess| {
            black_box(black_box(&secret[..]) == black_box(&guess[..]));
        },
    );
    assert!(
        t.abs() >= LEAK,
        "the harness did not detect a comparison that stops early (|t| = {:.2})",
        t.abs()
    );
}

/// The comparison that decides whether the two ML-KEM implementations agree
/// on a shared secret.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn comparing_shared_secrets_takes_the_same_time_wherever_they_differ() {
    let name = "ml_kem768::secrets_agree, equal against first byte differs";
    let mut rng = StdRng::seed_from_u64(1);
    let secret: [u8; 32] = random(&mut rng);
    let t = measure(
        name,
        200_000,
        64,
        |differs, _| {
            let mut other = secret;
            if differs {
                other[0] ^= 1;
            }
            other
        },
        |other| {
            black_box(crate::ml_kem768::secrets_agree(black_box(&secret), other));
        },
    );
    assert_constant(name, t);

    let name = "ml_kem768::secrets_agree, first against last byte differs";
    let t = measure(
        name,
        200_000,
        64,
        |last, _| {
            let mut other = secret;
            other[if last { 31 } else { 0 }] ^= 1;
            other
        },
        |other| {
            black_box(crate::ml_kem768::secrets_agree(black_box(&secret), other));
        },
    );
    assert_constant(name, t);
}

/// The comparison of a ciphertext and secret pair from each implementation.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn comparing_encapsulations_takes_the_same_time_wherever_the_secrets_differ() {
    let name = "ml_kem768::encapsulations_agree, equal against secret differs";
    let mut rng = StdRng::seed_from_u64(2);
    let ours = Some((random::<1088>(&mut rng), random::<32>(&mut rng)));
    let t = measure(
        name,
        100_000,
        16,
        |differs, _| {
            let mut other = ours;
            if differs {
                other.as_mut().unwrap().1[0] ^= 1;
            }
            other
        },
        |other| {
            black_box(crate::ml_kem768::encapsulations_agree(
                black_box(&ours),
                other,
            ));
        },
    );
    assert_constant(name, t);
}

/// Composite signatures: whether a sender names the account of a key.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn matching_an_account_takes_the_same_time_for_the_right_and_a_wrong_sender() {
    let name = "composite::controls_account, the account against a random sender";
    let mut rng = StdRng::seed_from_u64(3);
    let key: [u8; 64] = random(&mut rng);
    let slot = crate::account_signature::account_slot(&key);
    let t = measure(
        name,
        100_000,
        8,
        |wrong, rng| if wrong { random::<32>(rng) } else { slot },
        |from| {
            black_box(crate::account_signature::controls_account(black_box(&key), from));
        },
    );
    assert_constant(name, t);

    let name = "composite::controls_account, first against last byte differs";
    let t = measure(
        name,
        100_000,
        8,
        |last, _| {
            let mut from = slot;
            from[if last { 31 } else { 0 }] ^= 1;
            from
        },
        |from| {
            black_box(crate::account_signature::controls_account(black_box(&key), from));
        },
    );
    assert_constant(name, t);
}

/// The KEM combiner of the hybrid seal: the key derived from the X25519 and
/// ML-KEM-768 shared secrets.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn the_hybrid_combiner_takes_the_same_time_for_any_shared_secrets() {
    let name = "hybrid_seal::derive, fixed against random shared secrets";
    let mut rng = StdRng::seed_from_u64(4);
    let recipient = crate::hybrid_seal::HybridSecretKey::generate()
        .public()
        .clone();
    let share: [u8; 32] = random(&mut rng);
    let ciphertext: [u8; 1088] = random(&mut rng);
    let t = measure(
        name,
        100_000,
        4,
        |random_secrets, rng| {
            if random_secrets {
                (random::<32>(rng), random::<32>(rng))
            } else {
                ([0u8; 32], [0u8; 32])
            }
        },
        |(dh, kem)| {
            let key =
                crate::hybrid_seal::derive(&recipient, &share, &ciphertext, b"timing", dh, kem);
            let _ = black_box(key);
        },
    );
    assert_constant(name, t);
}

/// ML-KEM-768 decapsulation through both implementations: a ciphertext made
/// for the key against one that is not, which must yield the
/// implicit-rejection secret in the same time.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn decapsulation_takes_the_same_time_for_a_valid_and_a_rejected_ciphertext() {
    let name = "ml_kem768 decapsulate, valid against rejected ciphertext";
    let kem = crate::ml_kem768::EphemeralKem::from_seed_bytes(&[0x42; 64]);
    let t = measure(
        name,
        20_000,
        1,
        |rejected, rng| {
            let (mut ciphertext, _) =
                crate::ml_kem768::encapsulate(kem.encapsulation_key()).expect("a valid key");
            if rejected {
                // One changed byte anywhere makes re-encryption disagree.
                let at = rng.gen_range(0..ciphertext.len());
                ciphertext[at] ^= 1 << rng.gen_range(0..8);
            }
            ciphertext
        },
        |ciphertext| {
            let _ = black_box(kem.decapsulate(ciphertext));
        },
    );
    assert_constant(name, t);
}

/// AES-256-GCM tag rejection, the equality check behind every sealed value.
#[test]
#[ignore = "timing statistics: run scripts/verify/ct-crypto.sh on a quiet machine"]
fn a_wrong_tag_is_rejected_in_the_same_time_wherever_it_differs() {
    let name = "encryption decrypt, tag wrong in its first against its last byte";
    let key = crate::encryption::SymmetricKey::generate();
    let sealed = key.encrypt(&[0x33u8; 256]).expect("encrypts");
    let tag = sealed.len() - 16;
    let t = measure(
        name,
        100_000,
        4,
        |last, _| {
            let mut forged = sealed.clone();
            forged[if last { tag + 15 } else { tag }] ^= 1;
            forged
        },
        |forged| {
            let _ = black_box(key.decrypt(forged).is_err());
        },
    );
    assert_constant(name, t);
}
