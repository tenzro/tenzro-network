//! Known-answer tests against NIST's ACVP vectors.
//!
//! The lattice and hash-based crates this crate builds on are release
//! candidates or below 1.0 (`ml-kem`, `ml-dsa`, `slh-dsa`, `libcrux-ml-kem`,
//! `libcrux-ml-dsa`). These tests hold each of them to the answers NIST
//! publishes for FIPS 203, 204 and 205, for the parameter sets in use:
//! ML-KEM-768, ML-DSA-65 and SLH-DSA-SHAKE-192s.
//!
//! The vectors are a subset of `usnistgov/ACVP-Server`, copied unchanged into
//! `tests/vectors/acvp`; each file names the commit and the files it is from.
//!
//! Where this crate's own interface can take a vector it is used, so the
//! wrapper is tested too: key generation from a seed, verification, and
//! encapsulation-key checking. Where it cannot, the test calls the crate
//! underneath and says why:
//!
//! - this crate keeps seeds, never expanded private keys, and ACVP's signing
//!   and decapsulation vectors give the expanded key;
//! - this crate signs ML-DSA deterministically and SLH-DSA with randomness
//!   from the OS, and ACVP's randomized vectors supply the randomness.

use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!("{}/tests/vectors/acvp/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let doc: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(doc["commit"].as_str().map(str::len), Some(40), "{path}");
    doc
}

fn tests<'a>(doc: &'a Value, group: &str) -> &'a [Value] {
    let tests = doc[group]["tests"]
        .as_array()
        .unwrap_or_else(|| panic!("no {group} vectors"));
    assert!(!tests.is_empty(), "no {group} vectors");
    tests
}

fn bytes(t: &Value, key: &str) -> Vec<u8> {
    let hex = t[key]
        .as_str()
        .unwrap_or_else(|| panic!("tc {}: no {key}", t["tcId"]));
    hex::decode(hex).unwrap_or_else(|e| panic!("tc {} {key}: {e}", t["tcId"]))
}

fn array<const N: usize>(t: &Value, key: &str) -> [u8; N] {
    bytes(t, key)
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("tc {} {key}: {} bytes, not {N}", t["tcId"], v.len()))
}

fn passes(t: &Value) -> bool {
    t["testPassed"]
        .as_bool()
        .unwrap_or_else(|| panic!("tc {}: no testPassed", t["tcId"]))
}

/// Run `check` on every vector of `group` and fail naming the ones it
/// returns false for.
fn each(doc: &Value, group: &str, mut check: impl FnMut(&Value) -> bool) {
    let failed: Vec<String> = tests(doc, group)
        .iter()
        .filter(|t| !check(t))
        .map(|t| format!("tc {} ({})", t["tcId"], t["reason"].as_str().unwrap_or("")))
        .collect();
    assert!(failed.is_empty(), "{group}: wrong answer for {failed:?}");
}

/// FIPS 203, ML-KEM-768.
mod ml_kem_768 {
    use super::*;
    use ml_kem::kem::Decapsulate;
    use ml_kem::{B32, Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
    use tenzro_crypto::ml_kem768::EphemeralKem;

    const FILE: &str = "ml-kem-768.json";

    #[allow(deprecated)] // ACVP gives the expanded key; ml-kem prefers seeds.
    fn rustcrypto_expanded(dk: &[u8; 2400]) -> Option<DecapsulationKey<MlKem768>> {
        DecapsulationKey::<MlKem768>::from_expanded(&(*dk).into()).ok()
    }

    /// `ML-KEM.KeyGen_internal(d, z)`: the encapsulation key through this
    /// crate (which derives it in both implementations and refuses a
    /// disagreement), and the expanded decapsulation key from each.
    #[test]
    fn key_generation() {
        each(&vectors(FILE), "keyGen", |t| {
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&bytes(t, "d"));
            seed[32..].copy_from_slice(&bytes(t, "z"));
            let (ek, dk) = (bytes(t, "ek"), bytes(t, "dk"));

            let ours = EphemeralKem::from_seed_bytes(&seed);
            let libcrux = libcrux_ml_kem::mlkem768::generate_key_pair(seed);
            let rustcrypto = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed));
            #[allow(deprecated)]
            let rustcrypto_dk = {
                use ml_kem::ExpandedKeyEncoding;
                rustcrypto.to_expanded_bytes()
            };
            ours.encapsulation_key() == ek
                && libcrux.pk()[..] == ek[..]
                && libcrux.sk()[..] == dk[..]
                && rustcrypto_dk[..] == dk[..]
        });
    }

    /// `ML-KEM.Encaps_internal(ek, m)` in each implementation. This crate's
    /// `encapsulate` draws `m` itself, so the fixed `m` goes to the crates.
    #[test]
    fn encapsulation() {
        each(&vectors(FILE), "encapsulation", |t| {
            let (ek, m) = (array::<1184>(t, "ek"), array::<32>(t, "m"));
            let (c, k) = (bytes(t, "c"), bytes(t, "k"));

            let key = libcrux_ml_kem::mlkem768::MlKem768PublicKey::from(ek);
            let (lc, lk) = libcrux_ml_kem::mlkem768::encapsulate(&key, m);
            let key = EncapsulationKey::<MlKem768>::new(&ek.into()).expect("a valid key");
            let (rc, rk) = key.encapsulate_deterministic(&B32::from(m));
            lc.as_slice()[..] == c[..]
                && lk[..] == k[..]
                && rc.as_slice() == c
                && rk.as_slice() == k
        });
    }

    /// `ML-KEM.Decaps_internal(dk, c)`, including the modified ciphertexts
    /// that must yield the implicit-rejection secret, in each implementation.
    /// This crate decapsulates from a seed and ACVP gives the expanded key.
    #[test]
    fn decapsulation() {
        each(&vectors(FILE), "decapsulation", |t| {
            let (dk, c) = (array::<2400>(t, "dk"), array::<1088>(t, "c"));
            let k = bytes(t, "k");

            let key = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::from(dk);
            let ct = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::from(c);
            let libcrux = libcrux_ml_kem::mlkem768::decapsulate(&key, &ct);

            let key = rustcrypto_expanded(&dk).expect("a valid key");
            let mut ct: Ciphertext<MlKem768> = Default::default();
            AsMut::<[u8]>::as_mut(&mut ct).copy_from_slice(&c);
            libcrux[..] == k[..] && key.decapsulate(&ct).as_slice() == k
        });
    }

    /// The encapsulation key check of FIPS 203 section 7.2 (every coefficient
    /// reduced modulo q), through this crate: it refuses to encapsulate to a
    /// key that fails it.
    #[test]
    fn encapsulation_key_check() {
        each(&vectors(FILE), "encapsulationKeyCheck", |t| {
            tenzro_crypto::ml_kem768::encapsulate(&bytes(t, "ek")).is_ok() == passes(t)
        });
    }

    /// The decapsulation key check of FIPS 203 section 7.3 (the stored hash
    /// of the encapsulation key), in each implementation.
    #[test]
    fn decapsulation_key_check() {
        each(&vectors(FILE), "decapsulationKeyCheck", |t| {
            let dk = array::<2400>(t, "dk");
            let key = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::from(dk);
            let ct = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::from([0u8; 1088]);
            let libcrux = libcrux_ml_kem::mlkem768::validate_private_key(&key, &ct);
            libcrux == passes(t) && rustcrypto_expanded(&dk).is_some() == passes(t)
        });
    }
}

/// FIPS 204, ML-DSA-65.
mod ml_dsa_65 {
    use super::*;
    use libcrux_ml_dsa::ml_dsa_65 as libcrux;
    use ml_dsa::{B32, ExpandedSigningKey, MlDsa65, SigningKey};
    use tenzro_crypto::pq::{MlDsaSigningKey, ml_dsa_verify};

    const FILE: &str = "ml-dsa-65.json";

    /// The signature each implementation makes with the expanded key `sk`.
    /// `rnd` is all zeros for the deterministic variant.
    fn sign(t: &Value, rnd: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let (sk, msg, ctx) = (
            array::<4032>(t, "sk"),
            bytes(t, "message"),
            bytes(t, "context"),
        );

        let key = libcrux::MLDSA65SigningKey::new(sk);
        let lc = libcrux::sign(&key, &msg, &ctx, rnd).expect("libcrux signs");

        #[allow(deprecated)] // ACVP gives the expanded key; ml-dsa prefers seeds.
        let key = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk.into());
        // FIPS 204 Algorithm 2: M' = 0 || |ctx| || ctx || M.
        let rc = key.sign_internal(&[&[0], &[ctx.len() as u8], &ctx, &msg], &B32::from(rnd));
        (lc.as_ref().to_vec(), rc.encode().to_vec())
    }

    /// `ML-DSA.KeyGen_internal(seed)`: the public key through this crate, and
    /// both keys from each implementation.
    #[test]
    fn key_generation() {
        each(&vectors(FILE), "keyGen", |t| {
            let seed = array::<32>(t, "seed");
            let (pk, sk) = (bytes(t, "pk"), bytes(t, "sk"));

            let ours = MlDsaSigningKey::from_seed(&seed).expect("a 32-byte seed");
            let lc = libcrux::generate_key_pair(seed);
            let rc = SigningKey::<MlDsa65>::from_seed(&B32::from(seed));
            #[allow(deprecated)]
            let rc_sk = rc.expanded_key().to_expanded();
            ours.verifying_key_bytes() == pk
                && lc.verification_key.as_ref()[..] == pk[..]
                && lc.signing_key.as_ref()[..] == sk[..]
                && rc_sk[..] == sk[..]
        });
    }

    /// `ML-DSA.Sign` with the deterministic variant, the one this crate
    /// signs with.
    #[test]
    fn deterministic_signing() {
        each(&vectors(FILE), "sigGenDeterministic", |t| {
            let (lc, rc) = sign(t, [0; 32]);
            let expected = bytes(t, "signature");
            lc == expected && rc == expected
        });
    }

    /// `ML-DSA.Sign` with the randomness the vector supplies.
    #[test]
    fn randomized_signing() {
        each(&vectors(FILE), "sigGenRandomized", |t| {
            let (lc, rc) = sign(t, array::<32>(t, "rnd"));
            let expected = bytes(t, "signature");
            lc == expected && rc == expected
        });
    }

    /// `ML-DSA.Verify` through this crate, which accepts only what both
    /// implementations accept: valid signatures, and ones with a modified
    /// message, commitment, response or hint.
    #[test]
    fn verification() {
        each(&vectors(FILE), "sigVer", |t| {
            let verdict = ml_dsa_verify(
                &bytes(t, "pk"),
                &bytes(t, "context"),
                &bytes(t, "message"),
                &bytes(t, "signature"),
            );
            verdict.is_ok() == passes(t)
        });
    }
}

/// FIPS 205, SLH-DSA-SHAKE-192s.
mod slh_dsa_shake_192s {
    use super::*;
    use slh_dsa::{Shake192s, SigningKey};
    use tenzro_crypto::slh_dsa::{SlhDsaSigningKey, slh_dsa_verify};

    const FILE: &str = "slh-dsa-shake-192s.json";

    fn sign(t: &Value, randomness: Option<&[u8]>) -> Vec<u8> {
        let key = SigningKey::<Shake192s>::try_from(&bytes(t, "sk")[..]).expect("a secret key");
        key.try_sign_with_context(&bytes(t, "message"), &bytes(t, "context"), randomness)
            .expect("slh-dsa signs")
            .to_bytes()
            .to_vec()
    }

    /// `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` in `slh-dsa`, and the
    /// same key read back through this crate.
    #[test]
    fn key_generation() {
        each(&vectors(FILE), "keyGen", |t| {
            let (sk, pk) = (bytes(t, "sk"), bytes(t, "pk"));
            let made = SigningKey::<Shake192s>::slh_keygen_internal(
                &bytes(t, "skSeed"),
                &bytes(t, "skPrf"),
                &bytes(t, "pkSeed"),
            );
            let ours = SlhDsaSigningKey::from_secret_bytes(&sk).expect("a 96-byte key");
            made.to_bytes()[..] == sk[..]
                && ours.secret_bytes() == sk
                && ours.verifying_key_bytes() == pk
        });
    }

    /// `slh_sign` with no added randomness. This crate always adds
    /// randomness from the OS, so the fixed input goes to `slh-dsa`.
    #[test]
    fn deterministic_signing() {
        each(&vectors(FILE), "sigGenDeterministic", |t| {
            sign(t, None) == bytes(t, "signature")
        });
    }

    /// `slh_sign` with the randomness the vector supplies: the hedged
    /// variant this crate signs with.
    #[test]
    fn randomized_signing() {
        each(&vectors(FILE), "sigGenRandomized", |t| {
            sign(t, Some(&bytes(t, "additionalRandomness"))) == bytes(t, "signature")
        });
    }

    /// `slh_verify` through this crate: valid signatures, ones with a
    /// modified message, R, FORS or hypertree part, and ones of the wrong
    /// length.
    #[test]
    fn verification() {
        each(&vectors(FILE), "sigVer", |t| {
            let verdict = slh_dsa_verify(
                &bytes(t, "pk"),
                &bytes(t, "context"),
                &bytes(t, "message"),
                &bytes(t, "signature"),
            );
            verdict.is_ok() == passes(t)
        });
    }
}
