//! SLH-DSA (FIPS 205), the stateless hash-based signature.
//!
//! Tenzro's authority is ML-DSA-65, which rests on a module lattice (see
//! [`crate::pq`]). SLH-DSA rests on a hash function alone. It is the required
//! second leg where a key lives for years and signs rarely (validator
//! registration, an identity root, a bridge signer, a release key), so that
//! an advance against lattices alone forges nothing under such a key.
//!
//! # Parameter set
//!
//! **SLH-DSA-SHAKE-192s** (FIPS 205 section 11, Table 2): NIST security
//! category 3, the category of the ML-DSA-65 leg it stands beside, so the
//! hash-based leg is not the weaker one. The public key is 48 bytes, the
//! secret key 96 bytes and a signature 16224 bytes.
//!
//! - `s` ("small") over `f` ("fast"): signatures are less than half the size
//!   (16224 against 35664 bytes) and verify faster; the price is slow
//!   signing (seconds), which a key that signs a release or a catalogue entry
//!   a few times a year does not notice.
//! - SHAKE over SHA2: one primitive (SHAKE256) for every hash in the scheme,
//!   and the one the rest of the post-quantum stack already uses.
//! - 192 over 128: category 1 would be the weakest link of a signature whose
//!   other legs are category 3; 256 doubles the signature for no leg to match.
//!
//! The scheme is not a fit for anything signed often or sent often: consensus
//! votes and session signatures carry ML-DSA-65 alone, and an ordinary
//! account adds this leg only if it chooses to (see
//! [`crate::account_signature`]).
//!
//! # Context strings
//!
//! Every signature is made and checked under a FIPS 205 context string (at
//! most 255 bytes), a protocol constant from [`context`]. A signature made
//! under one context does not verify under any other.
//!
//! # Signing
//!
//! Signing is the hedged variant of FIPS 205 `slh_sign`: fresh randomness
//! from the OS goes into each signature, as the standard recommends, so a
//! fault during signing does not repeat. A failing OS random source stops
//! the signature, as it stops key generation.
//!
//! # Persistence
//!
//! [`SlhDsaSigningKey`] holds the 96-byte FIPS 205 secret key in `Zeroizing`,
//! so `Drop` wipes it; the keystore seals it at rest. No TPM signs SLH-DSA,
//! so the release holder's key is a file instead: one line of hex
//! ([`SlhDsaSigningKey::secret_hex`]), written owner-only by
//! `tenzro release slh-dsa keygen`.

use crate::error::{CryptoError, Result};
use getrandom_0_4::{SysRng, rand_core::UnwrapErr};
use slh_dsa::{Shake192s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// The parameter set, by its FIPS 205 name.
pub const SLH_DSA_PARAMETER_SET: &str = "SLH-DSA-SHAKE-192s";
/// Public key length (FIPS 205 Table 2): `PK.seed || PK.root`.
pub const SLH_DSA_PK_LEN: usize = 48;
/// Secret key length (FIPS 205 Table 2): `SK.seed || SK.prf || PK.seed || PK.root`.
pub const SLH_DSA_SK_LEN: usize = 96;
/// Signature length (FIPS 205 Table 2).
pub const SLH_DSA_SIG_LEN: usize = 16224;
/// Longest context string FIPS 205 allows.
pub const SLH_DSA_MAX_CONTEXT_LEN: usize = 255;
/// The security parameter `n` in bytes: the length of the signing randomness.
const N: usize = 24;
/// Length in bytes of each of the three FIPS 205 key generation seeds
/// (`SK.seed`, `SK.prf`, `PK.seed`).
pub const SLH_DSA_SEED_LEN: usize = N;

/// Context strings, one per protocol that signs with SLH-DSA.
pub mod context {
    /// The hash-based leg on the release key's documents of the update
    /// metadata (`targets` and `libraries`); the signed bytes start with the
    /// document's own domain.
    pub const UPDATE_METADATA: &[u8] = b"tenzro/update/slh-dsa";
}

/// An SLH-DSA-SHAKE-192s signing key (private).
#[derive(Clone)]
pub struct SlhDsaSigningKey {
    secret: Zeroizing<[u8; SLH_DSA_SK_LEN]>,
    verifying_key_bytes: Vec<u8>,
}

impl SlhDsaSigningKey {
    /// Generates a fresh key pair from the host OS random source.
    pub fn generate() -> Self {
        Self::from_inner(&SigningKey::<Shake192s>::new(&mut UnwrapErr(SysRng)))
    }

    /// Rebuilds a signing key from its 96-byte FIPS 205 secret key.
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self> {
        Ok(Self::from_inner(&inner_key(secret)?))
    }

    /// The key FIPS 205 `slh_keygen_internal` makes from the seeds `SK.seed`,
    /// `SK.prf` and `PK.seed`: the same seeds always give the same key pair.
    /// For a key derived from a hardware root rather than stored.
    pub fn from_seeds(
        sk_seed: &[u8; SLH_DSA_SEED_LEN],
        sk_prf: &[u8; SLH_DSA_SEED_LEN],
        pk_seed: &[u8; SLH_DSA_SEED_LEN],
    ) -> Self {
        Self::from_inner(&SigningKey::<Shake192s>::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        ))
    }

    fn from_inner(key: &SigningKey<Shake192s>) -> Self {
        let bytes = Zeroizing::new(key.to_bytes());
        let mut secret = Zeroizing::new([0u8; SLH_DSA_SK_LEN]);
        secret.copy_from_slice(&bytes[..]);
        let verifying_key: &VerifyingKey<Shake192s> = key.as_ref();
        Self {
            secret,
            verifying_key_bytes: verifying_key.to_bytes().to_vec(),
        }
    }

    /// The public key (48 bytes).
    pub fn verifying_key_bytes(&self) -> &[u8] {
        &self.verifying_key_bytes
    }

    /// The 96-byte secret key, for the keystore. **Treat as secret.**
    pub fn secret_bytes(&self) -> &[u8] {
        self.secret.as_ref()
    }

    /// The secret key as hex, the one line a key file holds. **Treat as
    /// secret.** The string is wiped when dropped.
    pub fn secret_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.secret[..]))
    }

    /// Rebuilds a signing key from the content of a key file: the hex of
    /// [`Self::secret_hex`], with or without surrounding whitespace. Takes
    /// the text to wipe it.
    pub fn from_secret_hex(text: String) -> Result<Self> {
        let text = Zeroizing::new(text);
        let mut secret = Zeroizing::new([0u8; SLH_DSA_SK_LEN]);
        hex::decode_to_slice(text.trim(), &mut secret[..]).map_err(|_| {
            CryptoError::InvalidSecretKey(format!(
                "an {SLH_DSA_PARAMETER_SET} key file holds {} hex characters",
                2 * SLH_DSA_SK_LEN
            ))
        })?;
        Self::from_secret_bytes(&secret[..])
    }

    /// Signs `msg` under the context string `ctx` and returns the encoded
    /// signature (16224 bytes). Slow by design of the parameter set: seconds,
    /// not milliseconds.
    ///
    /// `ctx` is always a protocol constant, never caller input, so its length
    /// bound is an invariant of the program rather than a runtime condition.
    ///
    /// # Errors
    ///
    /// `CryptoError::Other` if the OS random source fails.
    pub fn sign(&self, ctx: &'static [u8], msg: &[u8]) -> Result<Vec<u8>> {
        assert!(
            ctx.len() <= SLH_DSA_MAX_CONTEXT_LEN,
            "SLH-DSA context string longer than 255 bytes"
        );
        let key = inner_key(&self.secret[..])?;
        let mut randomness = Zeroizing::new([0u8; N]);
        getrandom::fill(randomness.as_mut())
            .map_err(|e| CryptoError::Other(format!("OS random source: {e}")))?;
        let signature = key
            .try_sign_with_context(msg, ctx, Some(&randomness[..]))
            .map_err(|_| CryptoError::Other("SLH-DSA signing".to_string()))?;
        Ok(signature.to_bytes().to_vec())
    }
}

fn inner_key(secret: &[u8]) -> Result<SigningKey<Shake192s>> {
    if secret.len() != SLH_DSA_SK_LEN {
        return Err(CryptoError::InvalidSecretKey(format!(
            "an {SLH_DSA_PARAMETER_SET} secret key is {SLH_DSA_SK_LEN} bytes, got {}",
            secret.len()
        )));
    }
    SigningKey::<Shake192s>::try_from(secret).map_err(|_| {
        CryptoError::InvalidSecretKey(format!("not an {SLH_DSA_PARAMETER_SET} secret key"))
    })
}

/// Verifies an SLH-DSA-SHAKE-192s signature made under the context string
/// `ctx`.
///
/// # Errors
///
/// - `CryptoError::InvalidPublicKey` if `vk_bytes` is not 48 bytes.
/// - `CryptoError::InvalidSignature` if `sig_bytes` is not 16224 bytes or
///   `ctx` is longer than 255 bytes.
/// - `CryptoError::VerificationFailed` if the signature is well-formed but
///   does not bind `(ctx, msg)` to `vk_bytes`.
pub fn slh_dsa_verify(vk_bytes: &[u8], ctx: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<()> {
    if vk_bytes.len() != SLH_DSA_PK_LEN {
        return Err(CryptoError::InvalidPublicKey(format!(
            "an {SLH_DSA_PARAMETER_SET} public key is {SLH_DSA_PK_LEN} bytes, got {}",
            vk_bytes.len()
        )));
    }
    if sig_bytes.len() != SLH_DSA_SIG_LEN {
        return Err(CryptoError::InvalidSignature(format!(
            "an {SLH_DSA_PARAMETER_SET} signature is {SLH_DSA_SIG_LEN} bytes, got {}",
            sig_bytes.len()
        )));
    }
    if ctx.len() > SLH_DSA_MAX_CONTEXT_LEN {
        return Err(CryptoError::InvalidSignature(
            "SLH-DSA context string longer than 255 bytes".to_string(),
        ));
    }
    let key = VerifyingKey::<Shake192s>::try_from(vk_bytes).map_err(|_| {
        CryptoError::InvalidPublicKey(format!("not an {SLH_DSA_PARAMETER_SET} public key"))
    })?;
    let signature = Signature::<Shake192s>::try_from(sig_bytes).map_err(|_| {
        CryptoError::InvalidSignature(format!("not an {SLH_DSA_PARAMETER_SET} signature"))
    })?;
    key.try_verify_with_context(msg, ctx, &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    const CTX: &[u8] = b"tenzro/test/slh-dsa";
    const OTHER_CTX: &[u8] = b"tenzro/test/slh-dsa-other";
    const MSG: &[u8] = b"the release a long-lived key vouches for";

    /// `PK.root` of the key FIPS 205 `slh_keygen_internal` makes from the
    /// seeds of [`fixed_key`], as this implementation computed it when the
    /// module was written. Not a NIST vector: it pins the parameter set, the
    /// hash and the encoding against a silent change.
    const PINNED_PK_ROOT: &str = "eb247f955d8eca24a5860536c56b2c4d1e8d8e835eb27d2d";

    /// The key of FIPS 205 `slh_keygen_internal` for the seeds `SK.seed =
    /// 0x00..=0x17`, `SK.prf = 0x18..=0x2f`, `PK.seed = 0x30..=0x47`.
    fn fixed_key() -> SlhDsaSigningKey {
        let seeds: Vec<u8> = (0u8..72).collect();
        let inner = SigningKey::<Shake192s>::slh_keygen_internal(
            &seeds[..24],
            &seeds[24..48],
            &seeds[48..],
        );
        SlhDsaSigningKey::from_inner(&inner)
    }

    /// One key and one signature for the whole module: a signature takes
    /// seconds.
    fn signed() -> &'static (SlhDsaSigningKey, Vec<u8>) {
        static SIGNED: OnceLock<(SlhDsaSigningKey, Vec<u8>)> = OnceLock::new();
        SIGNED.get_or_init(|| {
            let key = fixed_key();
            let sig = key.sign(CTX, MSG).unwrap();
            (key, sig)
        })
    }

    #[test]
    fn lengths_are_those_of_fips_205_table_2() {
        let (key, sig) = signed();
        assert_eq!(key.verifying_key_bytes().len(), SLH_DSA_PK_LEN);
        assert_eq!(key.secret_bytes().len(), SLH_DSA_SK_LEN);
        assert_eq!(sig.len(), SLH_DSA_SIG_LEN);
    }

    /// The secret key is `SK.seed || SK.prf || PK.seed || PK.root` and the
    /// public key its last two parts, as FIPS 205 section 9.1 lays them out.
    #[test]
    fn key_generation_from_fixed_seeds_gives_the_pinned_key() {
        let key = fixed_key();
        let seeds: Vec<u8> = (0u8..72).collect();
        assert_eq!(&key.secret_bytes()[..72], &seeds[..]);
        assert_eq!(&key.secret_bytes()[48..], key.verifying_key_bytes());
        assert_eq!(&key.verifying_key_bytes()[..24], &seeds[48..]);
        assert_eq!(
            hex::encode(&key.verifying_key_bytes()[24..]),
            PINNED_PK_ROOT
        );
    }

    /// The same three seeds give the same key pair, the secret key holds
    /// them in the FIPS 205 order, and the key signs for its public key.
    #[test]
    fn the_same_seeds_give_the_same_key_and_it_signs() {
        let seeds: Vec<u8> = (0u8..72).collect();
        let part = |i: usize| -> [u8; SLH_DSA_SEED_LEN] {
            seeds[i * SLH_DSA_SEED_LEN..(i + 1) * SLH_DSA_SEED_LEN]
                .try_into()
                .unwrap()
        };
        let a = SlhDsaSigningKey::from_seeds(&part(0), &part(1), &part(2));
        let b = SlhDsaSigningKey::from_seeds(&part(0), &part(1), &part(2));
        assert_eq!(a.verifying_key_bytes(), b.verifying_key_bytes());
        assert_eq!(a.secret_bytes(), b.secret_bytes());
        assert_eq!(&a.secret_bytes()[..72], &seeds[..]);
        assert_eq!(a.verifying_key_bytes(), fixed_key().verifying_key_bytes());
        let other = SlhDsaSigningKey::from_seeds(&part(1), &part(1), &part(2));
        assert_ne!(a.verifying_key_bytes(), other.verifying_key_bytes());
        let sig = a.sign(CTX, MSG).unwrap();
        assert!(slh_dsa_verify(b.verifying_key_bytes(), CTX, MSG, &sig).is_ok());
        assert!(slh_dsa_verify(other.verifying_key_bytes(), CTX, MSG, &sig).is_err());
    }

    #[test]
    fn a_signature_verifies_under_its_key_context_and_message() {
        let (key, sig) = signed();
        slh_dsa_verify(key.verifying_key_bytes(), CTX, MSG, sig).unwrap();
    }

    #[test]
    fn a_signature_does_not_verify_under_another_context_message_or_key() {
        let (key, sig) = signed();
        let vk = key.verifying_key_bytes();
        for (ctx, msg) in [(OTHER_CTX, MSG), (&b""[..], MSG), (CTX, &b"another"[..])] {
            assert!(matches!(
                slh_dsa_verify(vk, ctx, msg, sig),
                Err(CryptoError::VerificationFailed)
            ));
        }
        let mut other = vk.to_vec();
        other[SLH_DSA_PK_LEN - 1] ^= 1;
        assert!(matches!(
            slh_dsa_verify(&other, CTX, MSG, sig),
            Err(CryptoError::VerificationFailed)
        ));
    }

    #[test]
    fn a_changed_signature_does_not_verify() {
        let (key, sig) = signed();
        for at in [0, SLH_DSA_SIG_LEN / 2, SLH_DSA_SIG_LEN - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(matches!(
                slh_dsa_verify(key.verifying_key_bytes(), CTX, MSG, &bad),
                Err(CryptoError::VerificationFailed)
            ));
        }
    }

    #[test]
    fn malformed_inputs_are_refused() {
        let (key, sig) = signed();
        let vk = key.verifying_key_bytes();
        assert!(matches!(
            slh_dsa_verify(&vk[..47], CTX, MSG, sig),
            Err(CryptoError::InvalidPublicKey(_))
        ));
        assert!(matches!(
            slh_dsa_verify(vk, CTX, MSG, &sig[..SLH_DSA_SIG_LEN - 1]),
            Err(CryptoError::InvalidSignature(_))
        ));
        assert!(matches!(
            slh_dsa_verify(vk, &[0u8; 256], MSG, sig),
            Err(CryptoError::InvalidSignature(_))
        ));
        assert!(SlhDsaSigningKey::from_secret_bytes(&[0u8; 95]).is_err());
    }

    /// Signing is hedged: two signatures over one message differ and both
    /// verify. A key rebuilt from its secret bytes is the same key.
    #[test]
    fn a_restored_key_signs_for_the_same_public_key_and_signing_is_hedged() {
        let (key, first) = signed();
        let restored = SlhDsaSigningKey::from_secret_bytes(key.secret_bytes()).unwrap();
        assert_eq!(restored.verifying_key_bytes(), key.verifying_key_bytes());
        let second = restored.sign(CTX, MSG).unwrap();
        assert_ne!(&second, first);
        slh_dsa_verify(key.verifying_key_bytes(), CTX, MSG, &second).unwrap();
    }

    /// A key file's line gives the key back, with or without the newline; a
    /// short or non-hex line does not.
    #[test]
    fn a_key_survives_its_hex_form() {
        let key = fixed_key();
        let line = key.secret_hex();
        assert_eq!(line.len(), 2 * SLH_DSA_SK_LEN);
        for text in [line.to_string(), format!("{}\n", *line)] {
            let back = SlhDsaSigningKey::from_secret_hex(text).unwrap();
            assert_eq!(back.secret_bytes(), key.secret_bytes());
            assert_eq!(back.verifying_key_bytes(), key.verifying_key_bytes());
        }
        assert!(SlhDsaSigningKey::from_secret_hex(line[2..].to_string()).is_err());
        assert!(SlhDsaSigningKey::from_secret_hex("zz".repeat(SLH_DSA_SK_LEN)).is_err());
    }

    /// NIST ACVP vectors for SLH-DSA-SHAKE-192s (`usnistgov/ACVP-Server`,
    /// `gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205`, external
    /// interface, pure): all ten key generation cases, two deterministic and
    /// one hedged signature generation case, and one signature verification
    /// case of each expected outcome.
    const ACVP: &str = include_str!("../tests/fixtures/slh_dsa_shake_192s_acvp.json");

    fn acvp(group: &str) -> Vec<serde_json::Value> {
        let all: serde_json::Value = serde_json::from_str(ACVP).unwrap();
        all[group].as_array().unwrap().clone()
    }

    fn field(case: &serde_json::Value, name: &str) -> Vec<u8> {
        hex::decode(case[name].as_str().unwrap()).unwrap()
    }

    #[test]
    fn nist_key_generation_vectors() {
        let cases = acvp("key_gen");
        assert_eq!(cases.len(), 10);
        for case in &cases {
            let inner = SigningKey::<Shake192s>::slh_keygen_internal(
                field(case, "sk_seed").as_slice(),
                field(case, "sk_prf").as_slice(),
                field(case, "pk_seed").as_slice(),
            );
            let key = SlhDsaSigningKey::from_inner(&inner);
            assert_eq!(key.secret_bytes(), field(case, "sk"), "{}", case["tc_id"]);
            assert_eq!(
                key.verifying_key_bytes(),
                field(case, "pk"),
                "{}",
                case["tc_id"]
            );
        }
    }

    /// The signature FIPS 205 `slh_sign` gives for the vector's key, message,
    /// context and randomness (none for the deterministic variant), byte for
    /// byte, and it verifies through [`slh_dsa_verify`].
    #[test]
    fn nist_signature_generation_vectors() {
        let cases = acvp("sig_gen");
        assert_eq!(cases.len(), 3);
        for case in &cases {
            let key = SlhDsaSigningKey::from_secret_bytes(&field(case, "sk")).unwrap();
            assert_eq!(key.verifying_key_bytes(), field(case, "pk"));
            let (message, context) = (field(case, "message"), field(case, "context"));
            let randomness = field(case, "additional_randomness");
            let signature = inner_key(key.secret_bytes())
                .unwrap()
                .try_sign_with_context(
                    &message,
                    &context,
                    (!randomness.is_empty()).then_some(randomness.as_slice()),
                )
                .unwrap()
                .to_bytes()
                .to_vec();
            assert_eq!(signature, field(case, "signature"), "{}", case["tc_id"]);
            slh_dsa_verify(key.verifying_key_bytes(), &context, &message, &signature).unwrap();
        }
    }

    #[test]
    fn nist_signature_verification_vectors() {
        let cases = acvp("sig_ver");
        assert_eq!(cases.len(), 7);
        assert!(cases.iter().any(|c| c["passes"] == true));
        for case in &cases {
            let verdict = slh_dsa_verify(
                &field(case, "pk"),
                &field(case, "context"),
                &field(case, "message"),
                &field(case, "signature"),
            );
            assert_eq!(
                verdict.is_ok(),
                case["passes"].as_bool().unwrap(),
                "{} ({})",
                case["tc_id"],
                case["reason"]
            );
        }
    }

    #[test]
    fn a_generated_key_is_fresh_and_well_formed() {
        let (a, b) = (SlhDsaSigningKey::generate(), SlhDsaSigningKey::generate());
        assert_ne!(a.verifying_key_bytes(), b.verifying_key_bytes());
        assert_eq!(a.verifying_key_bytes().len(), SLH_DSA_PK_LEN);
        assert_eq!(&a.secret_bytes()[48..], a.verifying_key_bytes());
    }
}
