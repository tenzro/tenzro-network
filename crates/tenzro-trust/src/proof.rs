//! Data Integrity proofs (`mldsa65-jcs-2024`) over trust documents.
//!
//! Every trust document (a credential, a revocation, an
//! operator policy, a model manifest, an origin attestation) is signed the
//! same way. The document without its `proof` and the proof options are each
//! canonicalised with RFC 8785 and hashed with SHA-256; the signer signs
//! `SHA-256(SHA-256(options) || SHA-256(document))` with an ML-DSA-65 key,
//! under [`SignatureContext::Credential`].
//!
//! The signer's public key travels inside the proof options as
//! `publicKeyJwk`, and the `verificationMethod` is `<signer DID>#hardware-key`.
//! The DID must be the one that key derives, so a verifier needs no DID
//! resolution and no directory: the key proves the signature and the
//! derivation proves whose key it is.
//!
//! The ML-DSA-65 key is the signer's authority key: a machine's key is held
//! by, or sealed to, its TPM or Secure Enclave, and a person's key is the one
//! their passkey unlocks. A passkey assertion or any P-256 signature is not a
//! proof: a document carrying WebAuthn fields is refused. Nothing here ever
//! sees a private key.

use base64::Engine;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tenzro_crypto::account_signature::{SignatureContext, verify_ml_dsa_component};

use crate::jcs::canonical_json;

/// The proof type and cryptosuite every trust document uses.
pub const PROOF_TYPE: &str = "DataIntegrityProof";
pub const CRYPTOSUITE: &str = "mldsa65-jcs-2024";
/// Fragment naming the signing key inside the signer's DID.
pub const KEY_FRAGMENT: &str = "#hardware-key";
/// The JWK key type and algorithm of an ML-DSA-65 key.
pub const JWK_KEY_TYPE: &str = "AKP";
pub const JWK_ALGORITHM: &str = "ML-DSA-65";
/// Length of an ML-DSA-65 verifying key and signature.
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

/// Proof members a WebAuthn assertion would carry. A passkey is not a
/// signer, so a proof with any of them is refused.
const WEBAUTHN_FIELDS: [&str; 3] = ["authenticatorData", "clientDataJSON", "rpId"];

fn b64url() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

/// The ML-DSA-65 verifying key as a JWK.
pub fn ml_dsa_jwk(public_key: &[u8]) -> Value {
    serde_json::json!({
        "kty": JWK_KEY_TYPE,
        "alg": JWK_ALGORITHM,
        "pub": b64url().encode(public_key),
    })
}

/// The verifying key an ML-DSA-65 JWK names.
pub fn ml_dsa_from_jwk(jwk: &Value) -> Option<Vec<u8>> {
    if jwk.get("kty")?.as_str()? != JWK_KEY_TYPE || jwk.get("alg")?.as_str()? != JWK_ALGORITHM {
        return None;
    }
    let key = b64url().decode(jwk.get("pub")?.as_str()?).ok()?;
    (key.len() == PUBLIC_KEY_LEN).then_some(key)
}

/// The machine DID a machine's ML-DSA-65 key derives.
pub fn machine_did(public_key: &[u8]) -> String {
    tenzro_identity::TenzroDid::from_device_key(public_key)
        .map(|d| d.to_string())
        .unwrap_or_default()
}

/// The human DID a person's ML-DSA-65 key derives.
pub fn human_did(public_key: &[u8]) -> String {
    tenzro_identity::TenzroDid::from_human_key(public_key).to_string()
}

/// Whether `did` is one of the DIDs `public_key` derives.
pub fn key_derives_did(did: &str, public_key: &[u8]) -> bool {
    !did.is_empty() && (did == machine_did(public_key) || did == human_did(public_key))
}

/// What a signer states in a proof before signing.
#[derive(Debug, Clone)]
pub struct ProofRequest {
    pub signer_did: String,
    /// The signer's ML-DSA-65 verifying key.
    pub public_key: Vec<u8>,
    pub purpose: String,
    /// RFC 3339 creation time.
    pub created: String,
}

/// The proof options a signer commits to.
pub fn options(req: &ProofRequest) -> Value {
    serde_json::json!({
        "type": PROOF_TYPE,
        "cryptosuite": CRYPTOSUITE,
        "verificationMethod": format!("{}{}", req.signer_did, KEY_FRAGMENT),
        "proofPurpose": req.purpose,
        "created": req.created,
        "publicKeyJwk": ml_dsa_jwk(&req.public_key),
    })
}

/// `document` without its `proof`.
pub fn unsigned_body(document: &Value) -> Value {
    let mut body = document.clone();
    if let Value::Object(map) = &mut body {
        map.remove("proof");
    }
    body
}

/// The 32 bytes a signer signs under [`SignatureContext::Credential`]:
/// `SHA-256(SHA-256(options) || SHA-256(document))`, with the document taken
/// without its `proof`.
pub fn signing_digest(document: &Value, options: &Value) -> [u8; 32] {
    let mut input = Sha256::digest(canonical_json(options)).to_vec();
    input.extend_from_slice(&Sha256::digest(canonical_json(&unsigned_body(document))));
    Sha256::digest(&input).into()
}

/// Attach the ML-DSA-65 signature made over [`signing_digest`].
pub fn attach_signature(mut document: Value, options: Value, signature: &[u8]) -> Value {
    let mut proof = options;
    proof["proofValue"] = Value::String(format!("z{}", bs58::encode(signature).into_string()));
    if let Value::Object(map) = &mut document {
        map.remove("proof");
        if let Some(p) = proof.as_object_mut() {
            p.retain(|_, v| !v.is_null());
        }
        map.insert("proof".into(), proof);
    }
    document
}

/// Why a proof was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("the document carries no proof")]
    Missing,
    #[error("the proof is not a {PROOF_TYPE} with cryptosuite {CRYPTOSUITE}")]
    UnsupportedSuite,
    #[error("the proof is malformed: {0}")]
    Malformed(&'static str),
    #[error("the signer DID is not derived from the signing key")]
    KeyNotBound,
    #[error("a passkey assertion is not a proof: the signer's ML-DSA-65 key signs the document")]
    PasskeyAssertion,
    #[error("the signature does not verify under the signing key")]
    BadSignature,
}

/// A proof that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    pub signer_did: String,
    /// The signer's ML-DSA-65 verifying key.
    pub public_key: Vec<u8>,
    pub purpose: String,
    pub created: chrono::DateTime<chrono::Utc>,
}

/// Verify `document`'s proof and return who signed it.
pub fn verify(document: &Value) -> Result<VerifiedProof, ProofError> {
    let proof = document
        .get("proof")
        .and_then(Value::as_object)
        .ok_or(ProofError::Missing)?;
    if proof.get("type").and_then(Value::as_str) != Some(PROOF_TYPE)
        || proof.get("cryptosuite").and_then(Value::as_str) != Some(CRYPTOSUITE)
    {
        return Err(ProofError::UnsupportedSuite);
    }
    if WEBAUTHN_FIELDS.iter().any(|f| proof.contains_key(*f)) {
        return Err(ProofError::PasskeyAssertion);
    }
    let public_key = proof
        .get("publicKeyJwk")
        .and_then(ml_dsa_from_jwk)
        .ok_or(ProofError::Malformed("publicKeyJwk is not an ML-DSA-65 JWK"))?;
    let method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .ok_or(ProofError::Malformed("no verificationMethod"))?;
    let signer_did = method
        .strip_suffix(KEY_FRAGMENT)
        .ok_or(ProofError::Malformed(
            "verificationMethod does not name the hardware key",
        ))?;
    if !key_derives_did(signer_did, &public_key) {
        return Err(ProofError::KeyNotBound);
    }
    let purpose = proof
        .get("proofPurpose")
        .and_then(Value::as_str)
        .ok_or(ProofError::Malformed("no proofPurpose"))?
        .to_string();
    let created = proof
        .get("created")
        .and_then(Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
        .ok_or(ProofError::Malformed("created is not an RFC 3339 time"))?;
    let signature = proof
        .get("proofValue")
        .and_then(Value::as_str)
        .and_then(|v| v.strip_prefix('z'))
        .and_then(|v| bs58::decode(v).into_vec().ok())
        .filter(|s| s.len() == SIGNATURE_LEN)
        .ok_or(ProofError::Malformed(
            "proofValue is not a multibase ML-DSA-65 signature",
        ))?;

    let mut options: Map<String, Value> = proof.clone();
    options.remove("proofValue");
    let digest = signing_digest(document, &Value::Object(options));
    verify_ml_dsa_component(
        &public_key,
        SignatureContext::Credential,
        &digest,
        &signature,
    )
    .map_err(|_| ProofError::BadSignature)?;
    Ok(VerifiedProof {
        signer_did: signer_did.to_string(),
        public_key,
        purpose,
        created,
    })
}

#[cfg(test)]
pub(crate) mod testkit {
    //! A test stand-in for a signer's ML-DSA-65 key. Tests only: a real
    //! signer is a key the node's hardware or the user's device holds.
    use super::*;
    use tenzro_crypto::account_signature::AccountSigner;
    use tenzro_crypto::testing::TestAccountSigner;

    pub(crate) struct TestKey(pub TestAccountSigner);

    impl TestKey {
        pub(crate) fn new(seed: u8) -> Self {
            Self(TestAccountSigner::new(seed))
        }
        pub(crate) fn public_key(&self) -> Vec<u8> {
            self.0.public_key().ml_dsa.clone()
        }
        pub(crate) fn did(&self) -> String {
            machine_did(&self.public_key())
        }
        pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Vec<u8> {
            self.0.sign_ml_dsa(SignatureContext::Credential, digest)
        }
        fn sign_as(&self, doc: Value, signer_did: String, created: &str) -> Value {
            let opts = options(&ProofRequest {
                signer_did,
                public_key: self.public_key(),
                purpose: "assertionMethod".into(),
                created: created.into(),
            });
            let digest = signing_digest(&doc, &opts);
            attach_signature(doc, opts, &self.sign_digest(&digest))
        }
        /// Sign `doc` as this machine key, dated `created`.
        pub(crate) fn sign_at(&self, doc: Value, created: &str) -> Value {
            self.sign_as(doc, self.did(), created)
        }
        pub(crate) fn sign(&self, doc: Value) -> Value {
            self.sign_at(doc, "2026-09-24T00:00:00Z")
        }
        /// Sign `doc` as the person this key belongs to.
        pub(crate) fn sign_as_human(&self, doc: Value) -> Value {
            self.sign_as(doc, human_did(&self.public_key()), "2026-09-24T00:00:00Z")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::TestKey;
    use super::*;

    #[test]
    fn a_signed_document_verifies_as_the_machine_did() {
        let k = TestKey::new(1);
        let signed = k.sign(serde_json::json!({"a": 1, "b": [1, 2]}));
        let v = verify(&signed).unwrap();
        assert_eq!(v.signer_did, k.did());
        assert_eq!(v.public_key, k.public_key());
        assert_eq!(v.purpose, "assertionMethod");
    }

    #[test]
    fn a_changed_document_or_option_is_refused() {
        let k = TestKey::new(1);
        let mut signed = k.sign(serde_json::json!({"a": 1}));
        signed["a"] = serde_json::json!(2);
        assert_eq!(verify(&signed), Err(ProofError::BadSignature));
        let mut signed = k.sign(serde_json::json!({"a": 1}));
        signed["proof"]["created"] = serde_json::json!("2026-09-25T00:00:00Z");
        assert_eq!(verify(&signed), Err(ProofError::BadSignature));
    }

    #[test]
    fn a_proof_naming_another_key_is_refused() {
        let k = TestKey::new(1);
        let other = TestKey::new(2);
        let mut signed = k.sign(serde_json::json!({"a": 1}));
        signed["proof"]["publicKeyJwk"] = ml_dsa_jwk(&other.public_key());
        assert_eq!(verify(&signed), Err(ProofError::KeyNotBound));
    }

    #[test]
    fn a_document_without_a_proof_or_with_another_suite_is_refused() {
        let k = TestKey::new(1);
        assert_eq!(verify(&serde_json::json!({"a": 1})), Err(ProofError::Missing));
        let mut signed = k.sign(serde_json::json!({"a": 1}));
        signed["proof"]["cryptosuite"] = serde_json::json!("ecdsa-jcs-2019");
        assert_eq!(verify(&signed), Err(ProofError::UnsupportedSuite));
    }

    #[test]
    fn a_person_signs_as_the_human_did_of_their_key() {
        let k = TestKey::new(3);
        let signed = k.sign_as_human(serde_json::json!({"a": 1}));
        let v = verify(&signed).unwrap();
        assert_eq!(v.signer_did, human_did(&k.public_key()));
    }

    #[test]
    fn a_passkey_assertion_is_refused() {
        let k = TestKey::new(3);
        for field in WEBAUTHN_FIELDS {
            let mut signed = k.sign_as_human(serde_json::json!({"a": 1}));
            signed["proof"][field] = serde_json::json!("AAAA");
            assert_eq!(verify(&signed), Err(ProofError::PasskeyAssertion));
        }
    }

    #[test]
    fn a_p256_key_or_signature_is_refused() {
        let k = TestKey::new(4);
        let mut signed = k.sign(serde_json::json!({"a": 1}));
        signed["proof"]["publicKeyJwk"] = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64url().encode([1u8; 32]),
            "y": b64url().encode([2u8; 32]),
        });
        assert!(matches!(verify(&signed), Err(ProofError::Malformed(_))));
        let mut signed = k.sign(serde_json::json!({"a": 1}));
        signed["proof"]["proofValue"] =
            serde_json::json!(format!("z{}", bs58::encode([7u8; 64]).into_string()));
        assert!(matches!(verify(&signed), Err(ProofError::Malformed(_))));
    }

    #[test]
    fn a_jwk_round_trips() {
        let pk = TestKey::new(7).public_key();
        assert_eq!(ml_dsa_from_jwk(&ml_dsa_jwk(&pk)).unwrap(), pk);
    }
}
