//! W3C Data Integrity proofs (`mldsa65-jcs-2024`) made by a hardware-held
//! ML-DSA-65 key.
//!
//! A document the node publishes (its DID Document, a credential it issues)
//! is signed by the ML-DSA-65 key held in or sealed to this machine's TPM or
//! Secure Enclave. The document without its `proof` and the proof options
//! are each canonicalised with JSON Canonicalization (RFC 8785) and hashed
//! with SHA-256, and the key signs the digest of both under the credential
//! context. The signature is multibase base58btc (`z...`).
//!
//! A relay or cache that edits one byte of the document, or moves the proof
//! onto another document, breaks the signature.
//!
//! The canonical form, the signing digest and the JWK encoding are
//! `tenzro-trust`'s, the same ones every trust record uses; this module adds
//! only signing with a named verification method and verifying under a key
//! the caller supplies.

use serde_json::{Map, Value};
use tenzro_crypto::account_signature::{AccountSigner, SignatureContext};

use tenzro_trust::proof::{CRYPTOSUITE, PROOF_TYPE};

pub use tenzro_trust::proof::{ml_dsa_from_jwk, ml_dsa_jwk};

/// Attach a proof by `signer` to `document`, naming `verification_method`
/// as the key that made it.
pub fn sign(
    mut document: Value,
    signer: &dyn AccountSigner,
    verification_method: &str,
    proof_purpose: &str,
    created: &str,
) -> tenzro_crypto::Result<Value> {
    if let Value::Object(map) = &mut document {
        map.remove("proof");
    }
    let options = serde_json::json!({
        "type": PROOF_TYPE,
        "cryptosuite": CRYPTOSUITE,
        "verificationMethod": verification_method,
        "proofPurpose": proof_purpose,
        "created": created,
    });
    let digest = tenzro_trust::proof::signing_digest(&document, &options);
    let signature = signer.sign(SignatureContext::Credential, &digest)?.ml_dsa;
    let mut proof = options;
    proof["proofValue"] = Value::String(format!("z{}", bs58::encode(signature).into_string()));
    if let Value::Object(map) = &mut document {
        map.insert("proof".into(), proof);
    }
    Ok(document)
}

/// Why a proof was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("the document carries no proof")]
    Missing,
    #[error("the proof is not a {PROOF_TYPE} with cryptosuite {CRYPTOSUITE}")]
    UnsupportedSuite,
    #[error("the proof is malformed")]
    Malformed,
    #[error("the proof does not verify under the named key")]
    BadSignature,
    /// The signature is good but the key is not the document subject's, so
    /// the proof says only that somebody signed, not that this DID did.
    #[error("the document's DID does not derive from the key that signed it")]
    NotTheSubjectsKey,
}

/// Verify `document`'s proof under the ML-DSA-65 key `public_key`, returning
/// the proof's `verificationMethod`.
pub fn verify(document: &Value, public_key: &[u8]) -> Result<String, ProofError> {
    let mut body = document.clone();
    let proof = match &mut body {
        Value::Object(map) => map.remove("proof").ok_or(ProofError::Missing)?,
        _ => return Err(ProofError::Missing),
    };
    let proof = proof.as_object().ok_or(ProofError::Malformed)?;
    if proof.get("type").and_then(Value::as_str) != Some(PROOF_TYPE)
        || proof.get("cryptosuite").and_then(Value::as_str) != Some(CRYPTOSUITE)
    {
        return Err(ProofError::UnsupportedSuite);
    }
    let value = proof
        .get("proofValue")
        .and_then(Value::as_str)
        .and_then(|v| v.strip_prefix('z'))
        .and_then(|v| bs58::decode(v).into_vec().ok())
        .ok_or(ProofError::Malformed)?;
    let method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .ok_or(ProofError::Malformed)?
        .to_string();
    let mut options: Map<String, Value> = proof.clone();
    options.remove("proofValue");
    let digest = tenzro_trust::proof::signing_digest(&body, &Value::Object(options));
    tenzro_crypto::account_signature::verify_ml_dsa_component(
        public_key,
        SignatureContext::Credential,
        &digest,
        &value,
    )
    .map_err(|_| ProofError::BadSignature)?;
    Ok(method)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use tenzro_crypto::account_signature::testing::TestAccountSigner;
    use tenzro_device_key::{DeviceSignature, HardwareBackend, HardwareSigner};

    /// Test-only stand-in for a TPM key that tags this machine's own rows.
    pub(crate) struct TestSigner(pub SigningKey);

    impl HardwareSigner for TestSigner {
        fn backend(&self) -> HardwareBackend {
            HardwareBackend::Tpm
        }
        fn label(&self) -> &str {
            "test"
        }
        fn public_key_sec1(&self) -> tenzro_device_key::Result<[u8; 65]> {
            let mut out = [0u8; 65];
            out.copy_from_slice(self.0.verifying_key().to_sec1_point(false).as_bytes());
            Ok(out)
        }
        fn sign_prehash(&self, digest: &[u8; 32]) -> tenzro_device_key::Result<DeviceSignature> {
            let sig: p256::ecdsa::Signature = self.0.sign_prehash(digest).unwrap();
            Ok(sig.to_bytes().into())
        }
    }

    pub(crate) fn test_signer(seed: u8) -> TestSigner {
        TestSigner(SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    /// A signer holding the ML-DSA-65 key of `seed`.
    pub(crate) fn account_signer(seed: u8) -> TestAccountSigner {
        TestAccountSigner::new(seed)
    }

    #[test]
    fn a_signed_document_verifies_and_any_edit_breaks_it() {
        use tenzro_crypto::account_signature::AccountSigner as _;
        let s = account_signer(3);
        let pk = s.public_key().ml_dsa.clone();
        let doc =
            serde_json::json!({"id": "did:tenzro:machine:x", "service": [{"url": "https://a"}]});
        let signed = sign(
            doc,
            &s,
            "did:tenzro:machine:x#hw",
            "assertionMethod",
            "2026-09-23T00:00:00Z",
        )
        .unwrap();
        assert_eq!(verify(&signed, &pk).unwrap(), "did:tenzro:machine:x#hw");

        let mut edited = signed.clone();
        edited["service"][0]["url"] = "https://evil".into();
        assert_eq!(verify(&edited, &pk), Err(ProofError::BadSignature));

        let mut moved = signed.clone();
        moved["proof"]["proofPurpose"] = "authentication".into();
        assert_eq!(verify(&moved, &pk), Err(ProofError::BadSignature));

        let other = account_signer(4).public_key().ml_dsa.clone();
        assert_eq!(verify(&signed, &other), Err(ProofError::BadSignature));
    }
}
