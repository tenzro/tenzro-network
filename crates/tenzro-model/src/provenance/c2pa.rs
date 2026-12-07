//! Hardware-key [`ProvenanceSigner`] implementation.
//!
//! Produces a Tenzro-native, C2PA-style manifest signed with ECDSA-P256 by the
//! provider machine's hardware identity key (TPM or Secure Enclave), the key
//! registered for its machine DID. The encoding is not the
//! on-the-wire C2PA Content Credentials format; the swap point is the
//! [`ProvenanceSigner::sign`] return value.
//!
//! This signer and the `verify_manifest` helper in the parent module are
//! byte-stable: a manifest signed today verifies against the same canonical
//! preimage encoding tomorrow.
//!
//! [`ProvenanceSigner`]: super::ProvenanceSigner
//! [`ProvenanceSigner::sign`]: super::ProvenanceSigner::sign

use super::{ProvenanceError, ProvenanceSigner, hash_content};
use std::sync::Arc;
use tenzro_crypto::account_signature::AccountSigner;
use tenzro_types::ContentProvenanceManifest;
use tenzro_types::primitives::{Address, Timestamp};

/// The `algorithm` a hardware-signed manifest carries.
pub const PROVENANCE_ALGORITHM: &str = "ml-dsa-65";

/// Provenance signer that stamps manifests with the ML-DSA-65 signature of
/// the machine's identity key, under
/// [`tenzro_crypto::SignatureContext::ContentProvenance`].
///
/// Each provider node owns its signer and signs every inference response it
/// returns. The signer's ML-DSA-65 public key lands inside the manifest itself
/// (`signer_public_key`) so any third party can verify `signature` against
/// `canonical_preimage()` without consulting the node.
pub struct HardwareProvenanceSigner {
    inner: Arc<dyn AccountSigner>,
}

impl HardwareProvenanceSigner {
    /// Wrap the machine's hardware identity signer.
    pub fn new(signer: Arc<dyn AccountSigner>) -> Self {
        Self { inner: signer }
    }

    /// Convenience: wrap into a shared `Arc<dyn ProvenanceSigner>` for the
    /// router's `with_provenance_signer()` builder.
    pub fn into_shared(self) -> Arc<dyn ProvenanceSigner> {
        Arc::new(self)
    }
}

impl ProvenanceSigner for HardwareProvenanceSigner {
    fn sign(
        &self,
        model_id: &str,
        provider: Address,
        output: &[u8],
        assertion: &str,
    ) -> Result<ContentProvenanceManifest, ProvenanceError> {
        let public_key = self.inner.public_key().ml_dsa.clone();
        // Build the manifest first with an empty signature, then compute the
        // canonical preimage from the populated fields and sign that, so the
        // signed bytes can never drift from what verifiers re-compute.
        let mut manifest = ContentProvenanceManifest {
            content_hash: hash_content(output),
            model_id: model_id.to_string(),
            provider,
            signed_at: Timestamp::now(),
            assertion: assertion.to_string(),
            signer_public_key: public_key,
            signature: Vec::new(),
            algorithm: PROVENANCE_ALGORITHM.to_string(),
        };

        let preimage = manifest.canonical_preimage();
        manifest.signature = self
            .inner
            .sign(tenzro_crypto::SignatureContext::ContentProvenance, &preimage)
            .map_err(|e| ProvenanceError::SignatureFailure(e.to_string()))?
            .ml_dsa;

        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ASSERTION_AI_GENERATED, ASSERTION_DEEPFAKE, verify_manifest};
    use super::*;

    fn signer() -> HardwareProvenanceSigner {
        HardwareProvenanceSigner::new(Arc::new(
            tenzro_crypto::testing::TestAccountSigner::new(5),
        ))
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let signer = signer();
        let provider = Address::new([0x42; 32]);
        let output = b"the quick brown fox jumps over the lazy dog";

        let manifest = signer
            .sign("gpt-4-test", provider, output, ASSERTION_AI_GENERATED)
            .unwrap();

        assert_eq!(manifest.algorithm, PROVENANCE_ALGORITHM);
        assert_eq!(manifest.assertion, ASSERTION_AI_GENERATED);
        assert_eq!(manifest.provider, provider);
        assert!(!manifest.signature.is_empty());
        assert_eq!(manifest.content_hash, hash_content(output));

        verify_manifest(&manifest).expect("freshly signed manifest must verify");
        let identity = tenzro_crypto::testing::TestAccountSigner::new(5);
        super::super::verify_response_manifest(
            &manifest,
            output,
            "gpt-4-test",
            Some(AccountSigner::public_key(&identity)),
        )
        .expect("the manifest names the registered identity key");
        let other = tenzro_crypto::testing::TestAccountSigner::new(6);
        for registered in [Some(AccountSigner::public_key(&other)), None] {
            assert!(matches!(
                super::super::verify_response_manifest(&manifest, output, "gpt-4-test", registered),
                Err(ProvenanceError::KeyMismatch)
            ));
        }
    }

    #[test]
    fn deepfake_assertion_supported() {
        let manifest = signer()
            .sign(
                "stable-diffusion",
                Address::default(),
                b"<deepfake image bytes>",
                ASSERTION_DEEPFAKE,
            )
            .unwrap();

        assert_eq!(manifest.assertion, ASSERTION_DEEPFAKE);
        verify_manifest(&manifest).unwrap();
    }

    #[test]
    fn tampered_output_fails_verify() {
        let mut manifest = signer()
            .sign(
                "gpt-4",
                Address::default(),
                b"original",
                ASSERTION_AI_GENERATED,
            )
            .unwrap();

        // Forge a different content hash — signature now points at the
        // wrong preimage and must fail.
        manifest.content_hash = hash_content(b"tampered");
        let err = verify_manifest(&manifest).unwrap_err();
        assert!(matches!(err, ProvenanceError::VerificationFailed));
    }

    /// A manifest that claims an ECDSA P-256 signature is refused.
    #[test]
    fn a_p256_manifest_is_refused() {
        let mut manifest = signer()
            .sign("m", Address::default(), b"x", ASSERTION_AI_GENERATED)
            .unwrap();
        manifest.algorithm = "ecdsa-p256".to_string();
        let err = verify_manifest(&manifest).unwrap_err();
        assert!(matches!(err, ProvenanceError::UnsupportedAlgorithm(_)));
    }
}
