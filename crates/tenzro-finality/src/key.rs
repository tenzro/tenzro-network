//! Validator keys: ML-DSA-65.
//!
//! A validator signs votes, proposals and checkpoints with ML-DSA-65 alone:
//!
//! ```text
//! M' = PREFIX || LABEL || len(ctx) || ctx || SHA-512(M)
//! signature = ML-DSA-65.Sign(sk, M', context = LABEL)
//! ```
//!
//! No classical signature is part of a vote. The SLH-DSA key a validator
//! registers with signs its registration and its machine key, never a vote:
//! a 16 KB signature per vote does not fit a quorum certificate.
//!
//! A key names its [`SignatureScheme`] (see
//! [`tenzro_types::signature_scheme`]); a signature verifies only under a key
//! of its own scheme.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::error::{FinalityError, Result};

pub use tenzro_types::signature_scheme::SignatureScheme;

/// ML-DSA-65 verifying key length (FIPS 204).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Prefix of every message representative.
const SIGNATURE_PREFIX: &[u8] = b"TenzroSignature2026";

/// A validator's public key.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPublicKey {
    /// ML-DSA-65 verifying key, 1952 bytes.
    pub ml_dsa: Vec<u8>,
}

impl std::fmt::Debug for ValidatorPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ValidatorPublicKey({})",
            hex::encode(&self.fingerprint()[..8])
        )
    }
}

impl ValidatorPublicKey {
    /// Builds a key, checking its length.
    pub fn new(ml_dsa: Vec<u8>) -> Result<Self> {
        let key = Self { ml_dsa };
        key.check_well_formed()?;
        Ok(key)
    }

    /// Refuses a key that names no known scheme or has the wrong length.
    pub fn check_well_formed(&self) -> Result<()> {
        if SignatureScheme::split_public_key(&self.ml_dsa).is_none() {
            return Err(FinalityError::InvalidValidatorKey(format!(
                "the key names no known scheme: an ML-DSA-65 key is \
                 {ML_DSA_65_PUBLIC_KEY_LEN} bytes, got {}",
                self.ml_dsa.len()
            )));
        }
        Ok(())
    }

    /// The scheme the key names. A key that names none is refused by
    /// [`Self::check_well_formed`].
    pub fn scheme(&self) -> SignatureScheme {
        SignatureScheme::split_public_key(&self.ml_dsa)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }

    /// BLAKE3 over the key; identifies it in logs and in the committee root.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"tenzro/consensus/validator-key/ml-dsa");
        h.update(&self.ml_dsa);
        h.finalize().into()
    }

    /// Verifies a signature made for `domain` over `message`.
    pub fn verify(&self, domain: &[u8], message: &[u8], signature: &ValidatorSignature) -> bool {
        let Some((scheme, key)) = SignatureScheme::split_public_key(&self.ml_dsa) else {
            return false;
        };
        let Some((signed_as, ml_dsa)) = SignatureScheme::split_signature(&signature.ml_dsa) else {
            return false;
        };
        if signed_as != scheme {
            return false;
        }
        let Some(representative) = message_representative_for(scheme, domain, message) else {
            return false;
        };
        verify_ml_dsa_for(scheme, key, &representative, ml_dsa)
    }
}

/// A validator's signature: ML-DSA-65.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorSignature {
    /// ML-DSA-65 signature, 3309 bytes.
    pub ml_dsa: Vec<u8>,
}

impl std::fmt::Debug for ValidatorSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ValidatorSignature(ml_dsa: {} B)", self.ml_dsa.len())
    }
}

/// The message representative a validator signs, or `None` when the domain is
/// longer than the 255 bytes a context may hold.
pub fn message_representative(domain: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    message_representative_for(SignatureScheme::default(), domain, message)
}

/// [`message_representative`] under `scheme`'s label.
pub fn message_representative_for(
    scheme: SignatureScheme,
    domain: &[u8],
    message: &[u8],
) -> Option<Vec<u8>> {
    let label = scheme.label();
    let ctx_len = u8::try_from(domain.len()).ok()?;
    let mut out = Vec::with_capacity(SIGNATURE_PREFIX.len() + label.len() + 1 + domain.len() + 64);
    out.extend_from_slice(SIGNATURE_PREFIX);
    out.extend_from_slice(label);
    out.push(ctx_len);
    out.extend_from_slice(domain);
    out.extend_from_slice(&Sha512::digest(message));
    Some(out)
}

/// The ML-DSA context string of the default scheme.
pub fn ml_dsa_context() -> &'static [u8] {
    SignatureScheme::MlDsa65.label()
}

/// Verifies an ML-DSA-65 signature over its message representative.
pub fn verify_ml_dsa(public_key: &[u8], representative: &[u8], signature: &[u8]) -> bool {
    verify_ml_dsa_for(
        SignatureScheme::default(),
        public_key,
        representative,
        signature,
    )
}

/// Verifies a bare ML-DSA signature of `scheme` over its message representative.
pub fn verify_ml_dsa_for(
    scheme: SignatureScheme,
    public_key: &[u8],
    representative: &[u8],
    signature: &[u8],
) -> bool {
    match scheme {
        SignatureScheme::MlDsa65 => verify_ml_dsa_with::<ml_dsa::MlDsa65>(
            public_key,
            representative,
            signature,
            scheme.label(),
        ),
        SignatureScheme::MlDsa87 => verify_ml_dsa_with::<ml_dsa::MlDsa87>(
            public_key,
            representative,
            signature,
            scheme.label(),
        ),
    }
}

fn verify_ml_dsa_with<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    representative: &[u8],
    signature: &[u8],
    label: &[u8],
) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
    let mut vk_enc: EncodedVerifyingKey<P> = Default::default();
    if vk_enc.len() != public_key.len() {
        return false;
    }
    vk_enc.copy_from_slice(public_key);
    let vk = VerifyingKey::<P>::decode(&vk_enc);
    let mut sig_enc: EncodedSignature<P> = Default::default();
    if sig_enc.len() != signature.len() {
        return false;
    }
    sig_enc.copy_from_slice(signature);
    let Some(sig) = Signature::<P>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(representative, label, &sig)
}
