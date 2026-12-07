//! The hardware signer: one interface for every key Tenzro holds on a machine.
//!
//! # The rule this module enforces
//!
//! A private key exists in exactly one of three places: a TPM 2.0, an Apple
//! Secure Enclave, or a person's passkey authenticator. It is created there,
//! used there, and never leaves. There is no software implementation of
//! [`HardwareSigner`] and no constructor that accepts key bytes, so code
//! written against this trait cannot fall back to a key in a file, an
//! environment variable or a configuration field.
//!
//! A trusted execution environment is not one of the three. A TEE proves what
//! code ran; it does not hold a key its operator or its image cannot
//! reproduce. Nothing here derives a key from a TEE measurement.
//!
//! # What the hardware can hold
//!
//! Authority on Tenzro is ML-DSA-65. A TPM implementing TPM 2.0 library
//! v1.85 holds ML-DSA keys ([`HardwareMlDsaSigner`]). On any other hardware
//! an account's ML-DSA-65 key is derived from the machine's hardware-held
//! derivation root ([`DerivedMlDsaSigner`]): the seed exists only for one
//! operation and is never stored, as for the consensus key. A machine with
//! neither has no account key ([`HardwareAccountSigner`] refuses to open).
//!
//! TPM 2.0 and the Secure Enclave both sign with ECDSA over NIST P-256, so
//! every [`HardwareSigner`] is P-256/SHA-256, and a TPM that implements NIST
//! P-384 holds P-384 keys ([`HardwareP384Signer`]). These classical keys are
//! two things only: hardware attestation and key-certification evidence in
//! the vendor's format, and the ES256 / ES384 key of external protocols that
//! fix that format. No Tenzro verifier accepts one of their signatures as
//! authority.
//!
//! # Owner-authorised operations
//!
//! Some operations must only happen when a person approved them: binding a
//! device to their identity, unbinding one, moving a machine to a new owner.
//! The approval is an ML-DSA-65 signature by the person's account key over
//! the digest of the exact operation ([`authorize`],
//! [`verify_authorization`]). A passkey is how the person unlocks that key:
//! its PRF output derives the ML-DSA-65 seed for the one signature
//! ([`crate::derive::DerivationRoot::from_passkey_prf`]). A passkey
//! assertion authorises nothing.
//!
//! # Usage
//!
//! ```text
//! use tenzro_crypto::AccountSigner;
//! let signer = tenzro_device_key::signer::HardwareAccountSigner::open_or_create("tenzro/node/identity")?;
//! let sig = signer.sign(SignatureContext::SignedMessage, b"message")?;
//! verify_account_signature(signer.public_key(), SignatureContext::SignedMessage, b"message", &sig, SlhDsaPolicy::WhenPresent)?;
//! ```

use sha2::{Digest, Sha256, Sha384};
use tenzro_types::signature_scheme::SignatureScheme;

use crate::{DeviceKey, DeviceKeyError, DeviceSignature, Result};

/// Which hardware holds a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareBackend {
    /// TPM 2.0 (Linux `/dev/tpmrm0`, Windows TBS). Can quote.
    Tpm,
    /// Apple Secure Enclave through CryptoKit. Cannot quote.
    SecureEnclave,
    /// A TPM 2.0 in another machine the operator owns, reached through a
    /// provider (see [`crate::remote`]). The key never leaves that TPM.
    RemoteTpm,
    /// The Android Keystore, in StrongBox or the trusted environment; a key
    /// it holds in software is refused. Attests with its certificate chain.
    AndroidKeystore,
}

impl HardwareBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tpm => "tpm",
            Self::SecureEnclave => "secure-enclave",
            Self::RemoteTpm => "remote-tpm",
            Self::AndroidKeystore => "android-keystore",
        }
    }
}

/// A P-256 signing key that lives in hardware. It is attestation evidence
/// in the vendor's format and the ES256 key of external protocols; its
/// signatures are never Tenzro authority.
pub trait HardwareSigner: Send + Sync {
    /// The hardware this key lives in.
    fn backend(&self) -> HardwareBackend;

    /// The label the key was opened under. Two labels are two unrelated keys.
    fn label(&self) -> &str;

    /// Uncompressed SEC1 public key (`0x04 || x || y`, 65 bytes).
    fn public_key_sec1(&self) -> Result<[u8; 65]>;

    /// ECDSA-P256 over SHA-256(`message`), raw `r || s`.
    fn sign(&self, message: &[u8]) -> Result<DeviceSignature> {
        let digest: [u8; 32] = Sha256::digest(message).into();
        self.sign_prehash(&digest)
    }

    /// ECDSA-P256 over a caller-computed SHA-256 digest, raw `r || s`.
    fn sign_prehash(&self, digest: &[u8; 32]) -> Result<DeviceSignature>;

    /// Hardware attestation over this key's public key, in the backend's
    /// own evidence format. Backends that cannot attest return
    /// [`DeviceKeyError::AttestationUnsupported`].
    fn attest(&self) -> Result<crate::Attestation> {
        Err(DeviceKeyError::AttestationUnsupported)
    }

    /// What the machine whose TPM holds this key answers to the attestation
    /// `request` about it (see [`crate::remote::Attestor`]). Only a key held
    /// by another machine has one; a machine attests its own TPM directly.
    fn holder_attestation(&self, _request: &[u8]) -> Result<Vec<u8>> {
        Err(DeviceKeyError::AttestationUnsupported)
    }
}

struct DeviceKeySigner {
    key: Box<dyn DeviceKey>,
    backend: HardwareBackend,
}

impl HardwareSigner for DeviceKeySigner {
    fn backend(&self) -> HardwareBackend {
        self.backend
    }
    fn label(&self) -> &str {
        self.key.label()
    }
    fn public_key_sec1(&self) -> Result<[u8; 65]> {
        let raw = self.key.public_key()?;
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..].copy_from_slice(&raw);
        Ok(out)
    }
    fn sign_prehash(&self, digest: &[u8; 32]) -> Result<DeviceSignature> {
        self.key.sign_prehash(digest)
    }
    fn attest(&self) -> Result<crate::Attestation> {
        self.key.attest()
    }
}

/// The hardware this platform signs with, if any.
pub fn platform_backend() -> Option<HardwareBackend> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        crate::backend_se::available().then_some(HardwareBackend::SecureEnclave)
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        crate::backend_tpm::available().then_some(HardwareBackend::Tpm)
    }
    #[cfg(target_os = "android")]
    {
        crate::backend_android::available().then_some(HardwareBackend::AndroidKeystore)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        windows,
        target_os = "android"
    )))]
    {
        None
    }
}

type SignerFactory = Box<dyn Fn(&str) -> Result<Box<dyn HardwareSigner>> + Send + Sync>;

static REMOTE_SIGNERS: std::sync::OnceLock<SignerFactory> = std::sync::OnceLock::new();

/// Makes every [`open`] and [`open_or_create`] in this process open the
/// labelled key in another machine's TPM through `factory`. Set once, before
/// any key use.
pub fn use_remote_signers(factory: SignerFactory) -> Result<()> {
    REMOTE_SIGNERS
        .set(factory)
        .map_err(|_| DeviceKeyError::Tpm("the remote signers are already set".into()))
}

/// Whether this process's hardware keys live in another machine's TPM
/// ([`use_remote_signers`] was called): this machine's own TPM, if it has
/// one, holds none of them and attests for none of them.
pub fn keys_are_remote() -> bool {
    REMOTE_SIGNERS.get().is_some()
}

/// Open the labelled hardware key, creating it on first use.
///
/// Fails when this machine has no TPM or Secure Enclave. There is no software
/// fallback: a caller that cannot get a hardware key must refuse the
/// operation that needed one.
pub fn open_or_create(label: &str) -> Result<Box<dyn HardwareSigner>> {
    signer(label, true)
}

/// Open the labelled hardware key, which must exist already: a caller that
/// proves who this machine is uses the key the machine has, never a new one.
/// Fails with [`DeviceKeyError::NotFound`] when there is none.
pub fn open(label: &str) -> Result<Box<dyn HardwareSigner>> {
    signer(label, false)
}

fn signer(label: &str, create: bool) -> Result<Box<dyn HardwareSigner>> {
    if let Some(factory) = REMOTE_SIGNERS.get() {
        return factory(label);
    }
    let backend = platform_backend().ok_or_else(|| {
        DeviceKeyError::Enclave(
            "this machine has no TPM 2.0, Secure Enclave or hardware-backed Android Keystore, so \
             it cannot hold a key"
                .into(),
        )
    })?;
    let key = match crate::open(label) {
        Ok(k) => k,
        Err(DeviceKeyError::NotFound(_)) if create => crate::create(label)?,
        Err(e) => return Err(e),
    };
    Ok(Box::new(DeviceKeySigner { key, backend }))
}

/// Verify ECDSA-P256 over SHA-256(`message`) against an uncompressed SEC1
/// public key. Accepts only low-S signatures, so a signature has exactly one
/// valid encoding.
pub fn verify_p256(public_key_sec1: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(message).into();
    verify_p256_prehash(public_key_sec1, &digest, signature)
}

/// [`verify_p256`] over a caller-computed digest.
///
/// Hardware returns high-S signatures about half the time; the signature is
/// normalized before the check so the same key verifies consistently, while
/// the encoding a caller stores is the one it received.
pub fn verify_p256_prehash(public_key_sec1: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
        return false;
    };
    let sig = sig.normalize_s();
    vk.verify_prehash(digest, &sig).is_ok()
}

// --- ECDSA P-384 keys. -------------------------------------------------------

/// An ECDSA P-384 signing key that lives in hardware, beside an ML-DSA-87
/// key: attestation evidence in the vendor's format and the ES384 key of
/// external protocols. Its signatures are never Tenzro authority.
pub trait HardwareP384Signer: Send + Sync {
    fn backend(&self) -> HardwareBackend;
    fn label(&self) -> &str;
    /// Uncompressed SEC1 public key (`0x04 || x || y`, 97 bytes).
    fn public_key_sec1(&self) -> Result<[u8; 97]>;
    /// ECDSA-P384 over SHA-384(`message`), raw `r || s`.
    fn sign(&self, message: &[u8]) -> Result<[u8; 96]> {
        let digest: [u8; 48] = Sha384::digest(message).into();
        self.sign_prehash(&digest)
    }
    /// ECDSA-P384 over a caller-computed SHA-384 digest, raw `r || s`.
    fn sign_prehash(&self, digest: &[u8; 48]) -> Result<[u8; 96]>;
}

/// Open the labelled P-384 key in this machine's TPM, creating it there on
/// first use. Refuses on hardware that does not implement NIST P-384 with
/// SHA-384: the Secure Enclave does not, nor do TPMs with P-256 alone.
/// There is no software stand-in.
pub fn open_or_create_p384(label: &str) -> Result<Box<dyn HardwareP384Signer>> {
    let refuse = |why: String| {
        DeviceKeyError::Enclave(format!(
            "cannot hold the P-384 key '{label}' in hardware: {why}"
        ))
    };
    #[cfg(any(target_os = "linux", windows))]
    {
        use crate::backend_tpm::{ChildKind, TpmChildKey};
        let key = TpmChildKey::open_or_create(label, ChildKind::P384Signing)
            .map_err(|e| refuse(e.to_string()))?;
        Ok(Box::new(TpmP384Signer(key)))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(refuse(
            "this machine's hardware does not implement NIST P-384".into(),
        ))
    }
}

#[cfg(any(target_os = "linux", windows))]
struct TpmP384Signer(crate::backend_tpm::TpmChildKey);

#[cfg(any(target_os = "linux", windows))]
impl HardwareP384Signer for TpmP384Signer {
    fn backend(&self) -> HardwareBackend {
        HardwareBackend::Tpm
    }
    fn label(&self) -> &str {
        self.0.label()
    }
    fn public_key_sec1(&self) -> Result<[u8; 97]> {
        self.0.p384_sec1()
    }
    fn sign_prehash(&self, digest: &[u8; 48]) -> Result<[u8; 96]> {
        self.0.sign_p384_prehash(digest)
    }
}

/// Verify ECDSA-P384 over SHA-384(`message`) against an uncompressed SEC1
/// public key.
pub fn verify_p384(public_key_sec1: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let digest: [u8; 48] = Sha384::digest(message).into();
    verify_p384_prehash(public_key_sec1, &digest, signature)
}

/// [`verify_p384`] over a caller-computed digest. The signature is
/// normalized to low S before the check, as [`verify_p256_prehash`] does.
pub fn verify_p384_prehash(public_key_sec1: &[u8], digest: &[u8; 48], signature: &[u8]) -> bool {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1) else {
        return false;
    };
    let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
        return false;
    };
    let sig = sig.normalize_s();
    vk.verify_prehash(digest, &sig).is_ok()
}

// --- Post-quantum keys. ------------------------------------------------------

/// Where this machine could hold an ML-DSA key, and why not if it cannot.
///
/// A consensus key is held only in hardware. ML-DSA-65 is available in the
/// Apple Secure Enclave from macOS / iOS 26 and in TPMs implementing TPM 2.0
/// library v1.85; on anything else there is no ML-DSA key to be had, and the
/// caller must refuse rather than hold one in software.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlDsaSupport {
    /// The hardware implements ML-DSA.
    Hardware(HardwareBackend),
    /// It does not; the reason names what is missing.
    Unavailable(String),
}

/// Probe this machine's hardware for ML-DSA.
pub fn ml_dsa_support() -> MlDsaSupport {
    #[cfg(any(target_os = "linux", windows))]
    {
        match crate::backend_tpm::TpmDevice::open()
            .and_then(|mut d| d.supports_algorithm(crate::tpm_wire::TPM2_ALG_MLDSA))
        {
            Ok(true) => MlDsaSupport::Hardware(HardwareBackend::Tpm),
            Ok(false) => MlDsaSupport::Unavailable(
                "this TPM does not implement ML-DSA (TPM 2.0 library v1.85 or later is required)"
                    .into(),
            ),
            Err(e) => MlDsaSupport::Unavailable(format!("no usable TPM: {e}")),
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        MlDsaSupport::Unavailable(
            "ML-DSA key creation in this machine's hardware is not supported by this build".into(),
        )
    }
}

/// An ML-DSA (FIPS 204) signing key of a [`SignatureScheme`], created
/// inside and held by hardware or derived from a hardware-held root for one
/// operation. This is the key that signs as Tenzro authority.
pub trait HardwareMlDsaSigner: Send + Sync {
    fn backend(&self) -> HardwareBackend;
    fn label(&self) -> &str;
    /// The scheme this key signs under.
    fn scheme(&self) -> SignatureScheme;
    /// The bare verifying key of the scheme's parameter set (1952 bytes for
    /// ML-DSA-65, 2592 for ML-DSA-87).
    fn verifying_key(&self) -> Result<Vec<u8>>;
    /// A bare ML-DSA signature over `message` with the FIPS 204 context
    /// `ctx`.
    fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>>;
}

fn ml_dsa_name(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::MlDsa65 => "ML-DSA-65",
        SignatureScheme::MlDsa87 => "ML-DSA-87",
    }
}

/// Open the labelled ML-DSA key of `scheme`'s parameter set in this
/// machine's hardware, creating it there on first use.
///
/// On a TPM implementing ML-DSA the key is generated by the TPM and signs
/// through `TPM2_SignSequenceStart` / `TPM2_SignSequenceComplete`. Hardware
/// without ML-DSA is refused, with the reason; so is a Secure Enclave, whose
/// ML-DSA this build does not drive. There is no software or sealed
/// stand-in.
pub fn open_or_create_ml_dsa(
    label: &str,
    scheme: SignatureScheme,
) -> Result<Box<dyn HardwareMlDsaSigner>> {
    let refuse = |why: String| {
        DeviceKeyError::Enclave(format!(
            "cannot hold the {} key '{label}' in hardware: {why}. Post-quantum keys are held \
             only in hardware, so it is refused",
            ml_dsa_name(scheme)
        ))
    };
    match ml_dsa_support() {
        MlDsaSupport::Hardware(HardwareBackend::Tpm) => {}
        MlDsaSupport::Hardware(backend) => {
            return Err(refuse(format!(
                "{} implements ML-DSA, but driving it is not implemented in this build",
                backend.as_str()
            )));
        }
        MlDsaSupport::Unavailable(why) => return Err(refuse(why)),
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        use crate::backend_tpm::{ChildKind, TpmChildKey};
        let set = match scheme {
            SignatureScheme::MlDsa65 => crate::tpm_wire::TPM2_MLDSA_65,
            SignatureScheme::MlDsa87 => crate::tpm_wire::TPM2_MLDSA_87,
        };
        let key = TpmChildKey::open_or_create(label, ChildKind::MlDsa(set))
            .map_err(|e| refuse(e.to_string()))?;
        let signer = TpmMlDsaSigner { key, scheme };
        signer.verifying_key().map_err(|e| refuse(e.to_string()))?;
        Ok(Box::new(signer))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(refuse("this build drives ML-DSA only in a TPM".into()))
    }
}

#[cfg(any(target_os = "linux", windows))]
struct TpmMlDsaSigner {
    key: crate::backend_tpm::TpmChildKey,
    scheme: SignatureScheme,
}

#[cfg(any(target_os = "linux", windows))]
impl HardwareMlDsaSigner for TpmMlDsaSigner {
    fn backend(&self) -> HardwareBackend {
        HardwareBackend::Tpm
    }
    fn label(&self) -> &str {
        self.key.label()
    }
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
    fn verifying_key(&self) -> Result<Vec<u8>> {
        let vk = self.key.ml_dsa_public()?;
        if vk.len() != self.scheme.ml_dsa_public_key_len() {
            return Err(DeviceKeyError::Enclave(format!(
                "the TPM returned a {}-byte {} key",
                vk.len(),
                ml_dsa_name(self.scheme)
            )));
        }
        Ok(vk)
    }
    fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        let sig = self.key.ml_dsa_sign(ctx, message)?;
        if sig.len() != self.scheme.ml_dsa_signature_len() {
            return Err(DeviceKeyError::Enclave(format!(
                "the TPM returned a {}-byte {} signature",
                sig.len(),
                ml_dsa_name(self.scheme)
            )));
        }
        Ok(sig)
    }
}

/// An account's ML-DSA-65 key on hardware that cannot hold one: its seed is
/// derived from the machine's hardware-held derivation root (the TPM, the
/// Secure Enclave, or the TPM of the machine this one delegates to) for each
/// operation and wiped after it. Nothing is stored, so the same machine
/// always derives the same key, and without the hardware there is no key.
pub struct DerivedMlDsaSigner {
    root: crate::derive::DerivationRoot,
    label: String,
}

impl DerivedMlDsaSigner {
    /// The key `label` of this machine's derivation root. Refuses when the
    /// machine has no root.
    pub fn open(label: &str) -> Result<Self> {
        Ok(Self::on_root(
            crate::derive::DerivationRoot::open_or_create()?,
            label,
        ))
    }

    pub(crate) fn on_root(root: crate::derive::DerivationRoot, label: &str) -> Self {
        Self {
            root,
            label: label.to_string(),
        }
    }
}

impl HardwareMlDsaSigner for DerivedMlDsaSigner {
    fn backend(&self) -> HardwareBackend {
        match self.root.backend() {
            crate::derive::DeriveBackend::SecureEnclave => HardwareBackend::SecureEnclave,
            crate::derive::DeriveBackend::RemoteTpm => HardwareBackend::RemoteTpm,
            crate::derive::DeriveBackend::AndroidKeystore => HardwareBackend::AndroidKeystore,
            crate::derive::DeriveBackend::Tpm | crate::derive::DeriveBackend::PasskeyPrf => {
                HardwareBackend::Tpm
            }
        }
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::MlDsa65
    }

    fn verifying_key(&self) -> Result<Vec<u8>> {
        self.root.ml_dsa65_public(&self.label)
    }

    fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        self.root
            .ml_dsa65_sign(&self.label, crate::derive::intern_context(ctx)?, message)
    }
}

/// The SLH-DSA-SHAKE-192s key of a machine: the second signature a root
/// object carries beside the ML-DSA-65 one. Its FIPS 205 seeds are derived
/// from the machine's hardware-held derivation root for each operation and
/// wiped after it, as the seed of [`DerivedMlDsaSigner`] is. Nothing is
/// stored, and without the hardware there is no key.
pub struct DerivedSlhDsaSigner {
    root: crate::derive::DerivationRoot,
    label: String,
}

impl DerivedSlhDsaSigner {
    /// The key `label` of this machine's derivation root. Refuses when the
    /// machine has no root.
    pub fn open(label: &str) -> Result<Self> {
        Ok(Self::on_root(
            crate::derive::DerivationRoot::open_or_create()?,
            label,
        ))
    }

    /// The key `label` of a root that is already open.
    pub fn on_root(root: crate::derive::DerivationRoot, label: &str) -> Self {
        Self {
            root,
            label: label.to_string(),
        }
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// The 48-byte verifying key.
    pub fn verifying_key(&self) -> Result<Vec<u8>> {
        self.root.slh_dsa_public(&self.label)
    }

    /// A signature (16224 bytes) under the FIPS 205 context string `ctx`.
    /// Takes seconds.
    pub fn sign(&self, ctx: &'static [u8], message: &[u8]) -> Result<Vec<u8>> {
        self.root.slh_dsa_sign(&self.label, ctx, message)
    }
}

// --- Account signing: ML-DSA-65. --------------------------------------------

/// An account, guardian or machine-identity signer held in this machine's
/// hardware. Its authority key is ML-DSA-65: inside the hardware where it
/// implements ML-DSA, otherwise derived from the hardware's derivation root.
/// There is no software path and no signer without that key.
///
/// The hardware P-256 key beside it is not authority. It is what the
/// hardware attests and certifies in the vendor's format, and the ES256 key
/// of [`tenzro_crypto::AccountSigner::sign_external`].
pub struct HardwareAccountSigner {
    ml_dsa: Box<dyn HardwareMlDsaSigner>,
    /// The SLH-DSA-SHAKE-192s key of a signer of root objects.
    slh_dsa: Option<DerivedSlhDsaSigner>,
    external: Box<dyn HardwareSigner>,
    public: tenzro_crypto::AccountPublicKey,
    external_public: [u8; 64],
}

impl HardwareAccountSigner {
    /// Opens (or creates) the ML-DSA-65 key `label`/ml-dsa-65, inside the
    /// hardware where it implements ML-DSA and otherwise derived from the
    /// machine's derivation root, and the hardware P-256 key `label` used for
    /// attestation evidence and external formats. A machine whose hardware
    /// implements ML-DSA but cannot drive it, or that has no derivation
    /// root, is refused: it has no account key.
    pub fn open_or_create(label: &str) -> Result<Self> {
        Self::build(open_or_create(label)?, Self::open_ml_dsa(label)?, None)
    }

    /// [`Self::open_or_create`] with the SLH-DSA-SHAKE-192s key
    /// `label`/slh-dsa-shake-192s derived from the machine's derivation
    /// root: the signer of a root object (a validator registration, a
    /// validator machine key, an identity root, a bridge signer
    /// registration). Every signature it makes carries both legs.
    pub fn open_or_create_with_slh_dsa(label: &str) -> Result<Self> {
        let slh_dsa = DerivedSlhDsaSigner::open(&Self::slh_dsa_label(label))?;
        Self::build(
            open_or_create(label)?,
            Self::open_ml_dsa(label)?,
            Some(slh_dsa),
        )
    }

    /// The derivation label of the SLH-DSA-SHAKE-192s key beside the
    /// account key `label`.
    pub fn slh_dsa_label(label: &str) -> String {
        format!("{label}/slh-dsa-shake-192s")
    }

    fn open_ml_dsa(label: &str) -> Result<Box<dyn HardwareMlDsaSigner>> {
        let ml_dsa_label = format!("{label}/ml-dsa-65");
        Ok(match ml_dsa_support() {
            MlDsaSupport::Hardware(_) => {
                open_or_create_ml_dsa(&ml_dsa_label, SignatureScheme::MlDsa65)?
            }
            MlDsaSupport::Unavailable(_) => Box::new(DerivedMlDsaSigner::open(&ml_dsa_label)?),
        })
    }

    /// Wraps signers that are already open: the hardware P-256 key
    /// (evidence and external formats) and the ML-DSA-65 authority key.
    pub fn from_parts(
        external: Box<dyn HardwareSigner>,
        ml_dsa: Box<dyn HardwareMlDsaSigner>,
    ) -> Result<Self> {
        Self::build(external, ml_dsa, None)
    }

    /// [`Self::from_parts`] for a signer of root objects, with its
    /// SLH-DSA-SHAKE-192s key.
    pub fn from_parts_with_slh_dsa(
        external: Box<dyn HardwareSigner>,
        ml_dsa: Box<dyn HardwareMlDsaSigner>,
        slh_dsa: DerivedSlhDsaSigner,
    ) -> Result<Self> {
        Self::build(external, ml_dsa, Some(slh_dsa))
    }

    fn build(
        external: Box<dyn HardwareSigner>,
        ml_dsa: Box<dyn HardwareMlDsaSigner>,
        slh_dsa: Option<DerivedSlhDsaSigner>,
    ) -> Result<Self> {
        if ml_dsa.scheme() != SignatureScheme::MlDsa65 {
            return Err(DeviceKeyError::Enclave(
                "an account's key is ML-DSA-65".into(),
            ));
        }
        let slh_dsa_public = slh_dsa.as_ref().map(|k| k.verifying_key()).transpose()?;
        let public = tenzro_crypto::AccountPublicKey::new(ml_dsa.verifying_key()?, slh_dsa_public)
            .map_err(|e| DeviceKeyError::Enclave(e.to_string()))?;
        let sec1 = external.public_key_sec1()?;
        let mut external_public = [0u8; 64];
        external_public.copy_from_slice(&sec1[1..]);
        Ok(Self {
            ml_dsa,
            slh_dsa,
            external,
            public,
            external_public,
        })
    }

    /// The hardware the ML-DSA-65 key is held in or derived from.
    pub fn backend(&self) -> HardwareBackend {
        self.ml_dsa.backend()
    }

    /// [`HardwareSigner::holder_attestation`] of the hardware P-256 key:
    /// attestation evidence, not a signature of this account.
    pub fn holder_attestation(&self, request: &[u8]) -> Result<Vec<u8>> {
        self.external.holder_attestation(request)
    }

    /// The ML-DSA-65 verifying key (1952 bytes): the key that names the
    /// account.
    pub fn ml_dsa_public_key(&self) -> &[u8] {
        &self.public.ml_dsa
    }

    /// The SLH-DSA-SHAKE-192s verifying key (48 bytes) of a signer opened
    /// with one.
    pub fn slh_dsa_public_key(&self) -> Option<&[u8]> {
        self.public.slh_dsa.as_deref()
    }

    /// An SLH-DSA-SHAKE-192s signature over `message` under
    /// [`tenzro_crypto::account_signature::LABEL_SLH_DSA`]: the proof a root
    /// object carries of its SLH-DSA key. Refused by a signer opened
    /// without that key.
    pub fn sign_slh_dsa(&self, message: &[u8]) -> Result<Vec<u8>> {
        let key = self.slh_dsa.as_ref().ok_or_else(|| {
            DeviceKeyError::Enclave("this signer was opened without an SLH-DSA key".into())
        })?;
        key.sign(tenzro_crypto::account_signature::LABEL_SLH_DSA, message)
    }

    /// The ML-DSA-65 signature over a message representative `m_prime` that
    /// the caller built
    /// ([`tenzro_crypto::account_signature::message_representative`]), for
    /// signers whose interface hands over the representative rather than the
    /// message and its context. Anything that is not a representative is
    /// refused.
    pub fn sign_representative(&self, m_prime: &[u8]) -> Result<Vec<u8>> {
        if !m_prime.starts_with(tenzro_crypto::account_signature::SIGNATURE_PREFIX) {
            return Err(DeviceKeyError::Enclave(
                "not a message representative: it does not begin with the signature prefix".into(),
            ));
        }
        self.ml_dsa
            .sign(tenzro_crypto::account_signature::LABEL_MLDSA65, m_prime)
    }
}

impl tenzro_crypto::AccountSigner for HardwareAccountSigner {
    fn sign(
        &self,
        context: tenzro_crypto::SignatureContext,
        msg: &[u8],
    ) -> tenzro_crypto::Result<tenzro_crypto::AccountSignature> {
        let m_prime = tenzro_crypto::account_signature::message_representative(context, msg);
        let failed =
            |e| tenzro_crypto::CryptoError::Other(format!("hardware signing failed: {e}"));
        let ml_dsa = self.sign_representative(&m_prime).map_err(failed)?;
        if self.slh_dsa.is_none() {
            return Ok(tenzro_crypto::AccountSignature::new(ml_dsa));
        }
        let slh_dsa = self.sign_slh_dsa(&m_prime).map_err(failed)?;
        Ok(tenzro_crypto::AccountSignature::with_slh_dsa(
            ml_dsa, slh_dsa,
        ))
    }

    fn public_key(&self) -> &tenzro_crypto::AccountPublicKey {
        &self.public
    }

    fn sign_external(&self, data: &[u8]) -> tenzro_crypto::Result<Vec<u8>> {
        tenzro_crypto::account_signature::check_external_input(data)?;
        let rs = self.external.sign(data).map_err(|e| {
            tenzro_crypto::CryptoError::Other(format!("hardware signing failed: {e}"))
        })?;
        Ok(rs.to_vec())
    }

    fn external_public_key(&self) -> &[u8] {
        &self.external_public
    }
}

// --- Owner-authorised operations. -------------------------------------------

/// Why an owner's approval of an operation was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthorizationError {
    #[error("the owner's key is not an ML-DSA-65 key")]
    BadKey,
    #[error("the approval is not the owner's ML-DSA-65 signature over this operation")]
    BadSignature,
}

/// The owner's approval of exactly `challenge` (the digest of one
/// operation): the ML-DSA-65 signature of the key `label` of `root` under
/// [`tenzro_crypto::SignatureContext::AccountOwner`], which is also what an
/// [`tenzro_crypto::AccountSigner`] produces for that context.
///
/// A person's root is one passkey PRF evaluation
/// ([`crate::derive::DerivationRoot::from_passkey_prf`]): the passkey
/// unlocks the key, and the seed exists for this one signature.
pub fn authorize(
    root: &crate::derive::DerivationRoot,
    label: &str,
    challenge: &[u8; 32],
) -> Result<Vec<u8>> {
    root.ml_dsa65_sign(
        label,
        tenzro_crypto::account_signature::LABEL_MLDSA65,
        &tenzro_crypto::account_signature::message_representative(
            tenzro_crypto::SignatureContext::AccountOwner,
            challenge,
        ),
    )
}

/// Verify that `signature` is the owner's approval of exactly `challenge`:
/// an ML-DSA-65 signature by `owner_ml_dsa_key` (see [`authorize`]). Nothing
/// else approves an operation; a passkey assertion or any P-256 signature is
/// refused.
pub fn verify_authorization(
    owner_ml_dsa_key: &[u8],
    challenge: &[u8; 32],
    signature: &[u8],
) -> std::result::Result<(), AuthorizationError> {
    if owner_ml_dsa_key.len() != SignatureScheme::MlDsa65.ml_dsa_public_key_len() {
        return Err(AuthorizationError::BadKey);
    }
    tenzro_crypto::account_signature::verify_ml_dsa_component(
        owner_ml_dsa_key,
        tenzro_crypto::SignatureContext::AccountOwner,
        challenge,
        signature,
    )
    .map_err(|_| AuthorizationError::BadSignature)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    /// A test-only signer standing in for hardware. Compiled into tests only;
    /// no release build can construct a software [`HardwareSigner`].
    pub(crate) struct SoftwareTestSigner(pub SigningKey);

    impl HardwareSigner for SoftwareTestSigner {
        fn backend(&self) -> HardwareBackend {
            HardwareBackend::Tpm
        }
        fn label(&self) -> &str {
            "test"
        }
        fn public_key_sec1(&self) -> Result<[u8; 65]> {
            let ep = self.0.verifying_key().to_sec1_point(false);
            let mut out = [0u8; 65];
            out.copy_from_slice(ep.as_bytes());
            Ok(out)
        }
        fn sign_prehash(&self, digest: &[u8; 32]) -> Result<DeviceSignature> {
            let sig: p256::ecdsa::Signature = self.0.sign_prehash(digest).unwrap();
            Ok(sig.to_bytes().into())
        }
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    /// An approval made with the key a passkey's PRF output derives is
    /// accepted for its operation and its owner only; a P-256 key or
    /// signature approves nothing.
    #[test]
    fn an_owner_approval_is_an_ml_dsa_65_signature_over_the_operation() {
        let label = "tenzro/test/owner";
        let root = |byte: u8| {
            crate::derive::DerivationRoot::from_passkey_prf(
                label,
                zeroize::Zeroizing::new([byte; 32]),
            )
            .unwrap()
        };
        let owner = root(2).ml_dsa65_public(label).unwrap();
        let ch = [5u8; 32];
        let approval = authorize(&root(2), label, &ch).unwrap();
        assert_eq!(approval.len(), 3309);
        assert_eq!(verify_authorization(&owner, &ch, &approval), Ok(()));
        assert_eq!(
            verify_authorization(&owner, &[6u8; 32], &approval),
            Err(AuthorizationError::BadSignature)
        );
        let other = authorize(&root(3), label, &ch).unwrap();
        assert_eq!(
            verify_authorization(&owner, &ch, &other),
            Err(AuthorizationError::BadSignature)
        );

        let passkey = SoftwareTestSigner(key(2));
        let p256_signature = passkey.sign(&ch).unwrap();
        assert_eq!(
            verify_authorization(&owner, &ch, &p256_signature),
            Err(AuthorizationError::BadSignature)
        );
        assert_eq!(
            verify_authorization(&passkey.public_key_sec1().unwrap(), &ch, &p256_signature),
            Err(AuthorizationError::BadKey)
        );
    }

    #[test]
    fn verify_rejects_a_tampered_message() {
        let s = SoftwareTestSigner(key(7));
        let sig = s.sign(b"a").unwrap();
        let pk = s.public_key_sec1().unwrap();
        assert!(verify_p256(&pk, b"a", &sig));
        assert!(!verify_p256(&pk, b"b", &sig));
    }

    /// Without ML-DSA in hardware, a key of either scheme is refused, naming
    /// its parameter set, rather than made in software. (Hardware with
    /// ML-DSA is exercised by the TPM backend's own test.)
    #[test]
    fn an_ml_dsa_key_is_refused_rather_than_made_in_software() {
        if matches!(ml_dsa_support(), MlDsaSupport::Hardware(_)) {
            return;
        }
        for (scheme, name) in [
            (SignatureScheme::MlDsa65, "ML-DSA-65"),
            (SignatureScheme::MlDsa87, "ML-DSA-87"),
        ] {
            let err = open_or_create_ml_dsa("tenzro/test/ml-dsa", scheme)
                .err()
                .expect("must refuse");
            assert!(err.to_string().contains("held only in hardware"), "{err}");
            assert!(err.to_string().contains(name), "{err}");
        }
    }

    /// Hardware without ML-DSA still gives an account its ML-DSA-65 key, derived
    /// from the hardware-held root: the same key every time, a signature
    /// that verifies as the account's, and a different key for another label
    /// or another root. The hardware P-256 key signs external formats only.
    #[test]
    fn an_account_on_hardware_without_ml_dsa_signs_with_a_derived_ml_dsa_65_key() {
        use tenzro_crypto::AccountSigner;
        use tenzro_crypto::account_signature::{
            SignatureContext, SlhDsaPolicy, verify_account_signature,
        };
        let account = |root: u8, label: &str| {
            let ml_dsa = DerivedMlDsaSigner::on_root(crate::derive::tests::enclave(root), label);
            HardwareAccountSigner::from_parts(
                Box::new(SoftwareTestSigner(key(7))),
                Box::new(ml_dsa),
            )
            .unwrap()
        };
        let signer = account(40, "tenzro/test/wallet/ml-dsa-65");
        let public = signer.public_key().clone();
        assert_eq!(public.ml_dsa.len(), 1952);
        assert_eq!(public.slh_dsa, None);
        let sig = signer
            .sign(SignatureContext::Transaction, b"payload")
            .unwrap();
        assert_eq!(sig.ml_dsa.len(), 3309);
        assert_eq!(sig.slh_dsa, None);
        let legs = verify_account_signature(
            &public,
            SignatureContext::Transaction,
            b"payload",
            &sig,
            SlhDsaPolicy::WhenPresent,
        )
        .unwrap();
        assert!(!legs.slh_dsa);
        assert!(
            verify_account_signature(
                &public,
                SignatureContext::Transaction,
                b"other",
                &sig,
                SlhDsaPolicy::WhenPresent
            )
            .is_err()
        );
        assert_eq!(
            account(40, "tenzro/test/wallet/ml-dsa-65")
                .public_key()
                .ml_dsa,
            public.ml_dsa,
            "the same machine derives the same key"
        );
        assert_ne!(
            account(40, "tenzro/test/other/ml-dsa-65").public_key().ml_dsa,
            public.ml_dsa
        );
        assert_ne!(
            account(41, "tenzro/test/wallet/ml-dsa-65").public_key().ml_dsa,
            public.ml_dsa
        );
    }

    /// A signer opened with the SLH-DSA key signs both legs and is accepted
    /// where both are required; one opened without it is refused there.
    #[test]
    fn a_root_object_signer_carries_the_slh_dsa_leg_and_one_without_it_is_refused() {
        use tenzro_crypto::AccountSigner;
        use tenzro_crypto::account_signature::{
            SignatureContext, SlhDsaPolicy, verify_account_signature,
        };
        let ml_dsa = || {
            Box::new(DerivedMlDsaSigner::on_root(
                crate::derive::tests::enclave(40),
                "tenzro/test/machine/ml-dsa-65",
            ))
        };
        let external = || Box::new(SoftwareTestSigner(key(7)));
        let label = HardwareAccountSigner::slh_dsa_label("tenzro/test/machine");
        let slh_dsa =
            |root: u8| DerivedSlhDsaSigner::on_root(crate::derive::tests::enclave(root), &label);
        let signer =
            HardwareAccountSigner::from_parts_with_slh_dsa(external(), ml_dsa(), slh_dsa(40))
                .unwrap();
        let public = signer.public_key().clone();
        assert_eq!(public.slh_dsa.as_deref().map(<[u8]>::len), Some(48));
        assert_eq!(signer.slh_dsa_public_key(), public.slh_dsa.as_deref());
        assert_eq!(
            slh_dsa(40).verifying_key().unwrap(),
            public.slh_dsa.clone().unwrap(),
            "the same machine derives the same key"
        );
        assert_ne!(
            slh_dsa(41).verifying_key().unwrap(),
            public.slh_dsa.clone().unwrap()
        );
        let sig = signer
            .sign(SignatureContext::Transaction, b"payload")
            .unwrap();
        assert_eq!(sig.slh_dsa.as_ref().map(Vec::len), Some(16224));
        let legs = verify_account_signature(
            &public,
            SignatureContext::Transaction,
            b"payload",
            &sig,
            SlhDsaPolicy::Required,
        )
        .unwrap();
        assert!(legs.slh_dsa);
        assert!(
            verify_account_signature(
                &public,
                SignatureContext::Transaction,
                b"other",
                &sig,
                SlhDsaPolicy::Required
            )
            .is_err()
        );

        let plain = HardwareAccountSigner::from_parts(external(), ml_dsa()).unwrap();
        assert_eq!(plain.public_key().slh_dsa, None);
        assert!(plain.sign_slh_dsa(b"m").is_err());
        let sig = plain
            .sign(SignatureContext::Transaction, b"payload")
            .unwrap();
        assert_eq!(sig.slh_dsa, None);
        assert!(
            verify_account_signature(
                plain.public_key(),
                SignatureContext::Transaction,
                b"payload",
                &sig,
                SlhDsaPolicy::Required
            )
            .is_err()
        );
    }

    /// The hardware P-256 key signs external formats; its signature is not
    /// the account's and no account verifier accepts it.
    #[test]
    fn the_hardware_p256_key_signs_external_formats_and_never_as_the_account() {
        use tenzro_crypto::AccountSigner;
        use tenzro_crypto::account_signature::{
            SignatureContext, SlhDsaPolicy, message_representative, verify_account_signature,
        };
        let p256 = SoftwareTestSigner(key(7));
        let sec1 = p256.public_key_sec1().unwrap();
        let signer = HardwareAccountSigner::from_parts(
            Box::new(p256),
            Box::new(DerivedMlDsaSigner::on_root(
                crate::derive::tests::enclave(40),
                "tenzro/test/wallet/ml-dsa-65",
            )),
        )
        .unwrap();
        assert_eq!(signer.external_public_key(), &sec1[1..]);
        let external = signer.sign_external(b"external protocol input").unwrap();
        assert!(verify_p256(&sec1, b"external protocol input", &external));

        let m_prime = message_representative(SignatureContext::Transaction, b"payload");
        assert!(
            signer.sign_external(&m_prime).is_err(),
            "the external key does not sign a message representative"
        );
        assert!(
            signer.sign_representative(b"external protocol input").is_err(),
            "the account key signs message representatives only"
        );
        let forged = tenzro_crypto::AccountSignature::new(external);
        assert!(
            verify_account_signature(
                signer.public_key(),
                SignatureContext::Transaction,
                b"external protocol input",
                &forged,
                SlhDsaPolicy::WhenPresent
            )
            .is_err()
        );
    }

    #[test]
    fn p384_verification_accepts_both_s_forms_and_rejects_tampering() {
        use p384::ecdsa::signature::hazmat::PrehashSigner;
        let sk = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let digest: [u8; 48] = Sha384::digest(b"a").into();
        let sig: p384::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();
        let low = sig.normalize_s();
        assert!(verify_p384(&pk, b"a", &low.to_bytes()));
        // The high-S form a TPM may return verifies too.
        let (r, s) = low.split_scalars();
        let high = p384::ecdsa::Signature::from_scalars(r, -*s).unwrap();
        assert!(verify_p384(&pk, b"a", &high.to_bytes()));
        assert!(!verify_p384(&pk, b"b", &low.to_bytes()));
        assert!(!verify_p384(&pk[..65], b"a", &low.to_bytes()));
    }
}
