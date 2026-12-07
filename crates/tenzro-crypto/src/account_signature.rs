//! Signatures of accounts, guardians and machine identities.
//!
//! The authority of every Tenzro key is ML-DSA-65 (FIPS 204). A key that
//! lives long and signs rarely (a validator, an identity root, a bridge
//! signer, a release key) carries a second leg, SLH-DSA-SHAKE-192s
//! (FIPS 205), and both must verify: its security rests on a hash function
//! alone, so a break of the lattice problem under ML-DSA does not forge it.
//! An ordinary account may enroll an SLH-DSA key as well; it is never
//! required of one.
//!
//! No classical signature is authority anywhere. A passkey, a TPM or the
//! Secure Enclave signs with P-256 only, so each is the device that unlocks
//! or derives the ML-DSA-65 key and attests the hardware; what a verifier
//! checks is the ML-DSA-65 signature.
//!
//! Both legs sign the same message representative
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//! ```
//!
//! with `Prefix = TenzroSignature2026` and `Label = TENZRO-MLDSA65-SHA512`.
//! The ML-DSA-65 leg signs `M'` with the label as its FIPS 204 context; the
//! SLH-DSA leg signs `M'` with [`LABEL_SLH_DSA`] as its FIPS 205 context. So
//! neither verifies as a standalone signature or as a leg of another
//! protocol.
//!
//! Whether the SLH-DSA leg must be present is the verifier's decision
//! ([`SlhDsaPolicy`]). When the key has an SLH-DSA key the leg is always
//! required and checked.

use crate::error::{CryptoError, Result};
use crate::keys::Address;
use crate::pq::{ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN};
use crate::slh_dsa::SLH_DSA_PK_LEN;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

/// Fixed prefix of every message representative.
pub const SIGNATURE_PREFIX: &[u8] = b"TenzroSignature2026";

/// Label of ML-DSA-65 over a SHA-512 pre-hash. Part of the message
/// representative and the FIPS 204 context of the ML-DSA-65 leg.
pub const LABEL_MLDSA65: &[u8] = b"TENZRO-MLDSA65-SHA512";

/// FIPS 205 context of the SLH-DSA leg.
pub const LABEL_SLH_DSA: &[u8] = b"TENZRO-SLHDSA-SHAKE192S-SHA512";

/// The protocol a signature is minted for.
///
/// The context string is bound into the message representative, so a
/// signature produced under one context never verifies under another. Every
/// protocol that verifies these signatures names its own variant; there is
/// deliberately no "generic" context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureContext {
    /// A ledger transaction (`Transaction::hash()` is the message).
    Transaction,
    /// A fee payer's consent to pay one ledger transaction's fee
    /// ([`crate::fee_payer::consent_digest`] is the message).
    FeePayer,
    /// A signed revocation entry (identity, HTTP signing key, or shared
    /// payment token) broadcast on the revocation topic.
    IdentityRevocation,
    /// A W3C verifiable-credential proof.
    Credential,
    /// An agent-to-agent message.
    AgentMessage,
    /// An x402 `tenzro-hybrid` payment authorization.
    X402Payment,
    /// An x402 `upto` authorization of a maximum amount.
    X402Upto,
    /// An x402 batch-settlement channel voucher.
    X402BatchVoucher,
    /// An MPP payment credential.
    MppPayment,
    /// A cumulative voucher inside an MPP streaming session.
    MppVoucher,
    /// An ERC-4337 user operation validated by the hybrid ERC-7579 validator.
    UserOperation,
    /// An ERC-1271 message hash approved on behalf of a smart account.
    SmartAccountMessage,
    /// A TEE-produced ZK proof commitment.
    TeeZkCommitment,
    /// An arbitrary message signed by a wallet
    /// (checked by `tenzro_verifySignature`).
    SignedMessage,
    /// Proof that the caller owns an account, for RPCs that act on the
    /// account's behalf without a ledger transaction.
    AccountOwner,
    /// A payer's authorization of an HTTP-402 payment, settled on the ledger.
    PaymentAuthorization,
    /// A seller's signed x402 payment offer.
    X402Offer,
    /// A meter's signed usage record.
    UsageRecord,
    /// A seller's signed sealed delivery.
    DvpDelivery,
    /// A committee member's vote on an inference challenge.
    ChallengeVote,
    /// A guardian's approval of an account recovery.
    RecoveryApproval,
    /// A payer's cumulative voucher against an on-chain escrow.
    EscrowVoucher,
    /// A meter's consent to the account that posts its bond.
    MeterBondConsent,
    /// Proof of possession of an ML-DSA-65 key an account enrolls.
    SlhDsaKeyEnrollment,
    /// A controller key's signature over an identity registration.
    IdentityRegistration,
    /// An attestor's signature over a reserve attestation.
    ReserveAttestation,
    /// A device's signature over a sensor reading it measured.
    SensorReading,
    /// The sealing owner's signature over a sealed model's manifest.
    SealedModelManifest,
    /// A DID envelope authorizing one protocol method call.
    DidEnvelope,
    /// A node identity's certificate over an in-memory session key.
    SessionCertificate,
    /// The Merkle root of a batch of messages, signed by the hardware identity key.
    BatchRoot,
    /// An operator's receipt key binding itself to the operator's DID.
    ReceiptKeyBinding,
    /// A node identity's checkpoint over the head of its administrative
    /// audit log.
    AdminAuditCheckpoint,
    /// The ML-DSA-65 leg of an A2A task call's envelope.
    A2aEnvelope,
    /// A request, proof, capability or receipt of a store-and-forward
    /// mailbox (`tenzro-mailbox`), so no signature over an arbitrary message
    /// can stand in for one.
    Mailbox,
    /// A provider's provenance manifest over content it generated.
    ContentProvenance,
}

impl SignatureContext {
    /// The context string placed in the message representative.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Transaction => b"tenzro/tx",
            Self::FeePayer => b"tenzro/tx/fee-payer",
            Self::IdentityRevocation => b"tenzro/identity/revocation",
            Self::Credential => b"tenzro/credential",
            Self::AgentMessage => b"tenzro/agent/message",
            Self::X402Payment => b"tenzro/x402",
            Self::X402Upto => b"tenzro/x402/upto",
            Self::X402BatchVoucher => b"tenzro/x402/batch-voucher",
            Self::MppPayment => b"tenzro/mpp",
            Self::MppVoucher => b"tenzro/mpp/voucher",
            Self::UserOperation => b"tenzro/aa/userop",
            Self::SmartAccountMessage => b"tenzro/aa/erc1271",
            Self::TeeZkCommitment => b"tenzro/tee-zk",
            Self::SignedMessage => b"tenzro/signed-message",
            Self::AccountOwner => b"tenzro/rpc/account-owner",
            Self::PaymentAuthorization => b"tenzro/payment/authorization",
            Self::X402Offer => b"tenzro/x402/offer",
            Self::UsageRecord => b"tenzro/metering/usage-record",
            Self::DvpDelivery => b"tenzro/dvp/delivery",
            Self::ChallengeVote => b"tenzro/inference/challenge-vote",
            Self::RecoveryApproval => b"tenzro/identity/recovery-approval",
            Self::EscrowVoucher => b"tenzro/escrow/voucher",
            Self::MeterBondConsent => b"tenzro/metering/bond-consent",
            Self::SlhDsaKeyEnrollment => b"tenzro/account/slh-dsa-key-enrollment",
            Self::IdentityRegistration => b"tenzro/identity/registration",
            Self::ReserveAttestation => b"tenzro/token/reserve-attestation",
            Self::SensorReading => b"tenzro/dispute/sensor-reading",
            Self::SealedModelManifest => b"tenzro/model/sealed-manifest",
            Self::DidEnvelope => b"tenzro/did-envelope",
            Self::SessionCertificate => b"tenzro/session/certificate",
            Self::BatchRoot => b"tenzro/session/batch-root",
            Self::ReceiptKeyBinding => b"tenzro/trust/receipt-key-binding",
            Self::AdminAuditCheckpoint => b"tenzro/node/admin-audit-checkpoint",
            Self::A2aEnvelope => b"tenzro/a2a/envelope",
            Self::Mailbox => b"tenzro/mailbox",
            Self::ContentProvenance => b"tenzro/model/content-provenance",
        }
    }
}

/// Builds the message representative `M'` that both legs sign.
pub fn message_representative(context: SignatureContext, message: &[u8]) -> Vec<u8> {
    message_representative_for(
        tenzro_types::signature_scheme::SignatureScheme::default(),
        context,
        message,
    )
}

/// [`message_representative`] under `scheme`'s label.
pub fn message_representative_for(
    scheme: tenzro_types::signature_scheme::SignatureScheme,
    context: SignatureContext,
    message: &[u8],
) -> Vec<u8> {
    let label = scheme.label();
    let ctx = context.as_bytes();
    let ph = Sha512::digest(message);
    let mut out =
        Vec::with_capacity(SIGNATURE_PREFIX.len() + label.len() + 1 + ctx.len() + ph.len());
    out.extend_from_slice(SIGNATURE_PREFIX);
    out.extend_from_slice(label);
    // Context strings are compile-time constants well under 255 bytes.
    out.push(ctx.len() as u8);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&ph);
    out
}

pub use tenzro_types::account_signature::AccountSignature;

/// The public keys of an account, guardian or machine identity: the
/// ML-DSA-65 key that names it and, when it has one, its SLH-DSA key.
///
/// JSON carries hex fields and omits an absent SLH-DSA key; binary encodings
/// (bincode) carry the raw bytes and always both fields, since a skipped
/// field cannot be decoded there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPublicKey {
    /// ML-DSA-65 verifying key (1952 bytes).
    pub ml_dsa: Vec<u8>,
    /// SLH-DSA-SHAKE-192s verifying key (48 bytes), when the key has one.
    pub slh_dsa: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountPublicKeyText {
    #[serde(with = "hex_bytes")]
    ml_dsa: Vec<u8>,
    #[serde(
        default,
        with = "opt_hex_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    slh_dsa: Option<Vec<u8>>,
}

impl Serialize for AccountPublicKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            AccountPublicKeyText {
                ml_dsa: self.ml_dsa.clone(),
                slh_dsa: self.slh_dsa.clone(),
            }
            .serialize(s)
        } else {
            (&self.ml_dsa, &self.slh_dsa).serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for AccountPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let (ml_dsa, slh_dsa) = if d.is_human_readable() {
            let t = AccountPublicKeyText::deserialize(d)?;
            (t.ml_dsa, t.slh_dsa)
        } else {
            <(Vec<u8>, Option<Vec<u8>>)>::deserialize(d)?
        };
        Ok(Self { ml_dsa, slh_dsa })
    }
}

impl AccountPublicKey {
    /// Validates the encodings: a 1952-byte ML-DSA-65 key and, if given, a
    /// 48-byte SLH-DSA key.
    pub fn new(ml_dsa: Vec<u8>, slh_dsa: Option<Vec<u8>>) -> Result<Self> {
        check_ml_dsa_key(&ml_dsa)?;
        if let Some(vk) = slh_dsa.as_ref()
            && vk.len() != SLH_DSA_PK_LEN
        {
            return Err(CryptoError::InvalidPublicKey(format!(
                "SLH-DSA verifying key must be {SLH_DSA_PK_LEN} bytes, got {}",
                vk.len()
            )));
        }
        Ok(Self { ml_dsa, slh_dsa })
    }

    /// The ledger account this key names. See [`account_address`].
    pub fn account_address(&self) -> Address {
        account_address(&self.ml_dsa)
    }

    /// [`Self::account_address`] in the 32-byte account slot.
    pub fn account_slot(&self) -> [u8; 32] {
        account_slot(&self.ml_dsa)
    }
}

fn check_ml_dsa_key(vk: &[u8]) -> Result<()> {
    if vk.len() != ML_DSA_65_VK_LEN {
        return Err(CryptoError::InvalidPublicKey(format!(
            "ML-DSA-65 verifying key must be {ML_DSA_65_VK_LEN} bytes, got {}",
            vk.len()
        )));
    }
    Ok(())
}

/// Domain string of ledger account address derivation.
const ACCOUNT_ADDRESS_DOMAIN: &[u8] = b"tenzro/account";

/// Key type tag of an ML-DSA-65 account key in the address preimage. Tag 2
/// was the P-256 key of the format before 0.2.4 and is never produced.
const ACCOUNT_KEY_ML_DSA_65: u8 = 3;

/// The ledger account address of an ML-DSA-65 verifying key:
///
/// ```text
/// SHA-256("tenzro/account" || 0x03 || vk)[..20]
/// ```
///
/// `vk` is the 1952-byte key, so the preimage has one length. The address
/// commits to the ML-DSA-65 key only, so enrolling or replacing an SLH-DSA
/// key never moves an account.
pub fn account_address(ml_dsa_vk: &[u8]) -> Address {
    let mut h = Sha256::new();
    h.update(ACCOUNT_ADDRESS_DOMAIN);
    h.update([ACCOUNT_KEY_ML_DSA_65]);
    h.update(ml_dsa_vk);
    let digest = h.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    Address::new(out)
}

/// [`account_address`] in the ledger's 32-byte account slot: the 20-byte
/// address followed by 12 zero bytes.
pub fn account_slot(ml_dsa_vk: &[u8]) -> [u8; 32] {
    let mut slot = [0u8; 32];
    slot[..20].copy_from_slice(account_address(ml_dsa_vk).as_bytes());
    slot
}

/// Whether `from` names the account of `ml_dsa_vk`, as a 20-byte address or
/// as the 32-byte account slot. A key of any other length controls nothing.
pub fn controls_account(ml_dsa_vk: &[u8], from: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    if ml_dsa_vk.len() != ML_DSA_65_VK_LEN {
        return false;
    }
    let slot = account_slot(ml_dsa_vk);
    match from.len() {
        20 => bool::from(slot[..20].ct_eq(from)),
        32 => bool::from(slot.ct_eq(from)),
        _ => false,
    }
}

/// Whether the verifier demands the SLH-DSA leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SlhDsaPolicy {
    /// The SLH-DSA leg is required exactly when the key has an SLH-DSA key.
    /// For ordinary accounts and for keys that sign often (sessions,
    /// receipts, agent messages).
    #[default]
    WhenPresent,
    /// The key must have an SLH-DSA key and the leg must verify against it.
    /// For long-lived keys that sign rarely: validator registration and
    /// validator machine keys, an identity root and its rotation, bridge
    /// signer registration.
    Required,
}

/// Which legs a verified signature carried. The ML-DSA-65 leg always did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedLegs {
    /// The SLH-DSA leg was present and verified.
    pub slh_dsa: bool,
}

/// Verifies the ML-DSA-65 leg on its own, for records whose wire format
/// carries only that leg.
pub fn verify_ml_dsa_component(
    ml_dsa_vk: &[u8],
    context: SignatureContext,
    message: &[u8],
    ml_dsa_sig: &[u8],
) -> Result<()> {
    check_ml_dsa_key(ml_dsa_vk)?;
    if ml_dsa_sig.len() != ML_DSA_65_SIG_LEN {
        return Err(CryptoError::InvalidSignature(format!(
            "ML-DSA-65 signature must be {ML_DSA_65_SIG_LEN} bytes, got {}",
            ml_dsa_sig.len()
        )));
    }
    let m_prime = message_representative(context, message);
    crate::pq::ml_dsa_verify(ml_dsa_vk, LABEL_MLDSA65, &m_prime, ml_dsa_sig)
}

/// Verifies a signature against the keys of an account, guardian or machine
/// identity.
///
/// The ML-DSA-65 leg always verifies. An SLH-DSA leg, when present, verifies
/// against the key's SLH-DSA key (a leg with no such key is refused). Once a
/// key has an SLH-DSA key both legs are mandatory for it: a signature without
/// the SLH-DSA leg is refused whatever the policy, so a forger of the
/// ML-DSA-65 leg cannot strip the other one. Under [`SlhDsaPolicy::Required`]
/// a key with no SLH-DSA key is refused.
pub fn verify_account_signature(
    public_key: &AccountPublicKey,
    context: SignatureContext,
    message: &[u8],
    sig: &AccountSignature,
    policy: SlhDsaPolicy,
) -> Result<VerifiedLegs> {
    verify_ml_dsa_component(&public_key.ml_dsa, context, message, &sig.ml_dsa)?;
    verify_slh_dsa_component(
        public_key.slh_dsa.as_deref(),
        context,
        message,
        sig.slh_dsa.as_deref(),
        policy,
    )
}

/// Verifies the SLH-DSA leg on its own against the SLH-DSA key enrolled for
/// the signer (`None` when it has none), for a verifier that checked the
/// ML-DSA-65 leg separately. The rules are those of
/// [`verify_account_signature`]: an enrolled key makes the leg mandatory, and
/// a leg with no enrolled key is refused.
pub fn verify_slh_dsa_component(
    enrolled: Option<&[u8]>,
    context: SignatureContext,
    message: &[u8],
    slh_dsa_sig: Option<&[u8]>,
    policy: SlhDsaPolicy,
) -> Result<VerifiedLegs> {
    match (slh_dsa_sig, enrolled) {
        (Some(sig), Some(vk)) => {
            let m_prime = message_representative(context, message);
            crate::slh_dsa::slh_dsa_verify(vk, LABEL_SLH_DSA, &m_prime, sig)?;
            Ok(VerifiedLegs { slh_dsa: true })
        }
        (Some(_), None) => Err(CryptoError::InvalidSignature(
            "SLH-DSA leg present for a key with no SLH-DSA key".to_string(),
        )),
        (None, Some(_)) => Err(CryptoError::InvalidSignature(
            "this key has an SLH-DSA key, so every signature must carry the SLH-DSA leg"
                .to_string(),
        )),
        (None, None) if policy == SlhDsaPolicy::Required => Err(CryptoError::InvalidSignature(
            "this object requires the SLH-DSA leg beside the ML-DSA-65 signature".to_string(),
        )),
        (None, None) => Ok(VerifiedLegs { slh_dsa: false }),
    }
}

/// The signer of an account, guardian or machine identity: produces the
/// ML-DSA-65 signature and, when the key has an SLH-DSA key, the SLH-DSA leg.
/// The ML-DSA-65 key is held in hardware, or its seed is derived from or
/// sealed to hardware (a TPM, the Secure Enclave, a passkey's PRF output) and
/// exists in memory for one operation.
pub trait AccountSigner: Send + Sync {
    /// Signs `msg` for `context`.
    fn sign(&self, context: SignatureContext, msg: &[u8]) -> Result<AccountSignature>;

    /// The signer's public keys.
    fn public_key(&self) -> &AccountPublicKey;

    /// A plain P-256 (ES256) signature over `SHA-256(data)`, `r || s`, by the
    /// device's hardware key, for external protocols that fix that format
    /// (HTTP message signatures, JWS, C2PA). It is never authority on Tenzro:
    /// no Tenzro verifier accepts it in place of the ML-DSA-65 signature.
    /// Implementations refuse `data` that begins with [`SIGNATURE_PREFIX`].
    fn sign_external(&self, data: &[u8]) -> Result<Vec<u8>>;

    /// The P-256 key (`x || y`, 64 bytes) that [`Self::sign_external`] signs
    /// with.
    fn external_public_key(&self) -> &[u8];
}

/// Refuses external signing input that could pass for a message
/// representative.
pub fn check_external_input(data: &[u8]) -> Result<[u8; 32]> {
    if data.starts_with(SIGNATURE_PREFIX) {
        return Err(CryptoError::InvalidSignature(
            "external signing input may not begin with the signature prefix".to_string(),
        ));
    }
    Ok(Sha256::digest(data).into())
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)
    }
}

mod opt_hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match b {
            Some(b) => s.serialize_str(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let s = Option::<String>::deserialize(d)?;
        s.map(|s| hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// In-memory signers for tests. Compiled only for this crate's tests and
/// under the `test-keys` feature.
#[cfg(any(test, feature = "test-keys"))]
pub mod testing {
    use super::*;
    use crate::p256::{P256KeyPair, P256Signer};
    use crate::pq::MlDsaSigningKey;
    use crate::slh_dsa::SlhDsaSigningKey;

    /// A software signer with fixed keys, for tests only.
    pub struct TestAccountSigner {
        ml_dsa: MlDsaSigningKey,
        slh_dsa: Option<SlhDsaSigningKey>,
        external: P256Signer,
        external_public: Vec<u8>,
        public: AccountPublicKey,
    }

    impl TestAccountSigner {
        /// A signer with the ML-DSA-65 key of `seed` and no SLH-DSA key.
        pub fn new(seed: u8) -> Self {
            Self::from_seed(&[seed; 32], None)
        }

        /// A signer with the ML-DSA-65 key of `seed` and an SLH-DSA key, as a
        /// validator, identity root or bridge signer has. SLH-DSA keys are
        /// slow to make, so each seed's key is made once per process.
        pub fn with_slh_dsa(seed: u8) -> Self {
            use std::collections::HashMap;
            use std::sync::{Mutex, OnceLock};
            static KEYS: OnceLock<Mutex<HashMap<u8, Vec<u8>>>> = OnceLock::new();
            let secret = KEYS
                .get_or_init(Default::default)
                .lock()
                .expect("test key cache")
                .entry(seed)
                .or_insert_with(|| SlhDsaSigningKey::generate().secret_bytes().to_vec())
                .clone();
            let slh = SlhDsaSigningKey::from_secret_bytes(&secret).expect("cached key");
            Self::from_seed(&[seed; 32], Some(slh))
        }

        /// A signer with a fresh random ML-DSA-65 key.
        pub fn random() -> Self {
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
            Self::from_seed(&seed, None)
        }

        fn from_seed(seed: &[u8; 32], slh_dsa: Option<SlhDsaSigningKey>) -> Self {
            let ml_dsa = MlDsaSigningKey::from_seed(seed).expect("seed");
            // Hashed, so every seed gives a scalar below the group order.
            let scalar: [u8; 32] =
                Sha256::digest([b"tenzro/test-signer/external/".as_slice(), seed].concat()).into();
            let kp = P256KeyPair::from_secret_bytes(&scalar).expect("valid test scalar");
            let public = AccountPublicKey::new(
                ml_dsa.verifying_key_bytes().to_vec(),
                slh_dsa.as_ref().map(|k| k.verifying_key_bytes().to_vec()),
            )
            .expect("valid test keys");
            Self {
                ml_dsa,
                slh_dsa,
                external: P256Signer::from_keypair(&kp),
                external_public: kp.public_key_bytes().to_vec(),
                public,
            }
        }

        /// The ledger address of this signer's account.
        pub fn address(&self) -> tenzro_types::primitives::Address {
            tenzro_types::primitives::Address::new(self.public.account_slot())
        }

        /// The ML-DSA-65 leg alone, as a record that carries only it holds.
        pub fn sign_ml_dsa(&self, context: SignatureContext, msg: &[u8]) -> Vec<u8> {
            self.ml_dsa
                .sign(LABEL_MLDSA65, &message_representative(context, msg))
        }
    }

    impl AccountSigner for TestAccountSigner {
        fn sign(&self, context: SignatureContext, msg: &[u8]) -> Result<AccountSignature> {
            let ml_dsa = self.sign_ml_dsa(context, msg);
            Ok(match &self.slh_dsa {
                Some(k) => AccountSignature::with_slh_dsa(
                    ml_dsa,
                    k.sign(LABEL_SLH_DSA, &message_representative(context, msg))?,
                ),
                None => AccountSignature::new(ml_dsa),
            })
        }

        fn public_key(&self) -> &AccountPublicKey {
            &self.public
        }

        fn sign_external(&self, data: &[u8]) -> Result<Vec<u8>> {
            let digest = check_external_input(data)?;
            Ok(self.external.sign_prehash(&digest).as_bytes().to_vec())
        }

        fn external_public_key(&self) -> &[u8] {
            &self.external_public
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestAccountSigner;
    use super::*;

    const MSG: &[u8] = b"transfer 5 to bob";

    #[test]
    fn an_ml_dsa_signature_verifies_for_its_context_only() {
        let s = TestAccountSigner::new(1);
        let sig = s.sign(SignatureContext::Transaction, MSG).unwrap();
        assert!(sig.slh_dsa.is_none());
        let legs = verify_account_signature(
            s.public_key(),
            SignatureContext::Transaction,
            MSG,
            &sig,
            SlhDsaPolicy::WhenPresent,
        )
        .unwrap();
        assert!(!legs.slh_dsa);
        for (ctx, msg) in [
            (SignatureContext::FeePayer, MSG),
            (SignatureContext::Transaction, b"transfer 6 to bob".as_slice()),
        ] {
            assert!(
                verify_account_signature(s.public_key(), ctx, msg, &sig, SlhDsaPolicy::WhenPresent)
                    .is_err()
            );
        }
        let other = TestAccountSigner::new(2);
        assert!(
            verify_account_signature(
                other.public_key(),
                SignatureContext::Transaction,
                MSG,
                &sig,
                SlhDsaPolicy::WhenPresent
            )
            .is_err()
        );
    }

    #[test]
    fn the_leg_is_not_a_standalone_ml_dsa_signature() {
        let s = TestAccountSigner::new(1);
        let sig = s.sign(SignatureContext::Transaction, MSG).unwrap();
        assert!(crate::pq::ml_dsa_verify(&s.public_key().ml_dsa, b"", MSG, &sig.ml_dsa).is_err());
        assert!(
            crate::pq::ml_dsa_verify(&s.public_key().ml_dsa, LABEL_MLDSA65, MSG, &sig.ml_dsa)
                .is_err()
        );
    }

    /// A P-256 signature, raw or from a passkey, is not authority: nothing
    /// of that size or shape is an account signature, and a P-256 key names
    /// no account.
    #[test]
    fn a_p256_key_or_signature_is_refused() {
        let s = TestAccountSigner::new(1);
        let p256_sig = s.sign_external(b"external").unwrap();
        assert_eq!(p256_sig.len(), 64);
        let as_account_sig = AccountSignature::new(p256_sig.clone());
        assert!(
            verify_account_signature(
                s.public_key(),
                SignatureContext::Transaction,
                MSG,
                &as_account_sig,
                SlhDsaPolicy::WhenPresent
            )
            .is_err()
        );
        let p256_key = s.external_public_key().to_vec();
        assert!(AccountPublicKey::new(p256_key.clone(), None).is_err());
        assert!(
            verify_ml_dsa_component(&p256_key, SignatureContext::Transaction, MSG, &p256_sig)
                .is_err()
        );
        assert!(!controls_account(&p256_key, s.address().as_bytes()));
    }

    #[test]
    fn the_address_derives_from_the_ml_dsa_key() {
        let s = TestAccountSigner::new(1);
        let vk = &s.public_key().ml_dsa;
        let mut h = Sha256::new();
        h.update(b"tenzro/account");
        h.update([3u8]);
        h.update(vk);
        let want = h.finalize();
        assert_eq!(account_address(vk).as_bytes(), &want[..20]);
        assert_eq!(&account_slot(vk)[..20], &want[..20]);
        assert_eq!(&account_slot(vk)[20..], &[0u8; 12]);
        assert!(controls_account(vk, &account_slot(vk)));
        assert!(controls_account(vk, account_address(vk).as_bytes()));
        assert_ne!(
            account_address(vk),
            account_address(&TestAccountSigner::new(2).public_key().ml_dsa)
        );
        // An SLH-DSA key does not move the account.
        let with = AccountPublicKey::new(vk.clone(), Some(vec![7; SLH_DSA_PK_LEN])).unwrap();
        assert_eq!(with.account_address(), s.public_key().account_address());
    }

    #[test]
    fn a_root_object_needs_both_legs() {
        let plain = TestAccountSigner::new(3);
        let sig = plain.sign(SignatureContext::IdentityRegistration, MSG).unwrap();
        // Without an SLH-DSA key the signer cannot sign a root object.
        assert!(
            verify_account_signature(
                plain.public_key(),
                SignatureContext::IdentityRegistration,
                MSG,
                &sig,
                SlhDsaPolicy::Required
            )
            .is_err()
        );

        let root = TestAccountSigner::with_slh_dsa(3);
        let both = root.sign(SignatureContext::IdentityRegistration, MSG).unwrap();
        let legs = verify_account_signature(
            root.public_key(),
            SignatureContext::IdentityRegistration,
            MSG,
            &both,
            SlhDsaPolicy::Required,
        )
        .unwrap();
        assert!(legs.slh_dsa);

        // The SLH-DSA leg cannot be stripped, under either policy.
        let stripped = AccountSignature::new(both.ml_dsa.clone());
        for policy in [SlhDsaPolicy::Required, SlhDsaPolicy::WhenPresent] {
            assert!(
                verify_account_signature(
                    root.public_key(),
                    SignatureContext::IdentityRegistration,
                    MSG,
                    &stripped,
                    policy
                )
                .is_err()
            );
        }
        // Nor does it verify for another message, or without the ML-DSA leg.
        assert!(
            verify_account_signature(
                root.public_key(),
                SignatureContext::IdentityRegistration,
                b"other",
                &both,
                SlhDsaPolicy::Required
            )
            .is_err()
        );
        let mut bad = both.clone();
        bad.ml_dsa = TestAccountSigner::new(4)
            .sign(SignatureContext::IdentityRegistration, MSG)
            .unwrap()
            .ml_dsa;
        assert!(
            verify_account_signature(
                root.public_key(),
                SignatureContext::IdentityRegistration,
                MSG,
                &bad,
                SlhDsaPolicy::Required
            )
            .is_err()
        );
        // A leg for a key that has no SLH-DSA key is refused.
        assert!(
            verify_account_signature(
                plain.public_key(),
                SignatureContext::IdentityRegistration,
                MSG,
                &AccountSignature::with_slh_dsa(sig.ml_dsa, both.slh_dsa.unwrap()),
                SlhDsaPolicy::WhenPresent
            )
            .is_err()
        );
    }

    #[test]
    fn public_keys_round_trip_and_old_keys_do_not_decode() {
        let k = TestAccountSigner::new(4).public_key().clone();
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(serde_json::from_str::<AccountPublicKey>(&json).unwrap(), k);
        assert!(serde_json::from_str::<AccountPublicKey>(r#"{"p256":"00"}"#).is_err());
        assert!(AccountPublicKey::new(vec![0; 64], None).is_err());
    }

    #[test]
    fn external_input_cannot_pass_for_a_message_representative() {
        let s = TestAccountSigner::new(5);
        let m = message_representative(SignatureContext::Transaction, MSG);
        assert!(s.sign_external(&m).is_err());
        assert!(s.sign_external(b"GET /").is_ok());
    }

    #[test]
    fn contexts_are_distinct() {
        let all = [
            SignatureContext::Transaction,
            SignatureContext::FeePayer,
            SignatureContext::SlhDsaKeyEnrollment,
            SignatureContext::IdentityRegistration,
            SignatureContext::A2aEnvelope,
            SignatureContext::Mailbox,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for c in all {
            assert!(seen.insert(c.as_bytes()));
        }
    }
}
