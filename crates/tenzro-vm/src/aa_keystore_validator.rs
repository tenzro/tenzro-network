//! Keystore validator (ERC-7579 module).
//!
//! Authorises a `UserOperation` against the keys the sender's keystore links
//! in consensus state. Each linked key is an ML-DSA-65 key a passkey unlocks
//! on the person's device; what is verified here is that key's ML-DSA-65
//! signature. A WebAuthn assertion or a P-256 signature authorises nothing.
//! When the key has an SLH-DSA key enrolled in chain state (`AccountKeys` /
//! `EnrollSlhDsaKey`, see [`crate::account_keys`]), every signature must also
//! carry that leg. The SLH-DSA key is read from state on every check, never
//! from the keystore record or the signature.
//!
//! # Signature wire format
//!
//! `userOp.signature` is the bincode encoding of `Vec<KeystoreSignature>`,
//! one entry per contributing key:
//!
//! ```text
//! [KeystoreSignature {
//!     credential_id: Vec<u8>,        // which linked key signed
//!     signature: AccountSignature,   // ML-DSA-65, with the SLH-DSA leg when enrolled
//! }, ..]
//! ```
//!
//! The entry count must equal the account's [`SecondFactorPolicy`]
//! requirement exactly: one for the default
//! [`SecondFactorPolicy::SingleCredential`], two distinct credentials for
//! [`SecondFactorPolicy::TwoCredentials`].
//!
//! # Context binding
//!
//! Each signature covers the hash under a context:
//! [`SignatureContext::UserOperation`] for a UserOperation,
//! [`SignatureContext::SmartAccountMessage`] for an ERC-1271 signature.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

use tenzro_crypto::account_signature::{AccountSignature, SignatureContext, SlhDsaPolicy};

use crate::aa_validators::{
    ERC1271_FAILURE_VALUE, ERC1271_MAGIC_VALUE, IValidator, ValidationData, ValidatorError,
};
use crate::account_abstraction::UserOperation;

// -----------------------------------------------------------------------------
// Keystore
// -----------------------------------------------------------------------------

/// One linked passkey, as the account's keystore in consensus state holds it.
pub use tenzro_types::keystore::KeystoreCredential;
/// Independent roots of control an account needs before its passkeys may
/// spend from it.
pub use tenzro_types::keystore::SPEND_MIN_INDEPENDENT_ROOTS;
/// How many passkeys must co-sign, from the account's keystore.
pub use tenzro_types::keystore::SecondFactorPolicy;

// -----------------------------------------------------------------------------
// Wire-format signature
// -----------------------------------------------------------------------------

/// Wire-format `userOp.signature` entry consumed by [`KeystoreValidator`]:
/// the ML-DSA-65 signature of a linked key, its SLH-DSA leg when one is
/// enrolled for that key, and the `credential.id` naming which linked key
/// signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreSignature {
    /// The `credential.id` of the passkey that unlocks the signing key.
    /// Identifies which linked key on the sender's account this signature
    /// corresponds to. Required.
    pub credential_id: Vec<u8>,
    /// The key's ML-DSA-65 signature, plus the SLH-DSA leg when the key has
    /// one enrolled.
    pub signature: AccountSignature,
}

impl KeystoreSignature {
    /// Encode a signature bundle for embedding in `userOp.signature`.
    /// One entry per contributing credential — the entry count must match
    /// the account's [`SecondFactorPolicy`] exactly. Uses bincode 1.x
    /// default config (fixint-encoded lengths, little-endian) — matches
    /// the workspace-pinned bincode version.
    pub fn encode_bundle(signatures: &[Self]) -> Result<Vec<u8>, ValidatorError> {
        bincode::serialize(signatures)
            .map_err(|e| ValidatorError::InvalidInput(format!("bincode encode: {}", e)))
    }

    /// Decode a signature bundle from `userOp.signature` bytes.
    pub fn decode_bundle(bytes: &[u8]) -> Result<Vec<Self>, ValidatorError> {
        bincode::deserialize::<Vec<Self>>(bytes)
            .map_err(|e| ValidatorError::InvalidInput(format!("bincode decode: {}", e)))
    }
}

// -----------------------------------------------------------------------------
// -----------------------------------------------------------------------------
// KeystoreValidator
// -----------------------------------------------------------------------------

/// ERC-7579 validator module that authorises UserOperations and custody
/// approvals against the ML-DSA-65 keys an account's keystore links in
/// consensus state (see [`crate::keystore`]), each with the SLH-DSA leg the
/// key has enrolled, if any.
///
/// It holds no keys of its own: every check reads the keystore from the
/// chain state this node has committed, so a key linked through any node
/// verifies here, and one unlinked anywhere stops verifying here.
pub struct KeystoreValidator {
    address: [u8; 20],
    clock_override: parking_lot::RwLock<Option<u64>>,
    storage: Option<Arc<dyn tenzro_storage::KvStore>>,
    memory_state: crate::StateAdapter,
}

impl KeystoreValidator {
    /// A validator over an in-memory state, for tests.
    pub fn new(address: [u8; 20]) -> Self {
        Self {
            address,
            clock_override: parking_lot::RwLock::new(None),
            storage: None,
            memory_state: crate::StateAdapter::new(),
        }
    }

    /// A validator over the node's committed chain state.
    pub fn with_storage(
        address: [u8; 20],
        storage: Arc<dyn tenzro_storage::KvStore>,
    ) -> Self {
        Self {
            address,
            clock_override: parking_lot::RwLock::new(None),
            storage: Some(storage),
            memory_state: crate::StateAdapter::new(),
        }
    }

    pub fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// The chain state the keystores are read from.
    pub fn state(&self) -> crate::StateAdapter {
        match &self.storage {
            Some(storage) => crate::StateAdapter::with_storage(storage.clone()),
            None => self.memory_state.shared_reader(),
        }
    }

    /// The keystore of `account`, as consensus state holds it.
    pub fn keystore(&self, account: &[u8]) -> Option<tenzro_types::keystore::KeystoreRecord> {
        let account = crate::keystore::account20(account)?;
        crate::keystore::read_record(&self.state(), &account)
    }

    /// The keystore of `account`: the one on chain, or for an account with
    /// none yet, the genesis record of `anchor` when its passkey derives the
    /// account.
    pub fn keystore_or_genesis(
        &self,
        account: &[u8],
        anchor: Option<&tenzro_types::keystore::KeystoreAnchor>,
    ) -> Option<tenzro_types::keystore::KeystoreRecord> {
        if let Some(record) = self.keystore(account) {
            return Some(record);
        }
        let account = crate::keystore::account20(account)?;
        let genesis = tenzro_types::keystore::KeystoreRecord::genesis(anchor?);
        (genesis.account == account).then_some(genesis)
    }

    /// The account's [`SecondFactorPolicy`]; the default for an account
    /// with no keystore on chain.
    pub fn second_factor_policy(&self, account: &[u8]) -> SecondFactorPolicy {
        self.keystore(account).map(|r| r.policy).unwrap_or_default()
    }

    /// The passkey `credential_id` linked to `account`.
    pub fn get_credential(
        &self,
        account: &[u8],
        credential_id: &[u8],
    ) -> Option<KeystoreCredential> {
        self.keystore(account)?
            .credential_by_id(credential_id)
            .cloned()
    }

    /// The credential ids linked to `account`.
    pub fn list_credentials(&self, account: &[u8]) -> Vec<Vec<u8>> {
        self.keystore(account)
            .map(|r| r.credentials.into_iter().map(|c| c.credential_id).collect())
            .unwrap_or_default()
    }

    /// How many independent roots of control the passkeys linked to
    /// `account` amount to now. A passkey still in its waiting period does
    /// not count yet.
    pub fn independent_roots(&self, account: &[u8]) -> usize {
        self.keystore(account)
            .map(|r| r.independent_roots_at(self.now().saturating_mul(1000)))
            .unwrap_or(0)
    }

    /// Pin the validator's clock (Unix seconds) for tests; `None` reads the
    /// wall clock.
    pub fn set_clock_override(&self, unix_secs: Option<u64>) {
        *self.clock_override.write() = unix_secs;
    }

    /// Unix seconds now, or the pinned test clock.
    pub fn now(&self) -> u64 {
        if let Some(ts) = *self.clock_override.read() {
            return ts;
        }
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Verify a signature bundle by the passkeys linked to `account` over
    /// `hash` under `context`, with no independence floor.
    ///
    /// For approving a custody change, where the caller decides how many
    /// independent roots the change needs. Spending goes through
    /// [`IValidator::validate_user_op`], which applies
    /// [`SPEND_MIN_INDEPENDENT_ROOTS`].
    pub fn verify_approval(
        &self,
        account: &[u8],
        signature: &[u8],
        context: SignatureContext,
        hash: &[u8; 32],
    ) -> bool {
        match self.keystore(account) {
            Some(record) => self.verify_approval_by(&record, signature, context, hash),
            None => false,
        }
    }

    /// [`Self::verify_approval`] against a given keystore, such as the
    /// genesis record of an account with no keystore on chain yet (see
    /// [`Self::keystore_or_genesis`]).
    pub fn verify_approval_by(
        &self,
        record: &tenzro_types::keystore::KeystoreRecord,
        signature: &[u8],
        context: SignatureContext,
        hash: &[u8; 32],
    ) -> bool {
        match KeystoreSignature::decode_bundle(signature) {
            Ok(bundle) => self.verify_bundle(record, &bundle, context, hash),
            Err(_) => false,
        }
    }

    /// Whether `account` may spend: its passkeys must amount to at least
    /// [`SPEND_MIN_INDEPENDENT_ROOTS`] independent roots.
    pub fn may_spend(&self, account: &[u8]) -> bool {
        self.independent_roots(account) >= SPEND_MIN_INDEPENDENT_ROOTS
    }

    /// The SLH-DSA key enrolled in chain state for the ML-DSA-65 key
    /// `ml_dsa_key`.
    pub fn enrolled_slh_dsa_key(&self, ml_dsa_key: &[u8]) -> Option<Vec<u8>> {
        crate::account_keys::enrolled_slh_dsa_key(&self.state(), ml_dsa_key)
    }

    /// Verify a decoded signature bundle against `account` and `hash`.
    ///
    /// Fail-closed checks, in order:
    /// 1. bundle length must EXACTLY equal the account policy's
    ///    [`SecondFactorPolicy::required_signatures`];
    /// 2. every entry must address a *distinct* linked key;
    /// 3. per entry: the key must be linked to the account (no fallback),
    ///    its ML-DSA-65 signature must verify over the hash under the
    ///    context, and the SLH-DSA leg against the key enrolled in state:
    ///    required when one is enrolled or the account requires the leg,
    ///    refused when none is.
    fn verify_bundle(
        &self,
        record: &tenzro_types::keystore::KeystoreRecord,
        bundle: &[KeystoreSignature],
        context: SignatureContext,
        hash: &[u8; 32],
    ) -> bool {
        if bundle.len() != record.policy.required_signatures() {
            return false;
        }
        for i in 0..bundle.len() {
            for j in (i + 1)..bundle.len() {
                if bundle[i].credential_id == bundle[j].credential_id {
                    return false;
                }
            }
        }
        let state = self.state();
        let policy =
            crate::account_keys::policy_for(&state, &record.account, SlhDsaPolicy::WhenPresent);
        bundle.iter().all(|entry| {
            record
                .credential_by_id(&entry.credential_id)
                .is_some_and(|key| {
                    crate::keystore::key_signed(
                        &state,
                        &key.public_key,
                        context,
                        hash,
                        &entry.signature,
                        policy,
                    )
                })
        })
    }
}

impl IValidator for KeystoreValidator {
    fn module_address(&self) -> [u8; 20] {
        self.address
    }

    fn validate_user_op(
        &self,
        op: &UserOperation,
        op_hash: &[u8; 32],
    ) -> Result<ValidationData, ValidatorError> {
        // Decode the signature bundle — one entry per contributing
        // key — then run the policy-aware verification: exact entry count
        // per the account's SecondFactorPolicy, distinct credential ids,
        // the ML-DSA-65 signature and any enrolled SLH-DSA leg.
        if !self.may_spend(&op.sender) {
            return Ok(ValidationData::failure());
        }
        let bundle = match KeystoreSignature::decode_bundle(&op.signature) {
            Ok(b) => b,
            Err(_) => return Ok(ValidationData::failure()),
        };
        let Some(record) = self.keystore(&op.sender) else {
            return Ok(ValidationData::failure());
        };
        if self.verify_bundle(&record, &bundle, SignatureContext::UserOperation, op_hash) {
            Ok(ValidationData::success())
        } else {
            Ok(ValidationData::failure())
        }
    }

    fn is_valid_signature_with_sender(
        &self,
        sender: &[u8],
        hash: &[u8; 32],
        signature: &[u8],
    ) -> [u8; 4] {
        // An ERC-1271 signature can authorize a token approval or a permit,
        // which is spending, so it carries the same floor.
        if !self.may_spend(sender) {
            return ERC1271_FAILURE_VALUE;
        }
        let Ok(bundle) = KeystoreSignature::decode_bundle(signature) else {
            return ERC1271_FAILURE_VALUE;
        };
        let Some(record) = self.keystore(sender) else {
            return ERC1271_FAILURE_VALUE;
        };
        if self.verify_bundle(
            &record,
            &bundle,
            SignatureContext::SmartAccountMessage,
            hash,
        ) {
            ERC1271_MAGIC_VALUE
        } else {
            ERC1271_FAILURE_VALUE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenzro_crypto::account_signature::AccountSigner as _;
    use tenzro_crypto::testing::TestAccountSigner;
    use tenzro_types::keystore::KeystoreRecord;

    const ACCOUNT: [u8; 20] = [0xA1; 20];

    /// A key of the account: its signer and the id of the passkey that
    /// unlocks it.
    struct Key {
        signer: TestAccountSigner,
        credential_id: Vec<u8>,
    }

    impl Key {
        fn new(seed: u8) -> Self {
            Self {
                signer: TestAccountSigner::new(seed),
                credential_id: vec![seed; 16],
            }
        }

        /// A device-bound credential from its own authenticator model, so
        /// each key is an independent root.
        fn credential(&self) -> KeystoreCredential {
            KeystoreCredential {
                rp_id: "wallet.example".to_string(),
                credential_id: self.credential_id.clone(),
                public_key: self.signer.public_key().ml_dsa.clone(),
                aaguid: vec![self.credential_id[0]; 16],
                backup_eligible: false,
                backup_state: false,
                counts_as_root_from_ms: 0,
                label: String::new(),
                added_at_ms: 0,
            }
        }

        fn sign(&self, context: SignatureContext, hash: &[u8; 32]) -> KeystoreSignature {
            KeystoreSignature {
                credential_id: self.credential_id.clone(),
                signature: self.signer.sign(context, hash).unwrap(),
            }
        }
    }

    /// A validator whose state links `keys` to [`ACCOUNT`].
    fn validator(keys: &[&Key], policy: SecondFactorPolicy) -> KeystoreValidator {
        let v = KeystoreValidator::new([0x77; 20]);
        let record = KeystoreRecord {
            account: ACCOUNT.to_vec(),
            owner_did: "did:tenzro:human:test".to_string(),
            salt: 0,
            version: 1,
            credentials: keys.iter().map(|k| k.credential()).collect(),
            policy,
            recovery_signers: Vec::new(),
            recovery_threshold: 0,
            pending_recovery: None,
            recovery_code: None,
        };
        let mut state = v.memory_state.shared_reader();
        crate::keystore::write_record(&mut state, None, &record, &mut Vec::new()).unwrap();
        v
    }

    fn bundle(entries: &[KeystoreSignature]) -> Vec<u8> {
        KeystoreSignature::encode_bundle(entries).unwrap()
    }

    const HASH: [u8; 32] = [0x42; 32];

    /// A linked key's ML-DSA-65 signature authorises; a key the keystore
    /// does not link, a signature over another hash or under another
    /// context, and a signature by another key under a linked credential id
    /// do not.
    #[test]
    fn a_linked_keys_ml_dsa_signature_authorises() {
        let (a, b, stranger) = (Key::new(1), Key::new(2), Key::new(3));
        let v = validator(&[&a, &b], SecondFactorPolicy::SingleCredential);
        let ctx = SignatureContext::AccountOwner;
        assert!(v.verify_approval(&ACCOUNT, &bundle(&[a.sign(ctx, &HASH)]), ctx, &HASH));
        assert!(!v.verify_approval(&ACCOUNT, &bundle(&[stranger.sign(ctx, &HASH)]), ctx, &HASH));
        assert!(!v.verify_approval(&ACCOUNT, &bundle(&[a.sign(ctx, &[0x43; 32])]), ctx, &HASH));
        assert!(!v.verify_approval(
            &ACCOUNT,
            &bundle(&[a.sign(SignatureContext::UserOperation, &HASH)]),
            ctx,
            &HASH
        ));
        let mut forged = stranger.sign(ctx, &HASH);
        forged.credential_id = a.credential_id.clone();
        assert!(!v.verify_approval(&ACCOUNT, &bundle(&[forged]), ctx, &HASH));
    }

    /// Nothing but an ML-DSA-65 signature is authority: a P-256 signature in
    /// its place, or a WebAuthn assertion's bytes, are refused.
    #[test]
    fn a_p256_signature_or_a_passkey_assertion_authorises_nothing() {
        let a = Key::new(1);
        let v = validator(&[&a, &Key::new(2)], SecondFactorPolicy::SingleCredential);
        let ctx = SignatureContext::AccountOwner;
        let p256 = KeystoreSignature {
            credential_id: a.credential_id.clone(),
            signature: AccountSignature::new(a.signer.sign_external(&HASH).unwrap()),
        };
        assert!(!v.verify_approval(&ACCOUNT, &bundle(&[p256]), ctx, &HASH));
        // authenticatorData || clientDataJSON || signature, as an assertion
        // would carry them.
        let assertion = [vec![0x05u8; 37], br#"{"type":"webauthn.get"}"#.to_vec(), vec![1u8; 64]]
            .concat();
        assert!(!v.verify_approval(&ACCOUNT, &assertion, ctx, &HASH));
        let wrapped = KeystoreSignature {
            credential_id: a.credential_id.clone(),
            signature: AccountSignature::new(assertion),
        };
        assert!(!v.verify_approval(&ACCOUNT, &bundle(&[wrapped]), ctx, &HASH));
    }

    /// The bundle carries exactly as many distinct keys as the policy asks.
    #[test]
    fn the_bundle_matches_the_second_factor_policy() {
        let (a, b) = (Key::new(1), Key::new(2));
        let ctx = SignatureContext::AccountOwner;
        let single = validator(&[&a, &b], SecondFactorPolicy::SingleCredential);
        assert!(!single.verify_approval(
            &ACCOUNT,
            &bundle(&[a.sign(ctx, &HASH), b.sign(ctx, &HASH)]),
            ctx,
            &HASH
        ));
        let two = validator(&[&a, &b], SecondFactorPolicy::TwoCredentials);
        assert!(!two.verify_approval(&ACCOUNT, &bundle(&[a.sign(ctx, &HASH)]), ctx, &HASH));
        assert!(!two.verify_approval(
            &ACCOUNT,
            &bundle(&[a.sign(ctx, &HASH), a.sign(ctx, &HASH)]),
            ctx,
            &HASH
        ));
        assert!(two.verify_approval(
            &ACCOUNT,
            &bundle(&[a.sign(ctx, &HASH), b.sign(ctx, &HASH)]),
            ctx,
            &HASH
        ));
    }

    /// Spending needs two independent roots; with them, a linked key's
    /// signature over the operation hash validates the operation and an
    /// ERC-1271 signature, each under its own context.
    #[test]
    fn spending_needs_two_independent_roots() {
        let (a, b) = (Key::new(1), Key::new(2));
        let lone = validator(&[&a], SecondFactorPolicy::SingleCredential);
        let sig = bundle(&[a.sign(SignatureContext::SmartAccountMessage, &HASH)]);
        assert_eq!(
            lone.is_valid_signature_with_sender(&ACCOUNT, &HASH, &sig),
            ERC1271_FAILURE_VALUE
        );
        let v = validator(&[&a, &b], SecondFactorPolicy::SingleCredential);
        assert_eq!(
            v.is_valid_signature_with_sender(&ACCOUNT, &HASH, &sig),
            ERC1271_MAGIC_VALUE
        );
        let op_sig = bundle(&[a.sign(SignatureContext::UserOperation, &HASH)]);
        assert_eq!(
            v.is_valid_signature_with_sender(&ACCOUNT, &HASH, &op_sig),
            ERC1271_FAILURE_VALUE
        );
    }

    /// Once a key has an SLH-DSA key enrolled, its signatures must carry
    /// that leg.
    #[test]
    fn an_enrolled_slh_dsa_key_makes_its_leg_mandatory() {
        let a = Key {
            signer: TestAccountSigner::with_slh_dsa(1),
            credential_id: vec![1; 16],
        };
        let v = validator(&[&a, &Key::new(2)], SecondFactorPolicy::SingleCredential);
        let key = a.signer.public_key();
        crate::account_keys::set_enrolled_slh_dsa_key(
            &mut v.memory_state.shared_reader(),
            &key.ml_dsa,
            key.slh_dsa.clone().unwrap(),
            &mut Vec::new(),
        );
        let ctx = SignatureContext::AccountOwner;
        let full = a.sign(ctx, &HASH);
        assert!(v.verify_approval(&ACCOUNT, &bundle(std::slice::from_ref(&full)), ctx, &HASH));
        let mut stripped = full;
        stripped.signature.slh_dsa = None;
        assert!(!v.verify_approval(&ACCOUNT, &bundle(&[stripped]), ctx, &HASH));
    }
}
