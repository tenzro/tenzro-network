//! The keys an account signs with: the ML-DSA-65 key that names it and the
//! SLH-DSA key it may have enrolled in chain state.
//!
//! An account needs nothing on chain before its first transaction: its
//! address derives from its ML-DSA-65 key, and that key's signature is its
//! authority. An account may enroll an SLH-DSA-SHAKE-192s key as a second
//! leg. Every verifier in the VM takes the SLH-DSA key from state through
//! this module, never from the record it verifies. Once a key has one
//! enrolled, its signatures must carry the SLH-DSA leg.

use tenzro_crypto::account_signature::{
    AccountPublicKey, AccountSignature, SignatureContext, SlhDsaPolicy, VerifiedLegs, account_slot,
    controls_account, verify_slh_dsa_component,
};
use tenzro_types::account_signature::{
    AccountKeysOp, enrolled_slh_dsa_key_storage_key, slh_dsa_enrollment_message,
    slh_dsa_required_storage_key,
};

use crate::error::{Result, VmError};
use crate::native::SYSTEM_ADDRESS;
use crate::traits::VmState;
use crate::types::{Log, StateChange, VmTransaction};

/// The SLH-DSA key enrolled for the ML-DSA-65 key `ml_dsa_key`.
pub fn enrolled_slh_dsa_key(state: &dyn VmState, ml_dsa_key: &[u8]) -> Option<Vec<u8>> {
    let key = enrolled_slh_dsa_key_storage_key(&account_slot(ml_dsa_key));
    state
        .get_storage(&SYSTEM_ADDRESS, key.as_bytes())
        .filter(|k| !k.is_empty())
}

/// `ml_dsa_key` with the SLH-DSA key enrolled for it in state.
pub fn key_with_enrolled_leg(state: &dyn VmState, ml_dsa_key: &[u8]) -> Result<AccountPublicKey> {
    AccountPublicKey::new(ml_dsa_key.to_vec(), enrolled_slh_dsa_key(state, ml_dsa_key))
        .map_err(|e| VmError::InvalidTransaction(format!("account key: {e}")))
}

/// The keys of `account`: `ml_dsa_key` must name it, and the SLH-DSA key is
/// the one enrolled in state.
pub fn account_key(
    state: &dyn VmState,
    ml_dsa_key: &[u8],
    account: &[u8],
) -> Result<AccountPublicKey> {
    if !controls_account(ml_dsa_key, account) {
        return Err(VmError::InvalidTransaction(
            "the ML-DSA-65 key does not name the account".to_string(),
        ));
    }
    key_with_enrolled_leg(state, ml_dsa_key)
}

/// The policy a signature for `account` is held to: `policy`, or
/// [`SlhDsaPolicy::Required`] once the account requires the SLH-DSA leg.
pub fn policy_for(state: &dyn VmState, account: &[u8], policy: SlhDsaPolicy) -> SlhDsaPolicy {
    if slh_dsa_required(state, account) {
        SlhDsaPolicy::Required
    } else {
        policy
    }
}

/// Verify `sig` by `account` over `message` for `context` against the keys
/// the account has in state.
pub fn verify_account_signature(
    state: &dyn VmState,
    ml_dsa_key: &[u8],
    account: &[u8],
    context: SignatureContext,
    message: &[u8],
    sig: &AccountSignature,
    policy: SlhDsaPolicy,
) -> Result<VerifiedLegs> {
    let key = account_key(state, ml_dsa_key, account)?;
    tenzro_crypto::account_signature::verify_account_signature(
        &key,
        context,
        message,
        sig,
        policy_for(state, account, policy),
    )
    .map_err(|e| VmError::InvalidTransaction(format!("signature does not verify: {e}")))
}

/// Record `slh_dsa_key` as the SLH-DSA key of the ML-DSA-65 key `ml_dsa_key`.
pub fn set_enrolled_slh_dsa_key(
    state: &mut dyn VmState,
    ml_dsa_key: &[u8],
    slh_dsa_key: Vec<u8>,
    changes: &mut Vec<StateChange>,
) {
    let key = enrolled_slh_dsa_key_storage_key(&account_slot(ml_dsa_key));
    let old = state.get_storage(&SYSTEM_ADDRESS, key.as_bytes());
    state.set_storage(&SYSTEM_ADDRESS, key.as_bytes(), slh_dsa_key.clone());
    changes.push(StateChange::new(
        SYSTEM_ADDRESS.to_vec(),
        key.into_bytes(),
        old,
        Some(slh_dsa_key),
    ));
}

/// Selector of `AccountKeys`.
pub const SELECTOR_ACCOUNT_KEYS: [u8; 4] = [0x01, 0x00, 0x00, 0xD3];
/// Gas for an account keys operation: two SLH-DSA verifications.
pub const GAS_ACCOUNT_KEYS: u64 = 80_000;
/// Topic of the log an enrollment emits.
pub const SLH_DSA_KEY_ENROLLED_TOPIC: &[u8] = b"SlhDsaKeyEnrolled";
/// Topic of the log requiring the SLH-DSA leg emits.
pub const SLH_DSA_LEG_REQUIRED_TOPIC: &[u8] = b"SlhDsaLegRequired";

fn payload_op(tx: &VmTransaction) -> Option<AccountKeysOp> {
    if tx.data.len() < 4 || tx.data[..4] != SELECTOR_ACCOUNT_KEYS {
        return None;
    }
    serde_json::from_slice(&tx.data[4..]).ok()
}

/// The SLH-DSA key the transaction's SLH-DSA leg must verify against, and
/// the policy it is held to: the key enrolled for the signing key; or, for
/// an enrollment by a key with none enrolled yet, the key being enrolled.
/// With neither, the transaction carries no SLH-DSA leg, unless its sender
/// requires one, in which case it is refused.
pub fn tx_slh_dsa_key(
    state: &dyn VmState,
    tx: &VmTransaction,
    ml_dsa_key: &[u8],
) -> (Option<Vec<u8>>, SlhDsaPolicy) {
    let op = payload_op(tx);
    (
        slh_dsa_key_for(state, ml_dsa_key, op.as_ref()),
        policy_for(state, &tx.from, SlhDsaPolicy::WhenPresent),
    )
}

/// The key of [`tx_slh_dsa_key`] for a transaction whose account keys
/// operation, if it is one, is `op`.
pub fn slh_dsa_key_for(
    state: &dyn VmState,
    ml_dsa_key: &[u8],
    op: Option<&AccountKeysOp>,
) -> Option<Vec<u8>> {
    if let Some(enrolled) = enrolled_slh_dsa_key(state, ml_dsa_key) {
        return Some(enrolled);
    }
    match op {
        Some(AccountKeysOp::EnrollSlhDsaKey {
            slh_dsa_public_key, ..
        }) => Some(slh_dsa_public_key.clone()),
        _ => None,
    }
}

/// Apply an [`AccountKeysOp`] sent by `tx.from`.
///
/// An enrollment is signed with both legs: the ML-DSA-65 key that names the
/// account, and the SLH-DSA key that is enrolled, or the one being enrolled
/// when there is none, so replacing a key needs the old one. The new key
/// also proves possession over the account slot. There is no operation that
/// removes a key.
pub fn apply(
    state: &mut dyn VmState,
    tx: &VmTransaction,
    op: &AccountKeysOp,
) -> Result<(Vec<StateChange>, Vec<Log>)> {
    op.validate()
        .map_err(|e| VmError::InvalidTransaction(e.to_string()))?;
    let (Some(sig), Some(ml_dsa_key), Some(digest)) = (
        tx.signature.as_ref(),
        tx.public_key.as_ref(),
        tx.signing_digest.as_ref(),
    ) else {
        return Err(VmError::InvalidTransaction(
            "an account keys operation must be signed".to_string(),
        ));
    };
    let slh_dsa_leg = |expected: Option<&[u8]>| {
        verify_slh_dsa_component(
            expected,
            SignatureContext::Transaction,
            digest,
            sig.slh_dsa.as_deref(),
            SlhDsaPolicy::Required,
        )
        .map_err(|e| VmError::InvalidTransaction(format!("signature does not verify: {e}")))
    };
    match op {
        AccountKeysOp::EnrollSlhDsaKey {
            slh_dsa_public_key,
            possession,
        } => {
            if !controls_account(ml_dsa_key, &tx.from) {
                return Err(VmError::InvalidTransaction(
                    "the ML-DSA-65 key does not name the account".to_string(),
                ));
            }
            let slot = account_slot(ml_dsa_key);
            verify_slh_dsa_component(
                Some(slh_dsa_public_key),
                SignatureContext::SlhDsaKeyEnrollment,
                &slh_dsa_enrollment_message(&slot, slh_dsa_public_key),
                Some(possession),
                SlhDsaPolicy::Required,
            )
            .map_err(|e| VmError::InvalidTransaction(format!("proof of possession: {e}")))?;
            let expected = slh_dsa_key_for(state, ml_dsa_key, Some(op));
            slh_dsa_leg(expected.as_deref())?;
            let mut changes = Vec::new();
            set_enrolled_slh_dsa_key(state, ml_dsa_key, slh_dsa_public_key.clone(), &mut changes);
            let log = Log::new(
                SYSTEM_ADDRESS.to_vec(),
                vec![SLH_DSA_KEY_ENROLLED_TOPIC.to_vec(), slot.to_vec()],
                slh_dsa_public_key.clone(),
            );
            Ok((changes, vec![log]))
        }
        AccountKeysOp::RequireAgentPqLeg { .. } => Err(VmError::InvalidTransaction(
            "an agent's serving nodes sign with the ML-DSA-65 keys its terms name; there is no \
             further leg to require"
                .to_string(),
        )),
        AccountKeysOp::RequireSlhDsaLeg {} => {
            // The signing key names the account, or is a key its keystore
            // lets act for it.
            let now_ms = crate::native::deterministic_now_ms(tx)?.max(0) as u64;
            crate::keystore::account_signing_key(state, ml_dsa_key, &tx.from, now_ms)?;
            let Some(enrolled) = enrolled_slh_dsa_key(state, ml_dsa_key) else {
                return Err(VmError::InvalidTransaction(
                    "requiring the SLH-DSA leg needs an SLH-DSA key enrolled for the signing key"
                        .to_string(),
                ));
            };
            slh_dsa_leg(Some(enrolled.as_slice()))?;
            let account = crate::keystore::account20(&tx.from).ok_or_else(|| {
                VmError::InvalidTransaction("the sender is not a 20-byte account".to_string())
            })?;
            let mut changes = Vec::new();
            set_slh_dsa_required(state, &account, &mut changes);
            let log = Log::new(
                SYSTEM_ADDRESS.to_vec(),
                vec![SLH_DSA_LEG_REQUIRED_TOPIC.to_vec(), account.to_vec()],
                Vec::new(),
            );
            Ok((changes, vec![log]))
        }
    }
}

/// Record that `account` requires the SLH-DSA leg of every key acting
/// for it.
pub fn set_slh_dsa_required(
    state: &mut dyn VmState,
    account: &[u8; 20],
    changes: &mut Vec<StateChange>,
) {
    let key = slh_dsa_required_storage_key(account);
    let old = state.get_storage(&SYSTEM_ADDRESS, key.as_bytes());
    state.set_storage(&SYSTEM_ADDRESS, key.as_bytes(), vec![1]);
    changes.push(StateChange::new(
        SYSTEM_ADDRESS.to_vec(),
        key.into_bytes(),
        old,
        Some(vec![1]),
    ));
}

/// Whether `account` requires the SLH-DSA leg of every key acting for it
/// (see [`AccountKeysOp::RequireSlhDsaLeg`]).
pub fn slh_dsa_required(state: &dyn VmState, account: &[u8]) -> bool {
    crate::keystore::account20(account).is_some_and(|a| {
        state
            .get_storage(&SYSTEM_ADDRESS, slh_dsa_required_storage_key(&a).as_bytes())
            .is_some_and(|v| !v.is_empty())
    })
}
