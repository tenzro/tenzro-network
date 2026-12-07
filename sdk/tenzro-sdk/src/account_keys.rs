//! The keys of the sending account.
//!
//! An account is named by its ML-DSA-65 key, which never changes; it signs
//! every transaction and needs no enrolment before the first. An SLH-DSA key
//! is an optional second leg, enrolled with one `AccountKeys` transaction and
//! afterwards only replaceable, never removable. The enrolment carries a
//! proof that the hardware holds the key: the SLH-DSA signature of the new
//! key over the account slot followed by the key.

use crate::error::{SdkError, SdkResult};
use crate::rpc::RpcClient;
use crate::typed_tx::{TxKind, TypedTransaction, TypedTxClient};
use crate::wallet::{
    AccountSigner, SLH_DSA_SIG_LEN, SLH_DSA_VK_LEN, account_address, checked_ml_dsa_key,
    checked_slh_dsa_key, message_representative,
};
use serde_json::{Value, json};
use std::sync::Arc;

/// Signature context of the proof that the hardware holds the SLH-DSA key
/// being enrolled.
pub const SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT: &[u8] =
    b"tenzro/account/slh-dsa-key-enrollment";

/// What the new key signs to prove possession: the account slot of the
/// sender's ML-DSA-65 key followed by the new key, so the proof enrolls that
/// key for that account and nothing else.
pub fn slh_dsa_enrollment_message(account_slot: &[u8; 32], slh_dsa_public_key: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + slh_dsa_public_key.len());
    m.extend_from_slice(account_slot);
    m.extend_from_slice(slh_dsa_public_key);
    m
}

/// The `op` of an `AccountKeys` transaction that enrolls (or replaces) the
/// account's SLH-DSA key.
pub fn enroll_slh_dsa_key_op(slh_dsa_public_key: &[u8], possession: &[u8]) -> SdkResult<Value> {
    if slh_dsa_public_key.len() != SLH_DSA_VK_LEN {
        return Err(SdkError::InvalidParameter(format!(
            "an SLH-DSA-SHAKE-192s key is {SLH_DSA_VK_LEN} bytes, got {}",
            slh_dsa_public_key.len()
        )));
    }
    if possession.len() != SLH_DSA_SIG_LEN {
        return Err(SdkError::InvalidParameter(format!(
            "the proof of possession is an SLH-DSA signature of {SLH_DSA_SIG_LEN} bytes, got {}",
            possession.len()
        )));
    }
    Ok(json!({
        "enroll_slh_dsa_key": {
            "slh_dsa_public_key": hex::encode(slh_dsa_public_key),
            "possession": hex::encode(possession),
        }
    }))
}

/// The `op` that requires the SLH-DSA leg of every key acting for the
/// account. It is never undone.
pub fn require_slh_dsa_leg_op() -> Value {
    json!({ "require_slh_dsa_leg": {} })
}

/// Operations on the keys of the signer's own account.
#[derive(Clone)]
pub struct AccountKeysClient {
    rpc: Arc<RpcClient>,
}

impl AccountKeysClient {
    pub(crate) fn new(rpc: Arc<RpcClient>) -> Self {
        Self { rpc }
    }

    /// Enroll the hardware's SLH-DSA key as the account's second signature
    /// leg, or replace the enrolled one. The hardware signs the proof of
    /// possession and the transaction; no key leaves it.
    pub async fn enroll_slh_dsa_key(&self, signer: &dyn AccountSigner) -> SdkResult<Value> {
        let key = checked_slh_dsa_key(signer)?.ok_or_else(|| {
            SdkError::InvalidParameter("the hardware holds no SLH-DSA key to enroll".to_string())
        })?;
        let slot = account_address(&checked_ml_dsa_key(signer)?);
        let m_prime = message_representative(
            SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT,
            &slh_dsa_enrollment_message(&slot, &key),
        );
        let possession = signer.sign_slh_dsa(&m_prime).await?;
        let tx = TypedTransaction::new(
            TxKind::AccountKeys,
            json!({ "op": enroll_slh_dsa_key_op(&key, &possession)? }),
        )?;
        TypedTxClient::new(self.rpc.clone()).send(signer, &tx).await
    }

    /// Require the SLH-DSA leg of every key that acts for the account. Sent
    /// by a key that has an SLH-DSA key enrolled; never undone.
    pub async fn require_slh_dsa_leg(&self, signer: &dyn AccountSigner) -> SdkResult<Value> {
        let tx = TypedTransaction::new(
            TxKind::AccountKeys,
            json!({ "op": require_slh_dsa_leg_op() }),
        )?;
        TypedTxClient::new(self.rpc.clone()).send(signer, &tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_op_matches_the_node_encoding() {
        let op = enroll_slh_dsa_key_op(&[1u8; SLH_DSA_VK_LEN], &[2u8; SLH_DSA_SIG_LEN]).unwrap();
        let inner = &op["enroll_slh_dsa_key"];
        assert_eq!(
            inner["slh_dsa_public_key"].as_str().unwrap(),
            hex::encode([1u8; SLH_DSA_VK_LEN])
        );
        assert_eq!(
            inner["possession"].as_str().unwrap(),
            hex::encode([2u8; SLH_DSA_SIG_LEN])
        );
        assert_eq!(op.as_object().unwrap().len(), 1);
    }

    #[test]
    fn enroll_op_refuses_a_wrong_key_or_proof_length() {
        assert!(enroll_slh_dsa_key_op(&[1u8; 32], &[2u8; SLH_DSA_SIG_LEN]).is_err());
        assert!(enroll_slh_dsa_key_op(&[1u8; SLH_DSA_VK_LEN], &[2u8; 3]).is_err());
    }

    #[test]
    fn require_op_is_an_empty_variant() {
        assert_eq!(require_slh_dsa_leg_op(), json!({ "require_slh_dsa_leg": {} }));
    }

    #[test]
    fn enrollment_message_is_slot_then_key() {
        let m = slh_dsa_enrollment_message(&[9u8; 32], &[1, 2]);
        assert_eq!(&m[..32], &[9u8; 32]);
        assert_eq!(&m[32..], &[1, 2]);
    }
}
