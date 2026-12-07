//! `tenzro_rotateIdentityKey`: replace the key of an identity root while its
//! DID stays the one its first key derived.
//!
//! A rotation is a root object: the key in force signs it with ML-DSA-65 and
//! SLH-DSA, and the new key proves possession with both of its own. It is
//! checked and applied by
//! [`tenzro_identity::IdentityRegistry::apply_key_rotation`]; this handler
//! only decodes it.

use std::sync::Arc;

use serde_json::Value;
use tenzro_identity::key_rotation::{KeyBackend, KeyRotation};

use crate::node::TenzroNode;
use crate::rpc::JsonRpcError;

/// Decode the RPC form of a rotation: `did`, `new_key` (`{ml_dsa, slh_dsa}`),
/// `backend` (`secure_enclave` / `tpm` / `software`), `sequence`,
/// `replaced_key_signature` and `new_key_signature` (each
/// `{ml_dsa, slh_dsa}`); byte fields in hex.
pub(crate) fn parse_rotation(params: &Value) -> Result<KeyRotation, JsonRpcError> {
    serde_json::from_value(params.clone()).map_err(|e| JsonRpcError {
        code: -32602,
        message: format!("not a key rotation: {e}"),
        data: None,
    })
}

pub(crate) async fn handle_rotate_identity_key(
    node: &Arc<TenzroNode>,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    let params = match params {
        Some(Value::Array(a)) => a.into_iter().next().unwrap_or(Value::Null),
        Some(v) => v,
        None => Value::Null,
    };
    let rotation = parse_rotation(&params)?;
    let registry = node.identity_registry().ok_or_else(|| JsonRpcError {
        code: -32000,
        message: "identity registry not initialized".to_string(),
        data: None,
    })?;
    let identity = registry
        .apply_key_rotation(&rotation)
        .map_err(|e| JsonRpcError {
            code: -32003,
            message: e.to_string(),
            data: None,
        })?;
    Ok(serde_json::json!({
        "did": identity.did_string(),
        "sequence": rotation.sequence,
        "backend": rotation.backend.as_str(),
        "hardware_held": rotation.backend != KeyBackend::Software,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenzro_crypto::account_signature::{AccountSigner, SignatureContext};
    use tenzro_crypto::testing::TestAccountSigner;

    #[test]
    fn a_rotation_decodes_from_its_rpc_form_and_a_malformed_one_is_refused() {
        let new = TestAccountSigner::with_slh_dsa(2);
        let signature = new
            .sign(SignatureContext::IdentityRegistration, b"statement")
            .unwrap();
        let good = serde_json::json!({
            "did": "did:tenzro:human:x",
            "new_key": new.public_key(),
            "backend": "secure_enclave",
            "sequence": 1,
            "replaced_key_signature": signature,
            "new_key_signature": signature,
        });
        let r = parse_rotation(&good).unwrap();
        assert_eq!(&r.new_key, new.public_key());
        assert_eq!(r.backend, KeyBackend::SecureEnclave);
        assert_eq!(r.sequence, 1);
        assert!(r.new_key_signature.slh_dsa.is_some());

        let mut bad = good.clone();
        bad["replaced_key_signature"] = "zz".into();
        assert!(parse_rotation(&bad).is_err());

        let mut unsigned = good.clone();
        unsigned
            .as_object_mut()
            .unwrap()
            .remove("replaced_key_signature");
        assert!(parse_rotation(&unsigned).is_err());

        let mut unknown = good;
        unknown["backend"] = "enclave-ish".into();
        assert!(parse_rotation(&unknown).is_err());
    }
}
