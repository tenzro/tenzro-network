//! W3C DID Document conversion functions
//!
//! Converts between internal `TenzroIdentity` representations and
//! W3C DID Documents for interoperability with external systems.

use crate::document::{
    DidDocument, ML_DSA_65_METHOD_TYPE, SLH_DSA_METHOD_TYPE, VerificationMethod,
    VerificationPurpose,
};
use crate::identity::{KeyPurpose, TenzroIdentity};

/// The W3C suite name of a further key's type. These are the names external
/// DID tooling knows the key formats of other chains and protocols by; none
/// of the keys signs for the identity on Tenzro.
fn suite_name(key_type: &str) -> &str {
    match key_type {
        "Ed25519" => "Ed25519VerificationKey2020",
        "Secp256k1" => "EcdsaSecp256k1VerificationKey2019",
        "P-256" => "EcdsaSecp256r1VerificationKey2019",
        "X25519" => "X25519KeyAgreementKey2020",
        other => other,
    }
}

/// Converts a `TenzroIdentity` to a W3C DID Document.
///
/// The identity's ML-DSA-65 key is `#key-1`, the one method of the
/// authentication and assertion relationships. An identity root's SLH-DSA
/// key is `#key-1-slh-dsa`. A further key is listed under its suite name and
/// serves key agreement at most: no key but the identity's own
/// authenticates or asserts as the DID.
pub fn identity_to_did_document(identity: &TenzroIdentity) -> DidDocument {
    let did_string = identity.did_string();
    let mut doc = DidDocument::new(&did_string);

    // Set controller for machine identities
    if let Some(controller) = identity.controller_did() {
        doc = doc.with_controller(controller);
    }

    if !identity.ml_dsa_key.is_empty() {
        doc.add_verification_method(VerificationMethod::ml_dsa_65(
            format!("{did_string}#key-1"),
            did_string.clone(),
            &identity.ml_dsa_key,
            vec![
                VerificationPurpose::Authentication,
                VerificationPurpose::AssertionMethod,
            ],
        ));
    }
    if !identity.slh_dsa_key.is_empty() {
        doc.add_verification_method(VerificationMethod::slh_dsa(
            format!("{did_string}#key-1-slh-dsa"),
            did_string.clone(),
            &identity.slh_dsa_key,
        ));
    }

    for key_info in &identity.public_keys {
        let purposes = if key_info.purposes.contains(&KeyPurpose::KeyAgreement) {
            vec![VerificationPurpose::KeyAgreement]
        } else {
            Vec::new()
        };
        doc.add_verification_method(VerificationMethod {
            id: format!("{}#{}", did_string, key_info.key_id),
            controller: did_string.clone(),
            method_type: suite_name(&key_info.key_type).to_string(),
            public_key_multibase: Some(format!(
                "z{}",
                bs58::encode(&key_info.public_key).into_string()
            )),
            public_key_jwk: None,
            purposes,
        });
    }

    doc
}

/// The keys a W3C DID Document publishes, as `(method id, key type, key)`.
/// A method whose key is not multibase base58btc is skipped.
pub fn extract_public_keys_from_document(doc: &DidDocument) -> Vec<(String, String, Vec<u8>)> {
    doc.verification_method
        .iter()
        .filter_map(|method| {
            let key_type = match method.method_type.as_str() {
                ML_DSA_65_METHOD_TYPE => "ML-DSA-65",
                SLH_DSA_METHOD_TYPE => "SLH-DSA-SHAKE-192s",
                "Ed25519VerificationKey2020" => "Ed25519",
                "EcdsaSecp256k1VerificationKey2019" => "Secp256k1",
                "EcdsaSecp256r1VerificationKey2019" => "P-256",
                "X25519KeyAgreementKey2020" => "X25519",
                other => other,
            };

            let public_key = method.public_key_multibase.as_ref().and_then(|mb| {
                mb.strip_prefix('z')
                    .and_then(|b58| bs58::decode(b58).into_vec().ok())
            })?;

            Some((method.id.clone(), key_type.to_string(), public_key))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::TenzroDid;
    use crate::identity::{IdentityData, IdentityStatus, PublicKeyInfo};
    use chrono::Utc;
    use std::collections::HashMap;
    use tenzro_types::primitives::Address;

    fn identity() -> TenzroIdentity {
        let ml_dsa_key = tenzro_crypto::pq::MlDsaSigningKey::from_seed(&[7; 32])
            .unwrap()
            .verifying_key_bytes()
            .to_vec();
        TenzroIdentity {
            did: TenzroDid::from_human_key(&ml_dsa_key),
            public_keys: vec![
                PublicKeyInfo {
                    key_id: "key-2".to_string(),
                    key_type: "X25519MLKEM768".to_string(),
                    public_key: vec![2; 32],
                    purposes: vec![KeyPurpose::KeyAgreement],
                },
                // An EVM account key the person also publishes, claiming to
                // authenticate: an external format, never authority here.
                PublicKeyInfo {
                    key_id: "key-3".to_string(),
                    key_type: "Secp256k1".to_string(),
                    public_key: vec![3; 33],
                    purposes: vec![KeyPurpose::Authentication, KeyPurpose::AssertionMethod],
                },
            ],
            identity_data: IdentityData::Human {
                display_name: "Alice".to_string(),
                controlled_machines: Vec::new(),
            },
            status: IdentityStatus::Active,
            wallet_address: Address::new([0u8; 32]),
            wallet_id: "wallet-1".to_string(),
            ml_dsa_key,
            slh_dsa_key: vec![9; 48],
            key_rotation: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            metadata: HashMap::new(),
        }
    }

    /// Only the identity's ML-DSA-65 key authenticates and asserts as the
    /// DID; a classical key the identity lists serves neither.
    #[test]
    fn only_the_ml_dsa_key_authenticates_and_asserts() {
        let identity = identity();
        let did = identity.did_string();
        let doc = identity_to_did_document(&identity);

        assert_eq!(doc.id, did);
        assert_eq!(doc.verification_method.len(), 4);
        assert_eq!(doc.verification_method[0].method_type, ML_DSA_65_METHOD_TYPE);
        assert_eq!(doc.authentication, vec![format!("{did}#key-1")]);
        assert_eq!(doc.assertion_method, vec![format!("{did}#key-1")]);
        assert_eq!(doc.key_agreement, vec![format!("{did}#key-2")]);
        assert_eq!(
            doc.preferred_authentication_method().unwrap().id,
            format!("{did}#key-1")
        );
        let slh = doc
            .verification_method
            .iter()
            .find(|m| m.method_type == SLH_DSA_METHOD_TYPE)
            .expect("the root's SLH-DSA key is published");
        assert!(slh.id.ends_with("#key-1-slh-dsa"));
    }

    #[test]
    fn the_published_keys_are_read_back() {
        let identity = identity();
        let keys = extract_public_keys_from_document(&identity_to_did_document(&identity));
        let types: Vec<&str> = keys.iter().map(|k| k.1.as_str()).collect();
        assert_eq!(
            types,
            ["ML-DSA-65", "SLH-DSA-SHAKE-192s", "X25519MLKEM768", "Secp256k1"]
        );
        assert_eq!(keys[0].2, identity.ml_dsa_key);
        assert_eq!(keys[1].2, identity.slh_dsa_key);
    }

    /// A delegated agent has no key, so its document publishes none.
    #[test]
    fn an_identity_with_no_key_publishes_no_method() {
        let mut identity = identity();
        identity.ml_dsa_key = Vec::new();
        identity.slh_dsa_key = Vec::new();
        identity.public_keys.clear();
        let doc = identity_to_did_document(&identity);
        assert!(doc.verification_method.is_empty());
        assert!(doc.authentication.is_empty());
    }
}
