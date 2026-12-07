//! Paying a node-issued challenge: the authorization message against the
//! shared vector the node verifies, the signed credential, and the request
//! shape the pay endpoints parse.

use async_trait::async_trait;
use ml_dsa::signature::Keypair;
use ml_dsa::{B32, MlDsa65, SigningKey};
use tenzro_sdk::error::SdkResult;
use tenzro_sdk::payment::{
    PAYMENT_AUTHORIZATION_CONTEXT, PaymentChallenge, authorization_message, challenge_request,
    credential_params, sign_credential,
};
use tenzro_sdk::wallet::{
    AccountSigner, LABEL_MLDSA65, account_address, message_representative,
};

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../fixtures/payments/challenge_authorization.json"
    ))
    .unwrap()
}

fn challenge() -> PaymentChallenge {
    serde_json::from_value(vector()["challenge"].clone()).unwrap()
}

struct MlDsaOnly(SigningKey<MlDsa65>);

impl MlDsaOnly {
    fn new() -> Self {
        Self(SigningKey::<MlDsa65>::from_seed(&B32::from([7u8; 32])))
    }
}

#[async_trait]
impl AccountSigner for MlDsaOnly {
    fn ml_dsa_public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }
    fn slh_dsa_public_key(&self) -> Option<Vec<u8>> {
        None
    }
    async fn sign_ml_dsa(&self, m_prime: &[u8]) -> SdkResult<Vec<u8>> {
        Ok(self
            .0
            .expanded_key()
            .sign_deterministic(m_prime, LABEL_MLDSA65)
            .unwrap()
            .encode()
            .to_vec())
    }
    async fn sign_slh_dsa(&self, _m_prime: &[u8]) -> SdkResult<Vec<u8>> {
        unreachable!("this signer holds no SLH-DSA key")
    }
    fn external_public_key(&self) -> [u8; 64] {
        unreachable!("a payment authorization is an account signature")
    }
    async fn sign_external(&self, _data: &[u8]) -> SdkResult<[u8; 64]> {
        unreachable!("a payment authorization is an account signature")
    }
}

#[test]
fn the_authorization_message_matches_the_shared_vector() {
    let v = vector();
    let public_key = hex::decode(v["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(public_key.len(), 1952);
    let payer = account_address(&public_key);
    assert_eq!(hex::encode(payer), v["payer_address"].as_str().unwrap());
    let max_amount: u128 = v["max_amount"].as_str().unwrap().parse().unwrap();
    let message = authorization_message(&challenge(), &payer, max_amount).unwrap();
    assert_eq!(hex::encode(message), v["message"].as_str().unwrap());
}

#[test]
fn a_challenge_without_a_chain_id_is_refused() {
    let mut c = challenge();
    c.extra.remove("chain_id");
    assert!(authorization_message(&c, &[0u8; 32], 1).is_err());
}

#[tokio::test]
async fn the_credential_is_signed_by_the_account_key_and_names_its_account() {
    let signer = MlDsaOnly::new();
    let c = challenge();
    let credential = sign_credential(&c, &signer, "did:tenzro:human:payer", Some(2500), None)
        .await
        .unwrap();

    let public_key = signer.ml_dsa_public_key();
    let payer = account_address(&public_key);
    assert_eq!(credential.challenge_id, c.challenge_id);
    assert_eq!(credential.protocol, "mpp");
    assert_eq!(credential.amount, 1000);
    assert_eq!(credential.payer_address, hex::encode(payer));
    assert_eq!(credential.extra["public_key"], hex::encode(public_key));
    assert_eq!(credential.extra["upto_max"], "2500");
    assert!(credential.signature.get("slh_dsa").is_none());
    assert!(credential.signature.get("classical").is_none());

    let m_prime = message_representative(
        PAYMENT_AUTHORIZATION_CONTEXT,
        &authorization_message(&c, &payer, 2500).unwrap(),
    );
    let sig_bytes = hex::decode(credential.signature["ml_dsa"].as_str().unwrap()).unwrap();
    assert_eq!(sig_bytes.len(), 3309);
    let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig_bytes.as_slice()).unwrap();
    assert!(signer.0.verifying_key().verify_with_context(&m_prime, LABEL_MLDSA65, &sig));
}

#[tokio::test]
async fn an_exact_credential_carries_no_ceiling_and_a_ceiling_below_the_charge_is_refused() {
    let signer = MlDsaOnly::new();
    let exact = sign_credential(&challenge(), &signer, "", None, None)
        .await
        .unwrap();
    assert!(exact.extra.get("upto_max").is_none());
    assert!(
        sign_credential(&challenge(), &signer, "", Some(999), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_credential_params_are_the_credential_object() {
    let signer = MlDsaOnly::new();
    let c = challenge();
    let credential = sign_credential(&c, &signer, "", None, None).await.unwrap();
    let params = credential_params(&credential).unwrap();
    let obj = params.as_object().unwrap();
    assert_eq!(obj.len(), 1);
    assert_eq!(obj["credential"]["challenge_id"], c.challenge_id.as_str());
    assert_eq!(obj["credential"]["amount"], 1000);
}

#[test]
fn the_challenge_request_is_the_object_the_node_reads() {
    let p = challenge_request("/r", u128::MAX, "TNZO", "x402", Some("0909"));
    assert_eq!(p["amount"], u128::MAX.to_string());
    assert_eq!(p["resource"], "/r");
    assert_eq!(p["protocol"], "x402");
    assert_eq!(p["recipient"], "0909");
    assert!(
        challenge_request("/r", 1, "TNZO", "mpp", None)
            .get("recipient")
            .is_none()
    );
}

/// A credential may pay from a named account the signer's passkey acts for:
/// the shared account of a wallet, not the account its own key derives.
#[tokio::test]
async fn a_credential_pays_from_the_account_the_caller_names() {
    let signer = MlDsaOnly::new();
    let mut shared = [0u8; 32];
    shared[..20].copy_from_slice(&[0xab; 20]);
    let credential = sign_credential(&challenge(), &signer, "", None, Some(shared))
        .await
        .unwrap();
    assert_eq!(credential.payer_address, hex::encode(shared));
}
