//! A machine owner for integration tests: an account key enrolled on the
//! node, the node's machine identity under it, and the owner's signature on
//! machine-access calls.
//!
//! The node must be booted with `operator_did` set to [`MachineOwner::machine_did`].

// Each test crate that includes this module uses only part of it.
#![allow(dead_code)]

use serde_json::{Value, json};
use sha2::Digest as _;
use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountPublicKey, AccountSigner as _, SignatureContext};
use tenzro_node::TenzroNode;

/// The keys the node's machine identity is registered with: an ML-DSA-65 key
/// and its SLH-DSA key, as every identity root has.
fn device_key() -> AccountPublicKey {
    TestAccountSigner::with_slh_dsa(0xd1).public_key().clone()
}

pub struct MachineOwner {
    /// The owner's account key: ML-DSA-65 with its SLH-DSA key.
    signer: TestAccountSigner,
    credential_id: Vec<u8>,
}

pub async fn rpc(client: &reqwest::Client, base_url: &str, method: &str, params: Value) -> Value {
    client
        .post(base_url)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .expect("HTTP request")
        .json::<Value>()
        .await
        .expect("JSON parse")
}

impl MachineOwner {
    pub fn generate(credential: u8) -> Self {
        Self {
            signer: TestAccountSigner::with_slh_dsa(credential),
            credential_id: vec![credential; 16],
        }
    }

    fn key(&self) -> &AccountPublicKey {
        self.signer.public_key()
    }

    fn human_did(&self) -> tenzro_identity::TenzroDid {
        tenzro_identity::TenzroDid::from_human_key(&self.key().ml_dsa)
    }

    pub fn did(&self) -> String {
        self.human_did().to_string()
    }

    /// The machine DID the node's identity will have once
    /// [`register_machine`](Self::register_machine) runs.
    pub fn machine_did(&self) -> String {
        tenzro_identity::TenzroDid::delegated_machine(&self.human_did().id, &device_key().ml_dsa)
            .expect("machine did")
            .to_string()
    }

    /// The account the owner's key and credential derive.
    fn account(&self) -> [u8; 20] {
        tenzro_types::keystore::smart_account_address(&self.key().ml_dsa, &self.credential_id, 0)
    }

    /// An authorization over a custody challenge digest: the owner's
    /// ML-DSA-65 and SLH-DSA signatures under the account-owner context.
    pub fn authorize(&mut self, challenge_id: &str, digest: &[u8]) -> Value {
        let signature = self
            .signer
            .sign(SignatureContext::AccountOwner, digest)
            .expect("the owner signs");
        json!({
            "challenge_id": challenge_id,
            "credential_id_hex": hex::encode(&self.credential_id),
            "signature": serde_json::to_value(&signature).expect("signature json"),
            // The account has no keystore on chain yet: its first key,
            // as the registration below describes it.
            "anchor": {
                "rp_id": tenzro_node::config::DEFAULT_WEBAUTHN_RP_ID,
                "credential_id": hex::encode(&self.credential_id),
                "public_key": hex::encode(&self.key().ml_dsa),
                "aaguid": hex::encode([0xcbu8; 16]),
                "backup_eligible": false,
                "backup_state": false,
                "salt": 0,
            },
        })
    }

    async fn challenge(
        client: &reqwest::Client,
        base_url: &str,
        account: &str,
        operation: &str,
        target_hex: &str,
    ) -> (String, Vec<u8>) {
        let issued = rpc(
            client,
            base_url,
            "tenzro_createCustodyChallenge",
            json!({
                "account_address": account,
                "operation": operation,
                "target_hex": target_hex,
            }),
        )
        .await;
        let id = issued["result"]["challenge_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no challenge: {issued}"))
            .to_string();
        let digest = hex::decode(
            issued["result"]["challenge_hex"]
                .as_str()
                .expect("challenge_hex")
                .trim_start_matches("0x"),
        )
        .expect("challenge is hex");
        (id, digest)
    }

    /// Enroll the owner's account key. Returns the account address.
    pub async fn enroll(
        &mut self,
        client: &reqwest::Client,
        base_url: &str,
        node: &TenzroNode,
    ) -> String {
        let (challenge_id, digest) = Self::challenge(
            client,
            base_url,
            &hex::encode(&self.key().ml_dsa),
            "enroll_key",
            &hex::encode(&self.credential_id),
        )
        .await;
        let mut authorization = self.authorize(&challenge_id, &digest);
        // An enrolment's authorization carries no anchor: the account is new.
        authorization.as_object_mut().expect("object").remove("anchor");
        let slh_dsa = self.key().slh_dsa.clone().expect("an SLH-DSA key");
        let resp = rpc(
            client,
            base_url,
            "tenzro_enrollAccountKey",
            json!({
                "display_name": "Machine owner",
                "account_public_key_hex": hex::encode(&self.key().ml_dsa),
                "slh_dsa_public_key_hex": hex::encode(&slh_dsa),
                "credential_id_hex": hex::encode(&self.credential_id),
                "registration_authenticator_data_hex": hex::encode(self.registration_authenticator_data()),
                "authorization": authorization,
            }),
        )
        .await;
        let account = resp["result"]["smart_account_address"]
            .as_str()
            .unwrap_or_else(|| panic!("enroll failed: {resp}"))
            .to_string();
        assert_eq!(
            account.trim_start_matches("0x"),
            hex::encode(self.account()),
            "the node derived another account"
        );
        // The identity registration an enrolment submits is a transaction no
        // block carries in these harnesses, so the enrolled SLH-DSA key is
        // recorded in chain state as that transaction would.
        let mut state =
            tenzro_vm::StateAdapter::with_storage(node.storage().expect("node storage").clone());
        tenzro_vm::account_keys::set_enrolled_slh_dsa_key(
            &mut state,
            &self.key().ml_dsa,
            slh_dsa,
            &mut Vec::new(),
        );
        state.commit().expect("commit enrolled key");
        account
    }

    /// The authenticatorData `navigator.credentials.create()` returns for the
    /// passkey that unlocks the owner's key on the node's RP ID:
    /// user-verified, with the attested credential (AAGUID, credential id,
    /// COSE ES256 key). It is provenance only; the passkey signs nothing.
    fn registration_authenticator_data(&self) -> Vec<u8> {
        let rp_id = tenzro_node::config::DEFAULT_WEBAUTHN_RP_ID;
        let xy = self.signer.external_public_key();
        let mut data = sha2::Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(0x01 | tenzro_crypto::webauthn::AUTH_DATA_FLAG_UV | 0x40);
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&[0xcb; 16]);
        data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend_from_slice(&xy[..32]);
        data.extend_from_slice(&[0x22, 0x58, 0x20]);
        data.extend_from_slice(&xy[32..]);
        data
    }

    /// Register the node's machine identity under this owner.
    pub async fn register_machine(&self, node: &TenzroNode) {
        let registered = node
            .identity_registry()
            .expect("identity registry")
            .register_machine_with_fee(&self.did(), device_key(), Vec::new())
            .await
            .expect("register machine");
        assert_eq!(registered.identity.did.to_string(), self.machine_did());
    }

    /// Call a machine-access method signed by this key pair: ask the node
    /// what to sign, request the challenge, sign it, and send the call again.
    pub async fn signed(
        &mut self,
        client: &reqwest::Client,
        base_url: &str,
        method: &str,
        params: Value,
    ) -> Value {
        let (challenge_id, digest) = self.challenge_for(client, base_url, method, &params).await;
        let mut params = params;
        params["authorization"] = self.authorize(&challenge_id, &digest);
        rpc(client, base_url, method, params).await
    }

    /// The custody challenge the node asks for before `method` with `params`.
    pub async fn challenge_for(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        method: &str,
        params: &Value,
    ) -> (String, Vec<u8>) {
        let unsigned = rpc(client, base_url, method, params.clone()).await;
        let data = &unsigned["error"]["data"];
        let account = data["account_address"]
            .as_str()
            .unwrap_or_else(|| panic!("no signing request in {unsigned}"));
        let target_hex = data["target_hex"].as_str().expect("target_hex");
        Self::challenge(client, base_url, account, "machine_access", target_hex).await
    }
}

/// Terms for a grant to every job on the node for `cidr` on `port`.
pub fn network_terms(grantee: &str, cidr: &str, port: Option<u16>) -> Value {
    json!({
        "grantee_did": grantee,
        "resources": [{ "kind": "network", "cidr": cidr, "port": port }],
        "operations": ["connect"],
        "expires_at_ms": chrono::Utc::now().timestamp_millis() + 3_600_000,
    })
}
