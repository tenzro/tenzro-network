//! Changing an account's session keys, spending limits or hardware signers
//! requires proving you already control it.
//!
//! The account address is a public identifier, so "knows the address" is not
//! a credential. Every such change needs a WebAuthn assertion from a passkey
//! the account's keystore links (for an account with no keystore on chain
//! yet, its first passkey), over a challenge the node issued, bound to the
//! operation and its target, and consumed single-use. Linking and unlinking
//! passkeys and recovery are keystore changes in consensus state instead.

use serde_json::{Value, json};
use std::sync::Arc;
use tenzro_node::{NodeConfig, RpcServer, TenzroNode};
use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountSigner as _, SignatureContext};
use tokio::sync::broadcast;

struct TestNode {
    base_url: String,
    shutdown: broadcast::Sender<()>,
    handle: tokio::task::JoinHandle<tenzro_node::Result<()>>,
    _tmp: tempfile::TempDir,
    client: reqwest::Client,
}

impl TestNode {
    async fn boot() -> Self {
        let tmp = tempfile::tempdir().expect("temp dir");
        let config = NodeConfig {
            data_dir: tmp.path().to_path_buf(),
            // A loopback endpoint on a port of its own, so the test does not
            // contend with a node already running on the host.
            iroh: tenzro_iroh::TenzroIrohConfig {
                bind_addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                ..Default::default()
            },
            // Every node the binary starts has a genesis, so its chain has a
            // block from the first moment; the keystore reads judge
            // time-bound rules at the latest block's time and have no answer
            // on a chain with no block.
            genesis: Some(tenzro_node::config::GenesisConfig::default_testnet()),
            ..Default::default()
        };
        let mut node = TenzroNode::new(config).await.expect("node creation");
        node.start().await.expect("node start");
        let node = Arc::new(node);

        let (shutdown, shutdown_rx) = broadcast::channel::<()>(1);
        let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
        let rpc = RpcServer::new(node.clone(), "127.0.0.1:0".to_string());
        let handle =
            tokio::spawn(
                async move { rpc.start_with_shutdown_and_addr(shutdown_rx, addr_tx).await },
            );
        let addr = addr_rx.await.expect("bound address");

        Self {
            base_url: format!("http://{addr}"),
            shutdown,
            handle,
            _tmp: tmp,
            client: reqwest::Client::new(),
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        self.client
            .post(&self.base_url)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .expect("HTTP request")
            .json::<Value>()
            .await
            .expect("JSON parse")
    }

    /// Enroll an account key and return `(account_address, credential_id)`.
    ///
    /// Enrolment is authorized the way a device does it: a custody challenge
    /// binding the credential to its keys, signed by both the ML-DSA-65 and
    /// the SLH-DSA key.
    async fn enroll(&self, name: &str, cred: u8) -> (String, String) {
        let key = TestAccountSigner::with_slh_dsa(cred);
        let resp = self.enroll_key(name, &key, cred, 0).await;
        let account = resp["result"]["smart_account_address"]
            .as_str()
            .unwrap_or_else(|| panic!("enroll failed: {resp}"))
            .to_string();
        (account, hex::encode(vec![cred; 16]))
    }

    /// Enroll `key` with credential id `[cred; 16]` and `salt`, returning
    /// the raw JSON-RPC response.
    async fn enroll_key(
        &self,
        name: &str,
        key: &TestAccountSigner,
        cred: u8,
        salt: u64,
    ) -> Value {
        let ml_dsa = key.public_key().ml_dsa.clone();
        let slh_dsa = key.public_key().slh_dsa.clone().expect("an SLH-DSA key");
        let credential_id = vec![cred; 16];

        let issued = self
            .rpc(
                "tenzro_createCustodyChallenge",
                json!({
                    "account_address": hex::encode(&ml_dsa),
                    "operation": "enroll_key",
                    "target_hex": hex::encode(&credential_id),
                }),
            )
            .await;
        let challenge_id = issued["result"]["challenge_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no challenge: {issued}"))
            .to_string();
        let digest = hex::decode(
            issued["result"]["challenge_hex"]
                .as_str()
                .expect("challenge_hex")
                .trim_start_matches("0x"),
        )
        .expect("challenge hex");
        let signature = key
            .sign(SignatureContext::AccountOwner, &digest)
            .expect("the key signs");

        let rp_id = tenzro_node::config::DEFAULT_WEBAUTHN_RP_ID;
        self.rpc(
            "tenzro_enrollAccountKey",
            json!({
                "display_name": name,
                "account_public_key_hex": hex::encode(&ml_dsa),
                "slh_dsa_public_key_hex": hex::encode(&slh_dsa),
                "credential_id_hex": hex::encode(&credential_id),
                "registration_authenticator_data_hex": hex::encode(
                    registration_authenticator_data(rp_id, &credential_id, key.external_public_key())
                ),
                "salt": salt,
                "authorization": {
                    "challenge_id": challenge_id,
                    "credential_id_hex": hex::encode(&credential_id),
                    "signature": serde_json::to_value(&signature).expect("signature json"),
                },
            }),
        )
        .await
    }

    async fn shutdown(self) {
        let _ = self.shutdown.send(());
        let _ = self.handle.await;
    }
}

/// A device-bound registration's `authenticatorData` for `rp_id`, carrying
/// `credential_id` and the P-256 key `xy` as its attested credential.
fn registration_authenticator_data(rp_id: &str, credential_id: &[u8], xy: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    let mut data = sha2::Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(0x01 | tenzro_crypto::webauthn::AUTH_DATA_FLAG_UV | 0x40);
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(&[0xcb; 16]);
    data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    data.extend_from_slice(credential_id);
    data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    data.extend_from_slice(&xy[..32]);
    data.extend_from_slice(&[0x22, 0x58, 0x20]);
    data.extend_from_slice(&xy[32..]);
    data
}

fn hex_of(byte: u8, len: usize) -> String {
    std::iter::repeat_n(format!("{byte:02x}"), len).collect()
}

// ---------------------------------------------------------------------------
// The challenge itself
// ---------------------------------------------------------------------------

/// A challenge is scoped to one account, one operation, one target. Issuing is
/// open by design — a challenge is worthless without an enrolled credential to
/// sign it, and gating issuance would only stop a legitimate owner starting.
#[tokio::test]
async fn a_custody_challenge_is_issued_and_scoped() {
    let n = TestNode::boot().await;
    let (account, _) = n.enroll("Owner", 0x91).await;

    let issued = n
        .rpc(
            "tenzro_createCustodyChallenge",
            json!({
                "account_address": account,
                "operation": "bind_device",
                "target_hex": hex_of(0xee, 16),
            }),
        )
        .await;
    let result = &issued["result"];
    assert!(
        result["challenge_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "{issued}"
    );
    let digest = result["challenge_hex"].as_str().expect("a digest");
    assert_eq!(digest.len(), 66, "a 32-byte digest as 0x-prefixed hex");
    assert_eq!(result["operation"], "bind_device");
    assert!(result["expires_in_secs"].as_u64().unwrap_or(0) > 0);

    // A challenge for a different target is a different challenge — that
    // binding is what stops one authorization being spent on another change.
    let other = n
        .rpc(
            "tenzro_createCustodyChallenge",
            json!({
                "account_address": account,
                "operation": "bind_device",
                "target_hex": hex_of(0xdd, 16),
            }),
        )
        .await;
    assert_ne!(
        other["result"]["challenge_hex"], result["challenge_hex"],
        "two different targets produced the same challenge"
    );
    n.shutdown().await;
}

// ---------------------------------------------------------------------------
// Enrollment itself stays open
// ---------------------------------------------------------------------------

/// The gate must not break onboarding. Creating a *new* account has nothing to
/// prove control of yet — the passkey being enrolled becomes the proof for
/// everything after it.
#[tokio::test]
async fn enrolling_a_brand_new_account_still_works() {
    let n = TestNode::boot().await;
    let (account, _credential) = n.enroll("Fresh device", 0xb1).await;
    assert!(account.starts_with("0x"));

    // Nothing is stored: the account's keystore is its first passkey alone,
    // and the anchor its first keystore change will carry comes back.
    let keystore = n
        .rpc("tenzro_getKeystore", json!({ "account": account }))
        .await;
    assert_eq!(keystore["result"]["on_chain"], false, "{keystore}");
    n.shutdown().await;
}

/// One passkey is one identity. The DID derives from the key, so enrolling the
/// same key again returns the same DID: at salt 0 the identity's own account
/// and nothing new; at a higher salt one further wallet, once, which enrolling
/// that salt again returns.
#[tokio::test]
async fn re_enrolling_a_passkey_returns_its_identity_and_creates_nothing() {
    let n = TestNode::boot().await;
    let passkey = TestAccountSigner::with_slh_dsa(0xa7);

    let first = n.enroll_key("Owner", &passkey, 0xa7, 0).await;
    let did = first["result"]["did"]
        .as_str()
        .unwrap_or_else(|| panic!("{first}"))
        .to_string();
    let account = first["result"]["smart_account_address"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        first["result"]["keystore"]["credentials"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "{first}"
    );
    assert!(first["result"]["anchor"].is_object(), "{first}");
    let commitment = first["result"]["keystore_commitment"].clone();

    let again = n.enroll_key("Owner again", &passkey, 0xa7, 0).await;
    assert_eq!(again["result"]["did"], did.as_str(), "{again}");
    assert_eq!(
        again["result"]["smart_account_address"],
        account.as_str(),
        "{again}"
    );
    assert_eq!(
        again["result"]["keystore_commitment"], commitment,
        "re-enrolling salt 0 changed nothing"
    );

    let further = n.enroll_key("Owner again", &passkey, 0xa7, 9).await;
    assert_eq!(
        further["result"]["did"],
        did.as_str(),
        "same identity: {further}"
    );
    let wallet9 = further["result"]["smart_account_address"]
        .as_str()
        .unwrap_or_else(|| panic!("{further}"))
        .to_string();
    assert_ne!(wallet9, account, "salt 9 is a further wallet");
    let repeat = n.enroll_key("Owner again", &passkey, 0xa7, 9).await;
    assert_eq!(
        repeat["result"]["smart_account_address"],
        wallet9.as_str(),
        "{repeat}"
    );
    n.shutdown().await;
}

// ---------------------------------------------------------------------------
// The legitimate path still works
// ---------------------------------------------------------------------------
