//! A person onboarding a human identity: the ML-DSA-65 and SLH-DSA keys the
//! person's device makes (unlocked by a passkey) and their signatures over
//! the `enroll_key` custody challenge that `tenzro_onboardHuman` requires.
//!
//! The helpers build params only, so each harness sends them through its own
//! RPC path: `tenzro_createCustodyChallenge` with [`PasskeyHolder::challenge_params`],
//! then `tenzro_onboardHuman` with [`PasskeyHolder::onboard_params`] carrying
//! [`PasskeyHolder::authorize`] over that challenge.

// Each test binary that declares this module uses a different part of it.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU8, Ordering};

use serde_json::{Value, json};
use sha2::Digest as _;
use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountPublicKey, AccountSigner as _, SignatureContext};

pub struct PasskeyHolder {
    /// The holder's account key: ML-DSA-65 with its SLH-DSA key.
    signer: TestAccountSigner,
    /// The passkey credential that unlocks the key on the holder's device.
    credential_id: Vec<u8>,
}

impl PasskeyHolder {
    /// A holder with keys no other holder of this process has.
    pub fn generate() -> Self {
        // Seeds count down from the top, away from the small seeds tests
        // give their own signers.
        static NEXT: AtomicU8 = AtomicU8::new(0xf0);
        let seed = NEXT.fetch_sub(1, Ordering::SeqCst);
        assert!(seed >= 0x80, "more holders than distinct test seeds");
        let mut credential_id = vec![0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut credential_id);
        Self {
            signer: TestAccountSigner::with_slh_dsa(seed),
            credential_id,
        }
    }

    /// The holder's keys.
    pub fn account_key(&self) -> &AccountPublicKey {
        self.signer.public_key()
    }

    /// The ML-DSA-65 key that names the holder's account.
    pub fn ml_dsa_key(&self) -> Vec<u8> {
        self.account_key().ml_dsa.clone()
    }

    /// The SLH-DSA key of the identity.
    pub fn slh_dsa_key(&self) -> Vec<u8> {
        self.account_key().slh_dsa.clone().expect("an SLH-DSA key")
    }

    /// The holder's signer.
    pub fn signer(&self) -> &TestAccountSigner {
        &self.signer
    }

    /// `tenzro_createCustodyChallenge` params: an `enroll_key` challenge on
    /// this key, bound to its credential id.
    pub fn challenge_params(&self) -> Value {
        json!({
            "account_address": hex::encode(self.ml_dsa_key()),
            "operation": "enroll_key",
            "target_hex": hex::encode(&self.credential_id),
        })
    }

    /// The ML-DSA-65 verifying key, hex.
    pub fn ml_dsa_public_key_hex(&self) -> String {
        hex::encode(self.ml_dsa_key())
    }

    /// The SLH-DSA verifying key, hex.
    pub fn slh_dsa_public_key_hex(&self) -> String {
        hex::encode(self.slh_dsa_key())
    }

    /// The challenge digest of a `tenzro_createCustodyChallenge` result.
    fn digest(issued: &Value) -> Vec<u8> {
        hex::decode(
            issued["challenge_hex"]
                .as_str()
                .unwrap_or_else(|| panic!("no challenge_hex in {issued}"))
                .trim_start_matches("0x"),
        )
        .expect("challenge_hex is hex")
    }

    /// The holder's signature, ML-DSA-65 and SLH-DSA, over the digest of a
    /// `tenzro_createCustodyChallenge` result.
    pub fn authorize(&self, issued: &Value) -> Value {
        let challenge_id = issued["challenge_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no challenge in {issued}"));
        let signature = self
            .signer
            .sign(SignatureContext::AccountOwner, &Self::digest(issued))
            .expect("the holder signs");
        let rp_id = tenzro_node::config::DEFAULT_WEBAUTHN_RP_ID;
        json!({
            "challenge_id": challenge_id,
            "credential_id_hex": hex::encode(&self.credential_id),
            "signature": serde_json::to_value(&signature).expect("signature json"),
            // Until the account has a keystore on chain, its keystore is this
            // key alone, as the registration describes it: the anchor the
            // account's first keystore change carries.
            "anchor": {
                "rp_id": rp_id,
                "credential_id": hex::encode(&self.credential_id),
                "public_key": hex::encode(self.ml_dsa_key()),
                "aaguid": hex::encode([0xcbu8; 16]),
                "backup_eligible": false,
                "backup_state": false,
                "salt": 0,
            },
        })
    }

    /// This holder's approval of a custody challenge as chain state carries
    /// it: the challenge's account and nonce, the holder's key and its
    /// signature over the challenge digest, as a wallet assembles it.
    pub fn approval(&self, issued: &Value) -> tenzro_types::agent_terms::AgentTermsApproval {
        let unhex = |field: &str| {
            let s = issued[field]
                .as_str()
                .unwrap_or_else(|| panic!("no {field} in {issued}"));
            hex::decode(s.trim_start_matches("0x")).expect("hex")
        };
        let nonce: [u8; 16] = unhex("nonce_hex").try_into().expect("16-byte nonce");
        tenzro_types::agent_terms::AgentTermsApproval {
            account: unhex("account_address"),
            nonce,
            root_public_key: self.ml_dsa_key(),
            signature: self
                .signer
                .sign(SignatureContext::AccountOwner, &Self::digest(issued))
                .expect("the holder signs"),
        }
    }

    /// `tenzro_enrollAccountKey` params: this holder's keys, credential id
    /// and `authorization` over its `enroll_key` challenge.
    pub fn enroll_params(&self, authorization: Value) -> Value {
        json!({
            "account_public_key_hex": self.ml_dsa_public_key_hex(),
            "slh_dsa_public_key_hex": self.slh_dsa_public_key_hex(),
            "credential_id_hex": hex::encode(&self.credential_id),
            "registration_authenticator_data_hex": hex::encode(self.registration_authenticator_data()),
            "authorization": authorization,
        })
    }

    /// The authenticatorData `navigator.credentials.create()` returns for the
    /// passkey that unlocks the key, on the node's RP ID: user-verified,
    /// with the attested credential (AAGUID, credential id, COSE ES256 key).
    /// Provenance only: the passkey signs nothing here.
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

    /// The device's P-256 key as a verifying key, for the external formats
    /// that fix ES256 (an SD-JWT, a JWS). It is never authority on Tenzro.
    pub fn verifying_key(&self) -> p256::ecdsa::VerifyingKey {
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(self.signer.external_public_key());
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("a P-256 key")
    }

    /// An ES256 signature by the device's P-256 key over `message`, as a JWS
    /// carries it.
    pub fn sign_es256(&self, message: &[u8]) -> p256::ecdsa::Signature {
        let sig = self.signer.sign_external(message).expect("an ES256 signature");
        p256::ecdsa::Signature::from_slice(&sig).expect("a P-256 signature")
    }

    /// `tenzro_onboardHuman` params: `fields` plus this holder's credential
    /// id, keys and `authorization`.
    pub fn onboard_params(&self, fields: Value, authorization: Value) -> Value {
        let mut params = fields;
        params["credential_id"] = json!(hex::encode(&self.credential_id));
        params["public_key"] = json!(self.ml_dsa_public_key_hex());
        params["slh_dsa_public_key"] = json!(self.slh_dsa_public_key_hex());
        params["authorization"] = authorization;
        params
    }
}
