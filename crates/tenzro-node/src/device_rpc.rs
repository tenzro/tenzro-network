//! Devices bound to an identity, and the sessions they authorise.
//!
//! The store behind `tenzro_bindDevice` / `tenzro_listBoundDevices` /
//! `tenzro_revokeBoundDevice` / `tenzro_walletReadiness`, and the machine
//! ownership transfer that shares its authority model.
//!
//! # Why binding is a separate record from the passkey enrollment
//!
//! The smart-account enrollment records *which credential may sign*. This
//! records *what the credential proved about the hardware holding it* — the
//! attestation format, the protection tier, whether the chain reached a pinned
//! root, and the backup flags. The first is an authorisation; the second is
//! evidence, and only the second can answer "is this a device or an account".
//!
//! Keeping them separate also means a deployment that has not configured vendor
//! roots still enrolls passkeys normally; those devices simply do not grade as
//! hardware-bound, and the wallet gate says so rather than silently passing.
//!
//! # Who may change the device list
//!
//! Every mutation here answers a node-issued, single-use custody challenge
//! (`tenzro_createCustodyChallenge`) that names the exact change. Node
//! administration only reaches the method; it authorises nothing by itself.
//!
//! - Binding the first device: the registered credential key must be the key
//!   the identity DID derives from.
//! - Binding another device, or unbinding one: a user-verified assertion from
//!   a device already bound to the identity. The list is this node's own
//!   record of a person's devices, and the assertion is a login factor for
//!   changing it: no chain rule reads it as the person's signature.
//! - Moving a delegated machine: the current controller's ML-DSA-65
//!   signature over the challenge.
//! - Moving a machine nobody delegated: a signature by the machine's own
//!   registered key.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tenzro_crypto::webauthn::{
    WebAuthnAssertion, WebAuthnCeremonyType, WebAuthnRelyingParty,
    verify_webauthn_assertion_require_uv,
};
use tenzro_storage::{CF_IDENTITIES, KvStore};
use tenzro_types::device_binding::{
    BindingPolicy, BoundDevice, DeviceSession, WalletReadiness, custody_counts,
    revoke_sessions_for_device, wallet_readiness,
};

use crate::node::TenzroNode;
use crate::custody_rpc::CustodyOperation;
use crate::rpc::JsonRpcError;

/// A WebAuthn assertion (`navigator.credentials.get()`) from a bound device.
/// Every field is standard base64.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceAssertion {
    /// Hex credential id of the bound device that made the assertion.
    pub credential_id: String,
    pub authenticator_data_b64: String,
    pub client_data_json_b64: String,
    /// DER or raw `r || s` ECDSA signature.
    pub signature_b64: String,
}

fn invalid(message: impl Into<String>) -> JsonRpcError {
    JsonRpcError {
        code: -32602,
        message: message.into(),
        data: None,
    }
}

fn refused(message: impl Into<String>) -> JsonRpcError {
    JsonRpcError {
        code: -32003,
        message: message.into(),
        data: None,
    }
}

fn b64(field: &str, value: &str) -> Result<Vec<u8>, JsonRpcError> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|e| invalid(format!("{field} is not valid base64: {e}")))
}

fn b64url(field: &str, value: &str) -> Result<Vec<u8>, JsonRpcError> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.trim().trim_end_matches('='))
        .map_err(|e| invalid(format!("{field} is not valid base64url: {e}")))
}

/// Spend the custody challenge for exactly this change, returning the digest
/// the ceremony must have signed.
fn consume_challenge(
    node: &Arc<TenzroNode>,
    challenge_id: &str,
    account: &str,
    operation: CustodyOperation,
    target: &str,
) -> Result<[u8; 32], JsonRpcError> {
    node.custody_challenges()
        .consume(
            challenge_id,
            account.as_bytes(),
            operation,
            target.as_bytes(),
        )
        .map_err(refused)
}

/// Check a registration's `clientDataJSON` is a creation ceremony over
/// `challenge` on this node's origin, and return its hash.
fn registration_client_data_hash(
    client_data_json: &[u8],
    challenge: &[u8; 32],
    rp_id: &str,
) -> Result<[u8; 32], JsonRpcError> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let client: Value = serde_json::from_slice(client_data_json)
        .map_err(|e| invalid(format!("clientDataJSON is not JSON: {e}")))?;
    if client.get("type").and_then(Value::as_str) != Some("webauthn.create") {
        return Err(invalid(
            "clientDataJSON is not from a registration ceremony",
        ));
    }
    if client.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(refused(
            "a registration made inside a cross-origin frame is refused",
        ));
    }
    // Any page under the RP ID's domain can run a registration ceremony
    // for it; only the relying party's own origin binds a device.
    if client.get("origin").and_then(Value::as_str) != Some(format!("https://{rp_id}").as_str()) {
        return Err(refused(format!(
            "a registration made on another origin than https://{rp_id} is refused"
        )));
    }
    let presented = client
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c)
                .ok()
        })
        .ok_or_else(|| invalid("clientDataJSON carries no challenge"))?;
    if presented.as_slice() != challenge.as_slice() {
        return Err(refused("the registration answers a different challenge"));
    }
    Ok(Sha256::digest(client_data_json).into())
}

/// Verify a user-verified assertion from a device bound to `identity_did`
/// over `challenge`, advance that device's signature counter, and return it.
///
/// The assertion is a login factor: it shows the person is present at a
/// device this node already lists for them, and it gates changes to this
/// node's own device list. It is not a signature of the person's account
/// and nothing on chain accepts it.
fn require_bound_device_assertion(
    node: &Arc<TenzroNode>,
    identity_did: &str,
    challenge: &[u8; 32],
    assertion: &DeviceAssertion,
) -> Result<BoundDevice, JsonRpcError> {
    let authz = WebAuthnAssertion {
        authenticator_data: b64("authenticator_data_b64", &assertion.authenticator_data_b64)?,
        client_data_json: b64("client_data_json_b64", &assertion.client_data_json_b64)?,
        signature: b64("signature_b64", &assertion.signature_b64)?,
        user_handle: None,
    };
    let store = storage(node)?;
    require_bound_device(
        &*store,
        node.http_surface().webauthn_rp_id(),
        &[],
        identity_did,
        challenge,
        &assertion.credential_id,
        &authz,
    )
}

/// The same login-factor check for the assertion an approval carries, whose fields are
/// base64url, against a device bound to the node's operator. The approval may
/// come from an Android app the node lists ([`listed_app_origins`]), as the
/// operator's phone app makes it, or from the relying party's own page. The
/// device must still be hardware-bound when it approves.
pub(crate) fn require_operator_assertion(
    node: &Arc<TenzroNode>,
    operator_did: &str,
    challenge: &[u8; 32],
    assertion: &crate::conditions::Assertion,
) -> Result<BoundDevice, JsonRpcError> {
    let (credential_id, authz) = presented(assertion)?;
    let store = storage(node)?;
    let device = require_bound_device(
        &*store,
        node.http_surface().webauthn_rp_id(),
        &listed_app_origins(node),
        operator_did,
        challenge,
        &credential_id,
        &authz,
    )?;
    if !device.is_hardware_bound() {
        return Err(refused(format!(
            "credential {credential_id} is not hardware-bound, so it cannot approve"
        )));
    }
    Ok(device)
}

/// The Android app origins the node's operator lists in
/// `TENZRO_WEBAUTHN_RELATED_ORIGINS` (`android:apk-key-hash:<hash>`), the
/// same entries passkey sign-in accepts; any other entry is left out.
fn listed_app_origins(_node: &TenzroNode) -> Vec<String> {
    std::env::var("TENZRO_WEBAUTHN_RELATED_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|origin| tenzro_crypto::webauthn::is_android_app_origin(origin))
        .map(str::to_string)
        .collect()
}

/// The hex credential id and the signed parts of the assertion an approval
/// carries.
fn presented(
    assertion: &crate::conditions::Assertion,
) -> Result<(String, WebAuthnAssertion), JsonRpcError> {
    let authz = WebAuthnAssertion {
        authenticator_data: b64url("authenticator_data", &assertion.authenticator_data)?,
        client_data_json: b64url("client_data_json", &assertion.client_data_json)?,
        signature: b64url("signature", &assertion.signature)?,
        user_handle: None,
    };
    let credential_id = hex::encode(b64url("credential_id", &assertion.credential_id)?);
    Ok((credential_id, authz))
}

/// Whether `authz` is the device in `store` with the hex `credential_id`,
/// bound to `identity_did`, approving exactly `challenge` on the relying party
/// `rp_id`, from its page or one of `app_origins`. A device that passes has
/// its signature counter advanced.
fn require_bound_device(
    store: &dyn KvStore,
    rp_id: &str,
    app_origins: &[String],
    identity_did: &str,
    challenge: &[u8; 32],
    credential_id: &str,
    authz: &WebAuthnAssertion,
) -> Result<BoundDevice, JsonRpcError> {
    let key = device_key(identity_did, credential_id);
    let raw = store
        .get(CF_IDENTITIES, &key)
        .map_err(|e| internal("read device", e))?
        .ok_or_else(|| {
            refused(format!(
                "credential {credential_id} is not a device bound to {identity_did}"
            ))
        })?;
    let mut device: BoundDevice =
        serde_json::from_slice(&raw).map_err(|e| internal("decode device", e))?;
    let xy = device
        .public_key_sec1
        .get(1..)
        .filter(|xy| xy.len() == 64)
        .ok_or_else(|| refused("the bound device has no P-256 passkey key"))?;
    let relying_party = WebAuthnRelyingParty::RegistrableDomain {
        rp_id: rp_id.to_string(),
        related_origins: app_origins.to_vec(),
    };
    let expected = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge)
    };
    verify_webauthn_assertion_require_uv(
        authz,
        xy,
        &expected,
        &relying_party,
        WebAuthnCeremonyType::Get,
    )
    .map_err(|e| refused(format!("device assertion refused: {e}")))?;
    if authz.authenticator_data.len() < 37 {
        return Err(invalid("authenticatorData has no signature counter"));
    }
    let counter: [u8; 4] = authz.authenticator_data[33..37]
        .try_into()
        .map_err(|_| invalid("authenticatorData has no signature counter"))?;
    device
        .advance_sign_count(u32::from_be_bytes(counter))
        .map_err(|seen| {
            refused(format!(
                "signature counter {seen} did not advance past {}; the credential may have \
                 been cloned",
                device.sign_count
            ))
        })?;
    store
        .put(
            CF_IDENTITIES,
            &key,
            &serde_json::to_vec(&device).map_err(|e| internal("encode device", e))?,
        )
        .map_err(|e| internal("persist device", e))?;
    Ok(device)
}

/// Whether `signature` is the ML-DSA-65 signature of an identity's key
/// `ml_dsa_key` over the custody challenge `digest`, under the account-owner
/// context.
fn identity_key_signed(ml_dsa_key: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    tenzro_device_key::signer::verify_authorization(ml_dsa_key, digest, signature).is_ok()
}

/// Key prefix for a bound device, under `CF_IDENTITIES`.
const DEVICE_PREFIX: &str = "bound_device:";
/// Key prefix for a device-authorised session.
const SESSION_PREFIX: &str = "device_session:";

fn device_key(identity_did: &str, credential_id: &str) -> Vec<u8> {
    format!("{DEVICE_PREFIX}{identity_did}:{credential_id}").into_bytes()
}

fn session_key(identity_did: &str, session_id: &str) -> Vec<u8> {
    format!("{SESSION_PREFIX}{identity_did}:{session_id}").into_bytes()
}

fn storage(node: &Arc<TenzroNode>) -> Result<Arc<dyn KvStore>, JsonRpcError> {
    node.storage()
        .map(|s| s.clone() as Arc<dyn KvStore>)
        .ok_or_else(|| JsonRpcError {
            code: -32000,
            message: "Storage not initialized".to_string(),
            data: None,
        })
}

fn internal(what: &str, e: impl std::fmt::Display) -> JsonRpcError {
    JsonRpcError {
        code: -32603,
        message: format!("{what}: {e}"),
        data: None,
    }
}

/// Every device bound to `identity_did`.
pub(crate) fn list_devices(
    node: &Arc<TenzroNode>,
    identity_did: &str,
) -> Result<Vec<BoundDevice>, JsonRpcError> {
    let store = storage(node)?;
    let prefix = format!("{DEVICE_PREFIX}{identity_did}:");
    let rows = store
        .scan_prefix(CF_IDENTITIES, prefix.as_bytes())
        .map_err(|e| internal("read bound devices", e))?;
    Ok(rows
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<BoundDevice>(&v).ok())
        .collect())
}

/// Every session recorded for `identity_did`, live or not.
fn sessions_in(store: &dyn KvStore, identity_did: &str) -> Result<Vec<DeviceSession>, String> {
    let prefix = format!("{SESSION_PREFIX}{identity_did}:");
    let rows = store
        .scan_prefix(CF_IDENTITIES, prefix.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<DeviceSession>(&v).ok())
        .collect())
}

/// Unbind the device `credential_id` from `identity_did` and end the sessions
/// it granted. Returns whether a binding existed and how many sessions ended.
///
/// The two happen together: removing the device without ending its sessions
/// would leave a lost phone's access live.
pub(crate) fn unbind_device(
    store: &dyn KvStore,
    identity_did: &str,
    credential_id: &str,
) -> Result<(bool, usize), String> {
    let key = device_key(identity_did, credential_id);
    let existed = store
        .get(CF_IDENTITIES, &key)
        .map_err(|e| format!("read device: {e}"))?
        .is_some();
    if existed {
        store
            .delete(CF_IDENTITIES, &key)
            .map_err(|e| format!("delete device: {e}"))?;
    }
    let mut sessions =
        sessions_in(store, identity_did).map_err(|e| format!("read sessions: {e}"))?;
    let ended = revoke_sessions_for_device(&mut sessions, credential_id);
    for s in sessions.iter().filter(|s| s.revoked) {
        store
            .put(
                CF_IDENTITIES,
                &session_key(identity_did, &s.session_id),
                &serde_json::to_vec(s).map_err(|e| format!("encode session: {e}"))?,
            )
            .map_err(|e| format!("persist session: {e}"))?;
    }
    Ok((existed, ended))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// tenzro_bindDevice
// ---------------------------------------------------------------------------

/// Bind a device to an identity from a WebAuthn registration.
#[derive(Debug, Deserialize)]
pub struct BindDeviceRequest {
    /// Identity the device will authenticate as.
    pub identity_did: String,
    /// Operator-facing label — "work phone".
    pub label: String,
    /// Base64 (standard, padded) WebAuthn attestation object from
    /// `navigator.credentials.create()`.
    pub attestation_object_b64: String,
    /// Base64 `clientDataJSON` from the same ceremony. Its challenge must be
    /// the digest of `challenge_id`.
    pub client_data_json_b64: String,
    /// From `tenzro_createCustodyChallenge` with operation `bind_device`,
    /// account = hex of the identity DID, target = hex of the label.
    pub challenge_id: String,
    /// Required once the identity has a bound device: an assertion from one
    /// of them over the same challenge.
    #[serde(default)]
    pub authorization: Option<DeviceAssertion>,
}

#[derive(Debug, Serialize)]
pub struct BindDeviceResponse {
    pub credential_id: String,
    pub identity_did: String,
    /// Whether this device's key is in hardware and cannot be replicated.
    pub hardware_bound: bool,
    pub attestation_format: String,
    pub key_protection: String,
    pub aaguid: String,
    pub backup_eligible: bool,
    /// Devices bound to this identity after this call.
    pub device_count: usize,
    /// How many independent roots of control those devices amount to.
    pub independent_roots: usize,
    /// Whether a wallet may now be created, and why not if not.
    pub wallet_ready: bool,
    pub wallet_blocker: Option<String>,
}

/// `tenzro_bindDevice` — record what a registration proved about a device.
///
/// The attestation is verified and graded against the vendor roots this node
/// pins; nothing the client asserts about its own hardware is taken on trust.
/// The registration must be user-verified and made on this node's relying
/// party, and the caller must hold the identity (see the module docs).
/// A device that does not meet [`BindingPolicy`] is **refused**, so the device
/// list never contains something the wallet gate would later have to
/// second-guess.
pub(crate) async fn handle_bind_device(
    node: &Arc<TenzroNode>,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    use sha2::{Digest, Sha256};

    let req: BindDeviceRequest = crate::custody_rpc::parse_params(params)?;
    if req.identity_did.trim().is_empty() {
        return Err(invalid("identity_did is required"));
    }

    let challenge = consume_challenge(
        node,
        &req.challenge_id,
        &req.identity_did,
        CustodyOperation::BindDevice,
        &req.label,
    )?;
    let attestation = b64("attestation_object_b64", &req.attestation_object_b64)?;
    let client_data = b64("client_data_json_b64", &req.client_data_json_b64)?;
    let client_data_hash = registration_client_data_hash(
        &client_data,
        &challenge,
        node.http_surface().webauthn_rp_id(),
    )?;

    let facts = tenzro_auth::parse_attestation(
        &attestation,
        &client_data_hash,
        &node.webauthn_trusted_roots(),
        now_ms() / 1000,
    )
    .map_err(|e| invalid(e.to_string()))?;

    let rp_id_hash: [u8; 32] =
        Sha256::digest(node.http_surface().webauthn_rp_id().as_bytes()).into();
    if facts.rp_id_hash != rp_id_hash {
        return Err(refused(
            "the credential was registered for a different relying party",
        ));
    }
    if !facts.user_present || !facts.user_verified {
        return Err(refused(
            "binding a device requires user verification (biometric or PIN) during registration",
        ));
    }
    let tenzro_auth::CredentialKey::P256(public_key) = facts.credential_key.clone() else {
        return Err(invalid("a bound device must hold a P-256 credential"));
    };

    // Whoever binds a device must already hold the identity: its root key for
    // the first device, one of its devices after that.
    let existing = list_devices(node, &req.identity_did)?;
    if existing.is_empty() {
        // A human DID derives from the raw x||y point; the other forms from the
        // SEC1 encoding. Both name this same key.
        let roots_identity =
            tenzro_types::did_derivation::did_derives_from_key(&req.identity_did, &public_key[1..])
                || tenzro_types::did_derivation::did_derives_from_key(
                    &req.identity_did,
                    &public_key,
                );
        if !roots_identity {
            return Err(refused(format!(
                "{} has no bound device, and this credential is not the key it derives from; \
                 the first device must be the identity's own passkey",
                req.identity_did
            )));
        }
    } else {
        let assertion = req.authorization.as_ref().ok_or_else(|| {
            refused(
                "this identity already has bound devices: authorise the new one with an \
                 assertion from one of them",
            )
        })?;
        require_bound_device_assertion(node, &req.identity_did, &challenge, assertion)?;
    }

    if facts.credential_id.is_empty() {
        return Err(JsonRpcError {
            code: -32602,
            message: "the registration carried no credential id — a device cannot be bound \
                      without one"
                .to_string(),
            data: None,
        });
    }

    let credential_id = hex::encode(&facts.credential_id);
    let device = BoundDevice {
        credential_id: credential_id.clone(),
        identity_did: req.identity_did.clone(),
        label: req.label.clone(),
        public_key_sec1: public_key.to_vec(),
        aaguid: facts.aaguid,
        backup_eligible: facts.backup_eligible,
        backed_up: facts.backed_up,
        attestation: facts.evidence.clone(),
        sign_count: facts.sign_count,
        bound_at_ms: now_ms(),
    };

    // Refused here rather than stored and filtered later: a device list that
    // contains entries the wallet gate silently ignores is a list an operator
    // will misread.
    BindingPolicy::default()
        .admit(&device)
        .map_err(|e| JsonRpcError {
            code: -32602,
            message: e.to_string(),
            data: Some(serde_json::json!({
                "attestation_format": device.attestation.format.as_str(),
                "key_protection": device.attestation.protection.as_str(),
                "chain_verified": device.attestation.chain_verified,
                "backup_eligible": device.backup_eligible,
            })),
        })?;

    let store = storage(node)?;
    store
        .put(
            CF_IDENTITIES,
            &device_key(&req.identity_did, &credential_id),
            &serde_json::to_vec(&device).map_err(|e| internal("encode device", e))?,
        )
        .map_err(|e| internal("persist device", e))?;

    let devices = list_devices(node, &req.identity_did)?;
    let readiness = wallet_readiness(&devices, &req.identity_did, None);
    let (_, independent_roots) = custody_counts(&devices, &req.identity_did);

    serde_json::to_value(BindDeviceResponse {
        credential_id,
        identity_did: req.identity_did,
        hardware_bound: device.is_hardware_bound(),
        attestation_format: device.attestation.format.as_str().to_string(),
        key_protection: device.attestation.protection.as_str().to_string(),
        aaguid: device.aaguid.to_hex(),
        backup_eligible: device.backup_eligible,
        device_count: devices.len(),
        independent_roots,
        wallet_ready: readiness.is_ok(),
        wallet_blocker: readiness.err().map(|e| e.to_string()),
    })
    .map_err(|e| internal("encode response", e))
}

// ---------------------------------------------------------------------------
// tenzro_listBoundDevices
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ListBoundDevicesRequest {
    pub identity_did: String,
}

/// `tenzro_listBoundDevices` — the devices that can authenticate as an identity.
pub(crate) async fn handle_list_bound_devices(
    node: &Arc<TenzroNode>,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    let req: ListBoundDevicesRequest = crate::custody_rpc::parse_params(params)?;
    let devices = list_devices(node, &req.identity_did)?;
    let readiness = wallet_readiness(&devices, &req.identity_did, None);

    Ok(serde_json::json!({
        "identity_did": req.identity_did,
        "count": devices.len(),
        "independent_roots": custody_counts(&devices, &req.identity_did).1,
        "hardware_bound_count": devices.iter().filter(|d| d.is_hardware_bound()).count(),
        "wallet_ready": readiness.is_ok(),
        "wallet_blocker": readiness.err().map(|e| e.to_string()),
        "devices": devices.iter().map(|d| serde_json::json!({
            "credential_id": d.credential_id,
            "label": d.label,
            "aaguid": d.aaguid.to_hex(),
            "hardware_bound": d.is_hardware_bound(),
            "attestation_format": d.attestation.format.as_str(),
            "key_protection": d.attestation.protection.as_str(),
            "chain_verified": d.attestation.chain_verified,
            "backup_eligible": d.backup_eligible,
            "backed_up": d.backed_up,
            "sign_count": d.sign_count,
            "sign_count_meaningful": d.sign_count_is_meaningful(),
            "bound_at_ms": d.bound_at_ms,
        })).collect::<Vec<_>>(),
    }))
}

// ---------------------------------------------------------------------------
// tenzro_revokeBoundDevice
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RevokeBoundDeviceRequest {
    pub identity_did: String,
    pub credential_id: String,
    /// From `tenzro_createCustodyChallenge` with operation `revoke_device`,
    /// account = hex of the identity DID, target = hex of the credential id.
    pub challenge_id: String,
    /// An assertion over that challenge from any device bound to the
    /// identity, including the one being revoked.
    pub authorization: DeviceAssertion,
}

/// `tenzro_revokeBoundDevice` — unbind a device and end the sessions it granted.
pub(crate) async fn handle_revoke_bound_device(
    node: &Arc<TenzroNode>,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    let req: RevokeBoundDeviceRequest = crate::custody_rpc::parse_params(params)?;
    let challenge = consume_challenge(
        node,
        &req.challenge_id,
        &req.identity_did,
        CustodyOperation::RevokeDevice,
        &req.credential_id,
    )?;
    require_bound_device_assertion(node, &req.identity_did, &challenge, &req.authorization)?;
    let (existed, ended) = unbind_device(
        storage(node)?.as_ref(),
        &req.identity_did,
        &req.credential_id,
    )
    .map_err(|e| internal("unbind device", e))?;

    let remaining = list_devices(node, &req.identity_did)?;
    Ok(serde_json::json!({
        "identity_did": req.identity_did,
        "credential_id": req.credential_id,
        "removed": existed,
        "sessions_ended": ended,
        "devices_remaining": remaining.len(),
        "independent_roots": custody_counts(&remaining, &req.identity_did).1,
        "wallet_ready": wallet_readiness(&remaining, &req.identity_did, None).is_ok(),
    }))
}

// ---------------------------------------------------------------------------
// tenzro_walletReadiness
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct WalletReadinessRequest {
    pub identity_did: String,
    /// Credential id of the device asking, when it is one of the bound ones.
    /// Supplying it is what lets the check notice that every bound device is
    /// this same machine.
    #[serde(default)]
    pub this_device_credential_id: Option<String>,
}

/// `tenzro_walletReadiness` — whether a wallet may be created, and why not.
///
/// Read before offering wallet creation, so the user is told what to do
/// ("scan the pairing QR with your phone") rather than shown a button that
/// fails.
pub(crate) async fn handle_wallet_readiness(
    node: &Arc<TenzroNode>,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    let req: WalletReadinessRequest = crate::custody_rpc::parse_params(params)?;
    let devices = list_devices(node, &req.identity_did)?;
    let readiness = wallet_readiness(
        &devices,
        &req.identity_did,
        req.this_device_credential_id.as_deref(),
    );

    let (ready, blocker, remedy) = match &readiness {
        Ok(()) => (true, None, None),
        Err(e) => (
            false,
            Some(e.to_string()),
            Some(match e {
                WalletReadiness::NeedsSecondDevice { .. }
                | WalletReadiness::NeedsSeparateDevice => "bind_second_device",
                WalletReadiness::NeedsIndependentRoot { .. } => "bind_independent_device",
            }),
        ),
    };
    let (bound, independent_roots) = custody_counts(&devices, &req.identity_did);

    Ok(serde_json::json!({
        "identity_did": req.identity_did,
        "ready": ready,
        "blocker": blocker,
        "remedy": remedy,
        "bound_devices": bound,
        "independent_roots": independent_roots,
        "hardware_bound_devices": devices.iter().filter(|d| d.is_hardware_bound()).count(),
    }))
}

// ---------------------------------------------------------------------------
// tenzro_transferMachineOwnership
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct TransferOwnershipRequest {
    pub machine_did: String,
    pub new_owner_did: String,
    /// `controller` or `machine_key`.
    pub authority: String,
    /// The controlling DID, for a controller-authorised transfer.
    #[serde(default)]
    pub controller_did: Option<String>,
    /// From `tenzro_createCustodyChallenge` with operation
    /// `transfer_machine_ownership`, account = hex of the machine DID,
    /// target = hex of the new owner DID.
    pub challenge_id: String,
    /// Controller transfer: the controller's ML-DSA-65 signature over the
    /// challenge digest, hex.
    #[serde(default)]
    pub controller_signature_hex: Option<String>,
    /// Hardware-root transfer: the machine's own registered key's signature
    /// over the challenge digest, hex.
    #[serde(default)]
    pub machine_signature_hex: Option<String>,
    /// Validity window in milliseconds from now. Bounded so an authorisation
    /// cannot be replayed later against a machine that has changed hands.
    #[serde(default = "default_ttl_ms")]
    pub ttl_ms: u64,
}

fn default_ttl_ms() -> u64 {
    5 * 60 * 1000
}

/// `tenzro_transferMachineOwnership` — move a machine to another identity.
///
/// The authority required is whatever anchors the machine, and the two are not
/// interchangeable: a delegated machine moves on its controller's authority, a
/// hardware-rooted one on a signature by the machine's own key. Holding the
/// hardware cannot take a machine that has an accountable party.
pub(crate) async fn handle_transfer_machine_ownership(
    node: &Arc<TenzroNode>,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    use tenzro_identity::identity::{
        IdentityData, MachineAnchor, OwnershipTransfer, TransferAuthority,
    };

    let req: TransferOwnershipRequest = crate::custody_rpc::parse_params(params)?;
    let registry = node.identity_registry().ok_or_else(|| JsonRpcError {
        code: -32000,
        message: "Identity registry not initialized".to_string(),
        data: None,
    })?;

    let identity = registry
        .resolve(&req.machine_did)
        .map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("cannot resolve {}: {e}", req.machine_did),
            data: None,
        })?;

    // Reconstruct the machine's current anchor from its record.
    let current = match &identity.identity_data {
        IdentityData::Machine { controller_did, .. } => match controller_did {
            Some(did) => MachineAnchor::Delegated {
                controller_did: did.clone(),
            },
            None => MachineAnchor::SelfKeyed,
        },
        _ => {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("{} is not a machine identity", req.machine_did),
                data: None,
            });
        }
    };

    let challenge = consume_challenge(
        node,
        &req.challenge_id,
        &req.machine_did,
        CustodyOperation::TransferMachineOwnership,
        &req.new_owner_did,
    )?;

    let authority = match req.authority.as_str() {
        "controller" => {
            let controller_did = req.controller_did.clone().ok_or_else(|| {
                invalid("controller_did is required for a controller-authorised transfer")
            })?;
            let signature = req
                .controller_signature_hex
                .as_deref()
                .map(|h| hex::decode(h.trim_start_matches("0x")))
                .transpose()
                .map_err(|e| invalid(format!("controller_signature_hex is not hex: {e}")))?
                .ok_or_else(|| {
                    refused("a controller-authorised transfer needs the controller's ML-DSA-65 signature")
                })?;
            let controller = registry
                .resolve(&controller_did)
                .map_err(|e| invalid(format!("cannot resolve {controller_did}: {e}")))?;
            if !identity_key_signed(&controller.ml_dsa_key, &challenge, &signature) {
                return Err(refused(
                    "the signature does not verify under the controller's registered key",
                ));
            }
            TransferAuthority::Controller { controller_did }
        }
        "machine_key" => {
            let signature = req
                .machine_signature_hex
                .as_deref()
                .map(|h| hex::decode(h.trim_start_matches("0x")))
                .transpose()
                .map_err(|e| invalid(format!("machine_signature_hex is not hex: {e}")))?
                .ok_or_else(|| {
                    refused("a hardware-authorised transfer needs the machine's own signature")
                })?;
            if !identity_key_signed(&identity.ml_dsa_key, &challenge, &signature) {
                return Err(refused(
                    "the machine signature does not verify under the machine's registered key",
                ));
            }
            TransferAuthority::MachineKey
        }
        other => {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("authority must be 'controller' or 'machine_key', got '{other}'"),
                data: None,
            });
        }
    };

    let transfer = OwnershipTransfer {
        machine_did: req.machine_did.clone(),
        new_owner_did: req.new_owner_did.clone(),
        authority,
        expires_at_ms: now_ms().saturating_add(req.ttl_ms),
    };

    let next = transfer
        .authorize(&current, now_ms())
        .map_err(|e| JsonRpcError {
            code: -32003,
            message: e.to_string(),
            data: None,
        })?;

    let new_controller = next.controller_did().unwrap_or_default().to_string();
    registry
        .set_machine_controller(&req.machine_did, &new_controller)
        .map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("ownership transfer could not be recorded: {e}"),
            data: None,
        })?;
    crate::machine_access::machine_owner_changed(node, &req.machine_did);

    Ok(serde_json::json!({
        "machine_did": req.machine_did,
        "previous_owner": current.controller_did(),
        "new_owner": new_controller,
        "authorised_by": req.authority,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    /// Authenticator data flags: user present, user verified.
    const FLAG_UP: u8 = 0x01;
    const FLAG_UV: u8 = 0x04;
    use tenzro_types::device_binding::{
        Aaguid, AttestationEvidence, AttestationFormat, KeyProtection,
    };

    /// The wire shape every surface sends. `parse_params` deserializes the
    /// params value directly, so a one-element array — the other convention in
    /// this codebase — would be rejected. Pinning the shape here catches a
    /// client that wraps its params before a user does.
    #[test]
    fn requests_deserialize_from_a_bare_object() {
        let r: ListBoundDevicesRequest =
            serde_json::from_value(serde_json::json!({"identity_did": "did:tenzro:alice"}))
                .unwrap();
        assert_eq!(r.identity_did, "did:tenzro:alice");

        let r: RevokeBoundDeviceRequest = serde_json::from_value(serde_json::json!({
            "identity_did": "did:tenzro:alice",
            "credential_id": "cred-1",
            "challenge_id": "c",
            "authorization": assertion_json(),
        }))
        .unwrap();
        assert_eq!(r.credential_id, "cred-1");
    }

    #[test]
    fn an_array_wrapped_param_is_rejected_rather_than_silently_accepted() {
        let wrapped = serde_json::json!([{"identity_did": "did:tenzro:alice"}]);
        assert!(serde_json::from_value::<ListBoundDevicesRequest>(wrapped).is_err());
    }

    #[test]
    fn wallet_readiness_this_device_is_optional() {
        // Callers that cannot name the device they are on still get an answer;
        // they just lose the "every bound device is this same machine" check.
        let r: WalletReadinessRequest =
            serde_json::from_value(serde_json::json!({"identity_did": "did:tenzro:alice"}))
                .unwrap();
        assert!(r.this_device_credential_id.is_none());

        let r: WalletReadinessRequest = serde_json::from_value(serde_json::json!({
            "identity_did": "did:tenzro:alice",
            "this_device_credential_id": "cred-1",
        }))
        .unwrap();
        assert_eq!(r.this_device_credential_id.as_deref(), Some("cred-1"));
    }

    #[test]
    fn transfer_defaults_to_a_bounded_authorisation_window() {
        // Omitting ttl_ms must not mean "valid forever" — an authorisation that
        // never expires could be replayed against a machine that has since
        // changed hands.
        let r: TransferOwnershipRequest = serde_json::from_value(serde_json::json!({
            "machine_did": "did:tenzro:machine",
            "new_owner_did": "did:tenzro:bob",
            "authority": "controller",
            "controller_did": "did:tenzro:alice",
            "challenge_id": "c",
            "authorization": assertion_json(),
        }))
        .unwrap();
        assert_eq!(r.ttl_ms, default_ttl_ms());
        assert!(r.ttl_ms > 0);
        assert!(r.machine_signature_hex.is_none());
    }

    /// A keystore change that retires a passkey unbinds the device bound
    /// under it and ends the sessions that device granted. A device and a
    /// session of a passkey the change kept are untouched.
    #[test]
    fn a_retired_passkeys_device_is_unbound_and_its_sessions_end() {
        let store = tenzro_storage::MemoryStore::new();
        let did = "did:tenzro:human:alice";
        for credential in ["aa", "bb"] {
            store
                .put(CF_IDENTITIES, &device_key(did, credential), b"{}")
                .unwrap();
            let session = DeviceSession {
                session_id: format!("session-{credential}"),
                identity_did: did.to_string(),
                credential_id: credential.to_string(),
                issued_at_ms: 1,
                expires_at_ms: u64::MAX,
                revoked: false,
            };
            store
                .put(
                    CF_IDENTITIES,
                    &session_key(did, &session.session_id),
                    &serde_json::to_vec(&session).unwrap(),
                )
                .unwrap();
        }
        let log = tenzro_vm::Log::new(
            tenzro_vm::native::SYSTEM_ADDRESS.to_vec(),
            vec![tenzro_vm::keystore::KEYSTORE_UPDATED_TOPIC.to_vec()],
            serde_json::to_vec(&serde_json::json!({
                "account": "00",
                "version": 2,
                "commitment": "00",
                "owner_did": did,
                "added": ["cc"],
                "retired": ["aa"],
                "recovered": true,
            }))
            .unwrap(),
        );
        let outcome = crate::identity_mirror::mirror_identity_logs(
            &tenzro_identity::IdentityRegistry::new(),
            None,
            Some(&store),
            &[log],
        );
        assert_eq!(outcome.devices_unbound, 1);
        assert_eq!(outcome.sessions_ended, 1);
        assert!(
            store
                .get(CF_IDENTITIES, &device_key(did, "aa"))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(CF_IDENTITIES, &device_key(did, "bb"))
                .unwrap()
                .is_some()
        );
        let revoked: Vec<(String, bool)> = sessions_in(&store, did)
            .unwrap()
            .into_iter()
            .map(|s| (s.credential_id, s.revoked))
            .collect();
        assert!(revoked.contains(&("aa".to_string(), true)));
        assert!(revoked.contains(&("bb".to_string(), false)));
    }

    fn assertion_json() -> Value {
        serde_json::json!({
            "credential_id": "cred-1",
            "authenticator_data_b64": "",
            "client_data_json_b64": "",
            "signature_b64": "",
        })
    }

    /// Revoking without an assertion is not a request the node can parse,
    /// so node administration alone cannot unbind a device.
    #[test]
    fn revoking_requires_a_device_assertion() {
        let r = serde_json::from_value::<RevokeBoundDeviceRequest>(serde_json::json!({
            "identity_did": "did:tenzro:alice",
            "credential_id": "cred-1",
            "challenge_id": "c",
        }));
        assert!(r.is_err());
    }

    fn client_data(kind: &str, challenge: &[u8], cross_origin: bool) -> Vec<u8> {
        use base64::Engine;
        serde_json::to_vec(&serde_json::json!({
            "type": kind,
            "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge),
            "origin": "https://node.example.org",
            "crossOrigin": cross_origin,
        }))
        .unwrap()
    }

    #[test]
    fn registration_client_data_must_answer_the_issued_challenge() {
        let challenge = [9u8; 32];
        assert!(
            registration_client_data_hash(
                &client_data("webauthn.create", &challenge, false),
                &challenge,
                "node.example.org"
            )
            .is_ok()
        );
        for bad in [
            client_data("webauthn.get", &challenge, false),
            client_data("webauthn.create", &[8u8; 32], false),
            client_data("webauthn.create", &challenge, true),
            b"not json".to_vec(),
        ] {
            assert!(registration_client_data_hash(&bad, &challenge, "node.example.org").is_err());
        }
        // The same ceremony run by a page on a sibling origin binds nothing.
        assert!(
            registration_client_data_hash(
                &client_data("webauthn.create", &challenge, false),
                &challenge,
                "example.org"
            )
            .is_err()
        );
    }

    /// A hardware-root transfer is authorised by the machine's own key, not
    /// by knowing its (public) hardware root.
    #[test]
    fn only_the_machines_own_key_authorises_a_hardware_root_transfer() {
        use tenzro_crypto::account_signature::testing::TestAccountSigner;
        use tenzro_crypto::account_signature::{AccountSigner as _, SignatureContext};
        let digest = [5u8; 32];
        let machine_key = TestAccountSigner::new(3);
        let key = machine_key.public_key().ml_dsa.clone();
        let good = machine_key.sign_ml_dsa(SignatureContext::AccountOwner, &digest);
        assert!(identity_key_signed(&key, &digest, &good));
        assert!(!identity_key_signed(&key, &[6u8; 32], &good));
        let other = TestAccountSigner::new(4).sign_ml_dsa(SignatureContext::AccountOwner, &digest);
        assert!(!identity_key_signed(&key, &digest, &other));
        // A signature under another context is not an authorization.
        let wrong_context = machine_key.sign_ml_dsa(SignatureContext::Transaction, &digest);
        assert!(!identity_key_signed(&key, &digest, &wrong_context));
        // The machine's P-256 key authorises nothing.
        let p256 = machine_key.sign_external(&digest).unwrap();
        assert!(!identity_key_signed(machine_key.external_public_key(), &digest, &p256));
        assert!(!identity_key_signed(&[], &digest, &good));
    }

    #[test]
    fn transfer_accepts_the_hardware_root_authority_without_a_controller() {
        // A machine nobody delegated is moved on its own signature. The two
        // authorities are not interchangeable, so this shape must parse
        // without a controller_did.
        let r: TransferOwnershipRequest = serde_json::from_value(serde_json::json!({
            "machine_did": "did:tenzro:machine",
            "new_owner_did": "did:tenzro:bob",
            "authority": "machine_key",
            "challenge_id": "c",
            "machine_signature_hex": "aabb",
        }))
        .unwrap();
        assert_eq!(r.authority, "machine_key");
        assert!(r.controller_did.is_none());
        assert_eq!(r.machine_signature_hex.as_deref(), Some("aabb"));
    }

    /// Storage keys must be injective across identities: one identity's device
    /// row may never be read or overwritten through another's key.
    #[test]
    fn device_and_session_keys_are_scoped_per_identity() {
        assert_ne!(
            device_key("did:tenzro:alice", "cred-1"),
            device_key("did:tenzro:bob", "cred-1")
        );
        assert_ne!(
            session_key("did:tenzro:alice", "s-1"),
            session_key("did:tenzro:bob", "s-1")
        );
        // Devices and sessions live in distinct keyspaces.
        assert_ne!(device_key("a", "x"), session_key("a", "x"));
        assert!(
            String::from_utf8(device_key("a", "x"))
                .unwrap()
                .starts_with(DEVICE_PREFIX)
        );
        assert!(
            String::from_utf8(session_key("a", "x"))
                .unwrap()
                .starts_with(SESSION_PREFIX)
        );
    }

    #[test]
    fn a_missing_params_value_is_an_invalid_params_error_not_a_panic() {
        let e = crate::custody_rpc::parse_params::<ListBoundDevicesRequest>(None).unwrap_err();
        assert_eq!(e.code, -32602);
    }

    const OPERATOR: &str = "did:tenzro:human:operator";
    const RP_ID: &str = "node.example";
    const CHALLENGE: [u8; 32] = [9u8; 32];

    /// A store holding one hardware-bound device of the operator's, the
    /// passkey inside that device and its credential id.
    fn bound() -> (tenzro_storage::MemoryStore, SigningKey, Vec<u8>) {
        let passkey = SigningKey::from_slice(&[21u8; 32]).unwrap();
        let credential = vec![7u8; 16];
        let device = BoundDevice {
            credential_id: hex::encode(&credential),
            identity_did: OPERATOR.into(),
            label: "phone".into(),
            public_key_sec1: passkey
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            aaguid: Aaguid([1u8; 16]),
            backup_eligible: false,
            backed_up: false,
            attestation: AttestationEvidence {
                format: AttestationFormat::Apple,
                protection: KeyProtection::SecureElement,
                chain_verified: true,
                verified_boot: None,
            },
            sign_count: 0,
            bound_at_ms: 1_700_000_000_000,
        };
        let store = tenzro_storage::MemoryStore::new();
        store
            .put(
                CF_IDENTITIES,
                &device_key(OPERATOR, &device.credential_id),
                &serde_json::to_vec(&device).unwrap(),
            )
            .unwrap();
        (store, passkey, credential)
    }

    /// What the passkey returns for `challenge`, in the encoding an approval
    /// carries.
    fn approval(
        passkey: &SigningKey,
        credential: &[u8],
        challenge: &[u8; 32],
        counter: u32,
    ) -> crate::conditions::Assertion {
        approval_at(
            passkey,
            credential,
            challenge,
            counter,
            &format!("https://{RP_ID}"),
        )
    }

    /// [`approval`] made at `origin`.
    fn approval_at(
        passkey: &SigningKey,
        credential: &[u8],
        challenge: &[u8; 32],
        counter: u32,
        origin: &str,
    ) -> crate::conditions::Assertion {
        use base64::Engine;
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::{Digest, Sha256};
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut authenticator_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        authenticator_data.push(FLAG_UP | FLAG_UV);
        authenticator_data.extend_from_slice(&counter.to_be_bytes());
        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": b64(challenge),
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes();
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_json));
        let digest: [u8; 32] = Sha256::digest(&signed).into();
        let signature: p256::ecdsa::Signature = passkey.sign_prehash(&digest).unwrap();
        crate::conditions::Assertion {
            credential_id: b64(credential),
            authenticator_data: b64(&authenticator_data),
            client_data_json: b64(&client_data_json),
            signature: b64(signature.to_der().as_bytes()),
        }
    }

    fn checked(
        store: &dyn KvStore,
        challenge: &[u8; 32],
        assertion: &crate::conditions::Assertion,
    ) -> Result<BoundDevice, JsonRpcError> {
        checked_listing(store, &[], challenge, assertion)
    }

    /// [`checked`] on a node listing the Android app origins `apps`.
    fn checked_listing(
        store: &dyn KvStore,
        apps: &[String],
        challenge: &[u8; 32],
        assertion: &crate::conditions::Assertion,
    ) -> Result<BoundDevice, JsonRpcError> {
        let (credential_id, authz) = presented(assertion)?;
        require_bound_device(
            store,
            RP_ID,
            apps,
            OPERATOR,
            challenge,
            &credential_id,
            &authz,
        )
    }

    /// The operator's phone app makes its approvals at its Android app origin:
    /// an app the node lists counts, one it does not list is refused, and the
    /// relying party's own page counts whatever the list.
    #[test]
    fn an_approval_from_an_android_app_counts_only_when_the_node_lists_the_app() {
        let (store, passkey, credential) = bound();
        let app = format!("android:apk-key-hash:{}", "A".repeat(43));
        let other = format!("android:apk-key-hash:{}", "B".repeat(43));
        let from_app = approval_at(&passkey, &credential, &CHALLENGE, 1, &app);
        for listed in [
            Vec::new(),
            vec![other],
            vec!["https://evil.example".to_string()],
        ] {
            let refused = checked_listing(&store, &listed, &CHALLENGE, &from_app).unwrap_err();
            assert!(
                refused.message.contains("origin"),
                "{}",
                refused.message
            );
        }
        let listed = vec![app.clone()];
        checked_listing(&store, &listed, &CHALLENGE, &from_app).expect("a listed app");
        let from_page = approval_at(
            &passkey,
            &credential,
            &CHALLENGE,
            2,
            &format!("https://{RP_ID}"),
        );
        checked_listing(&store, &listed, &CHALLENGE, &from_page).expect("the page");
    }

    #[test]
    fn an_operator_device_approves_the_challenge_it_signed() {
        let (store, passkey, credential) = bound();
        let assertion = approval(&passkey, &credential, &CHALLENGE, 1);
        let device = checked(&store, &CHALLENGE, &assertion).expect("approved");
        assert_eq!(device.label, "phone");
        assert_eq!(device.sign_count, 1);
    }

    /// The counter the first use advanced is stored, so the same assertion
    /// presented again is a counter that did not move.
    #[test]
    fn an_assertion_presented_twice_is_refused_the_second_time() {
        let (store, passkey, credential) = bound();
        let assertion = approval(&passkey, &credential, &CHALLENGE, 1);
        checked(&store, &CHALLENGE, &assertion).expect("approved");
        let again = checked(&store, &CHALLENGE, &assertion).unwrap_err();
        assert_eq!(again.code, -32003);
        assert!(
            again.message.contains("did not advance"),
            "{}",
            again.message
        );
    }

    #[test]
    fn an_assertion_over_another_challenge_is_refused() {
        let (store, passkey, credential) = bound();
        let assertion = approval(&passkey, &credential, &[8u8; 32], 1);
        let refused = checked(&store, &CHALLENGE, &assertion).unwrap_err();
        assert_eq!(refused.code, -32003);
        assert!(
            refused.message.starts_with("device assertion refused"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn a_passkey_that_is_not_the_bound_one_is_refused() {
        let (store, _passkey, credential) = bound();
        let other = SigningKey::from_slice(&[22u8; 32]).unwrap();
        let assertion = approval(&other, &credential, &CHALLENGE, 1);
        let refused = checked(&store, &CHALLENGE, &assertion).unwrap_err();
        assert_eq!(refused.code, -32003);
    }

    #[test]
    fn a_credential_the_operator_never_bound_is_refused_by_name() {
        let (store, passkey, _credential) = bound();
        let assertion = approval(&passkey, &[3u8; 16], &CHALLENGE, 1);
        let refused = checked(&store, &CHALLENGE, &assertion).unwrap_err();
        let unbound = hex::encode([3u8; 16]);
        assert_eq!(
            refused.message,
            format!("credential {unbound} is not a device bound to {OPERATOR}")
        );
    }

    #[test]
    fn a_field_that_is_not_base64url_is_an_invalid_params_error() {
        let (_store, passkey, credential) = bound();
        let mut assertion = approval(&passkey, &credential, &CHALLENGE, 1);
        assertion.signature = "not base64url!".into();
        let e = presented(&assertion).unwrap_err();
        assert_eq!(e.code, -32602);
        assert!(
            e.message.starts_with("signature is not valid base64url"),
            "{}",
            e.message
        );
    }
}
