//! OpenShell sandboxes on Tenzro: the Terms a sandbox's agent is delegated
//! under, the provider credential the gateway attaches, and the signed
//! records of what the Tenzro extensions decided, verified offline.
//!
//! Terms are held by Tenzro and approved by the controller's passkey. The
//! policy's `tenzro` network middleware takes no config: it only routes the
//! sandbox's traffic through the extensions, which read the agent's Terms
//! from Tenzro on every decision.
//!
//! Every decision is a tenzro-types agent audit entry, signed by the serving
//! node's identity key in a batch: the key signs the Merkle root of a batch of
//! entries, and each entry carries its path to that root. An entry is
//! `{"body": <hex of the entry JSON>, "signature": <hex of the
//! RecordSignature JSON>}`; entries of one session are numbered from 0,
//! each chained to the leaf hash of the one before, and the session's root
//! is the MMR root of their leaf hashes. A session is named by
//! SHA-256("tenzro/openshell/session/v1" || 0x00 || gateway || 0x00 || name),
//! the name being a sandbox, or the agent's DID for its model calls.

use std::collections::HashSet;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::auth::{AuthClient, DelegatedAgent};
use crate::error::{SdkError, SdkResult};
use crate::passkey_client::CustodyChallengeResponse;
use crate::wallet::{
    LABEL_MLDSA65, LABEL_SLH_DSA, ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, SLH_DSA_SIG_LEN,
    SLH_DSA_VK_LEN, message_representative,
};

const SESSION_DOMAIN: &[u8] = b"tenzro/openshell/session/v1\0";
/// Signature context of a batch root, `SignatureContext::BatchRoot`.
const BATCH_ROOT_CONTEXT: &[u8] = b"tenzro/session/batch-root";
/// How far ahead of an entry's own date its batch may have been signed, ms:
/// a batch is signed after the entries it holds.
const BATCH_SKEW_MS: u64 = 60_000;
/// Most levels a batch proof may have.
const MAX_PROOF_PATH: usize = 40;

/// The middleware name the Tenzro supervisor middleware registers under.
pub const OPENSHELL_TENZRO_MIDDLEWARE: &str = "tenzro";

/// The payment rails a sandbox may use, as Terms name them.
pub const OPENSHELL_PAYMENT_PROTOCOLS: [&str; 3] = ["x402", "mpp", "ap2"];

/// The sandbox annotation that names the agent a sandbox runs.
pub const OPENSHELL_AGENT_ANNOTATION: &str = "tenzro.agent";

/// The response header that carries the signed record of a model call.
pub const OPENSHELL_RECEIPT_HEADER: &str = "x-tenzro-receipt";

fn refuse<T>(msg: impl Into<String>) -> SdkResult<T> {
    Err(SdkError::InvalidParameter(msg.into()))
}

/// Who the Terms are for and where the agent is served.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenShellTermsOptions {
    /// The controller whose passkey approves the Terms.
    pub controller_did: String,
    /// The agent's name.
    pub agent_name: String,
    /// The serving nodes, `[{machine_did, operator_did}]`.
    pub serving_nodes: Vec<Value>,
    /// Capabilities the agent declares.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Distinct operators the serving nodes must span.
    #[serde(default)]
    pub min_distinct_operators: Option<u32>,
    /// Clock for the expiry, ms; now when omitted.
    #[serde(default)]
    pub now_ms: Option<u64>,
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn decimal_le(a: &str, b: &str) -> bool {
    (a.len(), a) <= (b.len(), b)
}

/// The Terms to ask Tenzro for, from an explicit `grant`, checked against
/// the sandbox `policy` (both as data): the policy routes through exactly one
/// `tenzro` middleware, which carries no config and does not fail open, and
/// every payment service is an endpoint of its network policy. Refuses open
/// limits or payees, rails Terms do not know and wildcard models. Every
/// sandbox may be created and reach its endpoints; policy changes
/// (`policy_changes`), tool calls (`tools`), inference (`models`) and
/// payments (`payments`) are granted only when asked for.
pub fn openshell_terms(
    policy: &Value,
    grant: &Value,
    options: &OpenShellTermsOptions,
) -> SdkResult<Value> {
    let mws: Vec<&Value> = policy["network_middlewares"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|m| m["middleware"].as_str() == Some(OPENSHELL_TENZRO_MIDDLEWARE))
        .collect();
    let mw = match mws.as_slice() {
        [] => return refuse("the policy has no tenzro middleware"),
        [mw] => *mw,
        _ => return refuse("the policy names the tenzro middleware twice"),
    };
    if mw.get("config").is_some() {
        return refuse("the tenzro middleware takes no config: Terms stay on Tenzro");
    }
    if mw
        .get("on_error")
        .is_some_and(|e| e.as_str() != Some("fail_closed"))
    {
        return refuse("the tenzro middleware must fail closed");
    }
    let models = strings(&grant["models"]);
    if models.iter().any(|m| m.is_empty() || m.contains('*')) {
        return refuse("models must be named");
    }
    let pay = &grant["payments"];
    let protocols: Vec<String> = strings(&pay["protocols"])
        .into_iter()
        .map(|p| p.to_lowercase())
        .collect();
    for p in &protocols {
        if !OPENSHELL_PAYMENT_PROTOCOLS.contains(&p.as_str()) {
            return refuse(format!(
                "payment protocol {p} is not one of {}",
                OPENSHELL_PAYMENT_PROTOCOLS.join(", ")
            ));
        }
    }
    let mut payees = Vec::new();
    if !protocols.is_empty() && pay["any_payee"] != Value::Bool(true) {
        payees = strings(&pay["payees"]);
        if payees.is_empty() {
            return refuse("name the payees or set any_payee");
        }
        for a in &payees {
            let ok = a.len() == 42
                && a.starts_with("0x")
                && a[2..].bytes().all(|b| b.is_ascii_hexdigit());
            if !ok {
                return refuse(format!("payee {a} is not a 20-byte hex address"));
            }
        }
        payees = payees.iter().map(|a| a.to_lowercase()).collect();
    }
    let services = strings(&pay["services"]);
    if !services.is_empty() && protocols.is_empty() {
        return refuse("payment services need a payment rail");
    }
    let mut hosts = HashSet::new();
    if let Some(nps) = policy["network_policies"].as_object() {
        for np in nps.values() {
            for ep in np["endpoints"].as_array().into_iter().flatten() {
                if let Some(h) = ep["host"].as_str() {
                    hosts.insert(h.to_lowercase());
                }
            }
        }
    }
    for s in &services {
        if !hosts.contains(&s.to_lowercase()) {
            return refuse(format!(
                "payment service {s} is not an endpoint of the network policy"
            ));
        }
    }
    let mut limits = Vec::new();
    for k in ["max_transaction_value", "max_daily_spend"] {
        match grant[k].as_str() {
            Some(v) if canonical_decimal(v) => limits.push(v.to_string()),
            _ => return refuse(format!("{k} is not a canonical decimal")),
        }
    }
    if !decimal_le(&limits[0], &limits[1]) {
        return refuse("max_transaction_value is above max_daily_spend");
    }
    let secs = match grant["expires_in_secs"].as_u64() {
        Some(s) if s > 0 => s,
        _ => return refuse("expires_in_secs must be a positive whole number"),
    };
    let mut operations = vec!["sandbox", "fetch"];
    if grant["policy_changes"] == Value::Bool(true) {
        operations.push("sandbox.policy");
    }
    if grant["tools"] == Value::Bool(true) {
        operations.push("tool");
    }
    if !models.is_empty() {
        operations.push("inference");
    }
    if !protocols.is_empty() {
        operations.push("pay");
    }
    let chains = match grant["chains"].as_array() {
        Some(_) => strings(&grant["chains"]),
        None => vec!["tenzro".to_string()],
    };
    let now_ms = options.now_ms.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    });
    let mut terms = json!({
        "controller_did": options.controller_did,
        "agent_name": options.agent_name,
        "delegation_scope": {
            "max_transaction_value": limits[0],
            "max_daily_spend": limits[1],
            "allowed_operations": operations,
            "allowed_payment_protocols": protocols,
            "allowed_chains": chains,
            "allowed_models": models,
            "allowed_counterparties": payees,
        },
        "capabilities": options.capabilities,
        "serving_nodes": options.serving_nodes,
        "expires_at_ms": now_ms + secs * 1000,
    });
    if let Some(m) = options.min_distinct_operators {
        terms["min_distinct_operators"] = json!(m);
    }
    Ok(terms)
}

/// The session id of `name` (a sandbox, or an agent DID) on `gateway`, hex.
pub fn openshell_session_id(gateway: &str, name: &str) -> String {
    let mut h = Sha256::new();
    h.update(SESSION_DOMAIN);
    h.update(gateway.as_bytes());
    h.update([0u8]);
    h.update(name.as_bytes());
    hex::encode(h.finalize())
}

/// The provider record and annotation a sandbox for the agent is created
/// with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenShellCredential {
    /// The delegated agent.
    pub agent_did: String,
    /// The provider record: its one credential, `TENZRO_AGENT_TOKEN`, is the
    /// agent's DID. The Tenzro credential driver mints a short-lived token
    /// from it on every resolve; neither reaches the sandbox's environment.
    pub provider: Value,
    /// The sandbox annotation naming the agent.
    pub annotation: Value,
    /// The node's answer to the delegation.
    pub delegated: DelegatedAgent,
}

/// Delegate the sandbox's agent under the Terms `grant` asks for, approved
/// by the controller's passkey (`authorize`), and return the provider record
/// and annotation its sandbox is created with.
pub async fn mint_openshell_credential<F, Fut, A>(
    auth: &AuthClient,
    account_address: &str,
    policy: &Value,
    grant: &Value,
    options: &OpenShellTermsOptions,
    authorize: F,
) -> SdkResult<OpenShellCredential>
where
    F: FnOnce(CustodyChallengeResponse) -> Fut,
    Fut: std::future::Future<Output = SdkResult<A>>,
    A: Serialize,
{
    let terms = openshell_terms(policy, grant, options)?;
    let delegated = auth
        .delegate_agent(account_address, terms, authorize)
        .await?;
    let Some(did) = delegated.identity["did"].as_str().map(str::to_string) else {
        return refuse("the node returned no agent DID");
    };
    Ok(OpenShellCredential {
        provider: json!({
            "name": "tenzro",
            "type": "tenzro",
            "credentials": { "TENZRO_AGENT_TOKEN": did },
        }),
        annotation: json!({ OPENSHELL_AGENT_ANNOTATION: did }),
        agent_did: did,
        delegated,
    })
}

/// A signed agent audit entry as stored and disclosed: hex of the signed
/// JSON and of its session signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenShellSignedEntry {
    /// The entry's JSON, exactly as signed, hex.
    pub body: String,
    /// The session signature's JSON, hex.
    pub signature: String,
}

/// The identity key that signs the batches: ML-DSA-65 and, when it has one,
/// SLH-DSA-SHAKE-192s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenShellIdentity {
    /// The ML-DSA-65 key, hex (1952 bytes).
    pub ml_dsa: String,
    /// The SLH-DSA-SHAKE-192s key, hex (48 bytes), when the identity has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slh_dsa: Option<String>,
}

/// Verifier options.
#[derive(Debug, Clone)]
pub struct OpenShellVerifyOptions {
    /// The serving node's identity key.
    pub identity: OpenShellIdentity,
    /// The session the entries must belong to, hex.
    pub session_id: Option<String>,
}

/// Entries from JSON Lines (one signed entry per line) or a JSON array.
pub fn parse_openshell_entries(text: &str) -> SdkResult<Vec<OpenShellSignedEntry>> {
    let t = text.trim();
    let rows: Vec<Value> = if t.starts_with('[') {
        serde_json::from_str(t)?
    } else {
        t.lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?
    };
    rows.into_iter()
        .enumerate()
        .map(
            |(i, r)| match (r["body"].as_str(), r["signature"].as_str()) {
                (Some(body), Some(signature)) => Ok(OpenShellSignedEntry {
                    body: body.to_string(),
                    signature: signature.to_string(),
                }),
                _ => refuse(format!("entry {i} is not a signed entry")),
            },
        )
        .collect()
}

/// One verified entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenShellRecord {
    /// The session, hex.
    pub session_id: String,
    /// Position in the session.
    pub seq: u64,
    /// When it was recorded, ms.
    pub at_ms: u64,
    /// The agent that acted.
    pub agent: String,
    /// `egress`, `tool_call`, `spend`, `model_call`, `grant_use`, ...
    pub kind: String,
    /// What it acted on.
    pub action: String,
    /// `{"status": "allowed"}` or `{"status": "refused", "reason": ...}`.
    pub outcome: Value,
    /// SHA-256 of the action's arguments, hex.
    pub detail: String,
    /// The payment or settlement it is linked to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_tx: Option<String>,
    /// The host binding the serving node verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// For a tool call: the serving node and the surface (`openshell`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Value>,
    /// Its leaf hash in the session's MMR, hex.
    pub leaf: String,
}

/// A session every entry of which verified.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedOpenShellSession {
    /// The session, hex.
    pub session_id: String,
    /// The agent.
    pub agent: String,
    /// Entries.
    pub count: u64,
    /// The MMR root over every entry, hex.
    pub root: String,
    /// The entries, in order.
    pub entries: Vec<OpenShellRecord>,
}

fn unhex(s: &str, what: &str) -> SdkResult<Vec<u8>> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| SdkError::InvalidParameter(format!("{what} is not hex")))
}

fn byte_array(v: &Value, what: &str) -> SdkResult<Vec<u8>> {
    let Some(a) = v.as_array() else {
        return refuse(format!("{what} is not a byte array"));
    };
    a.iter()
        .map(|x| match x.as_u64() {
            Some(b) if b <= 255 => Ok(b as u8),
            _ => refuse(format!("{what} is not a byte array")),
        })
        .collect()
}

fn ml_dsa_verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    if vk.len() != ML_DSA_65_VK_LEN || sig.len() != ML_DSA_65_SIG_LEN {
        return false;
    }
    let mut vk_arr: EncodedVerifyingKey<MlDsa65> = Default::default();
    let dst: &mut [u8] = vk_arr.as_mut();
    dst.copy_from_slice(vk);
    let key = VerifyingKey::<MlDsa65>::decode(&vk_arr);
    let mut sig_arr: EncodedSignature<MlDsa65> = Default::default();
    let dst: &mut [u8] = sig_arr.as_mut();
    dst.copy_from_slice(sig);
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_arr) else {
        return false;
    };
    key.verify_with_context(msg, ctx, &sig)
}

fn slh_dsa_verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use slh_dsa::{Shake192s, Signature, VerifyingKey};
    if vk.len() != SLH_DSA_VK_LEN || sig.len() != SLH_DSA_SIG_LEN {
        return false;
    }
    let (Ok(key), Ok(sig)) = (
        VerifyingKey::<Shake192s>::try_from(vk),
        Signature::<Shake192s>::try_from(sig),
    ) else {
        return false;
    };
    key.try_verify_with_context(msg, ctx, &sig).is_ok()
}

/// `SHA-256(0x00 || "tenzro/batch/leaf/v1" || len(message) as u64 BE || message)`.
fn batch_leaf(message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(b"tenzro/batch/leaf/v1");
    h.update((message.len() as u64).to_be_bytes());
    h.update(message);
    h.finalize().into()
}

/// The largest power of two below `n` (`n >= 2`): where a batch of `n` leaves
/// splits into its left and right subtrees.
fn batch_split(n: u64) -> u64 {
    1u64 << (63 - (n - 1).leading_zeros())
}

fn batch_fold(index: u64, count: u64, leaf: [u8; 32], path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if count == 1 {
        return path.is_empty().then_some(leaf);
    }
    let k = batch_split(count);
    let (top, rest) = path.split_last()?;
    if index < k {
        Some(node_hash(&batch_fold(index, k, leaf, rest)?, top))
    } else {
        Some(node_hash(top, &batch_fold(index - k, count - k, leaf, rest)?))
    }
}

fn digest_array(v: &Value, what: &str) -> SdkResult<[u8; 32]> {
    byte_array(v, what)?
        .try_into()
        .map_err(|_| SdkError::InvalidParameter(format!("{what} is not 32 bytes")))
}

/// The bytes the identity key signs over a batch root: the identity's keys,
/// the signing time, the batch size and the root.
fn batch_root_message(
    identity: &OpenShellIdentity,
    signed_at_ms: u64,
    count: u32,
    root: &[u8; 32],
) -> SdkResult<Vec<u8>> {
    let mut m = Vec::new();
    let ml_dsa = unhex(&identity.ml_dsa, "the identity's ML-DSA-65 key")?;
    m.extend_from_slice(&(ml_dsa.len() as u32).to_le_bytes());
    m.extend_from_slice(&ml_dsa);
    match &identity.slh_dsa {
        Some(h) => {
            let slh = unhex(h, "the identity's SLH-DSA key")?;
            m.push(1);
            m.extend_from_slice(&(slh.len() as u32).to_le_bytes());
            m.extend_from_slice(&slh);
        }
        None => m.push(0),
    }
    m.extend_from_slice(&signed_at_ms.to_le_bytes());
    m.extend_from_slice(&count.to_le_bytes());
    m.extend_from_slice(root);
    Ok(m)
}

/// Whether the identity's account signature `sig` (`{"ml_dsa", "slh_dsa"?}`)
/// verifies over `message` under the batch-root context: the ML-DSA-65 leg
/// always, the SLH-DSA leg when the identity has an SLH-DSA key (it is then
/// mandatory) and refused when it has none.
fn verify_root_signature(
    identity: &OpenShellIdentity,
    message: &[u8],
    sig: &Value,
) -> SdkResult<bool> {
    let m_prime = message_representative(BATCH_ROOT_CONTEXT, message);
    let ml_dsa_key = unhex(&identity.ml_dsa, "the identity's ML-DSA-65 key")?;
    let ml_dsa_sig = match sig["ml_dsa"].as_str() {
        Some(h) => unhex(h, "the ML-DSA-65 signature")?,
        None => return refuse("the batch root carries no ML-DSA-65 signature"),
    };
    if !ml_dsa_verify(&ml_dsa_key, LABEL_MLDSA65, &m_prime, &ml_dsa_sig) {
        return Ok(false);
    }
    let slh_sig = match sig["slh_dsa"].as_str() {
        Some(h) => Some(unhex(h, "the SLH-DSA signature")?),
        None => None,
    };
    let slh_key = match &identity.slh_dsa {
        Some(h) => Some(unhex(h, "the identity's SLH-DSA key")?),
        None => None,
    };
    match (slh_sig, slh_key) {
        (Some(_), None) => refuse("SLH-DSA leg present for an identity with no SLH-DSA key"),
        (None, Some(_)) => Ok(false),
        (Some(sig), Some(key)) => Ok(slh_dsa_verify(&key, LABEL_SLH_DSA, &m_prime, &sig)),
        (None, None) => Ok(true),
    }
}

/// Batch root signatures already verified in this run, so the entries of one
/// batch cost one check of the root.
type VerifiedRoots = HashSet<[u8; 32]>;

fn verify_signature_cached(
    body: &[u8],
    signature: &[u8],
    at_ms: u64,
    identity: &OpenShellIdentity,
    verified: &mut VerifiedRoots,
) -> SdkResult<()> {
    let not_verified = || SdkError::InvalidParameter("the signature does not verify".into());
    let s: Value = serde_json::from_slice(signature).map_err(|_| {
        SdkError::InvalidParameter("the signature is not a batched record signature".into())
    })?;
    let batched = &s["batched"];
    let (proof, root) = (&batched["proof"], &batched["root"]);
    let (Some(index), Some(count), Some(signed_at_ms), Some(root_count)) = (
        proof["index"].as_u64(),
        proof["count"].as_u64(),
        root["signed_at_ms"].as_u64(),
        root["count"].as_u64(),
    ) else {
        return refuse("the signature is not a batched record signature");
    };
    let path: Vec<[u8; 32]> = proof["path"]
        .as_array()
        .ok_or_else(|| SdkError::InvalidParameter("the batch proof has no path".into()))?
        .iter()
        .map(|p| digest_array(p, "a batch proof step"))
        .collect::<SdkResult<_>>()?;
    let root_digest = digest_array(&root["root"], "the batch root")?;
    if count == 0 || index >= count || path.len() > MAX_PROOF_PATH {
        return Err(not_verified());
    }
    if batch_fold(index, count, batch_leaf(body), &path) != Some(root_digest) || count != root_count
    {
        return Err(not_verified());
    }
    if signed_at_ms > at_ms.saturating_add(BATCH_SKEW_MS) {
        return refuse("the signature does not verify: the batch was signed in the future");
    }
    let message = batch_root_message(identity, signed_at_ms, root_count as u32, &root_digest)?;
    let cache_key: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(&message);
        h.update(root["signature"].to_string().as_bytes());
        h.finalize().into()
    };
    if !verified.contains(&cache_key) {
        if !verify_root_signature(identity, &message, &root["signature"])? {
            return Err(not_verified());
        }
        verified.insert(cache_key);
    }
    Ok(())
}

/// Check one record signature over `body` made at `at_ms`: `body` is in the
/// batch the identity signed (ML-DSA-65, and SLH-DSA when the identity has
/// that key), and the batch was signed no later than `at_ms` plus a minute.
pub fn verify_openshell_signature(
    body: &[u8],
    signature: &[u8],
    at_ms: u64,
    identity: &OpenShellIdentity,
) -> SdkResult<()> {
    verify_signature_cached(body, signature, at_ms, identity, &mut VerifiedRoots::new())
}

fn leaf_hash(body: &[u8], signature: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update((body.len() as u64).to_le_bytes());
    h.update(body);
    h.update(signature);
    h.finalize().into()
}

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

fn strip(s: &str) -> String {
    s.strip_prefix("0x").unwrap_or(s).to_lowercase()
}

fn record(e: &Value, i: usize, leaf: String) -> SdkResult<OpenShellRecord> {
    let text = |k: &str| {
        e[k].as_str()
            .map(str::to_string)
            .ok_or_else(|| SdkError::InvalidParameter(format!("entry {i} has no {k}")))
    };
    Ok(OpenShellRecord {
        session_id: strip(&text("session_id")?),
        seq: e["seq"]
            .as_u64()
            .ok_or_else(|| SdkError::InvalidParameter(format!("entry {i} has no seq")))?,
        at_ms: e["at_ms"]
            .as_u64()
            .ok_or_else(|| SdkError::InvalidParameter(format!("entry {i} has no at_ms")))?,
        agent: text("agent")?,
        kind: text("kind")?,
        action: text("action")?,
        outcome: e["outcome"].clone(),
        detail: text("detail")?,
        linked_tx: e["linked_tx"].as_str().map(str::to_string),
        image: e["image"].as_str().map(str::to_string),
        call: e.get("call").cloned(),
        leaf,
    })
}

fn decode(body: &[u8], i: usize) -> SdkResult<Value> {
    serde_json::from_slice(body)
        .map_err(|_| SdkError::InvalidParameter(format!("entry {i} is not an agent audit entry")))
}

/// Verify a session from its entries alone, as the extensions' own verifier
/// does: every entry signed under a session key the identity certified,
/// numbered from 0 with no gap, of one session and one agent, each chained to
/// the leaf hash of the entry before it. Returns the entries and the MMR
/// root.
pub fn verify_openshell_session(
    entries: &[OpenShellSignedEntry],
    opts: &OpenShellVerifyOptions,
) -> SdkResult<VerifiedOpenShellSession> {
    if entries.is_empty() {
        return refuse("the session has no entries");
    }
    let mut session = opts.session_id.as_deref().map(strip);
    let mut agent: Option<String> = None;
    let mut prev = [0u8; 32];
    let mut peaks: Vec<(u32, [u8; 32])> = Vec::new();
    let mut out = Vec::new();
    let mut verified_roots = VerifiedRoots::new();
    for (i, entry) in entries.iter().enumerate() {
        let body = unhex(&entry.body, "an entry body")?;
        let signature = unhex(&entry.signature, "an entry signature")?;
        let e = decode(&body, i)?;
        let at_ms = e["at_ms"].as_u64().unwrap_or(u64::MAX);
        verify_signature_cached(&body, &signature, at_ms, &opts.identity, &mut verified_roots)
            .map_err(|err| SdkError::InvalidParameter(format!("entry {i}: {err}")))?;
        let r = record(&e, i, String::new())?;
        if r.seq != i as u64 {
            return refuse(format!("entry {i} is numbered {}", r.seq));
        }
        if e["prev"].as_str().map(strip) != Some(hex::encode(prev)) {
            return refuse(format!("entry {i} does not chain to the entry before it"));
        }
        if *session.get_or_insert_with(|| r.session_id.clone()) != r.session_id {
            return refuse(format!("entry {i} names another session"));
        }
        if *agent.get_or_insert_with(|| r.agent.clone()) != r.agent {
            return refuse(format!("entry {i} names another agent"));
        }
        let leaf = leaf_hash(&body, &signature);
        prev = leaf;
        let (mut h, mut node) = (0u32, leaf);
        while let Some(&(ph, left)) = peaks.last() {
            if ph != h {
                break;
            }
            peaks.pop();
            node = node_hash(&left, &node);
            h += 1;
        }
        peaks.push((h, node));
        out.push(OpenShellRecord {
            leaf: hex::encode(leaf),
            ..r
        });
    }
    let root = match peaks.split_last() {
        None => [0u8; 32],
        Some((last, rest)) => rest
            .iter()
            .rev()
            .fold(last.1, |acc, p| node_hash(&p.1, &acc)),
    };
    Ok(VerifiedOpenShellSession {
        session_id: session.unwrap_or_default(),
        agent: agent.unwrap_or_default(),
        count: out.len() as u64,
        root: hex::encode(root),
        entries: out,
    })
}

/// Verify the signed record a model call returns in `x-tenzro-receipt`
/// (base64url of the signed entry's JSON): its signature only, as one entry
/// of the agent's session.
pub fn verify_openshell_receipt(
    header: &str,
    identity: &OpenShellIdentity,
) -> SdkResult<OpenShellRecord> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header.trim().trim_end_matches('='))
        .map_err(|_| SdkError::InvalidParameter("the receipt is not base64url".into()))?;
    let entry: OpenShellSignedEntry = serde_json::from_slice(&raw)?;
    let body = unhex(&entry.body, "the receipt body")?;
    let signature = unhex(&entry.signature, "the receipt signature")?;
    let e = decode(&body, 0)?;
    let at_ms = e["at_ms"].as_u64().unwrap_or(u64::MAX);
    verify_openshell_signature(&body, &signature, at_ms, identity)?;
    record(&e, 0, hex::encode(leaf_hash(&body, &signature)))
}

/// A payment the agent made, or was refused, in a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenShellPayment {
    /// The entry's position.
    pub seq: u64,
    /// When, ms.
    pub at_ms: u64,
    /// `x402`, `mpp`, `ap2`, or `inference` for a model call's charge.
    pub rail: String,
    /// The service URL for a payment, the model for an inference charge.
    pub target: String,
    /// The decision.
    pub outcome: Value,
    /// The payment or settlement it is linked to; `None` when refused.
    pub linked_tx: Option<String>,
}

/// The payments of a verified session, in order: every `spend` entry
/// (action "<rail> <url>") and every model call that names the settlement
/// of its charge.
pub fn openshell_payments(session: &VerifiedOpenShellSession) -> SdkResult<Vec<OpenShellPayment>> {
    let mut out = Vec::new();
    for e in &session.entries {
        let (rail, target) = match e.kind.as_str() {
            "spend" => match e.action.split_once(' ') {
                Some((rail, target)) if !rail.is_empty() => (rail.to_string(), target.to_string()),
                _ => return refuse(format!("entry {} names no payment rail", e.seq)),
            },
            "model_call" if e.linked_tx.is_some() => ("inference".to_string(), e.action.clone()),
            _ => continue,
        };
        out.push(OpenShellPayment {
            seq: e.seq,
            at_ms: e.at_ms,
            rail,
            target,
            outcome: e.outcome.clone(),
            linked_tx: e.linked_tx.clone(),
        });
    }
    Ok(out)
}
