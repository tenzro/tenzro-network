//! Protocol-neutral Tenzro DID envelope (interop bridge Layer 1).
//!
//! This module generalises the A2A-specific DID envelope
//! (`tenzro-node/src/a2a/did_envelope.rs`) into a protocol-neutral, registry-
//! coupled (but node-decoupled) primitive that MCP, x402, A2A, and
//! generic-HTTP bridges can all share. See
//! `docs/architecture/agent-interop-protocol-bridge.md` Layer 1.
//!
//! A [`TenzroDidEnvelope`] is a small signed blob:
//!
//! ```text
//! { did, method, params_hash, timestamp, nonce, signature }
//! ```
//!
//! The signer commits to a deterministic, domain-separated **canonical
//! preimage** (see [`canonical_preimage`]) with its ML-DSA-65 key.
//! Verification resolves the DID through an [`IdentityRegistry`], takes the
//! identity's ML-DSA-65 key, checks the signature, timestamp freshness
//! (bounded skew), and a non-empty nonce. No classical signature authorises
//! an envelope: a DID whose method names only a classical key (`did:ethr`, a
//! P-256 or Ed25519 `did:key`) has no key an envelope verifies against.
//!
//! Unlike the A2A wrapper, this layer does NOT bind the public key to the
//! identity's `wallet_address` — it trusts the registry's verification method
//! directly, which is the W3C DID resolution model. The A2A wrapper keeps its
//! additional wallet-address binding on top of this shared core.

use crate::registry::IdentityRegistry;
use sha2::{Digest, Sha256};
use tenzro_crypto::account_signature::{AccountPublicKey, AccountSignature, SignatureContext};

/// Domain-separation tag for the canonical preimage. Bumping the `:v1`
/// suffix invalidates every previously-signed envelope, so it doubles as a
/// wire-format version. Chosen distinct from the A2A `tenzro:a2a:` tag so an
/// A2A signature can never be replayed as a generalized-envelope signature.
pub const ENVELOPE_DOMAIN: &[u8] = b"tenzro-did-envelope:v1";

/// Maximum tolerated clock skew between signer and verifier, in milliseconds.
/// Envelopes whose `timestamp` differs from local wall-clock by more than this
/// (in either direction) are rejected as stale or future-dated.
pub const MAX_SKEW_MS: u64 = 60_000;

/// Protocol-neutral Tenzro DID envelope.
///
/// Field layout is fixed by
/// `docs/architecture/agent-interop-protocol-bridge.md` Layer 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenzroDidEnvelope {
    /// The signer's TDIP DID (e.g. `did:tenzro:machine:...`).
    pub did: String,
    /// Protocol method this envelope authorizes (e.g. `payment/authorize`,
    /// `message/send`, `tools/call`). Bound into the preimage so a signature
    /// for one method cannot be replayed against another.
    pub method: String,
    /// SHA-256 of the canonical, protocol-specific params. Computed via
    /// [`params_hash`].
    pub params_hash: [u8; 32],
    /// Unix milliseconds at signing time.
    pub timestamp: u64,
    /// 16 random bytes for replay defense.
    pub nonce: [u8; 16],
    /// Signature over [`canonical_preimage`]: the JSON encoding of a
    /// [`AccountSignature`] under [`SignatureContext::DidEnvelope`].
    pub signature: Vec<u8>,
}

impl TenzroDidEnvelope {
    /// Serialize to a compact, self-describing header value (hex of a binary
    /// layout) for carriage in an HTTP header (`Authorization: Tenzro-DID …`,
    /// `X-Tenzro-DID-Envelope`) or an MCP/x402 metadata field.
    ///
    /// Layout: `u32 did_len ‖ did ‖ u32 method_len ‖ method ‖ params_hash(32)
    /// ‖ timestamp(8 BE) ‖ nonce(16) ‖ u32 sig_len ‖ signature`.
    pub fn to_header_value(&self) -> String {
        let did = self.did.as_bytes();
        let method = self.method.as_bytes();
        let mut buf = Vec::with_capacity(
            4 + did.len() + 4 + method.len() + 32 + 8 + 16 + 4 + self.signature.len(),
        );
        buf.extend_from_slice(&(did.len() as u32).to_be_bytes());
        buf.extend_from_slice(did);
        buf.extend_from_slice(&(method.len() as u32).to_be_bytes());
        buf.extend_from_slice(method);
        buf.extend_from_slice(&self.params_hash);
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&(self.signature.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.signature);
        hex::encode(buf)
    }

    /// Parse a header value produced by [`TenzroDidEnvelope::to_header_value`].
    /// Returns a description string on any malformation (caller maps it to its
    /// own transport error).
    pub fn from_header_value(s: &str) -> Result<Self, String> {
        let buf =
            hex::decode(s.trim()).map_err(|_| "envelope header is not valid hex".to_string())?;
        let mut o = 0usize;
        fn take_u32(buf: &[u8], o: &mut usize) -> Result<u32, String> {
            if *o + 4 > buf.len() {
                return Err("truncated envelope (u32)".to_string());
            }
            let v = u32::from_be_bytes([buf[*o], buf[*o + 1], buf[*o + 2], buf[*o + 3]]);
            *o += 4;
            Ok(v)
        }
        fn take(buf: &[u8], o: &mut usize, n: usize) -> Result<Vec<u8>, String> {
            if *o + n > buf.len() {
                return Err("truncated envelope (field)".to_string());
            }
            let v = buf[*o..*o + n].to_vec();
            *o += n;
            Ok(v)
        }
        let did_len = take_u32(&buf, &mut o)? as usize;
        let did = String::from_utf8(take(&buf, &mut o, did_len)?)
            .map_err(|_| "did is not valid UTF-8".to_string())?;
        let method_len = take_u32(&buf, &mut o)? as usize;
        let method = String::from_utf8(take(&buf, &mut o, method_len)?)
            .map_err(|_| "method is not valid UTF-8".to_string())?;
        let params_hash: [u8; 32] = take(&buf, &mut o, 32)?
            .try_into()
            .map_err(|_| "params_hash length".to_string())?;
        let timestamp = u64::from_be_bytes(
            take(&buf, &mut o, 8)?
                .try_into()
                .map_err(|_| "timestamp length".to_string())?,
        );
        let nonce: [u8; 16] = take(&buf, &mut o, 16)?
            .try_into()
            .map_err(|_| "nonce length".to_string())?;
        let sig_len = take_u32(&buf, &mut o)? as usize;
        let signature = take(&buf, &mut o, sig_len)?;
        if o != buf.len() {
            return Err("trailing bytes after envelope".to_string());
        }
        Ok(Self {
            did,
            method,
            params_hash,
            timestamp,
            nonce,
            signature,
        })
    }
}

/// Errors returned by [`verify_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The DID could not be resolved through the registry.
    UnknownDid(String),
    /// The DID names no ML-DSA-65 verification key.
    NoVerificationKey(String),
    /// `timestamp` is outside the `±MAX_SKEW_MS` window. `skew_ms` is the
    /// absolute difference from local wall-clock at verification time.
    StaleOrFuture { skew_ms: u64 },
    /// The nonce is all-zero (treated as "not set" — a real nonce must be
    /// random, and an all-zero nonce defeats replay defense).
    EmptyNonce,
    /// The signature did not verify against the canonical preimage. Coarse on
    /// purpose: it must not act as an oracle distinguishing "bad signature"
    /// from "wrong key".
    InvalidSignature,
    /// The local clock is before the Unix epoch (should never happen).
    ClockError,
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownDid(did) => write!(f, "unknown DID: {did}"),
            Self::NoVerificationKey(did) => {
                write!(f, "no ML-DSA-65 verification key for DID: {did}")
            }
            Self::StaleOrFuture { skew_ms } => {
                write!(
                    f,
                    "envelope timestamp out of window (skew {skew_ms} ms, max ±{MAX_SKEW_MS} ms)"
                )
            }
            Self::EmptyNonce => write!(f, "envelope nonce is empty (all-zero)"),
            Self::InvalidSignature => write!(f, "envelope signature did not verify"),
            Self::ClockError => write!(f, "system clock is before the Unix epoch"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// SHA-256 of the canonical, protocol-specific params bytes.
///
/// Callers serialize their protocol params deterministically (canonical JSON,
/// CBOR, etc.) and pass the bytes here; the digest becomes
/// [`TenzroDidEnvelope::params_hash`].
pub fn params_hash(canonical_params_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(canonical_params_bytes);
    hasher.finalize().into()
}

/// Canonical bytes of a whole JSON-RPC params object, for envelopes that bind
/// every parameter: the object minus its `did_envelope` field, as JSON with
/// object keys sorted at every level and no insignificant whitespace.
///
/// Binding only a resource name leaves every other field free; a relay
/// holding a genuine deploy envelope could keep the name and swap the image,
/// the secrets or the capability grant. Methods whose parameters all matter
/// hash these bytes into `params_hash`.
pub fn request_binding(params: &serde_json::Value) -> Vec<u8> {
    fn write(v: &serde_json::Value, skip_envelope: bool, out: &mut String) {
        match v {
            serde_json::Value::Object(map) => {
                let mut keys: Vec<&String> = map
                    .keys()
                    .filter(|k| !(skip_envelope && *k == "did_envelope"))
                    .collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::Value::String(k.clone()).to_string());
                    out.push(':');
                    write(&map[k], false, out);
                }
                out.push('}');
            }
            serde_json::Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(item, false, out);
                }
                out.push(']');
            }
            scalar => out.push_str(&scalar.to_string()),
        }
    }
    let mut out = String::new();
    write(params, true, &mut out);
    out.into_bytes()
}

/// Build the deterministic, domain-separated preimage the signer commits to.
///
/// ## Exact byte layout
///
/// ```text
/// ENVELOPE_DOMAIN                       (22 bytes, b"tenzro-did-envelope:v1")
/// || (did.len()    as u32 big-endian)      (4 bytes)
/// || did                                   (UTF-8 bytes)
/// || (method.len() as u32 big-endian)      (4 bytes)
/// || method                                (UTF-8 bytes)
/// || params_hash                           (32 bytes)
/// || timestamp                             (8 bytes, u64 big-endian)
/// || nonce                                 (16 bytes)
/// ```
///
/// Length-prefixing `did` and `method` makes the encoding injective: no two
/// distinct (did, method) pairs can produce the same byte string (which a bare
/// concatenation with a separator char would not guarantee against a DID/method
/// that itself contained the separator). All multi-byte integers are
/// big-endian for cross-language reproducibility.
pub fn canonical_preimage(env: &TenzroDidEnvelope) -> Vec<u8> {
    let did = env.did.as_bytes();
    let method = env.method.as_bytes();
    let mut buf =
        Vec::with_capacity(ENVELOPE_DOMAIN.len() + 4 + did.len() + 4 + method.len() + 32 + 8 + 16);
    buf.extend_from_slice(ENVELOPE_DOMAIN);
    buf.extend_from_slice(&(did.len() as u32).to_be_bytes());
    buf.extend_from_slice(did);
    buf.extend_from_slice(&(method.len() as u32).to_be_bytes());
    buf.extend_from_slice(method);
    buf.extend_from_slice(&env.params_hash);
    buf.extend_from_slice(&env.timestamp.to_be_bytes());
    buf.extend_from_slice(&env.nonce);
    buf
}

/// Multicodec `mldsa-65-pub` (`0x1211`) as an unsigned varint.
const MULTICODEC_ML_DSA_65: [u8; 2] = [0x91, 0x24];

/// Resolve the ML-DSA-65 verifying key from a `did:key` identifier: the
/// multicodec `mldsa-65-pub` form, base58btc multibase. Any trailing
/// `#fragment` is ignored. Returns `None` for a non-`did:key` string, a
/// non-base58btc body, or a key of another type.
///
/// `did:key` signers carry their key in the identifier itself, so they can be
/// verified with no registry lookup.
pub fn resolve_did_key_ml_dsa(did: &str) -> Option<Vec<u8>> {
    let body = did.strip_prefix("did:key:")?;
    let body = body.split('#').next().unwrap_or(body);
    let z = body.strip_prefix('z')?; // 'z' = base58btc multibase prefix
    let bytes = bs58::decode(z).into_vec().ok()?;
    let key = bytes.strip_prefix(&MULTICODEC_ML_DSA_65)?;
    (key.len() == tenzro_crypto::pq::ML_DSA_65_VK_LEN).then(|| key.to_vec())
}

/// Nonce and freshness: an all-zero nonce carries no replay entropy, and the
/// timestamp must be within `±MAX_SKEW_MS` of local wall-clock.
fn check_fresh(env: &TenzroDidEnvelope) -> Result<(), EnvelopeError> {
    if env.nonce == [0u8; 16] {
        return Err(EnvelopeError::EmptyNonce);
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| EnvelopeError::ClockError)?
        .as_millis() as u64;
    let skew_ms = now_ms.abs_diff(env.timestamp);
    if skew_ms > MAX_SKEW_MS {
        return Err(EnvelopeError::StaleOrFuture { skew_ms });
    }
    Ok(())
}

/// Verify an envelope against the registry.
///
/// Steps:
/// 1. Reject an empty (all-zero) nonce.
/// 2. Enforce timestamp freshness within `±MAX_SKEW_MS` of local wall-clock.
/// 3. Resolve `env.did`: a `did:key` carries its ML-DSA-65 key, any other DID
///    resolves through the registry to the identity's ML-DSA-65 key.
/// 4. Verify the ML-DSA-65 signature over [`canonical_preimage`].
pub fn verify_envelope(
    env: &TenzroDidEnvelope,
    registry: &IdentityRegistry,
) -> Result<(), EnvelopeError> {
    check_fresh(env)?;

    if env.did.starts_with("did:key:") {
        let key = resolve_did_key_ml_dsa(&env.did)
            .and_then(|key| AccountPublicKey::new(key, None).ok())
            .ok_or_else(|| EnvelopeError::NoVerificationKey(env.did.clone()))?;
        return check_envelope_sig(env, &key);
    }

    let identity = registry
        .resolve(&env.did)
        .map_err(|_| EnvelopeError::UnknownDid(env.did.clone()))?;
    let key = identity
        .account_key()
        .ok_or_else(|| EnvelopeError::NoVerificationKey(env.did.clone()))?;
    check_envelope_sig(env, &key)
}

/// Signature-only check: verify `env.signature` (a JSON-encoded
/// [`AccountSignature`]) over the canonical preimage with `key`. Nonce and
/// freshness are the caller's job.
fn check_envelope_sig(
    env: &TenzroDidEnvelope,
    key: &AccountPublicKey,
) -> Result<(), EnvelopeError> {
    let sig: AccountSignature =
        serde_json::from_slice(&env.signature).map_err(|_| EnvelopeError::InvalidSignature)?;
    crate::identity::verify_identity_signature(
        key,
        SignatureContext::DidEnvelope,
        &canonical_preimage(env),
        &sig,
    )
    .map(|_| ())
    .map_err(|_| EnvelopeError::InvalidSignature)
}

/// Verify an envelope against an explicitly supplied ML-DSA-65 key, for DIDs
/// resolved outside the registry (e.g. `did:web`, fetched over HTTPS by the
/// node). Checks nonce, freshness and signature; never touches the registry.
pub fn verify_envelope_with_key(
    env: &TenzroDidEnvelope,
    ml_dsa_key: &[u8],
) -> Result<(), EnvelopeError> {
    check_fresh(env)?;
    let key = AccountPublicKey::new(ml_dsa_key.to_vec(), None)
        .map_err(|_| EnvelopeError::NoVerificationKey(env.did.clone()))?;
    check_envelope_sig(env, &key)
}

/// Extract the first ML-DSA-65 verifying key from a W3C DID document JSON
/// (the `did:web` resolution target). Supports `publicKeyMultibase`
/// (z-base58btc multicodec, as in did:key) and `publicKeyJwk` (`kty` AKP,
/// `alg` ML-DSA-65, the key in `pub`). Returns `None` if the document has no
/// ML-DSA-65 method; its classical methods are not read.
pub fn ml_dsa_from_did_document(doc: &serde_json::Value) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let vms = doc.get("verificationMethod")?.as_array()?;
    for vm in vms {
        if let Some(mb) = vm.get("publicKeyMultibase").and_then(|v| v.as_str())
            && let Some(k) = resolve_did_key_ml_dsa(&format!("did:key:{mb}"))
        {
            return Some(k);
        }
        if let Some(jwk) = vm.get("publicKeyJwk")
            && jwk.get("kty").and_then(|v| v.as_str()) == Some("AKP")
            && jwk.get("alg").and_then(|v| v.as_str()) == Some("ML-DSA-65")
            && let Some(k) = jwk
                .get("pub")
                .and_then(|v| v.as_str())
                .and_then(|c| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(c)
                        .ok()
                })
                .filter(|k| k.len() == tenzro_crypto::pq::ML_DSA_65_VK_LEN)
        {
            return Some(k);
        }
    }
    None
}

#[cfg(test)]
mod request_binding_tests {
    use super::request_binding;
    use serde_json::json;

    #[test]
    fn key_order_and_the_envelope_do_not_change_the_binding() {
        let a = json!({"name": "x", "image": {"b": 1, "a": [2, {"z": 0, "y": 1}]}, "did_envelope": "e1"});
        let b = json!({"image": {"a": [2, {"y": 1, "z": 0}], "b": 1}, "did_envelope": "e2", "name": "x"});
        assert_eq!(request_binding(&a), request_binding(&b));
        assert_eq!(
            String::from_utf8(request_binding(&a)).unwrap(),
            r#"{"image":{"a":[2,{"y":1,"z":0}],"b":1},"name":"x"}"#
        );
    }

    #[test]
    fn any_field_change_changes_the_binding() {
        assert_ne!(
            request_binding(&json!({"name": "x", "image": "sha256:aa"})),
            request_binding(&json!({"name": "x", "image": "sha256:bb"}))
        );
        // A nested field named like the envelope is still bound.
        assert_ne!(
            request_binding(&json!({"a": {"did_envelope": 1}})),
            request_binding(&json!({"a": {}}))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::IdentityRegistry;
    use tenzro_crypto::account_signature::AccountSigner as _;
    use tenzro_crypto::testing::TestAccountSigner;

    /// `signer`'s envelope signature over `env`: its ML-DSA-65 signature.
    fn sign(signer: &TestAccountSigner, env: &TenzroDidEnvelope) -> Vec<u8> {
        let sig = AccountSignature::new(
            signer.sign_ml_dsa(SignatureContext::DidEnvelope, &canonical_preimage(env)),
        );
        serde_json::to_vec(&sig).unwrap()
    }

    /// The `did:key` of `signer`'s ML-DSA-65 key: z + base58btc(0x9124 || key).
    fn did_key(signer: &TestAccountSigner) -> String {
        let mut mc = MULTICODEC_ML_DSA_65.to_vec();
        mc.extend_from_slice(&signer.public_key().ml_dsa);
        format!("did:key:z{}", bs58::encode(mc).into_string())
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    #[test]
    fn preimage_layout_is_deterministic_and_injective() {
        let env = TenzroDidEnvelope {
            did: "did:tenzro:human:abc".to_string(),
            method: "payment/authorize".to_string(),
            params_hash: [7u8; 32],
            timestamp: 1_700_000_000_000,
            nonce: [9u8; 16],
            signature: vec![],
        };
        let p = canonical_preimage(&env);
        // domain(22) + 4 + did(20) + 4 + method(17) + 32 + 8 + 16
        assert_eq!(p.len(), 22 + 4 + 20 + 4 + 17 + 32 + 8 + 16);
        assert!(p.starts_with(ENVELOPE_DOMAIN));

        // Injectivity: moving a char between did and method changes the preimage.
        let mut env2 = env.clone();
        env2.did = "did:tenzro:human:ab".to_string();
        env2.method = "cpayment/authorize".to_string();
        assert_ne!(canonical_preimage(&env), canonical_preimage(&env2));
    }

    #[test]
    fn params_hash_matches_sha256() {
        // SHA-256("abc") known-answer.
        // ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
        let h = params_hash(b"abc");
        assert_eq!(
            hex::encode(h),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Register a human identity whose key is `pk` and return its DID string.
    async fn register_with_key(registry: &IdentityRegistry, pk: AccountPublicKey) -> String {
        registry
            .register_human_via_binder(b"test-credential".to_vec(), pk, "Tester".to_string())
            .await
            .unwrap()
            .identity
            .did
            .to_string()
    }

    #[tokio::test]
    async fn verify_round_trip_ok() {
        let registry = IdentityRegistry::new();
        let signer = TestAccountSigner::with_slh_dsa(42);
        let did = register_with_key(&registry, signer.public_key().clone()).await;

        let mut env = TenzroDidEnvelope {
            did,
            method: "message/send".to_string(),
            params_hash: params_hash(b"{\"to\":\"bob\"}"),
            timestamp: now_ms(),
            nonce: [1u8; 16],
            signature: vec![],
        };
        env.signature = sign(&signer, &env);
        assert_eq!(verify_envelope(&env, &registry), Ok(()));

        // The identity is a root, so it has an SLH-DSA key: an envelope
        // carrying that leg too verifies, and none needs it.
        let both = signer
            .sign(SignatureContext::DidEnvelope, &canonical_preimage(&env))
            .unwrap();
        assert!(both.slh_dsa.is_some());
        let mut with_both = env.clone();
        with_both.signature = serde_json::to_vec(&both).unwrap();
        assert_eq!(verify_envelope(&with_both, &registry), Ok(()));

        // Another key's signature does not verify for this DID.
        env.signature = sign(&TestAccountSigner::new(43), &env);
        assert_eq!(
            verify_envelope(&env, &registry),
            Err(EnvelopeError::InvalidSignature)
        );

        // A P-256 signature by the signer's device key is no envelope
        // signature, raw or in place of the ML-DSA-65 one.
        let p256 = signer.sign_external(&canonical_preimage(&env)).unwrap();
        env.signature = p256.clone();
        assert_eq!(
            verify_envelope(&env, &registry),
            Err(EnvelopeError::InvalidSignature)
        );
        env.signature = serde_json::to_vec(&AccountSignature::new(p256)).unwrap();
        assert_eq!(
            verify_envelope(&env, &registry),
            Err(EnvelopeError::InvalidSignature)
        );
    }

    #[tokio::test]
    async fn verify_rejects_tampered_method() {
        let registry = IdentityRegistry::new();
        let signer = TestAccountSigner::with_slh_dsa(7);
        let did = register_with_key(&registry, signer.public_key().clone()).await;

        let mut env = TenzroDidEnvelope {
            did,
            method: "message/send".to_string(),
            params_hash: params_hash(b"x"),
            timestamp: now_ms(),
            nonce: [1u8; 16],
            signature: vec![],
        };
        env.signature = sign(&signer, &env);
        env.method = "tasks/cancel".to_string(); // tamper after signing
        assert_eq!(
            verify_envelope(&env, &registry),
            Err(EnvelopeError::InvalidSignature)
        );
    }

    #[tokio::test]
    async fn verify_rejects_stale_and_empty_nonce() {
        let registry = IdentityRegistry::new();
        let signer = TestAccountSigner::with_slh_dsa(3);
        let did = register_with_key(&registry, signer.public_key().clone()).await;

        // Stale timestamp.
        let mut env = TenzroDidEnvelope {
            did: did.clone(),
            method: "m".to_string(),
            params_hash: [0u8; 32],
            timestamp: now_ms() - MAX_SKEW_MS - 10_000,
            nonce: [1u8; 16],
            signature: vec![],
        };
        env.signature = sign(&signer, &env);
        assert!(matches!(
            verify_envelope(&env, &registry),
            Err(EnvelopeError::StaleOrFuture { .. })
        ));

        // Empty nonce (checked before freshness).
        let env2 = TenzroDidEnvelope {
            did,
            method: "m".to_string(),
            params_hash: [0u8; 32],
            timestamp: now_ms(),
            nonce: [0u8; 16],
            signature: vec![],
        };
        assert_eq!(
            verify_envelope(&env2, &registry),
            Err(EnvelopeError::EmptyNonce)
        );
    }

    #[tokio::test]
    async fn verify_rejects_unknown_did() {
        let registry = IdentityRegistry::new();
        let env = TenzroDidEnvelope {
            did: "did:tenzro:human:does-not-exist".to_string(),
            method: "m".to_string(),
            params_hash: [0u8; 32],
            timestamp: now_ms(),
            nonce: [1u8; 16],
            signature: vec![0u8; 64],
        };
        assert!(matches!(
            verify_envelope(&env, &registry),
            Err(EnvelopeError::UnknownDid(_))
        ));
    }

    #[test]
    fn did_key_ml_dsa_resolves_its_key() {
        let signer = TestAccountSigner::new(21);
        let did = did_key(&signer);
        let key = resolve_did_key_ml_dsa(&did).expect("should resolve");
        assert_eq!(key, signer.public_key().ml_dsa);
        // A trailing #fragment is ignored.
        assert_eq!(resolve_did_key_ml_dsa(&format!("{did}#key-1")), Some(key));
        // Non-did:key inputs and did:key forms of classical keys (Ed25519,
        // P-256) name no ML-DSA-65 key.
        assert!(resolve_did_key_ml_dsa("did:tenzro:human:abc").is_none());
        assert!(resolve_did_key_ml_dsa("did:key:zNotBase58!!").is_none());
        assert!(
            resolve_did_key_ml_dsa("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
                .is_none()
        );
        let xy = signer.external_public_key();
        let mut p256 = vec![0x80, 0x24, 0x02 | (xy[63] & 1)];
        p256.extend_from_slice(&xy[..32]);
        let p256_did = format!("did:key:z{}", bs58::encode(p256).into_string());
        assert!(resolve_did_key_ml_dsa(&p256_did).is_none());
        // A truncated ML-DSA-65 key is no key.
        let mut short = MULTICODEC_ML_DSA_65.to_vec();
        short.extend_from_slice(&signer.public_key().ml_dsa[..1951]);
        let short_did = format!("did:key:z{}", bs58::encode(short).into_string());
        assert!(resolve_did_key_ml_dsa(&short_did).is_none());
    }

    #[test]
    fn verify_envelope_accepts_did_key_signer_without_registry() {
        let registry = IdentityRegistry::new(); // unused on the did:key path
        let signer = TestAccountSigner::new(55);
        let mut env = TenzroDidEnvelope {
            did: did_key(&signer),
            method: "tools/call".to_string(),
            params_hash: params_hash(b"{}"),
            timestamp: now_ms(),
            nonce: [2u8; 16],
            signature: vec![],
        };
        env.signature = sign(&signer, &env);
        assert_eq!(verify_envelope(&env, &registry), Ok(()));

        // Tampering the method breaks verification (signature no longer matches).
        let mut bad = env.clone();
        bad.method = "tasks/cancel".to_string();
        assert_eq!(
            verify_envelope(&bad, &registry),
            Err(EnvelopeError::InvalidSignature)
        );
    }

    #[test]
    fn header_value_round_trips() {
        let env = TenzroDidEnvelope {
            did: "did:tenzro:machine:0xabc".to_string(),
            method: "tools/call".to_string(),
            params_hash: params_hash(b"{\"x\":1}"),
            timestamp: 1_700_000_000_123,
            nonce: [5u8; 16],
            signature: vec![9u8; 64],
        };
        let hv = env.to_header_value();
        assert_eq!(TenzroDidEnvelope::from_header_value(&hv).unwrap(), env);
        // Surrounding whitespace tolerated.
        assert_eq!(
            TenzroDidEnvelope::from_header_value(&format!("  {hv}  ")).unwrap(),
            env
        );
        // Malformed inputs error rather than panic.
        assert!(TenzroDidEnvelope::from_header_value("zzz").is_err());
        assert!(TenzroDidEnvelope::from_header_value(&hv[..hv.len() - 4]).is_err());
    }

    #[test]
    fn did_document_ml_dsa_extraction_and_external_verify() {
        use base64::Engine as _;
        let signer = TestAccountSigner::new(77);
        let key = signer.public_key().ml_dsa.clone();

        // did.json with a publicKeyMultibase (did:key form) ML-DSA-65 method.
        let mb = did_key(&signer).trim_start_matches("did:key:").to_string();
        let doc = serde_json::json!({
            "id": "did:web:example.com",
            "verificationMethod": [{
                "id": "did:web:example.com#key-1",
                "type": "Multikey",
                "controller": "did:web:example.com",
                "publicKeyMultibase": mb,
            }]
        });
        assert_eq!(ml_dsa_from_did_document(&doc), Some(key.clone()));

        // publicKeyJwk form also works, and a P-256 method ahead of it is
        // passed over.
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let xy = signer.external_public_key();
        let p256_jwk = serde_json::json!({
            "type": "JsonWebKey2020",
            "publicKeyJwk": {"kty": "EC", "crv": "P-256", "x": b64.encode(&xy[..32]), "y": b64.encode(&xy[32..])},
        });
        let doc2 = serde_json::json!({
            "verificationMethod": [p256_jwk, {
                "type": "JsonWebKey2020",
                "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64.encode(&key)},
            }]
        });
        assert_eq!(ml_dsa_from_did_document(&doc2), Some(key.clone()));

        // A document with only a classical method names no key.
        assert!(
            ml_dsa_from_did_document(&serde_json::json!({"verificationMethod": [p256_jwk]}))
                .is_none()
        );
        assert!(ml_dsa_from_did_document(&serde_json::json!({})).is_none());

        // Sign an envelope and verify against the externally-resolved key.
        let mut env = TenzroDidEnvelope {
            did: "did:web:example.com".to_string(),
            method: "message/send".to_string(),
            params_hash: params_hash(b"{}"),
            timestamp: now_ms(),
            nonce: [3u8; 16],
            signature: vec![],
        };
        env.signature = sign(&signer, &env);
        assert_eq!(verify_envelope_with_key(&env, &key), Ok(()));

        // Wrong key -> InvalidSignature; the P-256 key is no key at all.
        assert_eq!(
            verify_envelope_with_key(&env, &TestAccountSigner::new(78).public_key().ml_dsa),
            Err(EnvelopeError::InvalidSignature)
        );
        assert!(matches!(
            verify_envelope_with_key(&env, xy),
            Err(EnvelopeError::NoVerificationKey(_))
        ));
    }

    /// A `did:ethr` signer has only a secp256k1 key: its recoverable
    /// signature over the envelope, valid for its address, authorises
    /// nothing.
    #[test]
    fn a_did_ethr_secp256k1_signature_is_refused() {
        use k256::ecdsa::{SigningKey, VerifyingKey};
        use sha3::{Digest, Keccak256};

        let sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
        let vk = VerifyingKey::from(&sk);
        let enc = vk.to_sec1_point(false);
        let addr = &Keccak256::digest(&enc.as_bytes()[1..])[12..32];
        let did = format!("did:ethr:0x{}", hex::encode(addr));

        let mut env = TenzroDidEnvelope {
            did: did.clone(),
            method: "payments/execute".to_string(),
            params_hash: params_hash(b"{}"),
            timestamp: now_ms(),
            nonce: [4u8; 16],
            signature: vec![],
        };
        let prehash = Keccak256::digest(canonical_preimage(&env));
        let (sig, rid) = sk.sign_prehash_recoverable(&prehash);
        let mut s = sig.to_bytes().to_vec();
        s.push(rid.to_byte());
        env.signature = s;
        assert_eq!(
            verify_envelope(&env, &IdentityRegistry::new()),
            Err(EnvelopeError::UnknownDid(did))
        );
    }

    /// The shared envelope vector the SDKs check themselves against: the
    /// request binding, `params_hash`, preimage, message representative and
    /// header value of a controller's envelope over a
    /// machine registration all match this crate, and the signature in it is
    /// the controller's.
    #[test]
    fn the_shared_machine_registration_envelope_vector_matches() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../sdk/fixtures/did_envelope/machine_registration.json"
        );
        let f: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("the shared fixture")).unwrap();
        let text = |k: &str| f[k].as_str().unwrap().to_string();
        let bytes = |k: &str| hex::decode(f[k].as_str().unwrap()).unwrap();

        let binding = request_binding(&f["request"]);
        assert_eq!(
            String::from_utf8(binding.clone()).unwrap(),
            text("request_binding")
        );
        let mut with_envelope = f["request"].clone();
        with_envelope["did_envelope"] = serde_json::json!(text("did_envelope"));
        assert_eq!(request_binding(&with_envelope), binding);
        assert_eq!(params_hash(&binding).to_vec(), bytes("params_hash"));

        let mut env = TenzroDidEnvelope {
            did: text("did"),
            method: text("method"),
            params_hash: params_hash(&binding),
            timestamp: f["timestamp_ms"].as_u64().unwrap(),
            nonce: bytes("nonce").try_into().unwrap(),
            signature: serde_json::to_vec(&f["signature"]).unwrap(),
        };
        assert_eq!(canonical_preimage(&env), bytes("preimage"));
        assert_eq!(
            tenzro_crypto::account_signature::message_representative(
                SignatureContext::DidEnvelope,
                &canonical_preimage(&env)
            ),
            bytes("m_prime")
        );
        assert_eq!(env.to_header_value(), text("did_envelope"));
        assert_eq!(
            TenzroDidEnvelope::from_header_value(&text("did_envelope")).unwrap(),
            env
        );

        let key = AccountPublicKey::new(bytes("controller_public_key"), None).unwrap();
        assert_eq!(
            text("did"),
            crate::TenzroDid::from_human_key(&key.ml_dsa).to_string()
        );
        let sig: AccountSignature = serde_json::from_value(f["signature"].clone()).unwrap();
        crate::identity::verify_identity_signature(
            &key,
            SignatureContext::DidEnvelope,
            &canonical_preimage(&env),
            &sig,
        )
        .expect("the controller's signature");
        env.method = "tenzro_registerIdentity".to_string();
        assert!(
            crate::identity::verify_identity_signature(
                &key,
                SignatureContext::DidEnvelope,
                &canonical_preimage(&env),
                &sig,
            )
            .is_err(),
            "the signature binds the method"
        );
    }
}
