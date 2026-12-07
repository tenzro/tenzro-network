//! The OpenShell vectors the TS, Python and Rust SDKs check their record
//! verifiers against: sessions this crate's [`RecordLog`] signed, and the
//! tamperings a verifier must refuse.
//!
//! The committed `sdk/fixtures/openshell/vectors.json` is checked here with
//! the crate's own verifier. Signatures are random, so the file is
//! written with `TENZRO_OPENSHELL_VECTORS=write cargo test -p tenzro-openshell
//! --test sdk_vectors`, and the SDK fixtures then hold the new file.

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountPublicKey, AccountSigner};
use tenzro_crypto::batch::{ImmediateRecordSigner, RecordSignature};
use tenzro_openshell::records::{Decision, RecordLog};
use tenzro_types::agent_audit::{ActionKind, ActionOutcome, AuditEntry, Mmr, SignedAuditEntry};

const GATEWAY: &str = "tenzro-openshell-e2e";
const AGENT: &str = "did:tenzro:machine:5e2e0a11:0a0b0c0d";
const NODE: &str = "did:tenzro:machine:7a7a7a7a";
const IMAGE: &str = "tee:tpm:8c1f";
const SERVICE: &str = "http://host.openshell.internal:4021";

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdk/fixtures/openshell/vectors.json")
}

/// Every check `records::verify_session` makes.
fn verify(
    identity: &AccountPublicKey,
    entries: &[SignedAuditEntry],
) -> Result<Vec<AuditEntry>, String> {
    let mut prev = [0u8; 32];
    let mut out = Vec::new();
    for (i, signed) in entries.iter().enumerate() {
        let entry = signed.entry()?;
        let signature: RecordSignature =
            serde_json::from_slice(&signed.signature).map_err(|e| e.to_string())?;
        signature
            .verify(identity, &signed.body, entry.at_ms)
            .map_err(|e| format!("entry {i}: {e}"))?;
        if entry.seq != i as u64 {
            return Err(format!("entry {i} is numbered {}", entry.seq));
        }
        if entry.prev != prev {
            return Err(format!("entry {i} does not chain to the entry before it"));
        }
        prev = signed.leaf_hash();
        out.push(entry);
    }
    Ok(out)
}

fn root(entries: &[SignedAuditEntry]) -> String {
    hex::encode(Mmr::from_leaves(entries.iter().map(SignedAuditEntry::leaf_hash)).root())
}

fn payments(entries: &[AuditEntry]) -> Vec<Value> {
    entries
        .iter()
        .filter_map(|e| {
            let (rail, target) = match e.kind {
                ActionKind::Spend => {
                    let (rail, target) = e.action.split_once(' ')?;
                    (rail.to_string(), target.to_string())
                }
                ActionKind::ModelCall if e.linked_tx.is_some() => {
                    ("inference".to_string(), e.action.clone())
                }
                _ => return None,
            };
            Some(json!({
                "seq": e.seq, "at_ms": e.at_ms, "rail": rail, "target": target,
                "outcome": e.outcome, "linked_tx": e.linked_tx,
            }))
        })
        .collect()
}

fn from_json(v: &Value) -> (AccountPublicKey, Vec<SignedAuditEntry>) {
    (
        serde_json::from_value(v["identity"].clone()).unwrap(),
        serde_json::from_value(v["entries"].clone()).unwrap(),
    )
}

fn decide(
    log: &RecordLog,
    session: &str,
    kind: ActionKind,
    action: &str,
    outcome: ActionOutcome,
    linked: Option<&str>,
) {
    log.record(Decision {
        session,
        agent: AGENT,
        kind,
        action,
        outcome,
        detail: action.as_bytes(),
        linked_tx: linked.map(str::to_string),
    })
    .unwrap();
}

fn record_log(identity: &Arc<TestAccountSigner>) -> RecordLog {
    let signer = ImmediateRecordSigner::new(identity.clone());
    RecordLog::new(Arc::new(signer), Some(IMAGE.into()))
        .with_gateway(GATEWAY)
        .with_node(NODE)
}

/// Writes `sdk/fixtures/openshell/vectors.json`: sessions this crate's
/// `RecordLog` signs under test identities, and the tamperings a verifier
/// refuses.
fn write() {
    let refused = |r: &str| ActionOutcome::Refused(r.to_string());
    // One serving node whose identity holds ML-DSA-65 and SLH-DSA-SHAKE-192s
    // keys, and one whose identity holds ML-DSA-65 alone.
    let both = Arc::new(TestAccountSigner::with_slh_dsa(9));
    let alone = Arc::new(TestAccountSigner::new(7));
    let other = TestAccountSigner::new(8);
    let sb = "sb-e2e";
    let log = record_log(&both);
    decide(&log, sb, ActionKind::GrantUse, "sandbox create", ActionOutcome::Allowed, None);
    decide(
        &log,
        sb,
        ActionKind::Egress,
        "host.openshell.internal:4021 GET /report",
        ActionOutcome::Allowed,
        None,
    );
    decide(&log, sb, ActionKind::ToolCall, "search", ActionOutcome::Allowed, None);
    decide(
        &log,
        sb,
        ActionKind::Spend,
        &format!("x402 {SERVICE}/report"),
        ActionOutcome::Allowed,
        Some("x402-challenge-1"),
    );
    decide(
        &log,
        sb,
        ActionKind::Spend,
        &format!("x402 {SERVICE}/dear"),
        refused("outside the agent's approved terms: per-transaction limit"),
        None,
    );
    decide(&log, sb, ActionKind::GrantUse, "sandbox.policy", refused("agent revoked"), None);
    let sandbox = log.entries(sb);

    let alog = record_log(&both);
    decide(
        &alog,
        AGENT,
        ActionKind::ModelCall,
        "tenzro/e2e",
        ActionOutcome::Allowed,
        Some("9f2c00aa"),
    );
    decide(&alog, AGENT, ActionKind::GrantUse, "tenzro/e2e", refused("agent revoked"), None);
    let agent = alog.entries(AGENT);

    let plog = record_log(&alone);
    decide(
        &plog,
        "sb-ml",
        ActionKind::Egress,
        "host.openshell.internal:4021 GET /report",
        ActionOutcome::Allowed,
        None,
    );
    decide(
        &plog,
        "sb-ml",
        ActionKind::Spend,
        &format!("x402 {SERVICE}/report"),
        ActionOutcome::Allowed,
        Some("x402-challenge-2"),
    );
    let ml_only = plog.entries("sb-ml");

    let session = |name: &str, id: &AccountPublicKey, session: &str, entries: &[SignedAuditEntry]| {
        let decoded = verify(id, entries).unwrap();
        json!({
            "name": name,
            "identity": serde_json::to_value(id).unwrap(),
            "gateway": GATEWAY,
            "session": session,
            "entries": entries,
            "expect": {
                "session_id": hex::encode(RecordLog::session_id_on(GATEWAY, session)),
                "agent": AGENT,
                "count": entries.len(),
                "root": root(entries),
                "kinds": decoded.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
                "image": IMAGE,
                "payments": payments(&decoded),
            },
        })
    };
    let mut altered = sandbox.clone();
    let mut e = altered[1].entry().unwrap();
    e.outcome = refused("x");
    altered[1].body = serde_json::to_vec(&e).unwrap();
    let mut dropped = sandbox.clone();
    dropped.remove(1);
    let mut swapped = agent.clone();
    swapped.swap(0, 1);
    let refusal = |name: &str, id: &AccountPublicKey, entries: &[SignedAuditEntry], error: &str| {
        let got = verify(id, entries).unwrap_err();
        json!({
            "name": name,
            "identity": serde_json::to_value(id).unwrap(),
            "entries": entries,
            "error": error,
            "crate_error": got,
        })
    };
    let receipt = B64.encode(serde_json::to_vec(&agent[0]).unwrap());
    let vectors = json!({
        "about": "Sessions signed by tenzro-openshell RecordLog under test keys, and tamperings every SDK verifier refuses. Errors are the substring each SDK reports.",
        "session_ids": [
            {"gateway": GATEWAY, "session": "sb-e2e", "session_id": hex::encode(RecordLog::session_id_on(GATEWAY, "sb-e2e"))},
            {"gateway": "default", "session": AGENT, "session_id": hex::encode(RecordLog::session_id_on("default", AGENT))},
        ],
        "sessions": [
            session("sandbox, ML-DSA-65 + SLH-DSA-SHAKE-192s identity", both.public_key(), sb, &sandbox),
            session("agent, ML-DSA-65 + SLH-DSA-SHAKE-192s identity", both.public_key(), AGENT, &agent),
            session("sandbox, ML-DSA-65 identity", alone.public_key(), "sb-ml", &ml_only),
        ],
        "receipt": {
            "header": receipt,
            "identity": serde_json::to_value(both.public_key()).unwrap(),
            "expect": {"kind": "model_call", "action": "tenzro/e2e", "linked_tx": "9f2c00aa"},
        },
        "refusals": [
            refusal("an altered body", both.public_key(), &altered, "does not verify"),
            refusal("a dropped entry", both.public_key(), &dropped, "is numbered"),
            refusal("reordered entries", both.public_key(), &swapped, "is numbered"),
            refusal("another identity", other.public_key(), &sandbox, "does not verify"),
            refusal("an ML-DSA-65 identity's session under another identity", both.public_key(), &ml_only, "does not verify"),
        ],
    });
    std::fs::write(path(), serde_json::to_string_pretty(&vectors).unwrap() + "\n").unwrap();
}

#[test]
fn the_sdk_vectors_verify_with_the_crate_verifier() {
    if std::env::var("TENZRO_OPENSHELL_VECTORS").as_deref() == Ok("write") {
        write();
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    for s in v["sessions"].as_array().unwrap() {
        let (id, entries) = from_json(s);
        let decoded =
            verify(&id, &entries).unwrap_or_else(|e| panic!("{}: {e}", s["name"]));
        let x = &s["expect"];
        assert_eq!(root(&entries), x["root"].as_str().unwrap());
        assert_eq!(decoded.len() as u64, x["count"].as_u64().unwrap());
        assert_eq!(
            serde_json::to_value(payments(&decoded)).unwrap(),
            x["payments"]
        );
        let sid = hex::encode(RecordLog::session_id_on(
            s["gateway"].as_str().unwrap(),
            s["session"].as_str().unwrap(),
        ));
        assert!(
            decoded
                .iter()
                .all(|e| hex::encode(e.session_id) == sid && e.agent == x["agent"])
        );
        assert_eq!(sid, x["session_id"].as_str().unwrap());
        for e in decoded.iter().filter(|e| e.kind == ActionKind::ToolCall) {
            assert_eq!(e.call.as_ref().unwrap().surface, "openshell");
        }
    }
    for c in v["session_ids"].as_array().unwrap() {
        let sid = RecordLog::session_id_on(
            c["gateway"].as_str().unwrap(),
            c["session"].as_str().unwrap(),
        );
        assert_eq!(hex::encode(sid), c["session_id"].as_str().unwrap());
    }
    let r = &v["receipt"];
    let entry: SignedAuditEntry =
        serde_json::from_slice(&B64.decode(r["header"].as_str().unwrap()).unwrap()).unwrap();
    let id: AccountPublicKey = serde_json::from_value(r["identity"].clone()).unwrap();
    let sig: RecordSignature = serde_json::from_slice(&entry.signature).unwrap();
    let decoded = entry.entry().unwrap();
    sig.verify(&id, &entry.body, decoded.at_ms).unwrap();
    assert_eq!(decoded.kind.as_str(), r["expect"]["kind"]);
    for c in v["refusals"].as_array().unwrap() {
        let (id, entries) = from_json(c);
        assert!(
            verify(&id, &entries).is_err(),
            "{} verified",
            c["name"]
        );
    }
}
