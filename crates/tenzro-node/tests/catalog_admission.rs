//! A node serves a published model only from a publisher chain state stands
//! behind. Each test is one attack on the catalog a node assembles: an entry
//! from a publisher with no bond, an entry edited after it was signed, one
//! signed by a key that is not the publisher's, and one from a publisher whose
//! identity was revoked. Its own process: the catalog is installed
//! process-wide.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountSigner as _, SignatureContext};
use tenzro_node::catalog_sync::CatalogSync;
use tenzro_trust::TrustLedger;
use tenzro_trust::catalog::CatalogRecord;
use tenzro_trust::proof::{ProofRequest, attach_signature, machine_did, options, signing_digest};

/// A publisher's key, standing in for its TPM.
struct Publisher(TestAccountSigner);

impl Publisher {
    fn new(seed: u8) -> Self {
        Self(TestAccountSigner::new(seed))
    }
    fn public(&self) -> Vec<u8> {
        self.0.public_key().ml_dsa.clone()
    }
    fn did(&self) -> String {
        machine_did(&self.public())
    }
    fn account(&self) -> [u8; 32] {
        tenzro_crypto::account_signature::account_slot(&self.public())
    }
    fn sign(&self, doc: Value) -> Value {
        let opts = options(&ProofRequest {
            signer_did: self.did(),
            public_key: self.public(),
            purpose: "assertionMethod".into(),
            created: "2026-11-01T00:00:00Z".into(),
        });
        let digest = signing_digest(&doc, &opts);
        let sig = self
            .0
            .sign(SignatureContext::Credential, &digest)
            .unwrap()
            .ml_dsa;
        attach_signature(doc, opts, &sig)
    }
    /// This publisher's signed entry for `model`.
    fn entry(&self, model: &str) -> Value {
        self.sign(CatalogRecord::unsigned(
            &self.did(),
            model,
            1,
            Some(&body(model)),
        ))
    }
}

fn body(id: &str) -> Value {
    json!({"model": {"engine": "gguf", "spec": {"id": id, "temperature": 0.7}}, "gated": false})
}

/// A catalog over `ledger` whose chain admits only `bonded` accounts and
/// treats `revoked` DIDs as revoked.
fn sync(ledger: Arc<TrustLedger>, bonded: Vec<[u8; 32]>, revoked: Vec<String>) -> CatalogSync {
    CatalogSync::new(
        ledger,
        Vec::new(),
        Arc::new(move |account: &[u8; 32], _digest: &str| bonded.contains(account)),
        Arc::new(move |did: &str| revoked.iter().any(|r| r == did)),
        tenzro_model::CatalogCell::default(),
    )
}

fn publishers(s: &CatalogSync) -> BTreeSet<String> {
    s.refresh().publishers.into_iter().collect()
}

#[test]
fn a_publisher_without_a_bond_is_not_served() {
    let bonded = Publisher::new(11);
    let unbonded = Publisher::new(12);
    let ledger = Arc::new(TrustLedger::new());
    ledger
        .apply(&bonded.entry("acme-a"))
        .expect("a signed entry");
    ledger
        .apply(&unbonded.entry("acme-b"))
        .expect("a signed entry");
    let s = sync(ledger, vec![bonded.account()], Vec::new());
    assert_eq!(publishers(&s), BTreeSet::from([bonded.did()]));
}

#[test]
fn an_edited_or_forged_entry_never_reaches_the_catalog() {
    let publisher = Publisher::new(13);
    let impostor = Publisher::new(14);
    let ledger = Arc::new(TrustLedger::new());
    let mut edited = publisher.entry("acme-c");
    edited["entry"]["gated"] = json!(true);
    assert!(
        ledger.apply(&edited).is_err(),
        "an entry edited after signing"
    );
    let forged = impostor.sign(CatalogRecord::unsigned(
        &publisher.did(),
        "acme-c",
        1,
        Some(&body("acme-c")),
    ));
    assert!(
        ledger.apply(&forged).is_err(),
        "an entry signed by another key"
    );
    let mut unsigned =
        CatalogRecord::unsigned(&publisher.did(), "acme-c", 1, Some(&body("acme-c")));
    unsigned["proof"] = json!({});
    assert!(ledger.apply(&unsigned).is_err(), "an unsigned entry");
    // Even with both keys bonded, nothing was admitted to serve.
    let s = sync(
        ledger,
        vec![publisher.account(), impostor.account()],
        Vec::new(),
    );
    assert!(publishers(&s).is_empty());
}

#[test]
fn a_revoked_publisher_drops_out() {
    let publisher = Publisher::new(15);
    let ledger = Arc::new(TrustLedger::new());
    ledger
        .apply(&publisher.entry("acme-d"))
        .expect("a signed entry");
    let live = sync(ledger.clone(), vec![publisher.account()], Vec::new());
    assert_eq!(publishers(&live), BTreeSet::from([publisher.did()]));
    let revoked = sync(ledger, vec![publisher.account()], vec![publisher.did()]);
    assert!(publishers(&revoked).is_empty());
}
