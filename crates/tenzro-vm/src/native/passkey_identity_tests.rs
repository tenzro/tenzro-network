//! A person registers their identity on chain, bound to their smart account,
//! with the ML-DSA-65 signature of the key their passkey unlocks and the
//! SLH-DSA signature of the key the registration names; the identity then
//! answers for agents bonded from that account. The passkey itself signs
//! nothing the chain accepts.

use super::*;
use crate::VmConfig;
use crate::VmType;
use crate::state_adapter::StateAdapter;
use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountSigner as _, SignatureContext};
use tenzro_types::account_signature::AccountSignature;
use tenzro_types::identity::{RegisterIdentityPayload, RegistrationProof};

const CHAIN: u64 = 1337;
const TNZO: u128 = 1_000_000_000_000_000_000;

fn did_of(person: &TestAccountSigner) -> String {
    format!(
        "did:tenzro:human:{}",
        tenzro_types::did_derivation::human_id(&person.public_key().ml_dsa)
    )
}

/// A smart account address in its 32-byte slot: 20 bytes, zero padded.
fn smart_account(tag: u8) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..20].copy_from_slice(&[tag; 20]);
    a
}

/// The registration a person's enrolment submits, unsigned.
fn payload(person: &TestAccountSigner, wallet: [u8; 32]) -> RegisterIdentityPayload {
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert(
        "smart_account_address".to_string(),
        format!("0x{}", hex::encode(&wallet[..20])),
    );
    RegisterIdentityPayload {
        did: did_of(person),
        identity_type: "human".to_string(),
        display_name: "Passkey User".to_string(),
        controller_pubkey: person.public_key().ml_dsa.clone(),
        key_type: "ML-DSA-65".to_string(),
        wallet_id: format!("0x{}", hex::encode(&wallet[..20])),
        wallet_address: Address::new(wallet),
        slh_dsa_verifying_key: person
            .public_key()
            .slh_dsa
            .clone()
            .expect("a signer with an SLH-DSA key"),
        metadata,
        proof: RegistrationProof::Hardware {
            signature: AccountSignature::new(Vec::new()),
        },
    }
}

/// The SLH-DSA leg of `signer` over `message` under `context`.
fn slh_dsa_leg(signer: &TestAccountSigner, context: SignatureContext, message: &[u8]) -> Vec<u8> {
    signer
        .sign(context, message)
        .unwrap()
        .slh_dsa
        .expect("a signer with an SLH-DSA key")
}

/// Signs the registration: the ML-DSA-65 signature of `ml_dsa_signer` over
/// the registration statement and the SLH-DSA signature of `slh_dsa_signer`
/// over the same statement.
fn sign(
    p: &mut RegisterIdentityPayload,
    ml_dsa_signer: &TestAccountSigner,
    slh_dsa_signer: &TestAccountSigner,
) {
    let statement = tenzro_types::identity::registration_statement(p);
    p.proof = RegistrationProof::Hardware {
        signature: AccountSignature::with_slh_dsa(
            ml_dsa_signer.sign_ml_dsa(SignatureContext::IdentityRegistration, &statement),
            slh_dsa_leg(
                slh_dsa_signer,
                SignatureContext::IdentityRegistration,
                &statement,
            ),
        ),
    };
}

/// A WebAuthn assertion by the P-256 key of `person` whose challenge is
/// `challenge`: authenticator data (user present and verified), client data
/// and the P-256 signature over both, as one byte string.
fn webauthn_assertion(person: &TestAccountSigner, challenge: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut authenticator_data = Sha256::digest(b"tenzro.network").to_vec();
    authenticator_data.push(0x05);
    authenticator_data.extend_from_slice(&1u32.to_be_bytes());
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://tenzro.network"}}"#,
        hex::encode(challenge)
    );
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let signature = person.sign_external(&signed).unwrap();
    [
        authenticator_data,
        client_data.into_bytes(),
        signature,
    ]
    .concat()
}

async fn send(
    state: &mut StateAdapter,
    from: &[u8],
    selector: [u8; 4],
    body: Vec<u8>,
) -> Result<bool> {
    let ex = NativeExecutor::new(VmConfig::default()).unwrap();
    let mut data = selector.to_vec();
    data.extend(body);
    let mut t = VmTransaction::new(
        from.to_vec(),
        None,
        0,
        data,
        5_000_000,
        0,
        state.get_nonce(from),
        VmType::Tenzro,
        CHAIN,
    );
    t.block_timestamp_ms = Some(1_000);
    ex.execute_transaction(&t, state).await.map(|r| r.success)
}

async fn register(state: &mut StateAdapter, p: &RegisterIdentityPayload) -> Result<bool> {
    // The node relays the registration from its own account.
    state.set_balance(&[0x0E; 32], TNZO);
    send(
        state,
        &[0x0E; 32],
        SELECTOR_IDENTITY_REGISTER,
        serde_json::to_vec(p).unwrap(),
    )
    .await
}

/// An agent DID delegated under `root_did`.
fn agent_under(root_did: &str) -> String {
    let root = root_did.rsplit(':').next().unwrap();
    format!(
        "did:tenzro:machine:{root}:{}",
        tenzro_types::did_derivation::delegated_machine_id(root, b"agent device key")
    )
}

#[tokio::test]
async fn a_person_is_registered_on_chain_with_their_smart_account() {
    let person = TestAccountSigner::with_slh_dsa(41);
    let wallet = smart_account(0xA1);
    let mut state = StateAdapter::new();
    let mut p = payload(&person, wallet);
    sign(&mut p, &person, &person);
    assert!(
        register(&mut state, &p)
            .await
            .expect("the registration executes")
    );
    assert_eq!(identity_did_of(&state, &wallet), Some(did_of(&person)));
}

#[tokio::test]
async fn the_registered_person_bonds_an_agent_delegated_under_them() {
    let person = TestAccountSigner::with_slh_dsa(42);
    let wallet = smart_account(0xA2);
    let mut state = StateAdapter::new();
    let mut p = payload(&person, wallet);
    sign(&mut p, &person, &person);
    assert!(
        register(&mut state, &p)
            .await
            .expect("the registration executes")
    );

    state.set_balance(&wallet, 5 * TNZO);
    let did = did_of(&person);
    let bond = serde_json::json!({
        "agent_did": agent_under(&did), "controller_did": did, "amount": TNZO,
    });
    let bonded = send(
        &mut state,
        &wallet,
        SELECTOR_POST_AGENT_BOND,
        serde_json::to_vec(&bond).unwrap(),
    )
    .await;
    assert!(matches!(bonded, Ok(true)), "{bonded:?}");
}

#[tokio::test]
async fn a_second_identity_for_the_same_wallet_is_refused() {
    let first = TestAccountSigner::with_slh_dsa(43);
    let second = TestAccountSigner::with_slh_dsa(44);
    let wallet = smart_account(0xA3);
    let mut state = StateAdapter::new();
    let mut p = payload(&first, wallet);
    sign(&mut p, &first, &first);
    assert!(
        register(&mut state, &p)
            .await
            .expect("the registration executes")
    );

    let mut q = payload(&second, wallet);
    sign(&mut q, &second, &second);
    let refused = register(&mut state, &q).await;
    assert!(
        matches!(&refused, Err(e) if e.to_string().contains("already bound to another identity")),
        "{refused:?}"
    );
    assert_eq!(identity_did_of(&state, &wallet), Some(did_of(&first)));
}

#[tokio::test]
async fn an_invalid_ml_dsa_signature_or_slh_dsa_leg_is_refused() {
    let person = TestAccountSigner::with_slh_dsa(45);
    let stranger = TestAccountSigner::with_slh_dsa(46);
    let wallet = smart_account(0xA4);
    let mut state = StateAdapter::new();

    // The ML-DSA-65 signature is by another key.
    let mut p = payload(&person, wallet);
    sign(&mut p, &stranger, &person);
    assert!(register(&mut state, &p).await.is_err());

    // The signatures were made for another registration statement.
    let mut p = payload(&person, wallet);
    sign(&mut p, &person, &person);
    p.display_name = "Someone Else".to_string();
    assert!(register(&mut state, &p).await.is_err());

    // The SLH-DSA leg is not by the key the registration names.
    let mut p = payload(&person, wallet);
    sign(&mut p, &person, &stranger);
    assert!(register(&mut state, &p).await.is_err());

    assert_eq!(identity_did_of(&state, &wallet), None);
}

/// A passkey is a login device: neither its WebAuthn assertion nor a bare
/// P-256 signature stands in for the ML-DSA-65 signature of a registration,
/// even beside a valid SLH-DSA leg.
#[tokio::test]
async fn a_passkey_assertion_or_p256_signature_registers_nothing() {
    let person = TestAccountSigner::with_slh_dsa(51);
    let wallet = smart_account(0xA8);
    let mut state = StateAdapter::new();
    let unsigned = payload(&person, wallet);
    let statement = tenzro_types::identity::registration_statement(&unsigned);
    let slh_dsa = slh_dsa_leg(&person, SignatureContext::IdentityRegistration, &statement);

    for classical in [
        webauthn_assertion(&person, &statement),
        person.sign_external(&statement).unwrap(),
    ] {
        let mut p = unsigned.clone();
        p.proof = RegistrationProof::Hardware {
            signature: AccountSignature::with_slh_dsa(classical.clone(), slh_dsa.clone()),
        };
        assert!(register(&mut state, &p).await.is_err());
        let mut p = unsigned.clone();
        p.proof = RegistrationProof::Hardware {
            signature: AccountSignature::new(classical),
        };
        assert!(register(&mut state, &p).await.is_err());
    }
    assert_eq!(identity_did_of(&state, &wallet), None);

    // The same registration with the ML-DSA-65 signature is accepted.
    let mut p = unsigned;
    sign(&mut p, &person, &person);
    assert!(register(&mut state, &p).await.unwrap());
}

/// The person's approval of `target` under `op`: the ML-DSA-65 signature of
/// `signer` over the custody challenge, with the SLH-DSA leg of
/// `slh_dsa_signer` when given.
fn approval(
    state: &StateAdapter,
    op: &[u8],
    target: &[u8],
    signer: &TestAccountSigner,
    slh_dsa_signer: Option<&TestAccountSigner>,
) -> tenzro_types::agent_terms::AgentTermsApproval {
    let nonce = [5u8; 16];
    let account = vec![1u8; 32];
    let digest = tenzro_types::agent_terms::custody_challenge_digest(
        network_chain_id(state),
        &account,
        op,
        target,
        &nonce,
    );
    let ml_dsa = signer.sign_ml_dsa(SignatureContext::AccountOwner, &digest);
    let signature = match slh_dsa_signer {
        Some(s) => AccountSignature::with_slh_dsa(
            ml_dsa,
            slh_dsa_leg(s, SignatureContext::AccountOwner, &digest),
        ),
        None => AccountSignature::new(ml_dsa),
    };
    tenzro_types::agent_terms::AgentTermsApproval {
        account,
        nonce,
        root_public_key: signer.public_key().ml_dsa.clone(),
        signature,
    }
}

#[tokio::test]
async fn the_registration_enrols_the_persons_slh_dsa_key_in_state() {
    let person = TestAccountSigner::with_slh_dsa(47);
    let wallet = smart_account(0xA5);
    let mut state = StateAdapter::new();
    assert_eq!(
        crate::account_keys::enrolled_slh_dsa_key(&state, &person.public_key().ml_dsa),
        None
    );
    let mut p = payload(&person, wallet);
    sign(&mut p, &person, &person);
    assert!(
        register(&mut state, &p)
            .await
            .expect("the registration executes")
    );
    assert_eq!(
        crate::account_keys::enrolled_slh_dsa_key(&state, &person.public_key().ml_dsa),
        person.public_key().slh_dsa.clone(),
        "the SLH-DSA key the registration names is the key enrolled for the account"
    );
}

#[tokio::test]
async fn once_registered_an_approval_needs_both_legs_by_the_enrolled_keys() {
    let person = TestAccountSigner::with_slh_dsa(48);
    let stranger = TestAccountSigner::with_slh_dsa(49);
    let wallet = smart_account(0xA6);
    let mut state = StateAdapter::new();
    let mut p = payload(&person, wallet);
    sign(&mut p, &person, &person);
    assert!(
        register(&mut state, &p)
            .await
            .expect("the registration executes")
    );

    let did = did_of(&person);
    let op = tenzro_types::agent_terms::OP_DELEGATE_AGENT;
    let target = b"terms of the agent".as_slice();
    let verify = |a: &tenzro_types::agent_terms::AgentTermsApproval| {
        agent_terms::verify_root_approval(&state, &did, op, target, a, 1_000)
    };

    let both = verify(&approval(&state, op, target, &person, Some(&person)));
    assert!(both.is_ok(), "{both:?}");

    let ml_dsa_only = verify(&approval(&state, op, target, &person, None));
    assert!(
        ml_dsa_only.is_err(),
        "the ML-DSA-65 signature alone no longer approves once the SLH-DSA key is enrolled"
    );

    let other_leg = verify(&approval(&state, op, target, &person, Some(&stranger)));
    assert!(
        other_leg.is_err(),
        "an SLH-DSA leg by another key is refused"
    );

    // A passkey assertion over the custody challenge approves nothing, with
    // or without the SLH-DSA leg.
    let mut asserted = approval(&state, op, target, &person, Some(&person));
    let digest = tenzro_types::agent_terms::custody_challenge_digest(
        network_chain_id(&state),
        &asserted.account,
        op,
        target,
        &asserted.nonce,
    );
    asserted.signature.ml_dsa = webauthn_assertion(&person, &digest);
    assert!(verify(&asserted).is_err(), "a WebAuthn assertion is not authority");
    asserted.signature.slh_dsa = None;
    assert!(verify(&asserted).is_err());
}

#[tokio::test]
async fn a_registration_without_the_slh_dsa_leg_is_refused_and_enrols_nothing() {
    let person = TestAccountSigner::with_slh_dsa(50);
    let wallet = smart_account(0xA7);
    let mut state = StateAdapter::new();
    let mut p = payload(&person, wallet);
    let statement = tenzro_types::identity::registration_statement(&p);
    p.proof = RegistrationProof::Hardware {
        signature: AccountSignature::new(
            person.sign_ml_dsa(SignatureContext::IdentityRegistration, &statement),
        ),
    };
    assert!(register(&mut state, &p).await.is_err());
    assert_eq!(identity_did_of(&state, &wallet), None);
    assert_eq!(
        crate::account_keys::enrolled_slh_dsa_key(&state, &person.public_key().ml_dsa),
        None,
        "a key no leg has proven is never enrolled"
    );
}
