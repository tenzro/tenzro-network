//! An account is named by its ML-DSA-65 key and signs with it alone: no
//! P-256 signature and no passkey assertion spends. An account may enroll an
//! SLH-DSA-SHAKE-192s key in state; from then on its signature needs that
//! leg too, and the enrolled key is the only one the leg verifies against.

use tenzro_crypto::account_signature::testing::TestAccountSigner;
use tenzro_crypto::account_signature::{AccountSignature, AccountSigner, SignatureContext};
use tenzro_vm::account_keys::{enrolled_slh_dsa_key, set_enrolled_slh_dsa_key};
use tenzro_vm::traits::VmState;
use tenzro_vm::{MultiVmRuntime, StateAdapter, VmConfig, VmTransaction, VmType};

const ONE_TNZO: u128 = 1_000_000_000_000_000_000;

fn digest(nonce: u64) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[..8].copy_from_slice(&nonce.to_le_bytes());
    d[8] = 0x5a;
    d
}

fn transfer(
    from: &[u8],
    public_key: &[u8],
    to: &[u8],
    nonce: u64,
    sig: AccountSignature,
) -> VmTransaction {
    let mut tx = VmTransaction::new(
        from.to_vec(),
        Some(to.to_vec()),
        ONE_TNZO,
        Vec::new(),
        21_000,
        1_000_000_000,
        nonce,
        VmType::Tenzro,
        VmConfig::default().chain_id,
    )
    .with_block_timestamp_ms(chrono::Utc::now().timestamp_millis());
    tx.signature = Some(sig);
    tx.public_key = Some(public_key.to_vec());
    tx.signing_digest = Some(digest(nonce).to_vec());
    tx.valid_until_ms = Some(tenzro_types::primitives::Timestamp::now().0 + 60_000);
    tx
}

fn sign(signer: &TestAccountSigner, nonce: u64) -> AccountSignature {
    signer
        .sign(SignatureContext::Transaction, &digest(nonce))
        .unwrap()
}

/// A victim with an SLH-DSA key enrolled, funded.
fn enrolled_victim(state: &mut StateAdapter) -> (TestAccountSigner, Vec<u8>) {
    let victim = TestAccountSigner::with_slh_dsa(7);
    let account = victim.address().as_bytes().to_vec();
    let pk = victim.public_key().clone();
    let mut changes = Vec::new();
    set_enrolled_slh_dsa_key(state, &pk.ml_dsa, pk.slh_dsa.clone().unwrap(), &mut changes);
    state.set_balance(&account, 10 * ONE_TNZO);
    (victim, account)
}

fn succeeded(r: &tenzro_vm::Result<tenzro_vm::ExecutionResult>) -> bool {
    matches!(r, Ok(x) if x.success)
}

/// A WebAuthn assertion by the P-256 key of `signer` whose challenge is
/// `challenge`: authenticator data (user present and verified), client data
/// and the P-256 signature over both, as one byte string.
fn webauthn_assertion(signer: &TestAccountSigner, challenge: &[u8]) -> Vec<u8> {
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
    let signature = signer.sign_external(&signed).unwrap();
    [authenticator_data, client_data.into_bytes(), signature].concat()
}

#[test]
fn the_account_address_derives_from_the_ml_dsa_65_key() {
    use sha2::{Digest, Sha256};
    use tenzro_crypto::account_signature::{account_address, controls_account};
    let signer = TestAccountSigner::new(5);
    let key = signer.public_key().ml_dsa.clone();
    assert_eq!(key.len(), 1952);

    let mut h = Sha256::new();
    h.update(b"tenzro/account");
    h.update([0x03]);
    h.update(&key);
    let expected = h.finalize();
    let address = signer.address();
    assert_eq!(&address.as_bytes()[..20], &expected[..20]);
    assert_eq!(&account_address(&key).as_bytes()[..20], &expected[..20]);
    assert!(controls_account(&key, address.as_bytes()));

    // The SLH-DSA key an account may hold beside it does not change the address.
    assert_eq!(TestAccountSigner::with_slh_dsa(5).address(), address);

    // Another ML-DSA-65 key names another account, and a P-256 key names none.
    let other = TestAccountSigner::new(6);
    assert_ne!(other.address(), address);
    assert!(!controls_account(&other.public_key().ml_dsa, address.as_bytes()));
    let p256 = signer.external_public_key();
    assert_eq!(p256.len(), 64);
    assert!(!controls_account(p256, address.as_bytes()));
    assert!(!controls_account(p256, account_address(p256).as_bytes()));
}

/// A new account spends with its ML-DSA-65 signature, with nothing enrolled
/// first; a P-256 key or signature, or a passkey assertion, spends nothing.
#[tokio::test]
async fn a_transaction_signed_with_a_p256_key_or_a_passkey_assertion_is_refused() {
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let mut state = StateAdapter::new();
    let signer = TestAccountSigner::new(11);
    let account = signer.address().as_bytes().to_vec();
    let to = vec![0x43u8; 20];
    state.set_balance(&account, 10 * ONE_TNZO);

    let ml_dsa_key = signer.public_key().ml_dsa.clone();
    let p256_key = signer.external_public_key().to_vec();
    let p256_signature = signer.sign_external(&digest(0)).unwrap();
    let assertion = webauthn_assertion(&signer, &digest(0));
    let refused = [
        // A P-256 signature under the account's ML-DSA-65 key.
        (ml_dsa_key.clone(), p256_signature.clone()),
        // A P-256 key with its own, valid, P-256 signature.
        (p256_key.clone(), p256_signature),
        // A passkey assertion, under either key.
        (ml_dsa_key.clone(), assertion.clone()),
        (p256_key, assertion),
    ];
    for (public_key, signature) in refused {
        let tx = transfer(&account, &public_key, &to, 0, AccountSignature::new(signature));
        assert!(!succeeded(&runtime.execute_transaction(&tx, &mut state).await));
        assert_eq!(state.get_balance(&to), 0);
        assert_eq!(state.get_balance(&account), 10 * ONE_TNZO);
    }

    let n = state.get_nonce(&account);
    let tx = transfer(&account, &ml_dsa_key, &to, n, sign(&signer, n));
    let r = runtime.execute_transaction(&tx, &mut state).await;
    assert!(succeeded(&r), "{r:?}");
    assert_eq!(state.get_balance(&to), ONE_TNZO);
}

#[tokio::test]
async fn the_ml_dsa_key_alone_cannot_spend_an_account_that_enrolled_an_slh_dsa_key() {
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let mut state = StateAdapter::new();
    let (victim, account) = enrolled_victim(&mut state);
    let to = vec![0x44u8; 20];

    // The thief holds the victim's ML-DSA-65 key (same seed) and nothing else.
    let thief = TestAccountSigner::new(7);
    assert_eq!(thief.public_key().ml_dsa, victim.public_key().ml_dsa);
    let stripped = sign(&thief, 0);
    assert!(stripped.slh_dsa.is_none());
    let tx = transfer(&account, &thief.public_key().ml_dsa, &to, 0, stripped);
    assert!(runtime.execute_transaction(&tx, &mut state).await.is_err());
    assert_eq!(state.get_balance(&account), 10 * ONE_TNZO);
    assert_eq!(state.get_balance(&to), 0);
    assert_eq!(state.get_nonce(&account), 0);

    // An SLH-DSA leg under the thief's own SLH-DSA key is refused too: only
    // the key enrolled in state counts.
    let foreign = sign(&TestAccountSigner::with_slh_dsa(9), 0);
    let mut grafted = sign(&thief, 0);
    grafted.slh_dsa = foreign.slh_dsa;
    assert!(grafted.slh_dsa.is_some());
    let tx = transfer(&account, &thief.public_key().ml_dsa, &to, 0, grafted);
    assert!(runtime.execute_transaction(&tx, &mut state).await.is_err());
    assert_eq!(state.get_balance(&to), 0);

    // The SLH-DSA leg without the ML-DSA-65 signature spends nothing.
    let mut slh_dsa_only = sign(&victim, 0);
    slh_dsa_only.ml_dsa = Vec::new();
    let tx = transfer(&account, &victim.public_key().ml_dsa, &to, 0, slh_dsa_only);
    assert!(!succeeded(&runtime.execute_transaction(&tx, &mut state).await));
    assert_eq!(state.get_balance(&to), 0);

    // The victim, holding both keys, spends.
    let n = state.get_nonce(&account);
    let tx = transfer(&account, &victim.public_key().ml_dsa, &to, n, sign(&victim, n));
    assert!(
        runtime
            .execute_transaction(&tx, &mut state)
            .await
            .unwrap()
            .success
    );
    assert_eq!(state.get_balance(&to), ONE_TNZO);
}

#[tokio::test]
async fn an_account_spends_with_ml_dsa_alone_until_it_enrolls_an_slh_dsa_key() {
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let signer = TestAccountSigner::with_slh_dsa(3);
    let ml_dsa_alone = TestAccountSigner::new(3);
    let account = signer.address().as_bytes().to_vec();
    let key = signer.public_key().ml_dsa.clone();
    let to = vec![0x46u8; 20];
    let mut state = StateAdapter::new();
    state.set_balance(&account, 10 * ONE_TNZO);

    // Nothing is enrolled: the ML-DSA-65 signature spends, and a leg under an
    // SLH-DSA key the account never enrolled is refused.
    let mut probe = state.fork();
    let tx = transfer(&account, &key, &to, 0, sign(&signer, 0));
    assert!(!succeeded(&runtime.execute_transaction(&tx, &mut probe).await));
    assert_eq!(probe.get_balance(&to), 0);
    let tx = transfer(&account, &key, &to, 0, sign(&ml_dsa_alone, 0));
    assert!(succeeded(&runtime.execute_transaction(&tx, &mut state).await));
    assert_eq!(state.get_balance(&to), ONE_TNZO);

    // Once enrolled, only both legs spend.
    let enrol = keys_tx(&signer, 1, enrollment(&signer, &signer), sign(&signer, 1));
    assert!(succeeded(
        &runtime.execute_transaction(&enrol, &mut state).await
    ));
    let n = state.get_nonce(&account);
    let tx = transfer(&account, &key, &to, n, sign(&ml_dsa_alone, n));
    assert!(!succeeded(&runtime.execute_transaction(&tx, &mut state).await));
    assert_eq!(state.get_balance(&to), ONE_TNZO);
    let n = state.get_nonce(&account);
    let tx = transfer(&account, &key, &to, n, sign(&signer, n));
    assert!(succeeded(&runtime.execute_transaction(&tx, &mut state).await));
    assert_eq!(state.get_balance(&to), 2 * ONE_TNZO);

    // The same key cannot name another account.
    let other = vec![0x47u8; 32];
    state.set_balance(&other, 10 * ONE_TNZO);
    let tx = transfer(&other, &key, &to, 0, sign(&signer, 0));
    assert!(runtime.execute_transaction(&tx, &mut state).await.is_err());
}

#[tokio::test]
async fn a_transaction_signature_minted_for_another_protocol_is_refused() {
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let mut state = StateAdapter::new();
    let (victim, account) = enrolled_victim(&mut state);
    let to = vec![0x45u8; 20];
    let sig = victim
        .sign(SignatureContext::AgentMessage, &digest(0))
        .unwrap();
    let tx = transfer(&account, &victim.public_key().ml_dsa, &to, 0, sig);
    assert!(runtime.execute_transaction(&tx, &mut state).await.is_err());
    assert_eq!(state.get_balance(&to), 0);
}

/// The operation that enrolls the SLH-DSA key of `slh_dsa` for the account
/// of `owner`, with that key's proof of possession.
fn enrollment(owner: &TestAccountSigner, slh_dsa: &TestAccountSigner) -> Vec<u8> {
    use tenzro_types::account_signature::{AccountKeysOp, slh_dsa_enrollment_message};
    let key = slh_dsa.public_key().slh_dsa.clone().unwrap();
    let msg = slh_dsa_enrollment_message(&owner.public_key().account_slot(), &key);
    let possession = slh_dsa
        .sign(SignatureContext::SlhDsaKeyEnrollment, &msg)
        .unwrap()
        .slh_dsa
        .unwrap();
    let op = AccountKeysOp::EnrollSlhDsaKey {
        slh_dsa_public_key: key,
        possession,
    };
    let mut data = tenzro_vm::account_keys::SELECTOR_ACCOUNT_KEYS.to_vec();
    data.extend_from_slice(&serde_json::to_vec(&op).unwrap());
    data
}

fn keys_tx(
    owner: &TestAccountSigner,
    nonce: u64,
    data: Vec<u8>,
    sig: AccountSignature,
) -> VmTransaction {
    let mut tx = transfer(
        owner.address().as_bytes(),
        &owner.public_key().ml_dsa,
        tenzro_vm::native::SYSTEM_ADDRESS.as_slice(),
        nonce,
        sig,
    );
    tx.value = 0;
    tx.data = data;
    tx.gas_limit = 200_000;
    tx
}

#[tokio::test]
async fn enrolling_an_slh_dsa_key_takes_both_legs_and_rotating_it_takes_the_old_one() {
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let mut state = StateAdapter::new();
    let owner = TestAccountSigner::with_slh_dsa(21);
    let ml_dsa_alone = TestAccountSigner::new(21);
    let account = owner.address().as_bytes().to_vec();
    let key = owner.public_key().ml_dsa.clone();
    state.set_balance(&account, 10 * ONE_TNZO);

    // A refused operation still consumes its nonce, so each attempt signs the
    // account's next one.

    // The ML-DSA-65 key alone cannot enroll: the key being enrolled signs too.
    let n = state.get_nonce(&account);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, enrollment(&owner, &owner), sign(&ml_dsa_alone, n)),
            &mut state,
        )
        .await;
    assert!(!succeeded(&r));
    assert!(enrolled_slh_dsa_key(&state, &key).is_none());

    // A proof of possession by another key does not enroll this one.
    let other = TestAccountSigner::with_slh_dsa(22);
    let real = enrollment(&owner, &other);
    let mut forged = real[..4].to_vec();
    let mut op: serde_json::Value =
        serde_json::from_slice(&enrollment(&owner, &owner)[4..]).unwrap();
    let other_op: serde_json::Value = serde_json::from_slice(&real[4..]).unwrap();
    assert!(other_op["enroll_slh_dsa_key"]["possession"].is_string());
    op["enroll_slh_dsa_key"]["possession"] = other_op["enroll_slh_dsa_key"]["possession"].clone();
    forged.extend_from_slice(&serde_json::to_vec(&op).unwrap());
    let n = state.get_nonce(&account);
    assert!(!succeeded(
        &runtime
            .execute_transaction(&keys_tx(&owner, n, forged, sign(&owner, n)), &mut state)
            .await
    ));
    assert!(enrolled_slh_dsa_key(&state, &key).is_none());

    // Both legs, the second by the key being enrolled.
    let n = state.get_nonce(&account);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, enrollment(&owner, &owner), sign(&owner, n)),
            &mut state,
        )
        .await;
    assert!(succeeded(&r), "{r:?}");
    assert_eq!(
        enrolled_slh_dsa_key(&state, &key),
        owner.public_key().slh_dsa.clone()
    );

    // Rotation signed by the new key alone is refused: it needs the old one.
    let next = TestAccountSigner::with_slh_dsa(23);
    let n = state.get_nonce(&account);
    let mut sig = sign(&owner, n);
    sig.slh_dsa = sign(&next, n).slh_dsa;
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, enrollment(&owner, &next), sig),
            &mut state,
        )
        .await;
    assert!(!succeeded(&r));
    assert_eq!(
        enrolled_slh_dsa_key(&state, &key),
        owner.public_key().slh_dsa.clone()
    );

    // The ML-DSA-65 key alone cannot rotate either.
    let n = state.get_nonce(&account);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, enrollment(&owner, &next), sign(&ml_dsa_alone, n)),
            &mut state,
        )
        .await;
    assert!(!succeeded(&r));

    // ML-DSA-65 plus the enrolled SLH-DSA key rotates.
    let n = state.get_nonce(&account);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, enrollment(&owner, &next), sign(&owner, n)),
            &mut state,
        )
        .await;
    assert!(succeeded(&r), "{r:?}");
    assert_eq!(
        enrolled_slh_dsa_key(&state, &key),
        next.public_key().slh_dsa.clone()
    );
}

/// An account enrolls an SLH-DSA key on a running chain, then rotates it,
/// with no restart. Its balance and nonce carry through every step, and the
/// enrolment still executes against the state it was made in, which is what
/// replaying the chain from genesis does.
#[tokio::test]
async fn an_account_enrolls_an_slh_dsa_key_and_rotates_it_while_its_enrolment_still_verifies() {
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let mut state = StateAdapter::new();
    let owner = TestAccountSigner::with_slh_dsa(31);
    let ml_dsa_alone = TestAccountSigner::new(31);
    let account = owner.address().as_bytes().to_vec();
    let key = owner.public_key().ml_dsa.clone();
    let to = vec![0x55u8; 20];
    state.set_balance(&account, 10 * ONE_TNZO);

    // Before enrolment the ML-DSA-65 key alone spends.
    let before_enrolment = state.fork();
    let mut probe = state.fork();
    let first = transfer(&account, &key, &to, 0, sign(&ml_dsa_alone, 0));
    assert!(succeeded(
        &runtime.execute_transaction(&first, &mut probe).await
    ));
    assert_eq!(probe.get_balance(&to), ONE_TNZO);

    // Enroll the SLH-DSA key.
    let n = state.get_nonce(&account);
    let enrolment_tx = keys_tx(&owner, n, enrollment(&owner, &owner), sign(&owner, n));
    let r = runtime.execute_transaction(&enrolment_tx, &mut state).await;
    assert!(succeeded(&r), "{r:?}");

    // From here the ML-DSA-65 key alone spends nothing; both legs do.
    let n = state.get_nonce(&account);
    let alone = transfer(&account, &key, &to, n, sign(&ml_dsa_alone, n));
    assert!(!succeeded(
        &runtime.execute_transaction(&alone, &mut state).await
    ));
    let n = state.get_nonce(&account);
    let both = transfer(&account, &key, &to, n, sign(&owner, n));
    assert!(succeeded(
        &runtime.execute_transaction(&both, &mut state).await
    ));
    assert_eq!(state.get_balance(&to), ONE_TNZO);

    // Rotate the SLH-DSA key: the old key signs the hand-over, then only
    // the new one verifies.
    let next = TestAccountSigner::with_slh_dsa(32);
    let n = state.get_nonce(&account);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, enrollment(&owner, &next), sign(&owner, n)),
            &mut state,
        )
        .await;
    assert!(succeeded(&r), "{r:?}");
    let with_key = |slh_dsa: &TestAccountSigner, n: u64| {
        let mut sig = sign(&owner, n);
        sig.slh_dsa = sign(slh_dsa, n).slh_dsa;
        transfer(&account, &key, &to, n, sig)
    };
    let n = state.get_nonce(&account);
    assert!(!succeeded(
        &runtime
            .execute_transaction(&with_key(&owner, n), &mut state)
            .await
    ));
    let n = state.get_nonce(&account);
    assert!(succeeded(
        &runtime
            .execute_transaction(&with_key(&next, n), &mut state)
            .await
    ));
    assert_eq!(state.get_balance(&to), 2 * ONE_TNZO);

    // The enrolment, replayed on the state it was made in, executes exactly
    // as it did.
    let mut replay = before_enrolment;
    assert_eq!(replay.get_nonce(&account), 0);
    assert!(succeeded(
        &runtime
            .execute_transaction(&enrolment_tx, &mut replay)
            .await
    ));
    assert_eq!(
        enrolled_slh_dsa_key(&replay, &key),
        owner.public_key().slh_dsa.clone()
    );
    assert_eq!(replay.get_nonce(&account), 1);
}

fn require_slh_dsa_leg() -> Vec<u8> {
    use tenzro_types::account_signature::AccountKeysOp;
    let mut data = tenzro_vm::account_keys::SELECTOR_ACCOUNT_KEYS.to_vec();
    data.extend_from_slice(&serde_json::to_vec(&AccountKeysOp::RequireSlhDsaLeg {}).unwrap());
    data
}

/// An account requires the SLH-DSA leg of every key acting for it, with both
/// legs, once it has a key enrolled, and cannot without one.
#[tokio::test]
async fn an_account_requires_the_slh_dsa_leg_only_once_it_holds_an_slh_dsa_key() {
    use tenzro_vm::account_keys::slh_dsa_required;
    let runtime = MultiVmRuntime::new(VmConfig::default()).await.unwrap();
    let mut state = StateAdapter::new();

    let plain = TestAccountSigner::new(41);
    state.set_balance(plain.address().as_bytes(), 10 * ONE_TNZO);
    let r = runtime
        .execute_transaction(
            &keys_tx(&plain, 0, require_slh_dsa_leg(), sign(&plain, 0)),
            &mut state,
        )
        .await;
    assert!(!succeeded(&r));
    assert!(!slh_dsa_required(&state, plain.address().as_bytes()));

    let (owner, account) = enrolled_victim(&mut state);
    let n = state.get_nonce(&account);
    let stripped = sign(&TestAccountSigner::new(7), n);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, require_slh_dsa_leg(), stripped),
            &mut state,
        )
        .await;
    assert!(!succeeded(&r));
    assert!(!slh_dsa_required(&state, &account));

    let n = state.get_nonce(&account);
    let r = runtime
        .execute_transaction(
            &keys_tx(&owner, n, require_slh_dsa_leg(), sign(&owner, n)),
            &mut state,
        )
        .await;
    assert!(succeeded(&r), "{r:?}");
    assert!(slh_dsa_required(&state, &account));
}
