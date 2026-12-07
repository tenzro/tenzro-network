//! Whether a DID provably belongs to the key registered with it.
//!
//! The consensus rule for identity registration and every node mirroring a
//! replicated identity ask the same question, so it is answered once, here:
//!
//! - a key-rooted DID (human passkey, machine device key, delegated machine,
//!   institution) must be the DID its controller key derives
//!   ([`tenzro_types::did_derivation`]);
//! - a TPM-attested machine's DID is derived from its attestation key, and
//!   the record carries a quote by that key answering the admission challenge
//!   over the DID and exactly the registered key. Nobody can claim the DID
//!   without the attestation key, and the quote shows the key vouched for the
//!   registered controller key.
//!
//! A passkey public key is not a secret, so derivation alone would let anyone
//! register a victim's DID bound to the victim's own key. That is harmless to
//! the victim (the record names only their key), and it is why the controller
//! key itself must be the key the DID derives from rather than any key the
//! submitter chooses.

use std::collections::BTreeMap;

use crate::tpm_attest::{self, MachineAttestation};

/// Metadata key the TPM admission evidence travels under.
pub const TPM_ATTESTATION_KEY: &str = "tpm_attestation";

/// Metadata key of the endorsement grade recorded at admission (a
/// reputation signal; see [`crate::tpm_attest::EndorsementGrade`]).
pub const TPM_ENDORSEMENT_KEY: &str = "tpm_endorsement";

/// The endorsement grade of `att` against the TPM manufacturer roots the
/// network recognises (PEM), now, as its metadata label.
pub fn endorsement_label(att: &MachineAttestation, roots_pem: &[String]) -> &'static str {
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    match tpm_attest::parse_roots(roots_pem) {
        Ok(roots) => tpm_attest::endorsement_grade(att, &roots, now).as_str(),
        Err(_) => "uncertified",
    }
}

/// Whether the registration is signed by the key it binds, and the DID belongs
/// to that key.
///
/// Three separate questions, all of which must hold:
///
/// 1. the DID derives from `controller_pubkey`, or a TPM quote roots it there
///    ([`registration_binding_holds`]);
/// 2. the submitter holds `controller_pubkey`, shown by a signature over
///    [`registration_statement`];
/// 3. the registration names the identity's SLH-DSA-SHAKE-192s key and the
///    proof carries both legs: the ML-DSA-65 signature of `controller_pubkey`
///    and the SLH-DSA signature of that key. A registration without the
///    second leg is refused, whatever the identity class.
///
/// Without (2) a public key is enough to register: a passkey's public half is
/// published to every relying party, so an attacker reads one and claims that
/// person's DID first, choosing its wallet address and its post-quantum key.
/// The record would name the victim's key and pay to the attacker's wallet.
pub fn registration_is_authorized(
    payload: &tenzro_types::identity::RegisterIdentityPayload,
    enrolled_slh_dsa: Option<&[u8]>,
) -> bool {
    if !registration_binding_holds(&payload.did, &payload.controller_pubkey, &payload.metadata) {
        return false;
    }
    if !identity_type_matches_did(&payload.identity_type, &payload.did) {
        return false;
    }
    let statement = tenzro_types::identity::registration_statement(payload);
    possession_holds(payload, &statement, enrolled_slh_dsa)
}

/// The SLH-DSA key a registration enrols for its controller account, for a
/// registration [`registration_is_authorized`] accepted: the key the
/// registration names, when the account has none enrolled in state. A key
/// already enrolled is the key the registration names, so `None` then.
pub fn registration_enrolled_slh_dsa_key<'a>(
    payload: &'a tenzro_types::identity::RegisterIdentityPayload,
    enrolled_slh_dsa: Option<&[u8]>,
) -> Option<&'a [u8]> {
    enrolled_slh_dsa
        .is_none()
        .then_some(payload.slh_dsa_verifying_key.as_slice())
}

/// Whether `identity_type` is the class the DID's own prefix names. A machine
/// record under a human DID would resolve under rules meant for the other
/// class.
fn identity_type_matches_did(identity_type: &str, did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:tenzro:") else {
        return false;
    };
    match identity_type {
        "human" => rest.starts_with("human:"),
        "machine" => rest.starts_with("machine:"),
        "institution" => rest.starts_with("institution:"),
        _ => false,
    }
}
/// Whether the proof shows possession of both keys the registration names.
fn possession_holds(
    payload: &tenzro_types::identity::RegisterIdentityPayload,
    statement: &[u8; 32],
    enrolled_slh_dsa: Option<&[u8]>,
) -> bool {
    use tenzro_types::identity::RegistrationProof as P;
    match &payload.proof {
        P::Hardware { signature } => signature_holds(payload, statement, signature, enrolled_slh_dsa),
        // The quote answers a challenge over the DID and the controller key
        // only, so it says nothing about the wallet, the SLH-DSA key or
        // the metadata. The controller key's signature over the statement
        // covers those; the quote shows the DID is this TPM's.
        P::TpmQuote { signature } => {
            signature_holds(payload, statement, signature, enrolled_slh_dsa)
                && payload
                    .metadata
                    .get(TPM_ATTESTATION_KEY)
                    .and_then(|json| serde_json::from_str::<MachineAttestation>(json).ok())
                    .is_some_and(|att| {
                        tpm_evidence_binds(&payload.did, &payload.controller_pubkey, &att)
                    })
        }
    }
}

/// Whether `signature` is the identity's signature over `statement` with
/// both legs: ML-DSA-65 by `controller_pubkey` and SLH-DSA-SHAKE-192s by the
/// key the registration names. An SLH-DSA key the controller account already
/// has enrolled in state must be that same key.
fn signature_holds(
    payload: &tenzro_types::identity::RegisterIdentityPayload,
    statement: &[u8; 32],
    signature: &tenzro_types::account_signature::AccountSignature,
    enrolled_slh_dsa: Option<&[u8]>,
) -> bool {
    let slh_dsa_key = payload.slh_dsa_verifying_key.as_slice();
    if enrolled_slh_dsa.is_some_and(|enrolled| enrolled != slh_dsa_key) {
        return false;
    }
    account_signature_holds(
        &payload.controller_pubkey,
        statement,
        signature,
        Some(slh_dsa_key),
        tenzro_crypto::account_signature::SlhDsaPolicy::Required,
    )
}

/// Whether `signature` is the signature of the identity whose ML-DSA-65 key
/// is `controller_key` over `statement` (a statement the identity makes about
/// itself, under its own domain), with an SLH-DSA leg it carries checked
/// against `enrolled_slh_dsa`.
pub fn controller_signature_holds(
    controller_key: &[u8],
    statement: &[u8; 32],
    signature: &tenzro_types::account_signature::AccountSignature,
    enrolled_slh_dsa: Option<&[u8]>,
) -> bool {
    account_signature_holds(
        controller_key,
        statement,
        signature,
        enrolled_slh_dsa,
        tenzro_crypto::account_signature::SlhDsaPolicy::WhenPresent,
    )
}

fn account_signature_holds(
    controller_key: &[u8],
    statement: &[u8; 32],
    signature: &tenzro_types::account_signature::AccountSignature,
    enrolled_slh_dsa: Option<&[u8]>,
    policy: tenzro_crypto::account_signature::SlhDsaPolicy,
) -> bool {
    use tenzro_crypto::account_signature::{AccountPublicKey, SignatureContext, verify_account_signature};
    let Ok(key) = AccountPublicKey::new(controller_key.to_vec(), enrolled_slh_dsa.map(<[u8]>::to_vec))
    else {
        return false;
    };
    verify_account_signature(
        &key,
        SignatureContext::IdentityRegistration,
        statement,
        signature,
        policy,
    )
    .is_ok()
}

/// Whether `did` provably belongs to `controller_key`.
pub fn registration_binding_holds(
    did: &str,
    controller_key: &[u8],
    metadata: &BTreeMap<String, String>,
) -> bool {
    if tenzro_types::did_derivation::did_derives_from_key(did, controller_key) {
        return true;
    }
    metadata
        .get(TPM_ATTESTATION_KEY)
        .and_then(|json| serde_json::from_str::<MachineAttestation>(json).ok())
        .is_some_and(|att| tpm_evidence_binds(did, controller_key, &att))
}

/// Whether `att` is a quote by the attestation key `did` derives from,
/// vouching for `controller_key`.
pub fn tpm_evidence_binds(did: &str, controller_key: &[u8], att: &MachineAttestation) -> bool {
    let Ok(ak) = tpm_attest::attestation_key_sec1(&att.evidence) else {
        return false;
    };
    // The attested identity is the autonomous machine the attestation key
    // derives, or a machine root whose DID derives from the controller key
    // the quote's challenge names.
    if tpm_attest::machine_did_for_attestation_key(&ak) != did
        && !tenzro_types::did_derivation::did_derives_from_key(did, controller_key)
    {
        return false;
    }
    let Ok(nonce) = <[u8; 32]>::try_from(att.nonce.as_slice()) else {
        return false;
    };
    let challenge = tpm_attest::admission_challenge(did, controller_key, &nonce);
    tpm_attest::verify_quote(&att.evidence, &challenge).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm_attest::tests::{SoftTpm, evidence};

    #[test]
    fn a_machine_root_binds_the_tpm_it_attests() {
        let tpm = SoftTpm::new(30);
        // SoftTpm::new(30)'s attestation key is [31; 32]: the root's identity
        // key is another, so the DID is not the autonomous one.
        let root = p256::SecretKey::from_slice(&[33u8; 32]).unwrap();
        let key = root.public_key().to_sec1_bytes().to_vec();
        let did = tenzro_types::did_derivation::machine_did(&key);
        let nonce = [5u8; 32];
        let (ev, _) = evidence(&tpm, &tpm_attest::admission_challenge(&did, &key, &nonce));
        let att = MachineAttestation {
            evidence: ev,
            nonce: nonce.to_vec(),
            activated: true,
        };
        assert!(tpm_evidence_binds(&did, &key, &att));
        let other = p256::SecretKey::from_slice(&[34u8; 32]).unwrap();
        let other_key = other.public_key().to_sec1_bytes().to_vec();
        let other_did = tenzro_types::did_derivation::machine_did(&other_key);
        assert!(
            !tpm_evidence_binds(&other_did, &other_key, &att),
            "a quote for another root"
        );
        assert!(
            !tpm_evidence_binds(&did, &other_key, &att),
            "a root under another key"
        );
    }

    fn attested(tpm: &SoftTpm, did_key: &[u8]) -> (String, MachineAttestation) {
        let ak = tenzro_device_key::tpm_wire::parse_public(&tpm.ak_public())
            .unwrap()
            .p256_sec1()
            .unwrap();
        let did = tpm_attest::machine_did_for_attestation_key(&ak);
        let nonce = [4u8; 32];
        let challenge = tpm_attest::admission_challenge(&did, did_key, &nonce);
        let (ev, _) = evidence(tpm, &challenge);
        (
            did,
            MachineAttestation {
                evidence: ev,
                nonce: nonce.to_vec(),
                activated: true,
            },
        )
    }

    fn md(att: &MachineAttestation) -> BTreeMap<String, String> {
        BTreeMap::from([(
            TPM_ATTESTATION_KEY.to_string(),
            serde_json::to_string(att).unwrap(),
        )])
    }

    #[test]
    fn attested_machine_binds_only_its_quoted_key() {
        let key = [9u8; 32];
        let (did, att) = attested(&SoftTpm::new(3), &key);
        assert!(registration_binding_holds(&did, &key, &md(&att)));
        assert!(
            !registration_binding_holds(&did, &[8u8; 32], &md(&att)),
            "another key must not bind"
        );
        let (other_did, _) = attested(&SoftTpm::new(4), &key);
        assert!(
            !registration_binding_holds(&other_did, &key, &md(&att)),
            "evidence roots one DID only"
        );
    }

    /// Pairing a real TPM's public endorsement key with one's own attestation
    /// key does not yield that TPM's DID: the DID follows the attestation key.
    #[test]
    fn a_borrowed_endorsement_key_does_not_claim_the_victims_did() {
        let key = [9u8; 32];
        let victim = SoftTpm::new(3);
        let attacker = SoftTpm::new(5);
        let (victim_did, _) = attested(&victim, &key);
        let (_, mut forged) = attested(&attacker, &key);
        forged.evidence.ek_public = victim.ek_public();
        assert!(!registration_binding_holds(&victim_did, &key, &md(&forged)));
    }

    /// An identity root registers with both keys and both legs, whatever its
    /// class: a person's registration without the SLH-DSA leg is refused.
    #[test]
    fn a_registration_without_the_slh_dsa_leg_is_refused() {
        use tenzro_crypto::account_signature::testing::TestAccountSigner;
        use tenzro_crypto::account_signature::{AccountSigner, SignatureContext};
        use tenzro_types::identity::{
            RegisterIdentityPayload, RegistrationProof, registration_statement,
        };
        let registration = |signer: &TestAccountSigner, slh_dsa_key: Vec<u8>| {
            let key = signer.public_key().ml_dsa.clone();
            let mut payload = RegisterIdentityPayload {
                did: format!(
                    "did:tenzro:human:{}",
                    tenzro_types::did_derivation::human_id(&key)
                ),
                identity_type: "human".into(),
                display_name: "Ada".into(),
                controller_pubkey: key,
                key_type: "ML-DSA-65".into(),
                wallet_id: "wallet".into(),
                wallet_address: tenzro_types::primitives::Address::new([1; 32]),
                slh_dsa_verifying_key: slh_dsa_key,
                metadata: BTreeMap::new(),
                proof: RegistrationProof::Hardware {
                    signature: tenzro_types::account_signature::AccountSignature::new(Vec::new()),
                },
            };
            let signature = signer
                .sign(
                    SignatureContext::IdentityRegistration,
                    &registration_statement(&payload),
                )
                .unwrap();
            payload.proof = RegistrationProof::Hardware { signature };
            payload
        };
        let root = TestAccountSigner::with_slh_dsa(11);
        let slh_dsa = root.public_key().slh_dsa.clone().unwrap();

        // Both keys named, both legs carried: accepted, and the SLH-DSA key
        // is the one to enrol for an account that has none.
        let both = registration(&root, slh_dsa.clone());
        assert!(registration_is_authorized(&both, None));
        assert!(registration_is_authorized(&both, Some(&slh_dsa)));
        assert_eq!(
            registration_enrolled_slh_dsa_key(&both, None),
            Some(slh_dsa.as_slice())
        );
        assert_eq!(registration_enrolled_slh_dsa_key(&both, Some(&slh_dsa)), None);

        // The account already enrolled another SLH-DSA key.
        let other = TestAccountSigner::with_slh_dsa(12)
            .public_key()
            .slh_dsa
            .clone()
            .unwrap();
        assert!(!registration_is_authorized(&both, Some(&other)));

        // An ML-DSA-65 signature alone registers nothing, whether or not the
        // registration names an SLH-DSA key.
        let ml_dsa_only = TestAccountSigner::new(13);
        assert!(!registration_is_authorized(
            &registration(&ml_dsa_only, Vec::new()),
            None
        ));
        assert!(!registration_is_authorized(
            &registration(&ml_dsa_only, slh_dsa.clone()),
            None
        ));
        assert!(
            !registration_is_authorized(&registration(&ml_dsa_only, Vec::new()), Some(&slh_dsa)),
            "a key enrolled in state does not stand in for the leg"
        );

        // The second leg removed from an accepted proof.
        let mut stripped = both.clone();
        let RegistrationProof::Hardware { signature } = &mut stripped.proof else {
            unreachable!()
        };
        signature.slh_dsa = None;
        assert!(!registration_is_authorized(&stripped, None));

        // The SLH-DSA leg of another key.
        let mut swapped = both;
        swapped.slh_dsa_verifying_key = other;
        assert!(!registration_is_authorized(&swapped, None));
    }

    /// A machine registration whose quote someone captured: the same DID,
    /// key and quote, but the attacker's wallet. Only the registration the
    /// machine's controller key signed is authorized.
    #[test]
    fn a_captured_quote_does_not_authorize_another_wallet() {
        use tenzro_crypto::account_signature::{AccountSigner, SignatureContext};
        use tenzro_types::identity::{
            RegisterIdentityPayload, RegistrationProof, registration_statement,
        };
        let machine = tenzro_crypto::account_signature::testing::TestAccountSigner::with_slh_dsa(6);
        let key = machine.public_key().ml_dsa.clone();
        let (did, att) = attested(&SoftTpm::new(3), &key);
        let signed = |wallet: u8, by: &tenzro_crypto::account_signature::testing::TestAccountSigner| {
            let mut payload = RegisterIdentityPayload {
                did: did.clone(),
                identity_type: "machine".into(),
                display_name: String::new(),
                controller_pubkey: key.clone(),
                key_type: "ML-DSA-65".into(),
                wallet_id: format!("wallet-{wallet}"),
                wallet_address: tenzro_types::primitives::Address::new([wallet; 32]),
                slh_dsa_verifying_key: machine.public_key().slh_dsa.clone().unwrap(),
                metadata: md(&att),
                proof: RegistrationProof::Hardware {
                    signature: tenzro_types::account_signature::AccountSignature::new(Vec::new()),
                },
            };
            let signature = by
                .sign(
                    SignatureContext::IdentityRegistration,
                    &registration_statement(&payload),
                )
                .unwrap();
            payload.proof = RegistrationProof::TpmQuote { signature };
            payload
        };
        let theirs = signed(1, &machine);
        assert!(registration_is_authorized(&theirs, None));

        // A registration that names no SLH-DSA key registers nothing.
        let mut no_pq = signed(1, &machine);
        no_pq.slh_dsa_verifying_key = Vec::new();
        assert!(!registration_is_authorized(&no_pq, None));
        let mut stripped = signed(1, &machine);
        if let tenzro_types::identity::RegistrationProof::TpmQuote { signature } =
            &mut stripped.proof
        {
            signature.slh_dsa = None;
        }
        assert!(
            !registration_is_authorized(&stripped, None),
            "a proof without its SLH-DSA leg"
        );

        let mut forged = signed(2, &machine);
        forged.proof = theirs.proof.clone();
        assert!(
            !registration_is_authorized(&forged, None),
            "the machine's signature covers only its own wallet"
        );
        let attacker = tenzro_crypto::account_signature::testing::TestAccountSigner::with_slh_dsa(7);
        assert!(
            !registration_is_authorized(&signed(2, &attacker), None),
            "signed by a key other than the quoted one"
        );
        // A DID the key derives on its own still needs the quote to claim
        // TPM admission.
        let mut no_quote = signed(1, &machine);
        no_quote.did = tenzro_types::did_derivation::machine_did(&key);
        no_quote.metadata.clear();
        let statement = registration_statement(&no_quote);
        no_quote.proof = RegistrationProof::TpmQuote {
            signature: machine
                .sign(SignatureContext::IdentityRegistration, &statement)
                .unwrap(),
        };
        assert!(
            !registration_is_authorized(&no_quote, None),
            "TPM admission claimed without a quote"
        );
    }

    #[test]
    fn a_random_did_with_no_evidence_binds_nothing() {
        let did = format!("did:tenzro:human:{}", uuid::Uuid::new_v4());
        assert!(!registration_binding_holds(
            &did,
            &[7u8; 65],
            &BTreeMap::new()
        ));
    }
}
