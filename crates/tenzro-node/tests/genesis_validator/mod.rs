//! The genesis entry of a validator whose keys are software test keys: its
//! ML-DSA-65 consensus key, a fresh SLH-DSA key, an Ed25519 node key and a
//! VRF key, each proving the registration it signs.

// Each test crate that includes this module uses only part of it.
#![allow(dead_code)]

use tenzro_consensus::ValidatorSigner;
use tenzro_crypto::account_signature::LABEL_SLH_DSA;
use tenzro_crypto::signatures::{Ed25519SignerImpl, Signer as _};
use tenzro_crypto::slh_dsa::SlhDsaSigningKey;

/// The genesis entry that bonds `address` to `signer`'s key, with `stake`
/// whole TNZO and the VRF key of `vrf_seed`.
pub fn entry(
    signer: &dyn ValidatorSigner,
    address: [u8; 32],
    vrf_seed: u8,
    stake: u64,
) -> tenzro_node::config::GenesisValidator {
    let key = signer.public_key().clone();
    let node = Ed25519SignerImpl::generate().expect("node key");
    let node_key: [u8; 32] = node
        .public_key()
        .as_bytes()
        .try_into()
        .expect("Ed25519 key");
    let proof = tenzro_consensus::validator_key::prove_registration(signer, &address, &node_key)
        .expect("registration proof");
    let slh_dsa = SlhDsaSigningKey::generate();
    let slh_dsa_proof = slh_dsa
        .sign(
            LABEL_SLH_DSA,
            &tenzro_consensus::validator_key::registration_message(&address, &key, &node_key),
        )
        .expect("SLH-DSA registration proof");
    let node_key_proof = node
        .sign(
            &tenzro_consensus::validator_key::node_key_registration_message(
                &address, &key, &node_key,
            ),
        )
        .expect("node key proof");
    let vrf = tenzro_crypto::vrf::VrfSecretKey([vrf_seed; 32]);
    let vrf_key = tenzro_crypto::vrf::VrfProver::public_key(&vrf).0;
    let vrf_key_proof = tenzro_crypto::vrf::VrfProver::prove(
        &vrf,
        &tenzro_consensus::validator_key::vrf_key_registration_alpha(
            &address, &key, &node_key, &vrf_key,
        ),
    )
    .expect("VRF key proof");
    tenzro_node::config::GenesisValidator {
        address: hex::encode(address),
        ml_dsa_public_key: hex::encode(&key.ml_dsa),
        slh_dsa_public_key: hex::encode(slh_dsa.verifying_key_bytes()),
        slh_dsa_proof: hex::encode(slh_dsa_proof),
        node_key: hex::encode(node_key),
        proof_of_possession: hex::encode(proof),
        node_key_proof: hex::encode(node_key_proof.as_bytes()),
        vrf_key: hex::encode(vrf_key),
        vrf_key_proof: hex::encode(vrf_key_proof.as_bytes()),
        stake,
        relay: None,
    }
}
