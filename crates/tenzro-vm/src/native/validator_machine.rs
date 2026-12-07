//! The machine identity a validator names on chain.
//!
//! A validator whose consensus key is ML-DSA-65 names its machine by that
//! key. A validator of another scheme (ML-DSA-87) holds its consensus key
//! apart from its machine key, so peers would otherwise learn the ML-DSA-65
//! key its machine binds its endpoint records with only from the first
//! record they see. Registering the machine identity here lets them hold the
//! validator's machine to that key from its first record.
//!
//! A machine key is a root object: its ML-DSA-65 key and its
//! SLH-DSA-SHAKE-192s key both sign the registration, so a validator cannot
//! name a machine that is not its own (which would let it have that
//! machine's records refused). The registration is behind a governance
//! lever, so no node meets it before the network has upgraded.

use serde::{Deserialize, Serialize};
use tenzro_types::signature_scheme::SignatureScheme;

use super::funding::{read_json, refuse, write_json};
use super::staking::bonded_stake_of;
use super::*;

/// Gas for one registration.
pub const GAS_VALIDATOR_MACHINE: u64 = 150_000;
/// Topic of the log a registration emits.
pub const VALIDATOR_MACHINE_TOPIC: &[u8] = b"ValidatorMachine";
/// Governance lever of machine registrations. Paused at genesis.
pub const MACHINE_IDENTITY_STATUS: &str = "staking.validator_machine_identity.status";
/// Domain of the message both machine keys sign.
pub const MACHINE_PROOF_DOMAIN: &[u8] = b"tenzro/validator/machine-identity/v2";
/// FIPS 204 context of the ML-DSA-65 signature.
pub const MACHINE_PROOF_CONTEXT: &[u8] = b"tenzro/validator/machine-identity";

/// A validator's machine identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorMachine {
    /// The machine's ML-DSA-65 key: its DID derives from it, and it binds
    /// the machine's endpoint records.
    #[serde(with = "hex::serde")]
    pub ml_dsa: Vec<u8>,
    /// The machine's SLH-DSA-SHAKE-192s key.
    #[serde(with = "hex::serde")]
    pub slh_dsa: Vec<u8>,
}

impl ValidatorMachine {
    /// The machine's DID.
    pub fn did(&self) -> String {
        tenzro_types::did_derivation::machine_did(&self.ml_dsa)
    }

    /// The ML-DSA key tagged with its scheme, as endpoint bindings name it.
    pub fn tagged_ml_dsa(&self) -> Vec<u8> {
        SignatureScheme::MlDsa65.tag(&self.ml_dsa)
    }
}

/// What a registration carries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineRegistration {
    /// The machine named.
    #[serde(flatten)]
    pub machine: ValidatorMachine,
    /// The ML-DSA-65 key's signature over [`proof_message`] under
    /// [`MACHINE_PROOF_CONTEXT`].
    #[serde(with = "hex::serde")]
    pub ml_dsa_signature: Vec<u8>,
    /// The SLH-DSA key's signature over [`proof_message`] under
    /// [`tenzro_crypto::account_signature::LABEL_SLH_DSA`].
    #[serde(with = "hex::serde")]
    pub slh_dsa_signature: Vec<u8>,
}

fn machine_key(addr: &[u8]) -> String {
    format!("validator_machine:{}", hex::encode(addr))
}

/// The message both machine keys sign to name `validator` as the account
/// they serve.
pub fn proof_message(validator: &[u8], ml_dsa: &[u8], slh_dsa: &[u8]) -> Vec<u8> {
    let mut m = MACHINE_PROOF_DOMAIN.to_vec();
    for part in [validator, ml_dsa, slh_dsa] {
        m.extend_from_slice(&(part.len() as u32).to_le_bytes());
        m.extend_from_slice(part);
    }
    m
}

/// The machine identity `addr` registered, if any.
pub fn machine_of(state: &dyn VmState, addr: &[u8]) -> Option<ValidatorMachine> {
    read_json(state, &machine_key(addr))
}

/// Checks both machine signatures in `r` for `validator`: the ML-DSA-65 and
/// the SLH-DSA signature must both verify.
pub fn check_registration(validator: &[u8], r: &MachineRegistration) -> Result<()> {
    let m = &r.machine;
    if m.ml_dsa.len() != tenzro_crypto::pq::ML_DSA_65_VK_LEN {
        return Err(refuse("the machine's ML-DSA key must be an ML-DSA-65 key"));
    }
    let message = proof_message(validator, &m.ml_dsa, &m.slh_dsa);
    tenzro_crypto::pq::ml_dsa_verify(
        &m.ml_dsa,
        MACHINE_PROOF_CONTEXT,
        &message,
        &r.ml_dsa_signature,
    )
    .map_err(|_| refuse("the machine's ML-DSA key did not sign this registration"))?;
    tenzro_crypto::slh_dsa::slh_dsa_verify(
        &m.slh_dsa,
        tenzro_crypto::account_signature::LABEL_SLH_DSA,
        &message,
        &r.slh_dsa_signature,
    )
    .map_err(|_| refuse("the machine's SLH-DSA key did not sign this registration"))?;
    Ok(())
}

/// Records the machine identity the sending validator names.
pub(super) fn register(
    state: &mut dyn VmState,
    from: &[u8],
    payload: &[u8],
) -> Result<(Vec<StateChange>, Vec<Log>)> {
    require_lever_enabled(
        state,
        MACHINE_IDENTITY_STATUS,
        "Registering a validator's machine",
    )?;
    let r: MachineRegistration = serde_json::from_slice(payload)
        .map_err(|e| refuse(format!("Invalid machine registration: {e}")))?;
    let marker = format!("validator_register:{}", hex::encode(from));
    if state
        .get_storage(&SYSTEM_ADDRESS, marker.as_bytes())
        .filter(|b| !b.is_empty())
        .is_none()
    {
        return Err(refuse("the sender is not a registered validator"));
    }
    if bonded_stake_of(state, from) == 0 {
        return Err(refuse("the sender has no bond"));
    }
    check_registration(from, &r)?;
    let mut changes = Vec::new();
    write_json(state, &machine_key(from), &r.machine, &mut changes)?;
    let log = Log::new(
        SYSTEM_ADDRESS.to_vec(),
        vec![VALIDATOR_MACHINE_TOPIC.to_vec()],
        serde_json::to_vec(&serde_json::json!({
            "validator": hex::encode(from),
            "machine_did": r.machine.did(),
        }))
        .map_err(|e| VmError::Internal(format!("encode machine log: {e}")))?,
    );
    Ok((changes, vec![log]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_adapter::StateAdapter;
    use tenzro_crypto::pq::MlDsaSigningKey;

    use tenzro_crypto::slh_dsa::SlhDsaSigningKey;

    struct Machine {
        ml_dsa: MlDsaSigningKey,
        slh_dsa: SlhDsaSigningKey,
    }

    impl Machine {
        fn new() -> Self {
            Self {
                ml_dsa: MlDsaSigningKey::generate(),
                slh_dsa: SlhDsaSigningKey::generate(),
            }
        }

        fn registration(&self, validator: &[u8]) -> MachineRegistration {
            let ml_dsa = self.ml_dsa.verifying_key_bytes().to_vec();
            let slh_dsa = self.slh_dsa.verifying_key_bytes().to_vec();
            let message = proof_message(validator, &ml_dsa, &slh_dsa);
            MachineRegistration {
                ml_dsa_signature: self.ml_dsa.sign(MACHINE_PROOF_CONTEXT, &message),
                slh_dsa_signature: self
                    .slh_dsa
                    .sign(tenzro_crypto::account_signature::LABEL_SLH_DSA, &message)
                    .unwrap(),
                machine: ValidatorMachine { ml_dsa, slh_dsa },
            }
        }
    }

    fn validator(state: &mut StateAdapter, who: [u8; 32]) {
        state.set_storage(
            &SYSTEM_ADDRESS,
            format!("validator_register:{}", hex::encode(who)).as_bytes(),
            b"{}".to_vec(),
        );
        let floor = super::super::role_stake::stake_ladder(state).validator;
        super::super::staking::add_bond(state, &who, floor.max(1), 0).unwrap();
    }

    fn enable(state: &mut StateAdapter) {
        state.set_storage(
            &SYSTEM_ADDRESS,
            governed_param_key(MACHINE_IDENTITY_STATUS).as_bytes(),
            0u64.to_le_bytes().to_vec(),
        );
    }

    /// A bonded validator names a machine whose two keys signed for it, once
    /// governance enables it; the machine is then readable by its address.
    /// Before that, or for a machine that did not sign for this validator,
    /// for a registration whose ML-DSA-65 or SLH-DSA signature is missing or
    /// wrong, or from an account that is not a validator, nothing is
    /// recorded.
    #[test]
    fn a_validator_names_a_machine_that_signed_for_it() {
        let mut state = StateAdapter::new();
        let who = [4u8; 32];
        let machine = Machine::new();
        let r = machine.registration(&who);
        let payload = serde_json::to_vec(&r).unwrap();
        validator(&mut state, who);

        assert!(
            register(&mut state, &who, &payload).is_err(),
            "registered while paused"
        );
        enable(&mut state);

        let elsewhere = serde_json::to_vec(&machine.registration(&[5u8; 32])).unwrap();
        assert!(register(&mut state, &who, &elsewhere).is_err());
        let mut bad_ml_dsa = r.clone();
        bad_ml_dsa.ml_dsa_signature[0] ^= 1;
        assert!(register(&mut state, &who, &serde_json::to_vec(&bad_ml_dsa).unwrap()).is_err());
        let mut bad_slh_dsa = r.clone();
        bad_slh_dsa.slh_dsa_signature[5] ^= 1;
        assert!(register(&mut state, &who, &serde_json::to_vec(&bad_slh_dsa).unwrap()).is_err());
        let mut no_slh_dsa = r.clone();
        no_slh_dsa.slh_dsa_signature.clear();
        assert!(register(&mut state, &who, &serde_json::to_vec(&no_slh_dsa).unwrap()).is_err());
        let mut swapped = r.clone();
        swapped.machine.ml_dsa = MlDsaSigningKey::generate().verifying_key_bytes().to_vec();
        assert!(register(&mut state, &who, &serde_json::to_vec(&swapped).unwrap()).is_err());
        assert!(register(&mut state, &[6u8; 32], &payload).is_err());
        assert!(machine_of(&state, &who).is_none());

        let (_, logs) = register(&mut state, &who, &payload).unwrap();
        let m = machine_of(&state, &who).unwrap();
        assert_eq!(m, r.machine);
        assert_eq!(
            m.did(),
            tenzro_types::did_derivation::machine_did(&r.machine.ml_dsa)
        );
        assert_eq!(
            m.tagged_ml_dsa(),
            SignatureScheme::MlDsa65.tag(&r.machine.ml_dsa)
        );
        assert_eq!(logs[0].topics[0], VALIDATOR_MACHINE_TOPIC);
    }
}
