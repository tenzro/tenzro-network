//! The wire form of a signature by an account, guardian or machine identity:
//! an ML-DSA-65 signature and, for a key that has an SLH-DSA key, an SLH-DSA
//! signature beside it. Verification lives in
//! `tenzro_crypto::account_signature`.

/// Storage key, under the system account, of the SLH-DSA verifying key the
/// account with 32-byte slot `account_slot` (`tenzro_crypto::account_slot` of
/// its ML-DSA-65 key) has enrolled. Every verifier takes an account's SLH-DSA
/// key from here, never from the record it verifies, and once one is enrolled
/// the account's signatures must carry the SLH-DSA leg.
pub fn enrolled_slh_dsa_key_storage_key(account_slot: &[u8; 32]) -> String {
    format!("account_slh_dsa_key:{}", hex::encode(account_slot))
}

/// A signature by an account, guardian or machine identity.
///
/// JSON carries hex fields and omits an absent SLH-DSA leg; binary encodings
/// (bincode) carry the raw bytes and always both fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccountSignature {
    /// ML-DSA-65 signature (FIPS 204) over the message representative.
    pub ml_dsa: Vec<u8>,
    /// SLH-DSA signature (FIPS 205) over the same message representative,
    /// for a key that has an SLH-DSA key.
    pub slh_dsa: Option<Vec<u8>>,
}

impl AccountSignature {
    /// A signature with the ML-DSA-65 leg alone.
    pub fn new(ml_dsa: Vec<u8>) -> Self {
        Self {
            ml_dsa,
            slh_dsa: None,
        }
    }

    /// A signature with both legs.
    pub fn with_slh_dsa(ml_dsa: Vec<u8>, slh_dsa: Vec<u8>) -> Self {
        Self {
            ml_dsa,
            slh_dsa: Some(slh_dsa),
        }
    }

    /// Whether the ML-DSA-65 leg is present.
    pub fn has_ml_dsa_leg(&self) -> bool {
        !self.ml_dsa.is_empty()
    }
}

/// The signature of a transaction as the chain takes it from a key whose
/// SLH-DSA enrolment in chain state is `enrolled`.
///
/// A node checks the SLH-DSA leg against the key enrolled for the signing
/// key and refuses a leg from a key that has enrolled none: nothing in state
/// says which SLH-DSA key it would be. So a key's transactions carry the
/// leg from the block that enrols its SLH-DSA key on, and not before: the
/// account's own identity registration, which is what enrols the key of an
/// identity root, goes out under the ML-DSA-65 signature alone (the SLH-DSA
/// key signs the registration statement inside it). The one transaction
/// that carries the leg of a key not yet in state is the enrolment itself
/// ([`AccountKeysOp::EnrollSlhDsaKey`]), checked against the key it enrols.
pub fn transaction_signature(
    mut signature: AccountSignature,
    tx_type: &crate::transaction::TransactionType,
    enrolled: bool,
) -> AccountSignature {
    let enrols = matches!(
        tx_type,
        crate::transaction::TransactionType::AccountKeys {
            op: AccountKeysOp::EnrollSlhDsaKey { .. }
        }
    );
    if !enrolled && !enrols {
        signature.slh_dsa = None;
    }
    signature
}

/// Length of an ML-DSA-65 verifying key.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// Length of an ML-DSA-65 signature.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Length of an SLH-DSA-SHAKE-192s verifying key.
pub const SLH_DSA_PUBLIC_KEY_LEN: usize = 48;

/// An operation on the keys of the sending account.
///
/// The sender's ML-DSA-65 key names the account and never changes. An
/// SLH-DSA key is an optional second leg: it is enrolled here and can
/// afterwards only be replaced, never removed, so a signature without the
/// SLH-DSA leg is refused for good.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKeysOp {
    /// Enroll `slh_dsa_public_key` as the account's SLH-DSA key, or replace
    /// the enrolled one. The SLH-DSA leg of the transaction verifies against
    /// the enrolled key, or against this key when none is enrolled yet.
    /// `possession` is this key's SLH-DSA signature, for context
    /// `SlhDsaKeyEnrollment`, over [`slh_dsa_enrollment_message`].
    EnrollSlhDsaKey {
        /// The SLH-DSA verifying key.
        #[serde(with = "crate::remote_grant::hex_bytes")]
        slh_dsa_public_key: Vec<u8>,
        /// Proof the sender holds the key.
        #[serde(with = "crate::remote_grant::hex_bytes")]
        possession: Vec<u8>,
    },
    /// Require the SLH-DSA leg of every key that acts for the account: its
    /// own key and a recovery signer approving a change to it. From here a
    /// key with no SLH-DSA key enrolled signs nothing for the account. Sent
    /// by a key that acts for the account and has an SLH-DSA key enrolled,
    /// with both legs; never undone.
    RequireSlhDsaLeg {},
    /// Require the ML-DSA-65 leg of every serving node's signature for the
    /// agent `agent_did`, whose wallet this account's identity controls:
    /// each action and voucher a node signs for the agent must carry, beside
    /// its P-256 signature, an ML-DSA-65 signature by the key `nodes` names
    /// for it, so a break of a node's P-256 key moves nothing from the agent
    /// wallet. `nodes` covers every serving node of the agent's current
    /// terms, each with the node's proof that it holds the key. Sent by the
    /// controller with both legs; sending it again replaces the keys, and the
    /// requirement is never undone.
    RequireAgentPqLeg {
        /// The agent.
        agent_did: String,
        /// Each serving node's ML-DSA-65 key for the agent.
        nodes: Vec<AgentNodePqKey>,
    },
}

/// A serving node's ML-DSA-65 key for one agent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgentNodePqKey {
    /// The node's machine identity.
    pub machine_did: String,
    /// The node's ML-DSA-65 verifying key for the agent.
    #[serde(with = "crate::remote_grant::hex_bytes")]
    pub ml_dsa_public_key: Vec<u8>,
    /// The key's ML-DSA-65 signature, for context
    /// [`AGENT_NODE_PQ_POSSESSION_CONTEXT`], over
    /// [`agent_node_pq_possession_message`].
    #[serde(with = "crate::remote_grant::hex_bytes")]
    pub possession: Vec<u8>,
}

/// Most serving nodes one [`AccountKeysOp::RequireAgentPqLeg`] names.
pub const MAX_AGENT_PQ_NODES: usize = 32;

/// FIPS 204 context of a serving node's ML-DSA-65 signature over an agent
/// action's or voucher's digest.
pub const AGENT_NODE_PQ_CONTEXT: &[u8] = b"tenzro/agent/node-ml-dsa-65";

/// FIPS 204 context of a serving node's proof that it holds its ML-DSA-65
/// key for an agent.
pub const AGENT_NODE_PQ_POSSESSION_CONTEXT: &[u8] = b"tenzro/agent/node-ml-dsa-65/possession";

/// What a serving node's ML-DSA-65 key signs to prove possession: the agent,
/// the node and the key, each length-prefixed.
pub fn agent_node_pq_possession_message(agent_did: &str, machine_did: &str, key: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    for part in [agent_did.as_bytes(), machine_did.as_bytes(), key] {
        m.extend_from_slice(&(part.len() as u32).to_be_bytes());
        m.extend_from_slice(part);
    }
    m
}

/// Storage key, under the system account, of the serving nodes' ML-DSA-65
/// keys for the agent whose wallet is `wallet` (20 bytes).
pub fn agent_pq_keys_storage_key(wallet: &[u8; 20]) -> String {
    format!("agent_pq_keys:{}", hex::encode(wallet))
}

impl AccountKeysOp {
    /// Stateless checks.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::EnrollSlhDsaKey {
                slh_dsa_public_key,
                possession,
            } => {
                if slh_dsa_public_key.len() != SLH_DSA_PUBLIC_KEY_LEN {
                    return Err("an account's SLH-DSA key is a 48-byte SLH-DSA-SHAKE-192s key");
                }
                if possession.is_empty() {
                    return Err("enrolling an SLH-DSA key needs its proof of possession");
                }
            }
            Self::RequireSlhDsaLeg {} => {}
            Self::RequireAgentPqLeg { agent_did, nodes } => {
                if agent_did.is_empty() || nodes.is_empty() || nodes.len() > MAX_AGENT_PQ_NODES {
                    return Err("an agent's ML-DSA keys name the agent and 1 to 32 serving nodes");
                }
                let mut seen = std::collections::BTreeSet::new();
                for n in nodes {
                    if n.ml_dsa_public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                        return Err("a serving node's ML-DSA key is a 1952-byte ML-DSA-65 key");
                    }
                    if n.possession.is_empty() || !seen.insert(n.machine_did.as_str()) {
                        return Err(
                            "each serving node is named once, with its proof of possession",
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// Storage key, under the system account, of the flag that the account with
/// 20-byte address `account` requires the SLH-DSA leg of every key acting for
/// it.
pub fn slh_dsa_required_storage_key(account: &[u8; 20]) -> String {
    format!("account_slh_dsa_required:{}", hex::encode(account))
}

/// What the new key signs to prove possession: the account slot of the
/// sender's ML-DSA-65 key followed by the new key, so the proof enrolls that
/// key for that account and nothing else.
pub fn slh_dsa_enrollment_message(account_slot: &[u8; 32], slh_dsa_public_key: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + slh_dsa_public_key.len());
    m.extend_from_slice(account_slot);
    m.extend_from_slice(slh_dsa_public_key);
    m
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)
    }
}

mod opt_hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match b {
            Some(b) => s.serialize_str(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// The two encodings of [`ClassicalProof`] and [`AccountSignature`].
mod repr {
    use super::{AccountSignature, hex_bytes, opt_hex_bytes};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SigText {
        #[serde(with = "hex_bytes")]
        ml_dsa: Vec<u8>,
        #[serde(
            default,
            with = "opt_hex_bytes",
            skip_serializing_if = "Option::is_none"
        )]
        slh_dsa: Option<Vec<u8>>,
    }

    impl Serialize for AccountSignature {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            if s.is_human_readable() {
                SigText {
                    ml_dsa: self.ml_dsa.clone(),
                    slh_dsa: self.slh_dsa.clone(),
                }
                .serialize(s)
            } else {
                (&self.ml_dsa, &self.slh_dsa).serialize(s)
            }
        }
    }

    impl<'de> Deserialize<'de> for AccountSignature {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let (ml_dsa, slh_dsa) = if d.is_human_readable() {
                let t = SigText::deserialize(d)?;
                (t.ml_dsa, t.slh_dsa)
            } else {
                <(Vec<u8>, Option<Vec<u8>>)>::deserialize(d)?
            };
            Ok(AccountSignature { ml_dsa, slh_dsa })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key with no SLH-DSA key in chain state sends its transactions under
    /// the ML-DSA-65 signature alone, its identity registration included;
    /// the leg stays on the enrolment of the key and on everything a key
    /// sends once one is enrolled.
    #[test]
    fn the_slh_dsa_leg_goes_out_only_where_the_chain_has_a_key_for_it() {
        use crate::transaction::TransactionType;
        let both = || AccountSignature::with_slh_dsa(vec![4; 3309], vec![5; 16224]);
        let transfer = TransactionType::Transfer { amount: 5 };
        let enrolment = TransactionType::AccountKeys {
            op: AccountKeysOp::EnrollSlhDsaKey {
                slh_dsa_public_key: vec![7; SLH_DSA_PUBLIC_KEY_LEN],
                possession: vec![8; 16],
            },
        };
        let sent = transaction_signature(both(), &transfer, false);
        assert_eq!(sent, AccountSignature::new(vec![4; 3309]));
        assert_eq!(transaction_signature(both(), &transfer, true), both());
        assert_eq!(transaction_signature(both(), &enrolment, false), both());
        // A signer with no SLH-DSA key has no leg to send either way.
        let one = AccountSignature::new(vec![1; 3309]);
        assert_eq!(transaction_signature(one.clone(), &transfer, true), one);
    }

    fn samples() -> Vec<AccountSignature> {
        vec![
            AccountSignature::new(vec![1; 3309]),
            AccountSignature::with_slh_dsa(vec![4; 3309], vec![5; 16224]),
        ]
    }

    #[test]
    fn signatures_round_trip_through_bincode_and_json() {
        for sig in samples() {
            let bin = bincode::serialize(&sig).unwrap();
            assert_eq!(bincode::deserialize::<AccountSignature>(&bin).unwrap(), sig);
            let json = serde_json::to_value(&sig).unwrap();
            assert_eq!(
                serde_json::from_value::<AccountSignature>(json).unwrap(),
                sig
            );
        }
        let json = serde_json::to_value(&samples()[0]).unwrap();
        assert!(json["ml_dsa"].is_string());
        assert!(json.get("slh_dsa").is_none());
    }

    /// The signature of the format before ML-DSA-65 became the only
    /// authority, a P-256 proof with an optional ML-DSA-65 leg, is not a
    /// signature at all.
    #[test]
    fn a_signature_with_a_p256_leg_does_not_decode() {
        let old = r#"{"classical":{"form":"raw","signature":"00"},"pq":"00"}"#;
        assert!(serde_json::from_str::<AccountSignature>(old).is_err());
        assert!(
            serde_json::from_str::<AccountSignature>(r#"{"ml_dsa":"00","classical":{}}"#).is_err()
        );
    }

    /// The only key operations are the SLH-DSA ones: no operation enrolls or
    /// drops a classical key.
    #[test]
    fn key_operations_name_no_classical_key() {
        assert!(serde_json::from_str::<AccountKeysOp>(r#"{"retire_p256":{}}"#).is_err());
        let old = format!("{{\"require_{}_leg\":{{}}}}", "pq");
        assert!(serde_json::from_str::<AccountKeysOp>(&old).is_err());
        assert!(serde_json::from_str::<AccountKeysOp>(r#"{"require_slh_dsa_leg":{}}"#).is_ok());
    }
}
