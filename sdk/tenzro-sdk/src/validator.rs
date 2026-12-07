//! Validator registry client for Tenzro Network
//!
//! Wraps the `tenzro_getValidatorState` / `tenzro_listValidators` /
//! `tenzro_listActiveValidators` RPCs. Used by operator dashboards, SREs,
//! validator-fleet tooling, and any consumer that needs to enumerate the
//! active set or inspect a single validator's stake / activation epoch /
//! TEE-attestation status.
//!
//! Validator registration happens through the staking transaction path.
//! A validator's consensus keys are session keys certified by its hardware
//! key each boot and epoch, so there is no key-rotation call.
//!
//! # Example
//!
//! ```no_run
//! # use tenzro_sdk::TenzroClient;
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let client = tenzro_sdk::network::connect_to_network(&tenzro_sdk::network::NetworkOptions::default()).await?;
//! let actives = client.validators().list_active().await?;
//! println!("{} active validators", actives.count);
//! for v in actives.validators {
//!     println!("{}: stake={}", v.address, v.self_stake);
//! }
//! # Ok(())
//! # }
//! ```

use crate::error::SdkResult;
use crate::rpc::RpcClient;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Validator registry status, mirrored to its Rust `Debug`-format
/// string on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidatorStatus {
    Active,
    Candidate,
    PendingActive,
    PendingExit,
    Exited,
    Jailed,
}

/// A single entry in the on-chain validator registry.
///
/// `address` and `withdrawal_address` are base58-encoded (Tenzro's
/// `Address::Display` impl). Pubkeys are plain lowercase hex without
/// `0x` prefix. `self_stake` is a u128 encoded as a decimal string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorRegistryEntry {
    /// Base58-encoded 32-byte address.
    #[serde(default)]
    pub address: String,
    /// Root id of the operator behind the account as the chain derives it;
    /// `None` when the account has no identity on chain.
    pub operator: Option<String>,
    /// Validator key: ML-DSA-65 (1952 bytes), hex-encoded. It signs votes.
    #[serde(default)]
    pub ml_dsa_pubkey: String,
    /// Validator machine key: SLH-DSA-SHAKE-192s (48 bytes), hex-encoded.
    #[serde(default)]
    pub slh_dsa_pubkey: String,
    /// The node's network endpoint key (32 bytes), hex-encoded: the iroh
    /// endpoint id, a library format and never authority.
    #[serde(default)]
    pub node_key: String,
    /// Base58-encoded 32-byte withdrawal address.
    #[serde(default)]
    pub withdrawal_address: String,
    /// u128 decimal string.
    #[serde(default)]
    pub self_stake: String,
    pub status: ValidatorStatus,
    #[serde(default)]
    pub registered_at_epoch: u64,
    #[serde(default)]
    pub activated_at_epoch: Option<u64>,
    #[serde(default)]
    pub exited_at_epoch: Option<u64>,
    #[serde(default)]
    pub jailed_until_epoch: Option<u64>,
    /// For a jailed validator: when the jail ends, the command that proposes
    /// an earlier return, and where to write.
    #[serde(default)]
    pub jailed_remedy: Option<String>,
    #[serde(default)]
    pub tee_attestation_hash: Option<String>,
    #[serde(default)]
    pub metadata_uri: String,
    /// Unix ms timestamp of last registry mutation.
    #[serde(default)]
    pub updated_at: u64,
}

/// The machines of a whole listing and the operators behind them: one
/// operator per root identity, so machines a person or another machine
/// delegated count once, and a machine nobody delegated counts as its own
/// operator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorCounts {
    /// Entries in the whole listing.
    pub machines: usize,
    /// Distinct root identities behind the entries that have one.
    pub distinct_operators: usize,
    /// Entries whose account has no identity on chain.
    pub without_identity: usize,
}

/// Result of `tenzro_listValidators` / `tenzro_listActiveValidators`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListValidatorsResult {
    #[serde(default)]
    pub count: usize,
    /// The operators behind the validators listed.
    pub operators: OperatorCounts,
    #[serde(default)]
    pub validators: Vec<ValidatorRegistryEntry>,
}

/// Read-only validator registry client.
#[derive(Clone)]
pub struct ValidatorClient {
    rpc: Arc<RpcClient>,
}

impl ValidatorClient {
    pub(crate) fn new(rpc: Arc<RpcClient>) -> Self {
        Self { rpc }
    }

    /// Fetch a single validator's entry by hex-encoded 32-byte address
    /// (with or without `0x` prefix). Returns `None` if not registered.
    pub async fn get_state(&self, address: &str) -> SdkResult<Option<ValidatorRegistryEntry>> {
        self.rpc
            .call(
                "tenzro_getValidatorState",
                serde_json::json!({ "address": address }),
            )
            .await
    }

    /// List validators, optionally filtered by status.
    pub async fn list(&self, status: Option<ValidatorStatus>) -> SdkResult<ListValidatorsResult> {
        let params = match status {
            Some(s) => serde_json::json!({ "status": s }),
            None => serde_json::json!({}),
        };
        self.rpc.call("tenzro_listValidators", params).await
    }

    /// List only currently-Active validators. Convenience over
    /// `list(Some(ValidatorStatus::Active))`.
    pub async fn list_active(&self) -> SdkResult<ListValidatorsResult> {
        self.rpc
            .call("tenzro_listActiveValidators", serde_json::json!({}))
            .await
    }
}
