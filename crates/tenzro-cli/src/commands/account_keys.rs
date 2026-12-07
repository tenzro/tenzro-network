//! The keys and signature legs of an account.
//!
//! An account is named by its ML-DSA-65 key and signs with it from its first
//! transaction. It may enrol an SLH-DSA key as a second leg.
//!
//! - `tenzro account-keys inspect --tx-hash <hash>`: the signature legs a
//!   transaction carried
//! - `tenzro account-keys enroll`: enrol the SLH-DSA key of the client
//!   account's signer as its second leg

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::output;

/// Account key commands
#[derive(Debug, Subcommand)]
pub enum AccountKeysCommand {
    /// Inspect a finalized transaction's signature legs
    Inspect(AccountKeysInspectCmd),
    /// Enrol an SLH-DSA key as the client account's optional second key
    Enroll(AccountKeysEnrollCmd),
}

impl AccountKeysCommand {
    pub async fn execute(&self) -> Result<()> {
        match self {
            Self::Inspect(cmd) => cmd.execute().await,
            Self::Enroll(cmd) => cmd.execute().await,
        }
    }
}

#[derive(Debug, Parser)]
pub struct AccountKeysEnrollCmd {
    /// The client account's hardware key namespace
    #[arg(long, default_value = "client")]
    key_namespace: String,

    /// RPC endpoint
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,
}

impl AccountKeysEnrollCmd {
    pub async fn execute(&self) -> Result<()> {
        output::print_header("Account Keys - Enroll");
        let rpc = crate::rpc::RpcClient::new(&self.rpc);
        let answer = crate::keystore::enroll_client_slh_dsa_key(&rpc, &self.key_namespace).await?;
        output::print_success("SLH-DSA key enrolled for the client account");
        output::print_field(
            "Tx Hash",
            &answer
                .as_str()
                .map_or_else(|| answer.to_string(), str::to_string),
        );
        Ok(())
    }
}

#[derive(Debug, Parser)]
pub struct AccountKeysInspectCmd {
    /// Transaction hash
    #[arg(long)]
    tx_hash: String,

    /// RPC endpoint
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,
}

impl AccountKeysInspectCmd {
    pub async fn execute(&self) -> Result<()> {
        use crate::rpc::RpcClient;
        output::print_header("Account Keys - Inspect");
        let rpc = RpcClient::new(&self.rpc);
        let tx: serde_json::Value = rpc
            .call("tenzro_getTransaction", serde_json::json!([self.tx_hash]))
            .await?;

        let signature = &tx["signature"];
        let has = |leg: &str| signature.get(leg).is_some_and(|v| !v.is_null());
        output::print_field(
            "ml_dsa_65_public_key",
            tx["public_key"].as_str().unwrap_or("absent"),
        );
        output::print_field("ml_dsa_65_signature_present", &has("ml_dsa").to_string());
        output::print_field("slh_dsa_signature_present", &has("slh_dsa").to_string());
        println!("{}", serde_json::to_string_pretty(&tx)?);
        Ok(())
    }
}
