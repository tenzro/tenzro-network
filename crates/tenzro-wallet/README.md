# tenzro-wallet

Permissionless Wallet System for Tenzro Network — Auto-Provisioned, Hardware-Held Keys

## Overview

`tenzro-wallet` provisions permissionless wallets for the Tenzro Network blockchain. There is no custodian, no gatekeeper, and no protocol-held key. A wallet's key is ML-DSA-65 (FIPS 204): the signing seed is derived from the passkey's PRF output or sealed to the hardware root, derived on demand and never stored. The wallet carries only public keys: the ML-DSA-65 verifying key, which names the account, and the SLH-DSA-SHAKE-192s key when the holder has enrolled one. A wallet holds no secret of any kind.

A wallet is always tied to an identity: a **human** is rooted in a passkey (WebAuthn / FIDO2), a **machine** in a TPM 2.0 or Apple Secure Enclave. The node never holds signing material.

## Key Features

- **Onboarding**: Auto-provisioned wallets with no seed phrases and no key ceremony — provision against an identity and start signing
- **Hardware-Rooted Keys**: The ML-DSA-65 seed is derived from, or sealed to, the identity's hardware (passkey PRF / TPM / Secure Enclave); the wallet never holds it
- **Post-Quantum Signatures**: A wallet signs with ML-DSA-65 alone; the account address derives from the ML-DSA-65 key, and an account may enrol an optional SLH-DSA second leg
- **Multi-Asset Support**: TNZO, USDC, USDT, ETH, SOL, BTC, and custom assets
- **Encrypted Storage**: Password-protected keystore for the wallet's public record (ML-DSA-65 verifying key and optional SLH-DSA key) using Argon2id (64MB memory, 3 iterations, parallelism 4); no signing key is in the keystore
- **Transaction Validation**: Chain ID, nonce, gas bounds, address checks, data size limits, memo validation, tx-type-specific rules
- **Signature Verification**: Automatic post-signing verification via `tenzro_crypto::verify_account_signature`
- **Transaction Builder**: Type-safe builder pattern with auto gas estimation per transaction type
- **Nonce Management**: Per-address sequential nonces with replay protection, on-chain sync support
- **Transaction History**: Full lifecycle tracking (Created → Pending → Confirmed → Finalized/Failed/Dropped), filtering, pagination
- **Address Book**: Contact management with name resolution, tag filtering, persistent JSON storage
- **State Sync**: Pluggable `ChainStateProvider` trait for on-chain balance/nonce synchronization, with `TenzroRpcChainProvider` against a live node and `LocalStateProvider` for offline use
- **Self-Custodial Signing**: native transactions signed with the holder's ML-DSA-65 key, so the node never holds signing material
- **Hardware Signers**: `PluggableSigner` trait abstracting Ledger, Trezor, GridPlus Lattice1, and YubiKey behind a public key plus a signature over a 32-byte hash
- **Key Zeroization**: Sensitive key material zeroized on drop via `zeroize` crate

## Architecture

### Permissionless Wallet Model

Each wallet is bound to an identity:

- **Identity Binding**: A `WalletIdentity` is either `Human` (passkey / WebAuthn) or `Machine` (TPM 2.0 / Apple Secure Enclave). The wallet cannot exist without one.
- **Public Keys Only**: The `Wallet` type holds an `AccountPublicKey` (ML-DSA-65 verifying key, optional SLH-DSA key). There is no secret half to reconstruct and nothing to distribute. The address is the account the ML-DSA-65 key names: the first 20 bytes of SHA-256 of `"tenzro/account" || 0x03 || vk`, padded to 32.
- **Account Signature**: An `AccountSigner` bound to the wallet produces the ML-DSA-65 signature from a seed derived from the passkey's PRF output or sealed to the hardware root. Signing produces an `AccountSignature`. The signed message is FIPS 204 context-bound (`TenzroSignature2026` domain, SHA-512 prehash, context such as `TENZRO-MLDSA65-SHA512`).
- **Optional SLH-DSA leg**: An account may enrol an SLH-DSA-SHAKE-192s key; once enrolled, signatures from that account must carry both legs.
- **Security**: The network / node never holds the signing key. Compromising the node cannot forge signatures.

### Components

- **WalletService**: Main service for wallet operations (provision, sign, balance)
- **AccountSigner** (`tenzro_crypto`): The signing seam over the holder's ML-DSA-65 key (and SLH-DSA key when enrolled); the wallet holds only public keys and signatures come from a signer bound to it
- **TransactionValidator**: Validates transactions against security policies
- **TransactionBuilder**: Type-safe transaction construction with validation
- **NonceManager**: Per-address nonce tracking with replay protection
- **TransactionHistory**: Full lifecycle tracking with status transitions
- **AddressBook**: Contact management with persistent storage
- **BalanceTracker**: Tracks balances across multiple assets
- **AssetManager**: Manages supported assets and metadata
- **Keystore**: Encrypted persistent storage of the wallet's public record (Argon2id)
- **ChainStateProvider**: Trait for on-chain synchronization

## Usage

### Basic Wallet Provisioning

```rust
use tenzro_wallet::service::TenzroWalletService;
use tenzro_wallet::traits::WalletService;
use tenzro_wallet::identity_binding::WalletIdentity;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create wallet service
    let service = TenzroWalletService::new()?;

    // Bind the wallet to an identity. A human is rooted in a passkey;
    // a machine in a TPM 2.0 / Secure Enclave. `account_public_key` is the
    // holder's ML-DSA-65 verifying key (an `AccountPublicKey`).
    let identity = WalletIdentity::human(credential_id, account_public_key)?;

    // Auto-provision a permissionless wallet. It holds public keys only;
    // every secret stays with the holder.
    let wallet = service.provision_wallet(identity).await?;

    println!("Wallet ID: {}", wallet.wallet_id);
    println!("Address: {}", wallet.address);

    Ok(())
}
```

### Building and Signing Transactions

```rust
use tenzro_wallet::service::TenzroWalletService;
use tenzro_wallet::traits::WalletService;
use tenzro_wallet::builder::TransactionBuilder;
use tenzro_wallet::identity_binding::WalletIdentity;
use tenzro_types::primitives::Address;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let service = TenzroWalletService::new()?;
    let identity = WalletIdentity::human(credential_id, account_public_key)?;
    let wallet = service.provision_wallet(identity).await?;

    // Build a validated transfer transaction
    let tx = TransactionBuilder::default_chain()
        .from_wallet(&wallet)
        .to(Address::new([2u8; 32]))
        .nonce(service.next_nonce(&wallet.address))
        .transfer(1000)
        .build_validated()?;

    // Sign (validates, signs with the wallet's bound AccountSigner, and verifies)
    let signature = service.sign_transaction(&wallet.wallet_id, &tx).await?;
    println!("ML-DSA-65 signature: {} bytes", signature.ml_dsa.len());

    Ok(())
}
```

### Balance Management

```rust
use tenzro_wallet::service::TenzroWalletService;
use tenzro_wallet::traits::WalletService;
use tenzro_wallet::identity_binding::WalletIdentity;
use tenzro_types::asset::AssetId;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let service = TenzroWalletService::new()?;
    let identity = WalletIdentity::human(credential_id, account_public_key)?;
    let wallet = service.provision_wallet(identity).await?;

    // Check TNZO balance
    let balance = service.balance(&wallet.address, &AssetId::tnzo()).await?;
    println!("TNZO balance: {}", balance);

    Ok(())
}
```

### Externally Held Signers

`TenzroWalletService::provision_watch_only_wallet(signer)` provisions a wallet whose public keys are those of an `AccountSigner` the holder controls (for example one backed by a TPM or Secure Enclave). The wallet holds no secret; every signature is minted by that signer.

### Transaction History

```rust
use tenzro_wallet::history::{TransactionHistory, HistoryFilter, TxStatus};

let mut history = TransactionHistory::new();

// Add transaction
history.add(tx_record);

// Filter by status
let filter = HistoryFilter::default().with_status(TxStatus::Confirmed);
let confirmed_txs = history.filter(&filter);

// Pagination
let page = history.paginate(10, 0);
```

### Address Book

```rust
use tenzro_wallet::contacts::{AddressBook, Contact};
use tenzro_types::primitives::Address;

let mut book = AddressBook::new();

// Add contact
let contact = Contact {
    name: "Alice".to_string(),
    address: Address::default(),
    tags: vec!["friend".to_string()],
    notes: Some("My friend Alice".to_string()),
};
book.add(contact)?;

// Lookup by name
let alice = book.find_by_name("Alice")?;
```

## Modules

### `wallet`
Core wallet types including `Wallet` (ML-DSA-65 account key, optional SLH-DSA key) and `WalletId`. `Wallet::new(wallet_id, public_key)` builds a wallet that holds only public keys; signatures come from an `AccountSigner` bound to it.

### `identity_binding`
`WalletIdentity` — `Human { credential_id, public_key }` (passkey / WebAuthn) and `Machine { machine_id, public_key }` (TPM 2.0 / Apple Secure Enclave). A wallet is always bound to one.

### `validation`
Transaction validation with chain ID, nonce, gas, address, and data size checks.

### `builder`
Type-safe transaction builder with auto gas estimation.

### `nonce`
Per-address nonce management with replay protection.

### `history`
Transaction lifecycle tracking with filtering and pagination.

### `contacts`
Address book with name resolution and persistent storage.

### `balance`
Multi-asset balance tracking with support for pending transactions.

### `asset_manager`
Asset registry managing supported assets and metadata.

### `keystore`
Encrypted storage of each wallet's public record using the Argon2id KDF. No signing key is stored here.

### `state_sync`
On-chain balance/nonce synchronization via the `ChainStateProvider` trait, plus `LocalStateProvider` for offline use.

### `rpc_provider`
`TenzroRpcChainProvider` — a `reqwest`-backed `ChainStateProvider` that talks to a live node over JSON-RPC. It reads balances (`eth_getBalance`, `tenzro_tokenBalance`), the sender nonce (`eth_getTransactionCount` at the pending block tag), transaction status (`eth_getTransactionReceipt`), and block height (`eth_blockNumber`), and submits signed transactions via `tenzro_sendRawTransaction`.

### `pluggable_signer`
`PluggableSigner` — the hardware-signer seam for advanced custody. Ledger and Trezor speak APDU over HID, GridPlus Lattice1 a REST API, YubiKey FIDO2/CTAP; the trait reduces all of them to `device_kind()`, `public_key()`, `sign_hash(hash)`, and an optional `attest()`, so the rest of the wallet and the on-chain hardware validator module deal only with a public key and a signature over a 32-byte hash. `GenericSigner` covers backends with no device-specific protocol; `HardwareDeviceKind` and `HardwareAttestation` carry the device identifier and its attestation.

### `service`
Main `WalletService` implementation with all wallet operations. `provision_wallet(identity)` binds a wallet to the identity's public keys and mints no key.

### `traits`
Core `WalletService` trait defining the wallet interface.

### `error`
`WalletError` and the crate `Result` alias.

## Default Configuration

- **Identity**: Human (passkey / WebAuthn) or Machine (TPM 2.0 / Apple Secure Enclave) — mandatory
- **Account Key**: ML-DSA-65; the seed is derived from the passkey PRF or sealed to the hardware root
- **Signature Scheme**: ML-DSA-65 (FIPS 204); SLH-DSA-SHAKE-192s as an additional leg once the account has enrolled one
- **Default Assets**: TNZO, USDT, USDC, ETH, SOL, BTC
- **Keystore**: Argon2id with 64MB memory, 3 iterations, parallelism 4
- **Storage**: In-memory with an encrypted keystore for the wallets' public records

## Security Features

### Components

- **Hardware-Rooted Key**: The ML-DSA-65 seed is derived from, or sealed to, the identity's hardware; the node never holds the signing key
- **Keystore Encryption**: Argon2id KDF with 64MB memory cost, 3 iterations, parallelism 4, protecting the wallets' public records
- **Transaction Validation**: Chain ID, nonce, gas bounds, address format checks, data size limits
- **Signature Verification**: Automatic post-signing verification via `tenzro_crypto::verify_account_signature`
- **Key Zeroization**: Sensitive key material zeroized on drop
- **Nonce Management**: Sequential per-address nonces with replay protection
- **Balance Tracking**: Safe arithmetic with overflow checks

## Wallet Lifecycle

### 1. Provisioning
```
User/machine presents identity → Auto-provision wallet bound to the identity's public keys → Store encrypted keystore record
```

### 2. Signing
```
Transaction created → Validate → Sign with the ML-DSA-65 key derived on demand (SLH-DSA leg too when enrolled) → Verify → AccountSignature
```

### 3. Balance Updates
```
Transaction confirmed → Update balance → Track pending → Confirm/reject
```

## Testing

Run the test suite:

```bash
cargo test -p tenzro-wallet
```

Run integration tests:

```bash
cargo test -p tenzro-wallet --test integration_test
```


## Dependencies

- `tenzro-types` - Core types for Tenzro Network
- `tenzro-crypto` - Cryptographic primitives and ML-DSA-65
- `tokio` - Async runtime
- `serde` - Serialization framework
- `uuid` - Unique wallet identifiers
- `dashmap` - Concurrent hash maps
- `zeroize` - Secure key zeroization
- `argon2` - Argon2id KDF for keystore encryption

## License

Apache-2.0.
