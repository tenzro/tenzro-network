# tenzro-crypto

Cryptographic primitives for the Tenzro Network.

## Overview

`tenzro-crypto` provides the cryptographic toolkit for the Tenzro Network: post-quantum signatures, hashing, symmetric and hybrid key-agreement encryption, and verifiable random functions (VRF). ML-DSA-65 (FIPS 204) is the sole signature authority for accounts, transactions, votes, sessions, receipts, payments, device keys and identities; SLH-DSA-SHAKE-192s (FIPS 205) is a required second leg on release manifests, validator and machine keys, identity roots and rotation, and bridge signers, and an optional enrolled leg on ordinary accounts. Ed25519, secp256k1 and P-256 remain only to verify external formats (EVM and foreign-chain transactions, WebAuthn, HTTP signatures, DPoP, hardware attestation) and are never Tenzro authority.

## Modules

**Modules:** account_signature, batch, encryption, error, fee_payer, hash, hash_voucher, heartbeat_session, hybrid_seal, identity_key, keys, ml_kem768, p256, pq, rng, session, signatures, slh_dsa, vrf, webauthn

### Post-Quantum Signatures
- `pq` - ML-DSA-65 (FIPS 204): `MlDsaSigningKey`, `ml_dsa_verify`; key 1952 bytes, signature 3309 bytes
- `slh_dsa` - SLH-DSA-SHAKE-192s (FIPS 205), the required second leg of long-lived keys
- `account_signature` - `AccountPublicKey`, `AccountSignature`, the `AccountSigner` seam, `SignatureContext`, `SlhDsaPolicy`, `verify_account_signature`. The account address derives from the ML-DSA-65 key: first 20 bytes of SHA-256 of `"tenzro/account" || 0x03 || vk`, padded to 32. The signed message is FIPS 204 context-bound: `TenzroSignature2026` domain, SHA-512 prehash, context strings such as `TENZRO-MLDSA65-SHA512`
- `identity_key` - the next-key commitment, SHA-256 of `"tenzro/identity/next-key/v2" || len(ml_dsa) u32 BE || ml_dsa`
- `batch` - one ML-DSA-65 signature over the Merkle root of a batch, with a proof per message

### External-Format Keys
- `KeyPair`, `KeyType` - Ed25519 and Secp256k1 key pairs, for foreign-chain and EVM transaction signing and for transport identifiers; not Tenzro authority
- `Signer`, `Verifier`, `Ed25519SignerImpl`, `Secp256k1SignerImpl`, `Signature`, `verify()` - signature handling for those formats
- `p256` - P-256 verification for hardware attestation evidence and external formats
- `webauthn` - WebAuthn assertion verification: a passkey is a sign-in factor and unlocks key derivation through the PRF extension; it authorizes no transaction or record
- `PublicKey`, `SecretKey`, `Address` derivation

### Hashing
- `sha256()` - SHA-256 hashing
- `keccak256()` - Keccak-256 hashing (Ethereum-compatible)
- `Hash`, `Hasher` - Hash type and trait
- `Sha256`, `Keccak256` - Hasher implementations

### Encryption
- `SymmetricKey` - AES-256-GCM symmetric encryption
- `encrypt_aes()`/`decrypt_aes()` - AES-256-GCM operations (also `SymmetricKey::encrypt`/`decrypt`)
- `X25519KeyPair` - X25519 key exchange, used only as one half of the hybrid exchange
- `envelope_encrypt()`/`envelope_decrypt()` - Envelope encryption to a recipient's hybrid X25519 + ML-KEM-768 key (`HybridSecretKey`)

- `hybrid_seal` - seal a secret to an in-memory X25519 + ML-KEM-768 key (`x25519-mlkem768-hkdf-sha256-aes-256-gcm`); reading it needs both exchanges broken
- `ml_kem768` - ML-KEM-768 (FIPS 203), checked against the Wycheproof vectors

### Hash-based vouchers
- `hash_voucher` - WOTS+ one-time keys (SHA-256, Winternitz 16) under a Merkle root a payment channel on another chain commits to; one key per voucher, secrets derived from a seed the signer derives from its hardware root

### Session signatures
- `session` - ML-DSA-65 session keys a hardware identity certifies; records are signed by the session key under the identity's certificate
- `heartbeat_session` - the same for provider heartbeats

### Verifiable Random Function (VRF)
- RFC 9381 ECVRF-EDWARDS25519-SHA512-TAI (suite string `0x04`)
- `VrfSecretKey` / `VrfPublicKey` - Ed25519-compatible VRF keys (reuses validator keys)
- `VrfProof` (80 bytes) / `VrfOutput` (64 bytes)
- `prove()` / `verify()` / `proof_output()` - full VRF workflow
- Low-order key rejection and canonical scalar verification
- Used by EVM precompile 0x1007 and NFT `mintRandom` for provably-fair on-chain randomness

## Usage

Add to `Cargo.toml`:

```toml
[dependencies]
tenzro-crypto = { path = "../tenzro-crypto" }
```

### Verifying an Account Signature and Hashing

```rust
use tenzro_crypto::{account_address, ml_dsa_verify};
use tenzro_crypto::hash::{sha256, keccak256};

// The account an ML-DSA-65 verifying key names
let address = account_address(&ml_dsa_vk);

// Hash data
let message = b"Hello, Tenzro Network!";
let hash = sha256(message);
let eth_hash = keccak256(message);
```

Signing is done by an `AccountSigner` that the key holder provides (TPM, Secure Enclave, passkey-derived seed); this crate verifies signatures and builds the records they cover.

### Encryption
- `SymmetricKey` - AES-256-GCM symmetric encryption
- `encrypt_aes()`/`decrypt_aes()` - AES-256-GCM operations (also `SymmetricKey::encrypt`/`decrypt`)
- `X25519KeyPair` - X25519 ECDH key exchange
- `X25519KeyPair::diffie_hellman()` - Key agreement
- `envelope_encrypt()`/`envelope_decrypt()` - Envelope encryption to a recipient's hybrid X25519 + ML-KEM-768 key (`HybridSecretKey`)

- `hybrid_seal` - seal a secret to an in-memory X25519 + ML-KEM-768 key (`x25519-mlkem768-hkdf-sha256-aes-256-gcm`); reading it needs both exchanges broken
- `ml_kem768` - ML-KEM-768 (FIPS 203), checked against the Wycheproof vectors

### Hash-based vouchers
- `hash_voucher` - WOTS+ one-time keys (SHA-256, Winternitz 16) under a Merkle root a payment channel on another chain commits to; one key per voucher, secrets derived from a seed the signer derives from its hardware root

### Session signatures
- `session` - ML-DSA-65 session keys a hardware identity certifies; records are signed by the session key under the identity's certificate
- `heartbeat_session` - the same for provider heartbeats

### Verifiable Random Function (VRF)
- RFC 9381 ECVRF-EDWARDS25519-SHA512-TAI (suite string `0x04`)
- `VrfSecretKey` / `VrfPublicKey` - Ed25519-compatible VRF keys (reuses validator keys)
- `VrfProof` (80 bytes) / `VrfOutput` (64 bytes)
- `prove()` / `verify()` / `proof_output()` - full VRF workflow
- Low-order key rejection and canonical scalar verification
- Used by EVM precompile 0x1007 and NFT `mintRandom` for provably-fair on-chain randomness

## Usage

Add to `Cargo.toml`:

```toml
[dependencies]
tenzro-crypto = { path = "../tenzro-crypto" }
```

### Key Generation and Signing

```rust
use tenzro_crypto::keys::{KeyPair, KeyType};
use tenzro_crypto::signatures::{Signer, Ed25519SignerImpl};
use tenzro_crypto::hash::{sha256, keccak256};

// Generate a new Ed25519 key pair
let keypair = KeyPair::generate(KeyType::Ed25519)?;
let address = keypair.address();

// Create a signer
let signer = Ed25519SignerImpl::new(keypair)?;

// Sign a message
let message = b"Hello, Tenzro Network!";
let signature = signer.sign(message)?;

// Hash data
let hash = sha256(message);
let eth_hash = keccak256(message);
```

### Encryption

```rust
use tenzro_crypto::encryption::{SymmetricKey, envelope_encrypt, envelope_decrypt};
use tenzro_crypto::hybrid_seal::HybridSecretKey;

// Symmetric encryption
let key = SymmetricKey::generate();
let plaintext = b"secret data";
let ciphertext = key.encrypt(plaintext)?;
let decrypted = key.decrypt(&ciphertext)?;

// Envelope encryption (asymmetric, X25519 + ML-KEM-768)
let recipient = HybridSecretKey::generate();
let envelope = envelope_encrypt(recipient.public(), plaintext)?;
let decrypted = envelope_decrypt(&recipient, &envelope)?;
```

### VRF (Verifiable Random Function)

```rust
use tenzro_crypto::vrf::{VrfSecretKey, prove, verify};

// Generate a VRF keypair (Ed25519-compatible curve; the VRF is a fixed external format)
let secret_key = VrfSecretKey::from_bytes(&seed)?;
let public_key = secret_key.to_public();

// Generate VRF proof
let alpha = b"input message";
let (proof, output) = prove(&secret_key, alpha)?;

// Verify proof and extract deterministic output
let verified_output = verify(&public_key, alpha, &proof)?;
assert_eq!(output, verified_output);
```

## Dependencies

- `ed25519-dalek` - Ed25519 (external formats, VRF)
- `k256`, `p256` - Secp256k1 and P-256 (external formats)
- `curve25519-dalek` - Edwards25519 group operations (used by VRF)
- `aes-gcm` - AES-GCM encryption
- `x25519-dalek` - X25519 key exchange
- `argon2` - Key derivation (used by wallet keystore)
- `sha2` - SHA-256 / SHA-512 (SHA-512 used by VRF)
- `sha3` - Keccak-256
- `rand` - Random number generation
- `zeroize` - Secure memory zeroing
- `subtle` - Constant-time comparisons

## Test Coverage

Unit tests and doc tests cover:
- Key generation and address derivation
- Signature creation and verification
- Hash functions (SHA-256, Keccak-256)
- Symmetric and asymmetric encryption
- VRF proof generation and verification

## License

Apache-2.0.
