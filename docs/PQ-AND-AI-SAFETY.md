# Post-quantum guarantee and AI safety

This note states what Tenzro guarantees against a break of classical
cryptography, what it does not and why, and how an AI agent acting on the
network is bounded. Every claim names the code that enforces it.

## 1. The guarantee

> A break of classical cryptography (ECDSA over secp256k1 or P-256, Ed25519,
> X25519) cannot forge a validator vote or certificate, move funds from a
> Tenzro account, forge a bridge committee attestation, or read a protected
> secret that Tenzro wraps.

No classical signature is an authority on Tenzro. The guarantee holds while
ML-DSA-65 (and, where required, SLH-DSA-SHAKE-192s) holds, and key agreement
holds while either X25519 or ML-KEM-768 holds. The exceptions are in section
4: places where the verifier is somebody else's (an external chain, a
hardware vendor, a standard).

### Primitives and parameter sets

| Purpose | Primitive | Parameter set | Where |
|---|---|---|---|
| Signatures | ML-DSA (FIPS 204) | ML-DSA-65 | `tenzro-crypto/src/pq.rs`, `tenzro-crypto/src/account_signature.rs` |
| Second signature on root objects | SLH-DSA (FIPS 205) | SLH-DSA-SHAKE-192s | `tenzro-crypto/src/slh_dsa.rs` |
| Key encapsulation | ML-KEM (FIPS 203) | ML-KEM-768 | `tenzro-crypto/src/ml_kem768.rs` |
| Hashing, commitments, MACs | SHA-256, SHA-512, Keccak-256, BLAKE3 | 256-bit and above (Grover leaves about 128-bit) | `tenzro-crypto/src/hash.rs` |
| Symmetric encryption | AES-256-GCM | 256-bit keys | `tenzro-crypto/src/encryption.rs` |
| Proofs of finality | STARK (RISC Zero, FRI over hashes) | the receipt's succinct form | `tenzro-zk/src/finality_proof.rs` |
| Stateless one-time signatures | WOTS+ over SHA-256 | Winternitz 16 | channel vouchers (SPECIFICATION section 15.8) |

ML-DSA verification runs two independent implementations (`ml-dsa` and the
formally verified `libcrux-ml-dsa`); a signature is accepted only if both
accept, and a disagreement is an error that halts a validator
(`tenzro-crypto/src/pq.rs`, `tenzro-consensus/src/nversion.rs`). ML-KEM
likewise runs two implementations and refuses the exchange when they differ
(`tenzro-crypto/src/ml_kem768.rs`).

### Signature rule

- **Message.** A signature is FIPS 204 context-bound over a SHA-512 prehash
  of the message under the domain `TenzroSignature2026`, with a context
  string per use (for example `TENZRO-MLDSA65-SHA512`), so a signature made
  for one use does not verify for another.
- **Accounts.** An account address is the first 20 bytes of
  SHA-256("tenzro/account" || 0x03 || ML-DSA-65 public key), padded to 32
  bytes. An account key is an ML-DSA-65 key with an optional SLH-DSA key
  (`AccountPublicKey`). Once an SLH-DSA key is enrolled, every signature from
  the account must carry the SLH-DSA leg too, so the leg cannot be stripped
  (`SlhDsaPolicy`).
- **Root objects.** Release manifests, validator and validator-machine keys,
  the identity root and its rotation, and bridge signers require both
  ML-DSA-65 and SLH-DSA-SHAKE-192s. Votes, sessions, receipts and heartbeats
  carry ML-DSA-65 alone.

### Key agreement

The secret is
`HKDF-SHA256(ikm = X25519 secret || ML-KEM-768 secret, salt = SHA-256(domain || recipient key fingerprint || sender X25519 share || ML-KEM-768 ciphertext || context))`,
domain-separated per use (`tenzro-crypto/src/hybrid_seal.rs`). Reading the
wrapped value needs both exchanges broken; a changed share, ciphertext or
context derives a different key. Transport (TLS 1.3 `X25519MLKEM768`) and
the consensus channels use the same shape (`tenzro-iroh/src/identity_transport.rs`,
`tenzro-consensus/src/channel.rs`).

### Proof systems

The canonical proof is the STARK; the Groth16 wrap over BN254 is optional,
is labelled classical-assumption wherever it is exposed, and is not the
default form (`ProofForm::default()` is `Stark`).

## 2. What each path guarantees

| Path | Guarantee | Enforced in |
|---|---|---|
| Validator votes, session certificates, epoch handover | ML-DSA-65 signature | `tenzro-finality/src/key.rs`, `tenzro-consensus/src/validator_key.rs`, `tenzro-consensus/src/core.rs` |
| Validator and validator-machine registration | ML-DSA-65 and SLH-DSA-SHAKE-192s, both required | `tenzro-finality/src/key.rs`, `tenzro-vm/src/keystore.rs` |
| Consensus channels between validators | X25519 + ML-KEM-768 into HKDF, handshake signed by ML-DSA-65 session keys | `tenzro-consensus/src/channel.rs` |
| Account transactions and every other message an account signs (payment authorizations, escrow vouchers, payer signatures, settlement preferences, owner-signed RPC actions, smart-account validators, root approvals of agent terms) | ML-DSA-65; the SLH-DSA leg too once enrolled. A person enrols the keys derived from a passkey with `tenzro_enrollAccountKey`; `AccountKeysOp::RequireSlhDsaLeg` makes the SLH-DSA leg mandatory | `tenzro-crypto/src/account_signature.rs`, `tenzro-vm/src/account_keys.rs`, `tenzro-vm/src/runtime.rs` |
| Bridge deliveries (inbound to Tenzro) | Each committee member counts only with a valid ML-DSA-65 signature and its SLH-DSA signature; a member without both keys cannot be seated | `tenzro-bridge/src/route/attestation.rs`, `tenzro-types/src/bridge_route.rs` |
| Node-to-node RPC authentication (A2A, MCP, MoE) | The ML-DSA-65 key signs the TLS exporter on every connection; a peer without a verified ML-DSA-65 binding is refused both ways. The iroh Ed25519 endpoint id names the peer and carries no authority | `tenzro-iroh/src/pq_endpoint.rs`, `tenzro-iroh/src/resolver.rs` |
| Key wraps (model content keys, provider content key, node credentials, session continuity, brokered agent credentials) | Envelope version 2, hybrid X25519 + ML-KEM-768 | `tenzro-crypto/src/encryption.rs`, `tenzro-model/src/sealed.rs`, `tenzro-tee/src/key_release.rs`, `tenzro-node/src/credentials.rs` |
| TEE key release | Content key sealed to a hybrid key the attested environment made in memory | `tenzro-crypto/src/hybrid_seal.rs`, `tenzro-tee/src/key_release.rs` |
| Identity | Registration and rotation carry ML-DSA-65 and SLH-DSA-SHAKE-192s signatures; DID documents list an ML-DSA-65 method first; KERI logs take ML-DSA-65 keys | `tenzro-identity/src/document.rs`, `tenzro-identity/src/w3c.rs`, `tenzro-identity/src/keri.rs` |
| Finality proofs | STARK is the default form | `tenzro-zk/src/finality_proof.rs` |

## 3. Every key and signature use

PQ status: **PQ** = post-quantum only or hash-based; **hybrid** = a classical
and a post-quantum exchange both feed the secret; **external format (reason)**
= the verifier is outside Tenzro and the format fixes the algorithm, with no
authority on Tenzro; **symmetric** = a 256-bit symmetric key.

| Use | Key or scheme | PQ status |
|---|---|---|
| Validator checkpoint votes, certificates | ML-DSA-65 | PQ |
| Validator and validator-machine registration, endpoint announcements | ML-DSA-65 + SLH-DSA-SHAKE-192s | PQ |
| Machine records (batch roots, receipts, attestations, announcements) | ML-DSA-65 | PQ |
| Session keys (stored records), heartbeat keys | ML-DSA-65, certified by the owning identity | PQ |
| Account transactions | ML-DSA-65; SLH-DSA-SHAKE-192s too once enrolled | PQ |
| Device keys | ML-DSA-65; the SLH-DSA machine key is derived for machine registration | PQ |
| EVM-standard transactions (`TransactionType` external) | secp256k1 ECDSA, verified by the EVM standard | external format (section 4) |
| Passkey assertions (WebAuthn) | P-256, Ed25519 or RSA as the authenticator provides; login and unlock only. WebAuthn PRF output derives the ML-DSA-65 and SLH-DSA keys in the browser (`@noble/post-quantum`) | external format (authenticator) |
| Bridge committee attestations | ML-DSA-65 + SLH-DSA-SHAKE-192s per member, Keccak digest | PQ |
| Bridge outbound records, committee handovers | the destination chain's signature (for example secp256k1), because the contract on the external chain verifies it | external format (external verifier) |
| Bridge light clients (Ethereum BLS sync committee, Tendermint Ed25519, Bitcoin, Solana, Stellar, Sui, Aptos, TON) | each chain's own signatures | external format (external chain), capped by `NetworkMintLimits::classical` |
| Node-to-node transport key exchange (endpoints, relays, the app transport) | `X25519MLKEM768` only; a peer offering X25519 alone fails the handshake | hybrid |
| Node-to-node authentication | ML-DSA-65 over the TLS exporter; the iroh Ed25519 endpoint id is a transport id that names the peer | PQ |
| Consensus channels | X25519 + ML-KEM-768 + ML-DSA-65 session signatures + BLAKE3 MACs | hybrid |
| Hybrid seal / key release | X25519 + ML-KEM-768 into HKDF-SHA256, AES-256-GCM | hybrid |
| Key wraps at rest | envelope v2, X25519 + ML-KEM-768 | hybrid |
| Wallet keystore | Argon2id + AES-256-GCM | symmetric |
| Agent HTTP signatures (RFC 9421) | the algorithm the RFC 9421 verifier accepts | external format |
| DPoP proofs | the algorithm the resource server accepts | external format |
| Agent actions on chain (`AgentAct`) | ML-DSA-65 of the agent's account; root approval is the controller's ML-DSA-65 signature | PQ |
| Identity rotation | `tenzro_rotateIdentityKey`: ML-DSA-65 and SLH-DSA-SHAKE-192s signatures over a statement naming the DID, the old key, the new key and a sequence number. `IdentityKeyChange::Update` carries `version`, `ml_dsa` and `next_commitment` (SHA-256 of `tenzro/identity/next-key/v2`, the key length and the key) | PQ |
| DID documents (including the node's own) | ML-DSA-65 method listed first | PQ |
| KERI events | ML-DSA-65 keys | PQ |
| Finality proofs | STARK | PQ (hash-based) |
| Finality proof, Groth16 wrap | BN254 pairing | not post-quantum (discrete log); optional, for EVM verifiers; accepted on chain only beside the STARK of the same journal, never alone |
| Hash commitments, Merkle trees, VRF output mixing | SHA-256, Keccak-256, BLAKE3; curve VRF mixed with a hash commit-reveal | PQ (hash); the VRF alone is not post-quantum, the beacon keeps its hash secret |
| Channel vouchers on other chains | WOTS+ over SHA-256 under a Merkle root | PQ (hash-based) |
| Update manifest (`tenzro-update/3`: targets, libraries, root) | ML-DSA-65 + SLH-DSA-SHAKE-192s, both required; `timestamp` ML-DSA-65 | PQ |
| Release notice and artifact signatures | cosign with a hardware (PKCS#11) key | external format (toolchain) |
| TPM / Secure Enclave attestation | vendor P-256 / RSA certificate chains | external format (vendor roots) |

## 4. What stays classical, and why

None of these is an authority on Tenzro; each is a format another party
verifies.

1. **Hardware attestation roots.** A TPM endorsement certificate, a Secure
   Enclave attestation and a TEE quote are signed by the vendor with RSA or
   ECDSA. Tenzro verifies them (`tenzro-tee/src/tpm_attest.rs`) and cannot
   change the vendor's algorithm. A party that forges a vendor chain can claim
   a machine is genuine hardware. It still cannot sign for that machine's
   ML-DSA-65 key.
2. **Passkeys and hardware P-256 keys.** WebAuthn authenticators, TPM 2.0 and
   the Secure Enclave sign P-256 natively. Their assertions are login, unlock
   and attestation evidence. They are not account keys: the ML-DSA-65 and
   SLH-DSA keys are derived from the hardware root or from WebAuthn PRF
   output (`tenzro-device-key/src/derive.rs`).
3. **External chains' own signatures.** Tenzro's acceptance of a bridge
   delivery is post-quantum (section 2). The external chain's finality (ECDSA,
   Ed25519, BLS12-381) is not Tenzro's to change. The classical ceiling
   (`NetworkMintLimits::classical`, defaults 500 TNZO per mint and 2,000 per
   epoch) bounds what a forged source chain can mint; each route's residual
   dependency is tabulated in `docs/BRIDGE.md`. Outbound records and handovers
   are verified by contracts on those chains with their own signatures.
4. **Foreign-chain transactions.** A transaction type defined by an external
   standard (an Ethereum-style transaction signed with secp256k1, a Solana
   transaction signed with Ed25519) is verified by that standard
   (`tenzro-node/src/event_loop.rs`, `tx_type.is_external()`). Funds held at
   an address controlled only by such a key are protected by that key. A
   holder who wants the guarantee uses a native account.
5. **HTTP and token formats.** RFC 9421 HTTP signatures and DPoP proofs use
   the algorithms their verifiers accept.
6. **iroh endpoint ids and VRF.** An iroh endpoint id is an Ed25519 transport
   identifier that names a peer; authority comes from the ML-DSA-65 binding.
   The VRF is a curve construction whose output is mixed with a hash secret.
7. **WebPKI certificates.** RPC and MCP endpoints presented to browsers use
   classical certificates; the key exchange offered first is hybrid.
8. **Release signing and published checksums.** Cosign signing uses a hardware
   key through the toolchain (`scripts/supply-chain/release.sh`); the update
   manifests themselves are ML-DSA-65 and SLH-DSA signed.

## 5. What remains

- **Duty handover proofs.** `HandoverDuty` takes a Groth16 seal
  (`tenzro-types/src/duty.rs`); a STARK-verified duty needs a consensus rule
  and a change to the finality guest.
- **TEE finality attestation.** `tenzro_attestFinalityProof` binds a Groth16
  wrap (`tenzro-node/src/zk_rpc.rs`); binding a STARK needs the report-data
  layout changed in `tenzro-zk`.
- **Outbound bridge handovers.** The destination contract verifies the
  external chain's signature, so wrong-handover evidence rests on it.
- **Verifiers that accept an absent SLH-DSA leg.** On ordinary accounts and
  on keys that sign often (sessions, receipts, agent messages) the SLH-DSA leg
  is checked when the key has one (`SlhDsaPolicy::WhenPresent`) and required
  by `SlhDsaPolicy::Required` on root objects. An account that never enrols
  an SLH-DSA key is protected by ML-DSA-65 alone.
- **Open items of the migration** are listed in `docs/pq-migration-0.2.4.md`.

## 6. AI safety

An AI agent on Tenzro is a delegate, not a principal. The properties below
are enforced by chain state and by validators, not by the agent's prompt.

### 6.1 Agent actions are bounded by delegated capabilities

- An agent acts under **terms** approved by its controller: a human's ML-DSA-65 key
  (derived from the passkey's WebAuthn PRF output) or an autonomous machine's
  hardware-derived ML-DSA-65 key (`RootKind`,
  `tenzro-types/src/agent_terms.rs`). `SetAgentTerms` records them; every
  validator re-verifies the root's signature over the custody challenge for
  exactly those terms (`tenzro-vm/src/native/agent_terms.rs`).
- Terms carry **capabilities, spend caps and expiry**: per-payment and daily
  limits (`max_daily_spend`, asset limits), allowed counterparties, remote
  limits per external chain, a delegation scope and `expires_at_ms`.
- `AgentAct` is one action. It executes only when the signing node is
  assigned in the current terms and `check_action`
  (`tenzro-types/src/agent_terms.rs:1224`) passes: capability present, amount
  within the per-action and daily limits (the running daily total is chain
  state, so every node sees the same spend), terms unexpired, agent neither
  revoked nor quarantined.
- **Step-up.** An action to a new counterparty, or above a limit, needs the
  controller's signature again; an action marked `tainted` (derived from
  untrusted input) is held to the terms' `tainted_value_limit`, which is zero
  when unset (`step-up required: untrusted input, amount` and
  `..., new counterparty`, `check_action`). A change to the terms moves only
  the limits the controller's pre-approved bounds name and never loosens a
  term they do not (`within_bounds`); anything else needs the root's approval
  again.
- The **lethal trifecta** is refused at the terms: an agent cannot be granted
  private-data access, untrusted input and external egress together without
  an explicit exception the root approved (`check_trifecta`,
  `tenzro-types/src/agent_terms.rs:567`).

### 6.2 Agents never hold raw keys

- The agent's DPoP proof key (a P-256 key, the format DPoP verifiers accept) is held in the TPM of each serving
  machine, derived from a label over the agent and the machine, certified by
  the TPM, and approved by the controller in the on-chain terms
  (`serving_nodes[].dpop_public_key`). It never leaves the chip and the
  agent's process never sees it (`tenzro-node/src/agent_delegation.rs`,
  `answer_key_request`; docs/AGENT_TRUST.md).
- Third-party credentials an agent uses are sealed to the serving node's
  hybrid X25519 + ML-KEM-768 key and attached by the node's egress guard to requests to the host
  the terms name; the agent holds the capability to use them, not the secret
  (`tenzro-node/src/egress_guard.rs`).
- The root key is derived from a human passkey's PRF output or from a machine's hardware root; no key exists in software
  that could be copied into a model's context.

### 6.3 Tool and MCP outputs are data

- Content from outside (a fetched page, a tool result, an MCP response) is
  labelled on the node (`tenzro-node/src/agent_guardrails.rs`: an operation
  that brings in untrusted input labels the agent, and for `TAINT_HOLD_MS`
  (one hour) its actions count as derived from it). The label sets
  `AgentAction.tainted`, which turns on the untrusted-input step-up and value
  limit above.
- The runtime never executes a model's output as protocol. A tool result can
  change what an agent asks for; what the agent may do is the terms.

### 6.4 No model output alters consensus or settlement unproven

- Consensus processes signed transactions and certified checkpoints; nothing
  in `tenzro-consensus` or `tenzro-vm` consumes model text.
- An inference result is paid on a **receipt** signed with an ML-DSA-65 session
  key the provider's hardware identity certified. Settlement of a disputed
  result is by re-execution on independent providers and validator
  attestation, not by anything the model said
  (`tenzro-vm/src/native/inference_fault.rs`).
- Evidence a settlement or a release rests on is a signature, a TPM or TEE
  quote, or a STARK (`tenzro-vm/src/native/evidence.rs`); a sensor reading is
  accepted only with the device's ML-DSA-65 signature.

### 6.5 Slashing and dispute paths

| Misbehaviour | Path | Code |
|---|---|---|
| Provider returns an answer other providers do not reproduce | A fault is filed with the signed receipt; validators re-execute; once two thirds of bonded stake attest, the compute bond refunds the requester and pays a penalty to the insurance pool | `tenzro-vm/src/native/inference_fault.rs` |
| Catalog or model publisher misrepresents a model | Catalog fault, `catalog.fault_slash_bps` of publisher stake | `tenzro-vm/src/native/inference_fault.rs` |
| Agent misbehaves or is compromised | Controller revocation and validator quarantine; every node refuses an agent chain state records as revoked or quarantined; per-epoch audit-trail commitments let an evidence pack prove entries | `tenzro-vm/src/native/agent_audit.rs`, `tenzro-vm/src/native/agent_terms.rs` |
| Bridge committee member signs two deliveries for one nonce | Equivocation report (both legs of the member on both deliveries); `bridge.equivocation_slash_bps` of its attestor stake is taken, the committees are emptied for a new draw | `tenzro-vm/src/native/bridge_committee.rs` (`report_equivocation`) |
| Committee member signs a handover to a committee the chain did not draw | Wrong-handover report, same slash and reset | `tenzro-vm/src/native/bridge_committee.rs` (`report_wrong_handover`) |
| A route misbehaves | Circuit breaker: validators holding two thirds of stake pause a route on a finding; governance disables or pauses | `tenzro-vm/src/native/bridge_circuit.rs` |
| Agent's serving node over-claims | The oversight record is public state (`tenzro_getAgentQuarantine`, revocations, audit commitments); standing is the bond and the slashes against it | docs/AGENT_TRUST.md |

The limits that bound an agent's damage are therefore in three layers: the
terms (what the agent may do), the bonds (what a provider or attestor loses),
and the breakers (what a route or the network stops doing when a finding
lands).

### 6.6 Against the OWASP agentic and MCP risk lists

One line per risk of the OWASP Top 10 for Agentic Applications (December 2025)
and the OWASP MCP Top 10 (beta): what stops it on a Tenzro node, or that
nothing here does. Identifiers are given where the list's own numbering was
checked; the others are named by their risk. Application-side parts (agent
memory, task runners) live in the harness, outside the node.

| Risk | What stops it here |
|---|---|
| ASI01 agent goal hijack | Nothing stops a model from being steered; what it may do is the terms. Untrusted input labels the agent (6.3) and holds its actions to the untrusted-input step-up and value limit; the lethal trifecta is refused at the terms. |
| Tool misuse | A delegated agent calls only the tools its terms pin, each by the digest of its name, description and input schema (`tenzro-types/src/agent_terms.rs` `check_tool`, enforced on every MCP call in `tenzro-node/src/agent_delegation.rs` `check_agent_tool`); value moves only within the spend caps. |
| Identity and privilege abuse | No API keys or shared secrets: access tokens are DPoP-bound to the caller's hardware key and the policy is re-evaluated per request (docs/ACCESS.md); an agent's key lives in each serving machine's TPM (6.2); a terms change never loosens a term the controller's bounds do not name (`within_bounds`). |
| Supply chain of agent components | Tools are pinned by digest (above); model files are parsed first in a confined child process (`tenzro-model/src/parse_jail.rs`); dependency gates are in docs/SUPPLY-CHAIN.md. |
| Unexpected code execution | The node's MCP tools are typed calls onto its JSON-RPC methods; none runs a shell or evaluates model output. Code an agent runs belongs in an OpenShell sandbox under Terms (docs/OPENSHELL.md). |
| Memory and context poisoning | Not a node concern: the node keeps no agent memory. Content from outside is labelled as untrusted input (6.3); a harness that keeps memory must treat recalled entries as data. |
| ASI07 insecure inter-agent communication | A2A mutations carry the caller's signed DID envelope and the Agent Card is a detached JWS by the machine identity key (`tenzro-node/src/a2a/`); MCP-over-iroh and A2A-over-iroh run on authenticated QUIC. |
| ASI08 cascading failures | Per-agent daily ceilings and bonds bound one agent; bridge routes carry rate limits and circuit breakers (6.5); quarantine and revocation stop an agent on every node at once. |
| ASI09 human-agent trust exploitation | A step-up is the root's ML-DSA-65 signature over the digest of exactly the held action, so an approval cannot be reused for another action. What a wallet or app shows the person before they approve is outside the node. |
| ASI10 rogue agents | Controller revocation, kill switch (pause, quarantine, terminate), validator quarantine on audit findings, and the agent bond (6.5); revoking a root revokes every agent it delegated. |
| MCP01 token mismanagement and secret exposure | Tokens are short-lived and DPoP-bound; third-party credentials are sealed to the serving node and attached by its egress guard, so an agent never holds the secret (6.2). |
| Privilege escalation by scope creep | Terms changes are bounded by `within_bounds`; admin-class methods admit only the operator DID and the policy's admins (docs/ACCESS.md). |
| Tool poisoning | A pinned tool whose description or schema changed since approval is refused (above). |
| Software supply chain and dependency tampering | docs/SUPPLY-CHAIN.md: locked builds, cargo-vet and cargo-deny gates, advisory gate. |
| Command injection and execution | As for unexpected code execution: typed tool arguments, no shell. |
| Prompt injection through contextual payloads | As for ASI01: untrusted input is labelled and the terms, not the prompt, decide. |
| Insufficient authentication and authorization | Default-deny RPC classification (`tenzro-node/src/rpc_gates.rs`) and one access policy over every surface, MCP included (docs/ACCESS.md). |
| Lack of audit and telemetry | Every administrative call, admitted or refused, is recorded write-ahead in a hash-chained log whose head the node signs with its hardware key (docs/ACCESS.md); agent audit-trail commitments are on chain (docs/AGENT_TRUST.md). |
| Shadow MCP servers | A tool pin names the server it was approved for, so a tool of the same name on another server is refused. |
| MCP10 context injection and over-sharing | The node's MCP server is stateless (no session carries one caller's context to another) and every call is checked against the caller's own access and terms. |
