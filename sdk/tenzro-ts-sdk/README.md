# Tenzro SDK for TypeScript

[![npm](https://img.shields.io/npm/v/tenzro-sdk)](https://www.npmjs.com/package/tenzro-sdk)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-tenzro.com-blue)](https://tenzro.com/docs/sdk)

The official Tenzro SDK for TypeScript: a typed client for every JSON-RPC method the node serves, transactions signed by your hardware key, inference, storage, compute claims, payments, agents and settlement. It runs in Node.js 18+, browsers and edge runtimes.

## Compatibility

The npm registry currently serves **0.7.0**: `TenzroClient` built directly from an endpoint and chain id (`new TenzroClient({ endpoint, chainId })`), with 60+ methods (`getChainId`, `getBalance`, `getStatus`, `sendTransaction`, and the rest) — `connectToNetwork` and the hardware-signer helpers used below are in the current source. This page describes the current source; for code that matches what `npm install tenzro-sdk` gives you today, see [tenzro-sdk-typescript](https://github.com/tenzro/tenzro-sdk-typescript)'s quickstart.

## Installation

```bash
npm install tenzro-sdk
# On a server or desktop, the hardware signer (TPM 2.0, Secure Enclave):
npm install @tenzro/device-key
```

`@tenzro/device-key` is an optional peer of `@tenzro/core`: install it next to
the SDK where a TPM or Secure Enclave signs. Without it, and in a browser, the
SDK signs with a passkey or refuses to sign.

`tenzro-sdk` is the whole SDK in one import. It is built from a thin core and
one package per capability, each installable on its own:

| Package | What it holds |
| --- | --- |
| `@tenzro/core` | `RpcClient` with discovery and by-name calls, configuration, `ApiError`, types, access and sign-in (DPoP, HTTP signatures, OAuth), the `AccountSigner` interface with the hardware signer and the passkey login device, wallets, `TypedTxClient` and every transaction builder, `SseDecoder` |
| `@tenzro/payments` | x402 payers and the publisher gate (`web`), MPP, Permit2, funding, ledger payments in any accepted asset (`ledger-pay`) |
| `@tenzro/settlement` | escrow, the split engine, settlement plans |
| `@tenzro/agents` | delegated agents: Terms, agent wallets and bonds, payments, governance, lifecycle |
| `@tenzro/bridge` | bridge routes and fees, EIP-7702, agents' accounts on other chains |
| `@tenzro/inference` | models, chat streams, multimodal and media generation, providers, training, the model catalog |
| `@tenzro/chain` | tokens, staking, validators, governance, contracts, TEE, ZK, storage and files, compute rental, data availability, events with proofs, quotas |

Every capability depends on `@tenzro/core` and on nothing else, except
`@tenzro/agents`, which pays through `@tenzro/payments`; the core depends on no
capability. A publisher that only gates paid paths installs two packages:

```typescript
import { web } from "@tenzro/payments";

const gate = new web.PublisherGate({ policy, quote });
const response = await gate.handle(request, handler); // 402 until a facilitator has settled
```

The same split holds in the Rust SDK (one cargo feature per capability) and
the Python SDK (`tenzro` and one subpackage per capability).

### Working on the SDK

The repository is an npm workspace (`packages/*` plus the `tenzro-sdk`
umbrella), built with TypeScript project references:

```bash
npm install
npm test         # tsc -b, the examples, the tests under test/, API.md up to date
```

## Quick Start

```typescript
import { HardwareKeySigner, connectToNetwork, openHardwareSigner } from "tenzro-sdk";

// Finds the staked RPC operators on chain and keeps those that agree.
const client = await connectToNetwork();

// Read the chain
const height = await client.getBlockNumber();
const balance = await client.getBalance("0x<32-byte account address>"); // bigint, in wei

// Models the network serves, and one inference request
const models = await client.inference.listModels();
const result = await client.inference.request(models[0].id, "Hello!", 100);

// Send TNZO, signed by this machine's TPM or Secure Enclave key.
// Install the optional @tenzro/device-key package; without hardware the SDK refuses to sign.
const signer = openHardwareSigner({ label: "tenzro/wallet" });
if (!(signer instanceof HardwareKeySigner)) throw new Error("no TPM or Secure Enclave on this machine");
const txHash = await client.wallet.sendSelfCustody({
  signer,
  to: "0x<recipient>",
  value: 1_000_000_000_000_000_000n, // 1 TNZO in wei
});
```

Every RPC method the client binds is listed, with its params, result and errors, in the [JSON-RPC reference](https://github.com/tenzro/tenzro-network/blob/main/docs/RPC.md).

## Connecting

```typescript
import { TenzroClient, connectToNetwork } from "tenzro-sdk";

// The preview network: staked RPC operators found on chain, chain id 13380.
const preview = await connectToNetwork();
// One endpoint of the preview network, with no discovery.
const one = TenzroClient.preview();
// A local node: `tenzro dev` serves a single-validator chain, id 1337, on 127.0.0.1:8545.
const local = new TenzroClient({ endpoint: "http://127.0.0.1:8545", chainId: 1337 });

console.log(await local.getChainId(), await local.getBlockNumber());
```

A transaction is signed for the chain id the node reports and the nonce it
reports; when either cannot be read the SDK fails rather than sign with a
default. See [Reaching the network](#reaching-the-network) for how discovery
picks operators.

## Signing

Every account signature comes from hardware and is ML-DSA-65: the 1952-byte key names the account (address `SHA-256("tenzro/account" || 0x03 || key)[..20]`) and signs a 3309-byte signature, sent as `{"ml_dsa": hex}`. On a server or desktop, `openHardwareSigner({ label })` opens the account key held by or derived from the TPM 2.0 (Linux, Windows) or the Secure Enclave (macOS) through `@tenzro/device-key`; in a browser the key lives in the user's wallet, which a passkey only unlocks. A signer that holds an SLH-DSA-SHAKE-192s key adds the second leg (`{"ml_dsa": hex, "slh_dsa": hex}`), which root objects require; `AccountKeysClient.enrollSlhDsaKey(signer)` enrolls it. The hardware P-256 key (`externalPublicKey`, `signExternal`, `attest`) is attestation evidence and ES256 for external protocols (DPoP, HTTP message signatures), never Tenzro authority. With no hardware the SDK refuses to sign; there is no software key.

`client.transactions` builds and signs every consensus transaction type (`TX_KINDS`): `send(signer, { kind, fields })`. The node only encodes the signing payload (`tenzro_getSigningPayload`), and the SDK checks that the encoding is the transaction it built before the signer signs. `client.wallet.sendSelfCustody({ signer, to, value })` is the shorthand for a TNZO transfer. `client.transactions.prepare(from, tx)` is a dry run: the node encodes the signing payload, the SDK checks it, and nothing is signed or submitted.

## Signing in

A node's access policy may ask callers to sign in. `client.access.challenge(did, dpopJkt)` and `client.access.issue(challengeId, proof)` exchange a hardware-signed proof for a DPoP-bound access token; pass it as `access` in the client config and every request carries a fresh DPoP proof. There are no API keys. `client.auth` onboards people (passkey) and delegates agents under Terms; an action the Terms hold for the root runs through `agentAct` with the root's step-up.

## Agents

An agent acts for a root (a person's passkey or an organization) within Terms
the root signs. `client.auth.delegateAgent(..)` registers the agent and its
Terms, `client.auth.updateAgentTerms(..)` changes them, and the agent calls
`client.auth.agentAct(..)` on its serving node for each action; an action the
Terms reserve for the root carries the root's step-up. `client.agentWallet`
holds the agent's spending, `client.agentAccounts` its accounts on other
chains, and `client.agent` its audit commitments and quarantine state.

The controls a root holds are on chain and readable by anyone:

```typescript
const lifecycle = client.lifecycle();
let page = await lifecycle.listKillSwitchByAgent("did:tenzro:agent:...");
while (page.cursor) {
  // each receipt: action, reason_code, controller_did, frozen_at_block, timestamp
  page = await lifecycle.listKillSwitchByAgent("did:tenzro:agent:...", page.cursor);
}
const quarantine = await client.agent.getQuarantine("did:tenzro:agent:...");
```

## Inference and settlement

`client.inference` lists the models the network serves (`listModels`) and
runs a request (`request`); `client.streaming` streams chat completions (below), and
`client.provider` covers serving models as a provider. Every paid call
settles on chain: `client.settlement` reads payments and escrows and settles
a payment, `client.settle` builds settlement plans across chains and reads a
plan, its decision and each leg's receipt (`getPlan`, `getDecision`,
`getLegReceipt`, `listPlans`), and `client.payment` handles x402 and MPP
payments. The publisher gate and the payers are in `@tenzro/payments`.

## Storage and compute

`client.storage` stores and reads back objects on a node serving the
`storage` role (`storeObject`, `retrieveObject`, `status`). The provider
erasure-codes each object across shards and prices storage at a fixed rate
per byte-epoch (`setFixedRate`). Storage is held to proofs of retrievability:
a renter pays through a storage compute claim that commits the object's
`descriptor_digest`, and each hour the claim pays the provider only if
validators found its bond available, which requires a possession proof of the
object.

`client.compute` covers compute rental. Rental is held to availability proofs
and billed per epoch: validators probe every bonded provider and freeze one
SLA verdict per provider and hour, and an hour judged unavailable is never
paid. `bondParams`, `getBond` and `listBonds` read provider bonds;
`getClaim` and `listClaims` read compute claims (a storage claim carries
`storage_descriptor`); `priceFeed` reads what validators observed providers
charge. `rent` signs a `CreateEscrow` with stream release to the provider's
bonded address (`rentTransaction` builds it unsigned); the provider draws
accrued epochs with `ClaimEscrowStream` and the renter stops the rental with
`RefundEscrow`.

```typescript
const bond = await client.compute.getBond("did:tenzro:machine:<provider>");
if (bond) {
  // Three hours at 2 TNZO an hour, streamed per hour.
  await client.compute.rent(signer, {
    providerAddress: bond.provider_address,
    ratePerEpoch: 2_000_000_000_000_000_000n,
    epochs: 3,
  });
}
```

`client.da` reads the data-availability committee, the blobs its members hold
slivers of and the possession challenges that score them.

## Governance

```typescript
const proposals = await client.governance.listProposals({ limit: 20 });
const power = await client.governance.getVotingPower("0x<32-byte account address>");
const levers = await client.governance.listLevers();      // every governed parameter and its bounds
const params = await client.governance.getNetworkParams();
```

Votes and proposals are typed transactions signed with the voter's hardware
key (`client.transactions.send`). `getGovernanceReceipt` returns an enacted
proposal's receipt with a state proof; `verifyGovernanceReceipt` checks it
offline against a certified state root.

## Errors

A JSON-RPC error the node answers with throws `RpcCallError` with the node's
`code`, message and `data`: -32602 is invalid params, -32601 a method this
node does not serve, -32004 a resource or capability it does not have. An
error in the node's HTTP shape (`/v1/...`, and frames inside a stream) throws
`ApiError` with `type` and `code`.

```typescript
import { RpcCallError } from "tenzro-sdk";

try {
  await client.inference.request("qwen3.5-4b", "Hello", 64);
} catch (e) {
  if (e instanceof RpcCallError && e.isLightBuild) {
    // This node is the light build of tenzro-node and runs no model: send the call to a provider.
  } else {
    throw e;
  }
}
```

The SDK never substitutes a default for a value it failed to read: no
nonce, chain id or fee is guessed, and a signer that is not hardware is
refused.

## Streaming chat

`client.streaming` streams from the node's `POST /v1/chat/completions` on the RPC endpoint. `chatStream(request)` yields typed events (`reasoning`, `content`, `tool_call`, `finish`, `usage`) as they arrive; `chat(request, onEvent?)` returns the assembled `ChatCompletion` (content, reasoning, tool calls, finish reasons, usage, `cost_wei`). The request takes `messages`, `tools`, `tool_choice`, `temperature`, `max_tokens`, `reasoning_effort`, `enable_thinking`, `stream_options` and `provider: { only, ignore }`. A node error, before or during the stream, throws `ApiError` with `type` and `code`.

```typescript
// Signed in: talk to the node that issued the access token.
const client = new TenzroClient({ endpoint: "http://127.0.0.1:8545", access: credential });
const request = { model: "qwen3.5-4b", messages: [{ role: "user", content: "Is 17 prime?" }], enable_thinking: true };
for await (const event of client.streaming.chatStream(request)) {
  if (event.type === "reasoning" || event.type === "content") process.stdout.write(event.text);
}
```

`access` (an `AccessCredential`: the token from `client.access.issue(..)` and the `DpopProver` holding its key in hardware) signs every call the client makes, JSON-RPC and streaming alike, with a fresh DPoP proof per request; unset, `TENZRO_BEARER_JWT` and `TENZRO_DPOP_PROOF` are forwarded. Use one client per DID.

## Browser-extension provider

Browser dApps can route SDK calls through `window.tenzro` (any
EIP-6963-announcing Tenzro extension) instead of opening a direct
fetch to the node. The extension owns auth (DPoP-bound JWT), session
management (CAIP-25), and user confirmation:

```typescript
import { TenzroClient, TenzroNotInstalledError } from "tenzro-sdk";

try {
  const client = await TenzroClient.fromInjected();
  const block = await client.getLatestBlock();
} catch (err) {
  if (err instanceof TenzroNotInstalledError) {
    showInstallCta();
  } else {
    throw err;
  }
}
```

`fromInjected()` discovers the Tenzro provider via EIP-6963
(default `rdns: com.tenzro.wallet`, override with the `rdns`
option), wraps it in an `Eip1193Transport`, and returns a
`TenzroClient` whose `rpc.call(...)` becomes `provider.request(...)`.
No extra dependency to install — the EIP-6963 listener is bundled in
the SDK. Node consumers can ignore this entrypoint entirely.

## Catch-up sync

A node lagging behind the network can pull batches of historical blocks via
`getBlockRange`. The call returns up to 256 blocks per request along with a
`nextHeight` + `moreAvailable` cursor so a sync loop steps over pruning gaps:

```typescript
let cur = 0;
while (true) {
  const r = await client.getBlockRange(cur, cur + 255, 256);
  for (const b of r.blocks) {
    /* import block */
  }
  if (!r.moreAvailable) break;
  cur = r.nextHeight;
}
```

`isSyncing()` reports the live gap by comparing the local tip against
peer-reported network tips (gossiped on `tenzro/status`); pair it with
`getBlockRange` to drive a catch-up loop only when needed.

## Settlement rails and routing

`client.device()` carries two related surfaces beyond device binding.

**Which rail a payment settles on.** Supporting x402 and being able to carry a
micropayment are different properties: Base speaks x402 and still cannot carry a
one-cent charge without roughly 10% overhead. `settlementNetworks()` returns
every rail cheapest-first with the smallest worthwhile payment on each;
`routePayment()` answers where a specific charge goes — `accumulate` (below the
micro-settlement floor, hold it in a channel), `primary` (Tenzro Ledger),
`secondary` (cheapest rail carrying the payee's asset), or `no_viable_rail`.

Omit the TNZO price and the node settles on the home chain rather than routing
real money on a guessed exchange rate.

```ts
const rails = await client.device().settlementNetworks();
const decision = await client
  .device()
  .routePayment("1000000000000000000", "USDC", 1_000_000);
```


## Owner-proof on resource mutations

Methods that act on a resource by its identifier also require a signed DID
envelope proving control of the resource. An identifier is not a
credential: a `jti` travels in every audit row, and a `session_id` is a handle
the node hands back.

| Method                               | Proof required                                                                    |
| ------------------------------------ | --------------------------------------------------------------------------------- |
| `revokeJwt`                          | envelope from the token's bearer **or** the controller that authorized it         |
| `revokeDid`                          | node administrator **and** an envelope from the DID (or a machine's controller) |

Each envelope is bound to the method name and to that call's parameters, so one
produced for a given action cannot be replayed as another.

## Differences from the Rust SDK

The two SDKs bind the same node methods and have the same error helpers; `scripts/sdk-parity.py` checks this against the [JSON-RPC reference](https://github.com/tenzro/tenzro-network/blob/main/docs/RPC.md). These are the methods it finds unbound on purpose:

- `eth_*`: the Ethereum JSON-RPC methods the node serves for EVM wallets and libraries. Use an Ethereum library (ethers, viem, alloy) on the same endpoint; the SDKs call an `eth_` method only where they need one (gas price, fee history).
- `net_*`: Ethereum network methods, likewise; the SDKs read peers and sync state through `tenzro_` methods.
- `web3_sha3`: Keccak-256 of the given bytes, computed locally by any Ethereum library.
- `tenzro_getHandoverChain`: read by the light client (`tenzro-light`) to follow the committee from epoch to epoch; the SDKs do not follow the handover chain yet.

## Reference

[API.md](API.md) lists every class and function the package exports, with each method's signature, parameters, result, errors and the JSON-RPC method it calls. It is generated from the source (`npm run docs`), and `npm test` fails when it is out of date. The RPC methods themselves are documented in the [JSON-RPC reference](https://github.com/tenzro/tenzro-network/blob/main/docs/RPC.md).

## Examples

```bash
npx tsx examples/local-node.ts              # chain id, a balance and a transfer dry run on one node
npx tsx examples/quickstart.ts              # read the chain, run inference, send TNZO with a hardware key
```

`npm test` typechecks every example against the current source.

## Reaching the network

The SDK defaults to the preview network, `PREVIEW_NETWORK`: chain id 13380,
RPC at `https://rpc.tenzro.com`, the REST API at `https://api.tenzro.com`, MCP
at `https://mcp.tenzro.com/mcp`, A2A at `https://a2a.tenzro.com` and the relay
at `https://relay.tenzro.com`.

There is no single endpoint. RPC operators bond the `rpc` role and publish
the URL they serve in consensus state; `connectToNetwork()` asks the seed for that
list, keeps the operators that report chain id 13380 and agree on a
checkpoint digest, and moves between them when one cannot be reached.

The default seed, `https://rpc.tenzro.com`, is only a bootstrap hint: once
the operator list is read from chain, the client talks to the staked
operators, and any node of the network serves as a seed. Pass your own seeds
and chain id with `connectToNetwork({ seeds: [...], chainId })`, or one
endpoint with `new TenzroClient({ endpoint, chainId })`.
`TenzroClient.preview()` is the preview network's RPC endpoint and chain id.
Every node also serves MCP at `/mcp` and A2A with its own Agent Card.

## Documentation

- [SDKs on tenzro.com](https://tenzro.com/docs/sdk)
- [API reference](API.md)
- [Tutorials](https://tenzro.com/tutorials)
- [Changelog](CHANGELOG.md)

## Contact

- Website: [tenzro.com](https://tenzro.com)
- Engineering: [eng@tenzro.com](mailto:eng@tenzro.com)
- GitHub: [github.com/tenzro](https://github.com/tenzro)

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache 2.0. See [LICENSE](LICENSE).
