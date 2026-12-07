# Tenzro inference receipts

Status: draft. This document defines the receipt a Tenzro node signs over one
inference it served, and how anyone holding the receipt verifies it without
Tenzro software. `tools/receipt-verify` is an implementation written from this
document alone; it links no Tenzro crate. The vectors in
[`vectors/inference-receipt.json`](vectors/inference-receipt.json) are receipts
signed by the node's own code with test keys, and both the node's tests and the
verifier's tests check them.

## 1. What a receipt states

A node that serves a chat completion signs a statement of what it served: the
model and its identity as the signed catalog states it, the machine that served
it, the caller's nonce, a commitment to the input the engine was given, a hash
of the output, the billable units it claims, the sampling parameters and seed,
and, when the request asked for them, a decode commitment and a
confidential-compute attestation. A chat completion carries it as
`tenzro_receipt` (see [chat-api.md](../chat-api.md)); a streamed completion
carries it on its final chunk.

A receipt verifies with nothing but itself and, for the model check, the model
hash the catalog states for the model it names.

## 2. JSON form

| Field | Type | Meaning |
| --- | --- | --- |
| `model_id` | string | The catalog id of the model served |
| `model_hash` | string, hex | The catalog identity of the weights (section 6) |
| `engine` | string | The engine family that ran the model |
| `machine_did` | string | The serving machine, `did:tenzro:machine:...` |
| `nonce` | string | The requester's per-request nonce, echoed |
| `input_commitment` | string, hex | SHA-256 commitment to the engine's input (section 6) |
| `output_hash` | string, hex | SHA-256 over the output (section 6) |
| `units` | object | Billable units: meter key to quantity |
| `priced` | object or null | `{card, rate_nano_usd, charge}`: the price card digest, the rate and the charge |
| `provenance` | array of strings | Content hashes of what the call used besides the model |
| `sampling` | object | `{seed, temperature, top_p, top_k, min_p, max_output_tokens, keyed_sampler}`; `top_k` and `min_p` may be null |
| `decode` | object | `{precision, engine_version, hardware_class}` |
| `commitment_hash` | string or null | Hash of the decode commitment |
| `tee` | object or null | `{report}`: a confidential-compute attestation report |
| `activation_fingerprint` | string or null | Reserved; signed either way |
| `signed_at_ms` | integer | When it was signed, ms since the Unix epoch |
| `public_key` | object | The node's identity key: `ml_dsa` (hex, an ML-DSA-65 verifying key, 1952 bytes) and, when it has one, `slh_dsa` (hex, an SLH-DSA-SHAKE-192s verifying key, 48 bytes) |
| `signature` | object | `{batched: {proof, root}}` (section 4) |

Quantities and amounts (`units` values, `rate_nano_usd`, `charge`) are JSON
numbers up to 2^64 − 1 and decimal strings above. A `units` key with quantity
zero is never present.

## 3. The signed preimage

The receipt's signature covers these bytes, concatenated in this order. `field(x)`
is the 64-bit little-endian length of `x` followed by `x`; strings are UTF-8.

1. The ASCII domain tag `tenzro/inference-receipt/v2` (no length prefix).
2. `field` of each of `model_id`, `model_hash`, `engine`, `machine_did`,
   `nonce`, `input_commitment`, `output_hash`.
3. `field(U)`, where `U` is the units encoding: the ASCII tag
   `tenzro/meter/v1`, the number of keys as a u32 LE, then for each key in
   byte order its length as a u32 LE, the key, and its quantity as a u128 LE.
4. `priced`: the byte `0` when null; otherwise the byte `1`, `field(card)`,
   `rate_nano_usd` as u128 LE and `charge` as u128 LE.
5. The number of `provenance` entries as a u32 LE, then `field` of each.
6. `sampling`: `seed` u64 LE; `temperature` and `top_p` as the IEEE 754 bits
   of the f64, u64 LE; `top_k` u64 LE (2^64 − 1 when null); `min_p` as f64
   bits u64 LE (2^64 − 1 when null); `max_output_tokens` u32 LE; one byte,
   `1` if `keyed_sampler` else `0`.
7. `field` of each of `decode.precision`, `decode.engine_version`,
   `decode.hardware_class`.
8. `field(commitment_hash)`, the empty string when null.
9. `field(T)`, where `T` is the empty string when `tee` is null, otherwise the
   lowercase hex SHA-256 of the report's compact JSON encoding, keys in the
   order the receipt carries them.
10. `field(activation_fingerprint)`, the empty string when null.
11. `signed_at_ms` as u64 LE, then `field` of the ML-DSA-65 key bytes.

The receipt's **digest**, its identity for every holder, is the lowercase hex
SHA-256 of the preimage.

## 4. The signature

A node signs receipts in batches with its identity key (`public_key`). Each
receipt is a leaf of a Merkle tree; the identity key signs the tree's root, and
the receipt carries its path to the root and the root's signature:

```json
"signature": {
  "batched": {
    "proof": { "index": 3, "count": 8, "path": ["<hex 32 bytes>", "..."] },
    "root": {
      "signed_at_ms": 1761400000000,
      "count": 8,
      "root": "<hex 32 bytes>",
      "signature": { "ml_dsa": "<hex>", "slh_dsa": "<hex, only when the key has one>" }
    }
  }
}
```

To verify:

1. **The path.** The leaf is SHA-256 over the byte `0`, the tag
   `tenzro/batch/leaf/v1`, the preimage's length as u64 BE and the preimage
   (section 3). Inner nodes are SHA-256 over the byte `1`, the left and the
   right hash; a tree of `n` leaves splits at the largest power of two below
   `n`. Folding the leaf with `path` at `index` of `count` must give
   `root.root`.
2. **The root signature.** The message is: the ML-DSA-65 key with a u32 LE
   length; the byte `1` and the SLH-DSA key with a u32 LE length when the key
   has one, else the byte `0`; `root.signed_at_ms` as u64 LE; `root.count` as
   u32 LE; `root.root`. `root.signature` is an account signature over that
   message under the context `tenzro/session/batch-root` (section 5).
3. **Time.** The batch was signed no earlier than `signed_at_ms` less the
   verifier's clock skew (default 60 seconds), and no later than the verifier's
   clock plus the skew.

## 5. Account signatures

An account signature has an ML-DSA-65 leg and, when the key has an SLH-DSA key,
an SLH-DSA-SHAKE-192s leg. Both legs sign the message representative

`M' = "TenzroSignature2026" ‖ "TENZRO-MLDSA65-SHA512" ‖ len(ctx) ‖ ctx ‖ SHA-512(message)`

where `len(ctx)` is one byte.

- **ML-DSA-65 leg** (`ml_dsa`, hex, 3309 bytes): ML-DSA-65 (FIPS 204) over
  `M'` with the context string `TENZRO-MLDSA65-SHA512`.
- **SLH-DSA leg** (`slh_dsa`, hex): SLH-DSA-SHAKE-192s (FIPS 205) over `M'`
  with the context string `TENZRO-SLHDSA-SHAKE192S-SHA512`.

When the key has an SLH-DSA key the SLH-DSA leg is required; a key without one
carries no SLH-DSA leg.

## 6. Commitments

- `model_hash`: SHA-256 over the ASCII tag `tenzro/model-hash` followed by,
  for each weight file in `(repo, path)` order, `field(repo)`, `field(path)`
  and `field(sha256)` as the catalog lists them; lowercase hex.
- `input_commitment`: SHA-256 over the ASCII tag `tenzro/inference-input`,
  then the JSON encoding of the messages the engine was given with a u64 LE
  length, then the JSON encoding of the render settings
  `{tools, enable_thinking, reasoning_effort}` (the tools the turn offered
  and the thinking switch and effort the caller set, `null` when unset) with
  a u64 LE length, then each media item with a u64 LE length. A raw completion uses
  the tag `tenzro/inference-input/prompt` and the prompt bytes with a u64 LE
  length.
- `output_hash`: SHA-256 over the visible text, the reasoning and the tool
  calls JSON, each with a u64 LE length (no tag).

## 7. Checks a holder makes

A receipt is accepted when its signature verifies (section 4), it names a
serving machine and an input commitment, and, as far as the holder knows them:
`model_hash` equals the catalog's hash for `model_id`, `nonce` equals the
nonce the request carried, and `output_hash` equals the hash of the output the
holder received.

## 8. The vectors

Each vector carries the receipt, the catalog model hash it is checked against,
its preimage in hex and its digest. A vector with a `refused` member is one a
verifier must refuse, for the reason it names. The set covers:

- receipts by a key with and without an SLH-DSA key; both verify (vector set
  against the format above: unverified).
- `tee_attested`: a receipt carrying a confidential-compute report, whose
  digest is in the preimage (section 3, item 9). It verifies as a receipt, and
  any change to the report breaks its signature. The report comes from a test
  provider that no vendor root signed, so a holder that also checks the
  attestation against vendor roots refuses the attestation.
- a refused receipt whose batch was signed outside the verifier's clock window
  (section 4, step 3).

## 9. The verifier

```bash
cargo run --release --manifest-path tools/receipt-verify/Cargo.toml -- \
    --model-hash <catalog hash> --nonce <request nonce> --output "<text>" response.json
```

The input is a receipt, or a chat completion response carrying one as
`tenzro_receipt`. It prints `verified <digest>` and exits 0, or names the first
check that failed and exits 1.
