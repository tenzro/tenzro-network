/**
 * The Tenzro DID envelope extension for A2A 1.0.
 *
 * A node's agent card declares the extension URI as required. Every call
 * that opens, changes or reads a task (`SendMessage`, `SendStreamingMessage`,
 * `CancelTask`, `GetTask`, `ListTasks`) carries five metadata keys: in
 * `params.message.metadata` for the message methods, in `params.metadata`
 * for the others. The signature is over `envelopePreimage(...)`, which binds
 * the node addressed (its machine DID, as its signed card names it), the
 * method, the task, the sender, a single-use nonce, the time, and the
 * SHA-256 of the RFC 8785 canonical params with the envelope keys removed.
 * The node shows a task only to the DID that opened it.
 *
 * The signature is the sender account's ML-DSA-65 signature over the
 * message representative of the preimage under `A2A_ENVELOPE_CONTEXT`; the
 * public key is the 1952-byte ML-DSA-65 key that names the account. An
 * account that enrolled an SLH-DSA key also sends that leg in a sixth key
 * (`ENVELOPE_SLH_DSA_SIGNATURE_KEY`); the node requires it from such an
 * account and refuses it from any other.
 */

import { messageRepresentative, type AccountSigner, ML_DSA_65_PUBLIC_KEY_LEN } from '@tenzro/core';

/** Extension URI the agent card lists as required. */
export const TENZRO_DID_ENVELOPE_EXTENSION_URI = 'https://tenzro.com/a2a/extensions/did-envelope';

/** Metadata key carrying the sender's `did:tenzro:` DID. */
export const ENVELOPE_SENDER_KEY = 'tenzro.a2a.envelope.sender';

/** Metadata key carrying the sender account's ML-DSA-65 public key (hex, 1952 bytes). */
export const ENVELOPE_PUBLIC_KEY_KEY = 'tenzro.a2a.envelope.public_key';

/** Metadata key carrying the ML-DSA-65 signature (hex, 3309 bytes). */
export const ENVELOPE_SIGNATURE_KEY = 'tenzro.a2a.envelope.signature';

/** Metadata key carrying the single-use nonce (hex, 16 bytes). */
export const ENVELOPE_NONCE_KEY = 'tenzro.a2a.envelope.nonce';

/** Metadata key carrying the signing time in unix milliseconds. */
export const ENVELOPE_TIMESTAMP_KEY = 'tenzro.a2a.envelope.timestamp';

/** Metadata key carrying the SLH-DSA leg, hex. */
export const ENVELOPE_SLH_DSA_SIGNATURE_KEY = 'tenzro.a2a.envelope.pq_signature';

/** Signature context of the envelope signature. */
export const A2A_ENVELOPE_CONTEXT = new TextEncoder().encode('tenzro/a2a/envelope');

/** The envelope fields read from a message's metadata. */
export interface TenzroDidEnvelope {
  readonly sender: string;
  readonly publicKey: string;
  readonly signature: string;
  readonly nonce: string;
  readonly timestampMs: number;
}

/** The text the sender signs (UTF-8) for the node whose machine DID is `audienceDid`. */
export function envelopePreimage(
  audienceDid: string,
  method: string,
  taskId: string,
  senderDid: string,
  nonceHex: string,
  timestampMs: number,
  paramsSha256Hex: string,
): string {
  return `tenzro:a2a:${audienceDid}:${method}:${taskId}:${senderDid}:${nonceHex}:${timestampMs}:${paramsSha256Hex}`;
}

/**
 * Read the envelope from an A2A metadata object. Returns `null` when any of
 * the five fields is missing or has the wrong type.
 */
export function extractTenzroDidEnvelope(
  metadata: Readonly<Record<string, unknown>>,
): TenzroDidEnvelope | null {
  const sender = metadata[ENVELOPE_SENDER_KEY];
  const publicKey = metadata[ENVELOPE_PUBLIC_KEY_KEY];
  const signature = metadata[ENVELOPE_SIGNATURE_KEY];
  const nonce = metadata[ENVELOPE_NONCE_KEY];
  const timestampMs = metadata[ENVELOPE_TIMESTAMP_KEY];
  if (
    typeof sender !== 'string' ||
    typeof publicKey !== 'string' ||
    typeof signature !== 'string' ||
    typeof nonce !== 'string' ||
    typeof timestampMs !== 'number'
  ) {
    return null;
  }
  return { sender, publicKey, signature, nonce, timestampMs };
}

/** Who a task call is made as: the DID and the key that signs for it. */
export interface EnvelopeSender {
  did: string;
  signer: AccountSigner;
}

const ENVELOPE_KEYS = [
  ENVELOPE_SENDER_KEY,
  ENVELOPE_PUBLIC_KEY_KEY,
  ENVELOPE_SIGNATURE_KEY,
  ENVELOPE_NONCE_KEY,
  ENVELOPE_TIMESTAMP_KEY,
  ENVELOPE_SLH_DSA_SIGNATURE_KEY,
];

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

const isMessageMethod = (method: string): boolean => method === 'SendMessage' || method === 'SendStreamingMessage';
const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);
const toHex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** RFC 8785 canonical text of `value`: member names in UTF-16 code unit order, numbers and strings as ECMAScript writes them. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('an A2A envelope cannot sign a number that is not finite');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (isObject(value)) {
    const names = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return `{${names.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  throw new Error(`an A2A envelope cannot sign a value of type ${typeof value}`);
}

/** The task id an envelope binds to: `params.message.taskId` for the message methods, `params.id` for the others, empty when there is none. */
export function envelopeTaskId(method: string, params: Readonly<Record<string, unknown>>): string {
  const holder = isMessageMethod(method) ? params.message : params;
  const found = isObject(holder) ? (isMessageMethod(method) ? holder.taskId : holder.id) : undefined;
  return typeof found === 'string' ? found : '';
}

/** Lowercase hex SHA-256 of the canonical `params` with the envelope keys removed, and their metadata object dropped when nothing else is left in it. */
export async function paramsDigestHex(method: string, params: Readonly<Record<string, unknown>>): Promise<string> {
  const body = JSON.parse(JSON.stringify(params)) as JsonObject;
  const holder = isMessageMethod(method) ? body.message : body;
  if (isObject(holder) && isObject(holder.metadata)) {
    for (const key of ENVELOPE_KEYS) delete holder.metadata[key];
    if (Object.keys(holder.metadata).length === 0) delete holder.metadata;
  }
  const bytes = new TextEncoder().encode(canonicalJson(body));
  return toHex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes as BufferSource)));
}

/**
 * `params` with the envelope for `method` to the node whose machine DID is
 * `audienceDid` attached, signed now by `sender`. The input is not changed.
 */
export async function signEnvelope<P extends Record<string, unknown>>(
  audienceDid: string,
  method: string,
  params: P,
  sender: EnvelopeSender,
): Promise<P> {
  const publicKey = sender.signer.mlDsaPublicKey();
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_LEN) {
    throw new Error(`the envelope key must be an ML-DSA-65 key (${ML_DSA_65_PUBLIC_KEY_LEN} bytes), got ${publicKey.length}`);
  }
  const nonce = toHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const timestampMs = Date.now();
  const digest = await paramsDigestHex(method, params);
  const preimage = envelopePreimage(audienceDid, method, envelopeTaskId(method, params), sender.did, nonce, timestampMs, digest);
  const legs = await sender.signer.signAccount(await messageRepresentative(A2A_ENVELOPE_CONTEXT, new TextEncoder().encode(preimage)));
  const out = JSON.parse(JSON.stringify(params)) as JsonObject;
  const holder = isMessageMethod(method) ? out.message : out;
  if (!isObject(holder)) throw new Error(`${method} params have no object to carry the envelope`);
  const metadata = isObject(holder.metadata) ? holder.metadata : {};
  metadata[ENVELOPE_SENDER_KEY] = sender.did;
  metadata[ENVELOPE_PUBLIC_KEY_KEY] = toHex(publicKey);
  metadata[ENVELOPE_SIGNATURE_KEY] = toHex(legs.mlDsa);
  metadata[ENVELOPE_NONCE_KEY] = nonce;
  metadata[ENVELOPE_TIMESTAMP_KEY] = timestampMs;
  if (legs.slhDsa) metadata[ENVELOPE_SLH_DSA_SIGNATURE_KEY] = toHex(legs.slhDsa);
  holder.metadata = metadata;
  return out as unknown as P;
}
