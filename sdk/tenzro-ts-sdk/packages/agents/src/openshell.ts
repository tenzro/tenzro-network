/**
 * OpenShell sandboxes on Tenzro: the Terms a sandbox's agent is delegated
 * under, the provider credential the gateway attaches, and the signed records
 * of what the Tenzro extensions decided, verified offline.
 *
 * Terms are held by Tenzro and approved by the controller's ML-DSA-65 key
 * (a passkey unlocks it). The
 * policy's `tenzro` network middleware takes no config: it only routes the
 * sandbox's traffic through the extensions, which read the agent's Terms from
 * Tenzro on every decision.
 *
 * Every decision is a tenzro-types agent audit entry, signed by the serving
 * node's hardware identity key in a batch: the identity signs the Merkle root
 * of the batch, and each entry carries its path to that root. An entry is
 * `{"body": <hex of the entry JSON>, "signature": <hex of the RecordSignature
 * JSON>}`; entries of one session are numbered from 0, each chained to the
 * leaf hash of the one before, and the session's root is the MMR root of
 * their leaf hashes. A session is named by SHA-256("tenzro/openshell/session/v1"
 * || 0x00 || gateway || 0x00 || name), the name being a sandbox, or the agent's
 * DID for its model calls.
 */
import type { AgentTerms, AuthClient, DelegatedAgent, ServingNodeRef } from "@tenzro/core";
import { LABEL_MLDSA65, LABEL_SLH_DSA, messageRepresentative } from "@tenzro/core";
import { bagPeaks, fromHex, nodeHash, sha256, strip0x, toHex, u64le } from "./agent";

const SESSION_DOMAIN = "tenzro/openshell/session/v1\0";
const BATCH_ROOT_CONTEXT = "tenzro/session/batch-root";
const ML_DSA_65_VK_LEN = 1952;
const ML_DSA_65_SIG_LEN = 3309;
const SLH_DSA_VK_LEN = 48;
const SLH_DSA_SIG_LEN = 16224;
const MAX_BATCH_PATH = 40;
/** How far ahead of a record's date its batch may have been signed, ms. */
const BATCH_SKEW_MS = 60_000;

/** The payment rails a sandbox may use, as Terms name them. */
export const OPENSHELL_PAYMENT_PROTOCOLS = ["x402", "mpp", "ap2"] as const;

/** The middleware name the Tenzro supervisor middleware registers under. */
export const OPENSHELL_TENZRO_MIDDLEWARE = "tenzro";

/** The sandbox annotation that names the agent a sandbox runs. */
export const OPENSHELL_AGENT_ANNOTATION = "tenzro.agent";

/** The response header that carries the signed record of a model call. */
export const OPENSHELL_RECEIPT_HEADER = "x-tenzro-receipt";

/** The parts of an OpenShell sandbox policy the checks read. */
export interface OpenShellPolicy {
  network_policies?: Record<string, { name?: string; endpoints?: { host: string; port?: number }[] }>;
  network_middlewares?: Record<string, { name?: string; middleware: string; config?: unknown; on_error?: string }>;
}

/** What the controller grants the sandbox's agent, approved on Tenzro. */
export interface OpenShellGrant {
  /** Models the agent may call through the Tenzro provider. */
  models?: string[];
  /** The agent may change its sandbox's policy. */
  policy_changes?: boolean;
  /** The agent may make MCP tool calls through the sandbox. */
  tools?: boolean;
  /** Most one payment or inference charge may move, wei, canonical decimal. */
  max_transaction_value: string;
  /** Most the agent may spend in a day, wei, canonical decimal. */
  max_daily_spend: string;
  /** Chains the agent may act on; Tenzro alone when omitted. */
  chains?: string[];
  payments?: {
    protocols?: string[];
    /** Addresses (hex) the agent may pay. */
    payees?: string[];
    /** Pay any payee; the grant must say so, an empty list is refused. */
    any_payee?: boolean;
    /** Hosts of the services the agent pays; each must be a network policy endpoint. */
    services?: string[];
  };
  expires_in_secs: number;
}

/** Who the Terms are for and where the agent is served. */
export interface OpenShellTermsOptions {
  controller_did: string;
  agent_name: string;
  serving_nodes: ServingNodeRef[];
  capabilities?: string[];
  min_distinct_operators?: number;
  /** Clock for the expiry, ms; now when omitted. */
  now_ms?: number;
}

const DECIMAL = /^(0|[1-9][0-9]*)$/;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/**
 * The Terms to ask Tenzro for, from an explicit grant, checked against the
 * sandbox policy: the policy routes through exactly one `tenzro` middleware,
 * which carries no config and does not fail open, and every payment service
 * is an endpoint of its network policy. Refuses open limits or payees, rails
 * Terms do not know and wildcard models. Every sandbox may be created and
 * reach its endpoints; policy changes, tool calls, inference and payments are
 * granted only when asked for.
 */
export function openShellTerms(policy: OpenShellPolicy, grant: OpenShellGrant, opts: OpenShellTermsOptions): AgentTerms {
  const mws = Object.values(policy.network_middlewares ?? {}).filter((m) => m?.middleware === OPENSHELL_TENZRO_MIDDLEWARE);
  if (mws.length === 0) throw new Error("the policy has no tenzro middleware");
  if (mws.length > 1) throw new Error("the policy names the tenzro middleware twice");
  if (mws[0].config !== undefined) throw new Error("the tenzro middleware takes no config: Terms stay on Tenzro");
  if (mws[0].on_error !== undefined && mws[0].on_error !== "fail_closed") throw new Error("the tenzro middleware must fail closed");
  const models = grant.models ?? [];
  if (models.some((m) => !m || m.includes("*"))) throw new Error("models must be named");
  const pay = grant.payments ?? {};
  const protocols = (pay.protocols ?? []).map((p) => p.toLowerCase());
  for (const p of protocols) {
    if (!(OPENSHELL_PAYMENT_PROTOCOLS as readonly string[]).includes(p)) {
      throw new Error(`payment protocol ${p} is not one of ${OPENSHELL_PAYMENT_PROTOCOLS.join(", ")}`);
    }
  }
  let payees: string[] = [];
  if (protocols.length > 0 && pay.any_payee !== true) {
    payees = pay.payees ?? [];
    if (payees.length === 0) throw new Error("name the payees or set any_payee");
    for (const a of payees) if (!ADDRESS.test(a)) throw new Error(`payee ${a} is not a 20-byte hex address`);
    payees = payees.map((a) => a.toLowerCase());
  }
  const services = pay.services ?? [];
  if (services.length > 0 && protocols.length === 0) throw new Error("payment services need a payment rail");
  const hosts = new Set<string>();
  for (const np of Object.values(policy.network_policies ?? {})) {
    for (const ep of np.endpoints ?? []) hosts.add(ep.host.toLowerCase());
  }
  for (const s of services) {
    if (!hosts.has(s.toLowerCase())) throw new Error(`payment service ${s} is not an endpoint of the network policy`);
  }
  for (const k of ["max_transaction_value", "max_daily_spend"] as const) {
    const v = grant[k];
    if (typeof v !== "string" || !DECIMAL.test(v)) throw new Error(`${k} is not a canonical decimal`);
  }
  if (BigInt(grant.max_transaction_value) > BigInt(grant.max_daily_spend)) {
    throw new Error("max_transaction_value is above max_daily_spend");
  }
  const secs = grant.expires_in_secs;
  if (typeof secs !== "number" || !Number.isInteger(secs) || secs <= 0) {
    throw new Error("expires_in_secs must be a positive whole number");
  }
  const operations = ["sandbox", "fetch"];
  if (grant.policy_changes === true) operations.push("sandbox.policy");
  if (grant.tools === true) operations.push("tool");
  if (models.length > 0) operations.push("inference");
  if (protocols.length > 0) operations.push("pay");
  const terms: AgentTerms = {
    controller_did: opts.controller_did,
    agent_name: opts.agent_name,
    delegation_scope: {
      max_transaction_value: grant.max_transaction_value,
      max_daily_spend: grant.max_daily_spend,
      allowed_operations: operations,
      allowed_payment_protocols: protocols,
      allowed_chains: grant.chains ?? ["tenzro"],
      allowed_models: models,
      allowed_counterparties: payees,
    },
    capabilities: opts.capabilities ?? [],
    serving_nodes: opts.serving_nodes,
    expires_at_ms: (opts.now_ms ?? Date.now()) + secs * 1000,
  };
  if (opts.min_distinct_operators !== undefined) terms.min_distinct_operators = opts.min_distinct_operators;
  return terms;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

/** The session id of `name` (a sandbox, or an agent DID) on `gateway`, hex. */
export async function openShellSessionId(gateway: string, name: string): Promise<string> {
  return toHex(await sha256(utf8(SESSION_DOMAIN), utf8(gateway), Uint8Array.of(0), utf8(name)));
}

/** The provider record and annotation a sandbox for the agent is created with. */
export interface OpenShellCredential {
  agent_did: string;
  /**
   * The provider record: its one credential is the agent's DID. The Tenzro
   * credential driver mints a short-lived token from it on every resolve;
   * neither the DID nor the token reaches the sandbox's environment.
   */
  provider: { name: "tenzro"; type: "tenzro"; credentials: { TENZRO_AGENT_TOKEN: string } };
  /** The sandbox annotation naming the agent (`--annotation tenzro.agent=<did>`). */
  annotation: { [OPENSHELL_AGENT_ANNOTATION]: string };
  delegated: DelegatedAgent;
}

/**
 * Delegate the sandbox's agent under the Terms `grant` asks for, approved by
 * the controller's passkey (`authorize`), and return the provider record and
 * annotation its sandbox is created with.
 */
export async function mintOpenShellCredential(
  auth: AuthClient,
  p: {
    accountAddress: string;
    policy: OpenShellPolicy;
    grant: OpenShellGrant;
    options: OpenShellTermsOptions;
    /** Signs the custody challenge with a passkey enrolled on the controller's account. */
    authorize: Parameters<AuthClient["delegateAgent"]>[2];
  },
): Promise<OpenShellCredential> {
  const terms = openShellTerms(p.policy, p.grant, p.options);
  const delegated = await auth.delegateAgent(p.accountAddress, terms, p.authorize);
  const did = delegated?.identity?.did;
  if (!did) throw new Error("the node returned no agent DID");
  return {
    agent_did: did,
    provider: { name: "tenzro", type: "tenzro", credentials: { TENZRO_AGENT_TOKEN: did } },
    annotation: { [OPENSHELL_AGENT_ANNOTATION]: did },
    delegated,
  };
}

/** A signed agent audit entry as stored and disclosed: hex of the signed JSON and of its session signature. */
export interface OpenShellSignedEntry {
  body: string;
  signature: string;
}

/** The hardware identity that signs the records: its ML-DSA-65 key (1952 bytes, hex) and, when it has one, its SLH-DSA key (48 bytes, hex). */
export interface OpenShellIdentity {
  ml_dsa: string;
  slh_dsa?: string;
}

/** Entries from JSON Lines (one signed entry per line) or a JSON array. */
export function parseOpenShellEntries(text: string): OpenShellSignedEntry[] {
  const t = text.trim();
  const rows: unknown[] = t.startsWith("[") ? JSON.parse(t) : t.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
  return rows.map((r, i) => {
    const e = r as Partial<OpenShellSignedEntry>;
    if (typeof e?.body !== "string" || typeof e?.signature !== "string") throw new Error(`entry ${i} is not a signed entry`);
    return { body: e.body, signature: e.signature };
  });
}

/** One verified entry. */
export interface OpenShellRecord {
  session_id: string;
  seq: number;
  at_ms: number;
  agent: string;
  /** `egress`, `tool_call`, `spend`, `model_call`, `grant_use`, `violation`, ... */
  kind: string;
  action: string;
  outcome: { status: string; reason?: string };
  /** SHA-256 of the action's arguments, hex. */
  detail: string;
  linked_tx?: string;
  /** The host binding the serving node verified. */
  image?: string;
  /** For a tool call: the serving node and the surface (`openshell`). */
  call?: { node: string; surface: string; [k: string]: unknown };
  /** Its leaf hash in the session's MMR, hex. */
  leaf: string;
}

/** A session every entry of which verified. */
export interface VerifiedOpenShellSession {
  session_id: string;
  agent: string;
  count: number;
  /** The MMR root over every entry, hex. */
  root: string;
  entries: OpenShellRecord[];
}

/** Verifier options. */
export interface OpenShellVerifyOptions {
  /** The serving node's hardware identity. */
  identity: OpenShellIdentity;
  /** The session the entries must belong to, hex. */
  sessionId?: string;
}

type BatchSignatureJson = {
  batched: {
    proof: { index: number; count: number; path: number[][] };
    root: { signed_at_ms: number; count: number; root: number[]; signature: { ml_dsa: string; slh_dsa?: string } };
  };
};

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
const u32le = (n: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};
const buf = (b: Uint8Array) => Uint8Array.from(b).buffer;

function bytesOf(v: unknown, what: string): Uint8Array {
  if (!Array.isArray(v) || v.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) throw new Error(`${what} is not a byte array`);
  return Uint8Array.from(v as number[]);
}

let mlDsa: Promise<{ verify: (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, opts?: { context?: Uint8Array }) => boolean }> | undefined;
function mlDsa65() {
  mlDsa ??= import("@noble/post-quantum/ml-dsa.js").then((m) => m.ml_dsa65);
  return mlDsa;
}

let slhDsa: Promise<{ verify: (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, opts?: { context?: Uint8Array }) => boolean }> | undefined;
function slhDsa192s() {
  slhDsa ??= import("@noble/post-quantum/slh-dsa.js").then((m) => m.slh_dsa_shake_192s);
  return slhDsa;
}

async function mlDsaVerify(vk: Uint8Array, ctx: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  if (vk.length !== ML_DSA_65_VK_LEN || sig.length !== ML_DSA_65_SIG_LEN) return false;
  return (await mlDsa65()).verify(sig, msg, vk, { context: ctx });
}

async function slhDsaVerify(vk: Uint8Array, ctx: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  if (vk.length !== SLH_DSA_VK_LEN || sig.length !== SLH_DSA_SIG_LEN) return false;
  return (await slhDsa192s()).verify(sig, msg, vk, { context: ctx });
}

const be64 = (n: number) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
};

/** The largest power of two below `n` (n >= 2): where a batch tree splits. */
const split = (n: number) => 2 ** Math.floor(Math.log2(n - 1));

/** The batch root a message at `index` of `count` folds to along `path`, or null when the proof is malformed. */
async function foldBatch(index: number, count: number, leaf: Uint8Array, path: Uint8Array[]): Promise<Uint8Array | null> {
  if (count === 1) return path.length === 0 ? leaf : null;
  const top = path[path.length - 1];
  if (top === undefined) return null;
  const rest = path.slice(0, -1);
  const k = split(count);
  const node = (l: Uint8Array, r: Uint8Array) => sha256(Uint8Array.of(1), l, r);
  if (index < k) {
    const l = await foldBatch(index, k, leaf, rest);
    return l && node(l, top);
  }
  const r = await foldBatch(index - k, count - k, leaf, rest);
  return r && node(top, r);
}

/** What the identity key signs for a batch: the identity, the time, the count and the root. */
function batchRootMessage(identity: OpenShellIdentity, signedAtMs: number, count: number, root: Uint8Array): Uint8Array {
  const ml = fromHex(identity.ml_dsa);
  const slh = identity.slh_dsa ? fromHex(identity.slh_dsa) : undefined;
  const at = new Uint8Array(8);
  new DataView(at.buffer).setBigUint64(0, BigInt(signedAtMs), true);
  return concat(
    u32le(ml.length),
    ml,
    slh ? concat(Uint8Array.of(1), u32le(slh.length), slh) : Uint8Array.of(0),
    at,
    u32le(count),
    root,
  );
}

/**
 * Check one record signature over `body` made at `atMs`: the body is in the
 * batch whose root the identity signed, with ML-DSA-65 and, for an identity
 * with an SLH-DSA key, the SLH-DSA leg too, and the batch was not signed in
 * the future of the record by more than the clock skew.
 */
export async function verifyOpenShellSignature(
  body: Uint8Array,
  signature: Uint8Array,
  atMs: number,
  opts: Pick<OpenShellVerifyOptions, "identity">,
): Promise<void> {
  let s: BatchSignatureJson;
  try {
    s = JSON.parse(new TextDecoder().decode(signature));
  } catch {
    throw new Error("the signature is not a record signature");
  }
  const batched = s?.batched;
  if (!batched?.proof || !batched.root) throw new Error("the signature is not a record signature");
  const { proof, root } = batched;
  if (!Array.isArray(proof.path) || proof.path.length > MAX_BATCH_PATH) throw new Error("the batch proof is malformed");
  if (!Number.isInteger(proof.index) || !Number.isInteger(proof.count) || proof.count < 1 || proof.index >= proof.count) {
    throw new Error("the batch proof is malformed");
  }
  const path = proof.path.map((h) => bytesOf(h, "a batch proof node"));
  const leaf = await sha256(Uint8Array.of(0), utf8("tenzro/batch/leaf/v1"), be64(body.length), body);
  const folded = await foldBatch(proof.index, proof.count, leaf, path);
  const signedRoot = bytesOf(root.root, "the batch root");
  if (!folded || toHex(folded) !== toHex(signedRoot) || proof.count !== root.count) throw new Error("the batch proof does not verify");
  if (!Number.isSafeInteger(root.signed_at_ms) || root.signed_at_ms > atMs + BATCH_SKEW_MS) throw new Error("the batch was signed in the future");
  const sig = root.signature;
  if (typeof sig?.ml_dsa !== "string") throw new Error("the batch root carries no ML-DSA-65 signature");
  const message = batchRootMessage(opts.identity, root.signed_at_ms, root.count, signedRoot);
  const m = await messageRepresentative(utf8(BATCH_ROOT_CONTEXT), message);
  if (!(await mlDsaVerify(fromHex(opts.identity.ml_dsa), LABEL_MLDSA65, m, fromHex(sig.ml_dsa)))) {
    throw new Error("the record signature does not verify under the identity");
  }
  const slhKey = opts.identity.slh_dsa ? fromHex(opts.identity.slh_dsa) : undefined;
  if (sig.slh_dsa !== undefined && !slhKey) throw new Error("an SLH-DSA leg is present for an identity with no SLH-DSA key");
  if (slhKey && sig.slh_dsa === undefined) throw new Error("the identity has an SLH-DSA key, so the record signature must carry the SLH-DSA leg");
  if (slhKey && !(await slhDsaVerify(slhKey, LABEL_SLH_DSA, m, fromHex(sig.slh_dsa!)))) {
    throw new Error("the record signature does not verify under the identity");
  }
}

async function leafHash(body: Uint8Array, signature: Uint8Array): Promise<Uint8Array> {
  return sha256(Uint8Array.of(0x00), u64le(body.length), body, signature);
}

function decode(body: Uint8Array, i: number) {
  try {
    return JSON.parse(new TextDecoder().decode(body));
  } catch {
    throw new Error(`entry ${i} is not an agent audit entry`);
  }
}

function record(e: any, leaf: string): OpenShellRecord {
  const r: OpenShellRecord = {
    session_id: strip0x(String(e.session_id)).toLowerCase(),
    seq: e.seq,
    at_ms: e.at_ms,
    agent: e.agent,
    kind: e.kind,
    action: e.action,
    outcome: e.outcome,
    detail: e.detail,
    leaf,
  };
  if (e.linked_tx !== undefined) r.linked_tx = e.linked_tx;
  if (e.image !== undefined) r.image = e.image;
  if (e.call !== undefined) r.call = e.call;
  return r;
}

/**
 * Verify a session from its entries alone, as the extensions' own verifier
 * does: every entry signed in a batch the identity signed,
 * numbered from 0 with no gap, of one session and one agent, each chained to
 * the leaf hash of the entry before it. Returns the entries and the MMR root.
 */
export async function verifyOpenShellSession(
  entries: OpenShellSignedEntry[],
  opts: OpenShellVerifyOptions,
): Promise<VerifiedOpenShellSession> {
  if (entries.length === 0) throw new Error("the session has no entries");
  let session = opts.sessionId ? strip0x(opts.sessionId).toLowerCase() : undefined;
  let agent: string | undefined;
  let prev = "00".repeat(32);
  const peaks: { h: number; hash: Uint8Array }[] = [];
  const out: OpenShellRecord[] = [];
  for (let i = 0; i < entries.length; i++) {
    const body = fromHex(entries[i].body);
    const signature = fromHex(entries[i].signature);
    const e = decode(body, i);
    try {
      await verifyOpenShellSignature(body, signature, e.at_ms, opts);
    } catch (err) {
      throw new Error(`entry ${i}: ${(err as Error).message}`);
    }
    if (e.seq !== i) throw new Error(`entry ${i} is numbered ${e.seq}`);
    if (strip0x(String(e.prev)).toLowerCase() !== prev) throw new Error(`entry ${i} does not chain to the entry before it`);
    const sid = strip0x(String(e.session_id)).toLowerCase();
    session ??= sid;
    if (sid !== session) throw new Error(`entry ${i} names another session`);
    agent ??= e.agent;
    if (e.agent !== agent) throw new Error(`entry ${i} names another agent`);
    const leaf = await leafHash(body, signature);
    prev = toHex(leaf);
    let hash = leaf;
    let h = 0;
    while (peaks.length > 0 && peaks[peaks.length - 1].h === h) {
      hash = await nodeHash(peaks.pop()!.hash, hash);
      h++;
    }
    peaks.push({ h, hash });
    out.push(record(e, prev));
  }
  return {
    session_id: session!,
    agent: agent!,
    count: out.length,
    root: toHex(await bagPeaks(peaks.map((p) => p.hash))),
    entries: out,
  };
}

/**
 * Verify the signed record a model call returns in `x-tenzro-receipt`
 * (base64url of the signed entry's JSON): its signature only, as one entry of
 * the agent's session.
 */
export async function verifyOpenShellReceipt(header: string, opts: Omit<OpenShellVerifyOptions, "sessionId">): Promise<OpenShellRecord> {
  const b64 = header.trim().replace(/-/g, "+").replace(/_/g, "/");
  const json = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0))));
  const [entry] = parseOpenShellEntries(JSON.stringify([json]));
  const body = fromHex(entry.body);
  const signature = fromHex(entry.signature);
  const e = decode(body, 0);
  await verifyOpenShellSignature(body, signature, e.at_ms, opts);
  return record(e, toHex(await leafHash(body, signature)));
}

/** A payment the agent made, or was refused, in a session. */
export interface OpenShellPayment {
  seq: number;
  at_ms: number;
  /** `x402`, `mpp`, `ap2`, or `inference` for a model call's charge. */
  rail: string;
  /** The service URL for a payment, the model for an inference charge. */
  target: string;
  outcome: { status: string; reason?: string };
  /** The payment or settlement it is linked to; null when it was refused. */
  linked_tx: string | null;
}

/**
 * The payments of a verified session, in order: every `spend` entry (action
 * "<rail> <url>") and every model call that names the settlement of its charge.
 */
export function openShellPayments(session: VerifiedOpenShellSession): OpenShellPayment[] {
  const out: OpenShellPayment[] = [];
  for (const e of session.entries) {
    let rail: string;
    let target: string;
    if (e.kind === "spend") {
      const sp = e.action.indexOf(" ");
      if (sp <= 0) throw new Error(`entry ${e.seq} names no payment rail`);
      rail = e.action.slice(0, sp);
      target = e.action.slice(sp + 1);
    } else if (e.kind === "model_call" && e.linked_tx) {
      rail = "inference";
      target = e.action;
    } else {
      continue;
    }
    out.push({ seq: e.seq, at_ms: e.at_ms, rail, target, outcome: e.outcome, linked_tx: e.linked_tx ?? null });
  }
  return out;
}
