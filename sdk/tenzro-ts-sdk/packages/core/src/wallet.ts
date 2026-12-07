import { RpcClient, readQuantity } from "./rpc";
import { assessRecipientFromNode, confirmationMatches } from "./recipient-guard";
import {
  Address,
} from "./types";

/**
 * The legs of an account signature: the ML-DSA-65 signature (3309 bytes) that
 * is the account authority and, for a key with an SLH-DSA key, the SLH-DSA
 * leg (16224 bytes).
 */
export interface AccountSignatureLegs {
  mlDsa: Uint8Array;
  slhDsa?: Uint8Array | null;
}

/**
 * The signer of a Tenzro account. The ML-DSA-65 key (1952 bytes) names the
 * account and is the only authority; it is held by hardware or derived from
 * it for one operation (see `HardwareKeySigner`). The SDK never holds a
 * private key: this interface is implemented over the hardware, and it is
 * what lets `WalletClient.sendSelfCustody` and `TypedTxClient.send` build the
 * canonical transaction hash, obtain the account signature and submit it via
 * `tenzro_sendRawTransaction`.
 */
export interface AccountSigner {
  /** The ML-DSA-65 verifying key (1952 bytes). It derives the account address (`accountAddress`). */
  mlDsaPublicKey(): Uint8Array;

  /**
   * The SLH-DSA-SHAKE-192s verifying key (48 bytes), when the key has one:
   * the key an `AccountKeys` transaction enrolls (`AccountKeysClient`).
   */
  slhDsaPublicKey?(): Uint8Array | null;

  /**
   * Sign the message representative `mPrime` (built by
   * `messageRepresentative`): the ML-DSA-65 signature over `mPrime` with the
   * FIPS 204 context string `LABEL_MLDSA65`, and, when the key has an
   * SLH-DSA key (`slhDsaPublicKey`), the SLH-DSA leg over `mPrime` with the
   * FIPS 205 context string `LABEL_SLH_DSA`.
   */
  signAccount(mPrime: Uint8Array): Promise<AccountSignatureLegs>;
}

/** Fixed prefix of every message representative. */
export const SIGNATURE_PREFIX = new TextEncoder().encode("TenzroSignature2026");

/**
 * Label of ML-DSA-65 over a SHA-512 pre-hash. Part of the message
 * representative and the FIPS 204 context string of the ML-DSA-65 leg.
 */
export const LABEL_MLDSA65 = new TextEncoder().encode("TENZRO-MLDSA65-SHA512");

/** FIPS 205 context string of the SLH-DSA leg. */
export const LABEL_SLH_DSA = new TextEncoder().encode("TENZRO-SLHDSA-SHAKE192S-SHA512");

/** Length of an ML-DSA-65 verifying key. */
export const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
/** Length of an ML-DSA-65 signature. */
export const ML_DSA_65_SIGNATURE_LEN = 3309;
/** Length of an SLH-DSA-SHAKE-192s verifying key. */
export const SLH_DSA_PUBLIC_KEY_LEN = 48;
/** Length of an SLH-DSA-SHAKE-192s signature. */
export const SLH_DSA_SIGNATURE_LEN = 16224;

/**
 * The 32-byte ledger account slot of an ML-DSA-65 key, identical to
 * `tenzro_crypto::account_slot`:
 * `SHA-256("tenzro/account" ‖ 0x03 ‖ vk)[..20]` followed by 12 zero bytes.
 * The address commits to the ML-DSA-65 key only, so enrolling or replacing
 * an SLH-DSA key never moves an account.
 */
export async function accountAddress(mlDsaPublicKey: Uint8Array): Promise<Uint8Array> {
  if (mlDsaPublicKey.length !== ML_DSA_65_PUBLIC_KEY_LEN) {
    throw new Error(
      `ML-DSA-65 public key must be ${ML_DSA_65_PUBLIC_KEY_LEN} bytes, got ${mlDsaPublicKey.length}`
    );
  }
  const domain = new TextEncoder().encode("tenzro/account");
  const preimage = new Uint8Array(domain.length + 1 + mlDsaPublicKey.length);
  preimage.set(domain, 0);
  preimage[domain.length] = 3;
  preimage.set(mlDsaPublicKey, domain.length + 1);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", preimage));
  const slot = new Uint8Array(32);
  slot.set(digest.subarray(0, 20), 0);
  return slot;
}

/** Signature context of a ledger transaction. */
export const TRANSACTION_SIGNATURE_CONTEXT = new TextEncoder().encode("tenzro/tx");

/**
 * The message representative every account leg signs, identical to
 * `tenzro_crypto::account_signature::message_representative`:
 * `Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(message)`.
 */
export async function messageRepresentative(
  context: Uint8Array,
  message: Uint8Array
): Promise<Uint8Array> {
  const ph = new Uint8Array(await crypto.subtle.digest("SHA-512", message as BufferSource));
  const out = new Uint8Array(
    SIGNATURE_PREFIX.length + LABEL_MLDSA65.length + 1 + context.length + ph.length
  );
  let off = 0;
  out.set(SIGNATURE_PREFIX, off);
  off += SIGNATURE_PREFIX.length;
  out.set(LABEL_MLDSA65, off);
  off += LABEL_MLDSA65.length;
  out[off] = context.length;
  off += 1;
  out.set(context, off);
  off += context.length;
  out.set(ph, off);
  return out;
}

/**
 * The JSON form of an account signature, as `tenzro_sendRawTransaction`
 * takes it: the ML-DSA-65 signature and, when present, the SLH-DSA leg.
 */
export function accountSignatureJson(legs: AccountSignatureLegs): { ml_dsa: string; slh_dsa?: string } {
  if (legs.mlDsa.length !== ML_DSA_65_SIGNATURE_LEN) {
    throw new Error(`an ML-DSA-65 signature is ${ML_DSA_65_SIGNATURE_LEN} bytes, got ${legs.mlDsa.length}`);
  }
  const sig: { ml_dsa: string; slh_dsa?: string } = { ml_dsa: hexEncode(legs.mlDsa) };
  if (legs.slhDsa) {
    if (legs.slhDsa.length !== SLH_DSA_SIGNATURE_LEN) {
      throw new Error(`an SLH-DSA signature is ${SLH_DSA_SIGNATURE_LEN} bytes, got ${legs.slhDsa.length}`);
    }
    sig.slh_dsa = hexEncode(legs.slhDsa);
  }
  return sig;
}

function hexEncode(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function hexDecode(input: string): Uint8Array {
  const clean = input.startsWith("0x") ? input.slice(2) : input;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Builds the canonical `Transaction::hash()` preimage for a native TNZO
 * transfer, byte-identical to
 * `tenzro_types::transaction::Transaction::hash`.
 *
 * Preimage order (all integers little-endian):
 * `chain_id ‖ from(32) ‖ to(32) ‖ nonce ‖ gas_limit ‖ gas_price ‖
 * timestamp ‖ valid_until ‖ tx_type_json ‖ (no memo)`.
 *
 * `tx_type_json` reproduces serde's externally-tagged
 * `{"Transfer":{"amount":<N>}}` — no whitespace, bare integer.
 */
/** Validity window a transaction is signed with: five minutes, inside the
 * network's validity caps for every transaction class. */
const TX_VALIDITY_MS = 300_000;

async function transferTxHash(args: {
  chainId: number;
  from: Uint8Array;
  to: Uint8Array;
  nonce: number;
  gasLimit: number;
  gasPrice: number;
  timestampMs: number;
  validUntilMs: number;
  amountWei: bigint;
}): Promise<Uint8Array> {
  const txTypeJson = new TextEncoder().encode(
    `{"Transfer":{"amount":${args.amountWei.toString()}}}`
  );

  const u64le = (v: number): Uint8Array => {
    const buf = new ArrayBuffer(8);
    new DataView(buf).setBigUint64(0, BigInt(v), true);
    return new Uint8Array(buf);
  };
  const i64le = (v: number): Uint8Array => {
    const buf = new ArrayBuffer(8);
    new DataView(buf).setBigInt64(0, BigInt(v), true);
    return new Uint8Array(buf);
  };

  const parts: Uint8Array[] = [
    u64le(args.chainId),
    args.from,
    args.to,
    u64le(args.nonce),
    u64le(args.gasLimit),
    u64le(args.gasPrice),
    i64le(args.timestampMs),
    i64le(args.validUntilMs),
    txTypeJson,
    // memo is None on native transfers — nothing appended.
  ];
  const total = parts.reduce((n, p) => n + p.length, 0);
  const preimage = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    preimage.set(p, off);
    off += p.length;
  }
  const digest = await crypto.subtle.digest("SHA-256", preimage);
  return new Uint8Array(digest);
}

/**
 * Client for wallet operations.
 * Supports permissionless hardware-key wallets and standard accounts.
 */
export class WalletClient {
  constructor(private rpc: RpcClient) {}

  /**
   * Get the native token balance (TNZO) for an address.
   * Returns balance as bigint (in smallest unit).
   */
  async getBalance(address: Address): Promise<bigint> {
    const hex = await this.rpc.call<string>("tenzro_getBalance", [address]);
    return BigInt(hex);
  }

  /**
   * The TNZO token balance of an address, in the smallest unit, as a decimal
   * string.
   */
  async getTokenBalance(address: Address): Promise<string> {
    return this.rpc.call<string>("tenzro_tokenBalance", { address });
  }

  /**
   * Get the nonce for an address (for transaction ordering).
   */
  async getNonce(address: Address): Promise<number> {
    const hex = await this.rpc.call<string>("tenzro_getNonce", [address]);
    return parseInt(hex, 16);
  }

  /**
   * Sign a TNZO transfer with a hardware {@link AccountSigner} and submit it
   * via `tenzro_sendRawTransaction`; the node never holds the key.
   *
   * The account of the signer's ML-DSA-65 key is the `from` account. This
   * method fetches the nonce and chain id, builds the canonical
   * `Transaction::hash()` preimage, has the hardware sign its message
   * representative, and submits the pre-signed transaction.
   *
   * @param value - amount in wei (smallest TNZO unit).
   * @returns The submitted transaction hash (64-char lowercase hex).
   */
  async sendSelfCustody(args: {
    signer: AccountSigner;
    to: Address;
    value: bigint;
    /**
     * The account sent from, 20 or 32 bytes of hex: an account whose
     * keystore on chain holds the signer's key. By default the account the
     * signer's ML-DSA-65 key names.
     */
    from?: Address;
    gasLimit?: number;
    gasPrice?: number;
    nonce?: number;
    chainId?: number;
    /**
     * The full recipient address as the user typed it back. Required when
     * the recipient is new to this account or resembles one it trusts;
     * without it nothing is signed.
     */
    acknowledgeRecipient?: string;
  }): Promise<string> {
    const publicKey = args.signer.mlDsaPublicKey();
    let fromBytes = args.from === undefined ? await accountAddress(publicKey) : hexDecode(args.from);
    if (fromBytes.length === 20) {
      const slot = new Uint8Array(32);
      slot.set(fromBytes);
      fromBytes = slot;
    }
    if (fromBytes.length !== 32) {
      throw new Error(`sender address must be 20 or 32 bytes, got ${fromBytes.length}`);
    }
    const toBytes = hexDecode(args.to);
    if (toBytes.length !== 32) {
      throw new Error(
        `recipient address must be 32 bytes, got ${toBytes.length}`
      );
    }
    const fromHex = "0x" + hexEncode(fromBytes);

    const assessment = await assessRecipientFromNode(this.rpc, fromHex, args.to);
    if (
      assessment.requiresFullAddressConfirmation &&
      !(args.acknowledgeRecipient !== undefined && confirmationMatches(assessment, args.acknowledgeRecipient))
    ) {
      throw new Error(
        "recipient needs the full address confirmed before signing: " + assessment.describe.join(" "),
      );
    }

    let { nonce, chainId } = args;
    if (nonce === undefined) {
      nonce = await readQuantity(this.rpc, "tenzro_getNonce", [fromHex], "nonce");
    }
    if (chainId === undefined) {
      chainId = await readQuantity(this.rpc, "eth_chainId", [], "chain id");
    }

    const gasLimit = args.gasLimit ?? 21000;
    const gasPrice = args.gasPrice ?? 1_000_000_000;
    const timestampMs = Date.now();
    const validUntilMs = timestampMs + TX_VALIDITY_MS;

    const hash = await transferTxHash({
      chainId,
      from: fromBytes,
      to: toBytes,
      nonce,
      gasLimit,
      gasPrice,
      timestampMs,
      validUntilMs,
      amountWei: args.value,
    });
    const mPrime = await messageRepresentative(TRANSACTION_SIGNATURE_CONTEXT, hash);
    const legs = await args.signer.signAccount(mPrime);

    return this.rpc.call<string>("tenzro_sendRawTransaction", {
      from: fromHex,
      to: "0x" + hexEncode(toBytes),
      value: args.value.toString(),
      gas_limit: gasLimit,
      gas_price: gasPrice,
      nonce,
      chain_id: chainId,
      timestamp: timestampMs,
      valid_until: validUntilMs,
      public_key: hexEncode(publicKey),
      signature: accountSignatureJson(legs),
    });
  }
}
