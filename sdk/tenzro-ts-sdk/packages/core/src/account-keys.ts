import type { RpcClient } from './rpc';
import { TypedTxClient } from './typed-tx';
import {
  SLH_DSA_PUBLIC_KEY_LEN,
  accountAddress,
  messageRepresentative,
  type AccountSigner,
} from './wallet';

/** Signature context of the proof that the key holds the SLH-DSA key being enrolled. */
export const SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT = new TextEncoder().encode('tenzro/account/slh-dsa-key-enrollment');

/**
 * What the new key signs to prove possession: the account slot of the
 * sender's ML-DSA-65 key followed by the new SLH-DSA key, so the proof
 * enrolls that key for that account and nothing else.
 */
export function slhDsaEnrollmentMessage(accountSlot: Uint8Array, slhDsaPublicKey: Uint8Array): Uint8Array {
  if (accountSlot.length !== 32) throw new Error(`an account slot is 32 bytes, got ${accountSlot.length}`);
  const m = new Uint8Array(32 + slhDsaPublicKey.length);
  m.set(accountSlot, 0);
  m.set(slhDsaPublicKey, 32);
  return m;
}

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** The `op` of an `AccountKeys` transaction that enrolls (or replaces) the account's SLH-DSA key. */
export function enrollSlhDsaKeyOp(slhDsaPublicKey: Uint8Array, possession: Uint8Array): Record<string, unknown> {
  if (slhDsaPublicKey.length !== SLH_DSA_PUBLIC_KEY_LEN) {
    throw new Error(`an SLH-DSA key is ${SLH_DSA_PUBLIC_KEY_LEN} bytes, got ${slhDsaPublicKey.length}`);
  }
  if (possession.length === 0) throw new Error('the proof of possession is empty');
  return { enroll_slh_dsa_key: { slh_dsa_public_key: hex(slhDsaPublicKey), possession: hex(possession) } };
}

/** The `op` of an `AccountKeys` transaction that makes every signature for the account carry the SLH-DSA leg. */
export function requireSlhDsaLegOp(): Record<string, unknown> {
  return { require_slh_dsa_leg: {} };
}

/** Operations on the keys of the signer's own account. */
export class AccountKeysClient {
  constructor(private readonly rpc: RpcClient) {}

  /**
   * Enroll the signer's SLH-DSA key as the account's second signature key,
   * or replace the enrolled one. The signer signs the proof of possession
   * (its SLH-DSA leg) and the transaction; no key leaves the hardware.
   */
  async enrollSlhDsaKey(signer: AccountSigner): Promise<unknown> {
    const key = signer.slhDsaPublicKey?.() ?? null;
    if (!key) throw new Error('the signer holds no SLH-DSA key to enroll');
    const slot = await accountAddress(signer.mlDsaPublicKey());
    const mPrime = await messageRepresentative(SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT, slhDsaEnrollmentMessage(slot, key));
    const { slhDsa: possession } = await signer.signAccount(mPrime);
    if (!possession) throw new Error('the signer did not sign with its SLH-DSA key');
    return new TypedTxClient(this.rpc).send(signer, { kind: 'AccountKeys', fields: { op: enrollSlhDsaKeyOp(key, possession) } });
  }
}
