// The browser half of account enrolment: derives the account's ML-DSA-65 key
// and SLH-DSA-SHAKE-192s key from one passkey PRF output, exactly as
// tenzro-device-key does for a passkey root, and signs the enrolment
// challenge with both. Nothing here sends a key or a seed anywhere.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_192s } from '@noble/post-quantum/slh-dsa.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

const enc = new TextEncoder();
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** The derivation label of an account key; the passkey evaluation is bound to it. */
export const ACCOUNT_KEY_LABEL = 'tenzro/account/owner';

const HKDF_SALT = enc.encode('tenzro/device-key/derive/passkey-prf');
const SIGNATURE_PREFIX = enc.encode('TenzroSignature2026');
const LABEL_MLDSA65 = enc.encode('TENZRO-MLDSA65-SHA512');
const LABEL_SLH_DSA = enc.encode('TENZRO-SLHDSA-SHAKE192S-SHA512');
const CONTEXT_ACCOUNT_OWNER = enc.encode('tenzro/rpc/account-owner');
const SLH_N = 24;

/** The `prf.eval.first` value that evaluates the passkey for `label`. */
export function prfSalt(label: string): Uint8Array {
  return sha256(cat(enc.encode('tenzro/device-key/prf-salt\0'), enc.encode(label)));
}

function seed(prf: Uint8Array, tag: string, label: string): Uint8Array {
  const info = cat(enc.encode('tenzro/device-key/derive\0'), enc.encode(tag), new Uint8Array([0]), enc.encode(label));
  return hkdf(sha256, prf, HKDF_SALT, info, 32);
}

export interface AccountKeys {
  mlDsaPublicKey: Uint8Array;
  slhDsaPublicKey: Uint8Array;
  mlDsaSecretKey: Uint8Array;
  slhDsaSecretKey: Uint8Array;
}

/** Both account keys from one 32-byte PRF output. */
export function deriveAccountKeys(prf: Uint8Array, label: string = ACCOUNT_KEY_LABEL): AccountKeys {
  if (prf.length !== 32) throw new Error('the passkey PRF output must be 32 bytes');
  const ml = ml_dsa65.keygen(seed(prf, 'ml-dsa-65', label));
  const slhSeed = cat(
    seed(prf, 'slh-dsa-shake-192s-sk-seed', label).slice(0, SLH_N),
    seed(prf, 'slh-dsa-shake-192s-sk-prf', label).slice(0, SLH_N),
    seed(prf, 'slh-dsa-shake-192s-pk-seed', label).slice(0, SLH_N),
  );
  const slh = slh_dsa_shake_192s.keygen(slhSeed);
  return {
    mlDsaPublicKey: ml.publicKey,
    slhDsaPublicKey: slh.publicKey,
    mlDsaSecretKey: ml.secretKey,
    slhDsaSecretKey: slh.secretKey,
  };
}

/** The message representative both legs sign (account owner context). */
export function representative(message: Uint8Array): Uint8Array {
  return cat(
    SIGNATURE_PREFIX,
    LABEL_MLDSA65,
    new Uint8Array([CONTEXT_ACCOUNT_OWNER.length]),
    CONTEXT_ACCOUNT_OWNER,
    sha512(message),
  );
}

/** The two-leg signature of the enrolment challenge, as the node's JSON carries it. */
export function signChallenge(keys: AccountKeys, challenge: Uint8Array): { ml_dsa: string; slh_dsa: string } {
  const m = representative(challenge);
  return {
    ml_dsa: hex(ml_dsa65.sign(m, keys.mlDsaSecretKey, { context: LABEL_MLDSA65 })),
    slh_dsa: hex(slh_dsa_shake_192s.sign(m, keys.slhDsaSecretKey, { context: LABEL_SLH_DSA })),
  };
}

export const toHex = hex;
