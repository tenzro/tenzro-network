import { writeFileSync } from 'node:fs';
import * as pq from './.vector-entry.mjs';
const prf = new Uint8Array(32).fill(7);
const challenge = new Uint8Array(32).map((_, i) => i);
const keys = pq.deriveAccountKeys(prf);
const sig = pq.signChallenge(keys, challenge);
const out = {
  label: pq.ACCOUNT_KEY_LABEL,
  prf_hex: pq.toHex(prf),
  slh_dsa_public_key_hex: pq.toHex(keys.slhDsaPublicKey),
  challenge_hex: pq.toHex(challenge),
  ml_dsa_public_key_hex: pq.toHex(keys.mlDsaPublicKey),
  signature: sig,
};
writeFileSync(process.argv[2], JSON.stringify(out, null, 1) + '\n');
