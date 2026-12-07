// Custody approvals are ML-DSA-65 account signatures; a P-256 key or a passkey assertion is not one.
const test = require("node:test");
const assert = require("node:assert/strict");
const sdk = require("../dist/index.js");

const signer = {
  mlDsaPublicKey: () => new Uint8Array(1952).fill(5),
  signAccount: async () => ({ mlDsa: new Uint8Array(3309).fill(1), slhDsa: new Uint8Array(16224).fill(2) }),
};
const challenge = { challenge_id: "c1", challenge_hex: "0x" + "ab".repeat(32) };

test("a root custody authorization carries the account signature and the credential id", async () => {
  const auth = await sdk.rootCustodyAuthorization(challenge, signer, "cd");
  assert.equal(auth.challenge_id, "c1");
  assert.equal(auth.credential_id_hex, "cd");
  assert.deepEqual(Object.keys(auth.signature), ["ml_dsa", "slh_dsa"]);
  assert.equal(auth.signature.ml_dsa.length, 2 * 3309);
  assert.equal(auth.signature.slh_dsa.length, 2 * 16224);
});

test("a root approval names the 1952-byte ML-DSA-65 key", async () => {
  const approval = await sdk.rootApproval(challenge, signer);
  assert.equal(approval.root_public_key.length, 1952);
  assert.equal(sdk.passkeyRootApproval, undefined, "a passkey assertion is not a root approval");
});

test("onboarding a human refuses a key that is not ML-DSA-65 and SLH-DSA", async () => {
  const auth = new sdk.AuthClient({ call: async () => assert.fail("nothing is sent") });
  await assert.rejects(() => auth.onboardHuman("A", "cd", "07".repeat(64), "08".repeat(48), async () => ({})), /1952-byte ML-DSA-65/);
  await assert.rejects(() => auth.onboardHuman("A", "cd", "07".repeat(1952), "08".repeat(32), async () => ({})), /48-byte SLH-DSA/);
});

test("a P-256 key is not a keystore or enrolment helper", () => {
  assert.equal(sdk.rawP256, undefined);
  assert.equal(sdk.passkeyChallenge, undefined);
});
