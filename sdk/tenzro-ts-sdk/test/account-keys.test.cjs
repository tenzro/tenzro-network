// AccountKeysClient.enrollSlhDsaKey: the signer proves possession of its SLH-DSA key
// and sends the enrolment as an AccountKeys transaction.
const test = require("node:test");
const assert = require("node:assert/strict");
const sdk = require("../dist/index.js");

function signer(slh = new Uint8Array(48).fill(5)) {
  return {
    mlDsaPublicKey: () => new Uint8Array(1952).fill(3),
    slhDsaPublicKey: () => slh,
    signAccount: async () => ({ mlDsa: new Uint8Array(3309).fill(2), slhDsa: new Uint8Array(16224).fill(4) }),
  };
}

function stubSend() {
  const original = sdk.TypedTxClient.prototype.send;
  const sent = [];
  sdk.TypedTxClient.prototype.send = async function (_signer, tx) {
    sent.push(tx);
    return "0xenrol";
  };
  return { sent, restore: () => (sdk.TypedTxClient.prototype.send = original) };
}

test("the enrolment carries the SLH-DSA key and its possession proof", async () => {
  const stub = stubSend();
  try {
    assert.equal(await new sdk.AccountKeysClient({}).enrollSlhDsaKey(signer()), "0xenrol");
    assert.equal(stub.sent.length, 1);
    const { kind, fields } = stub.sent[0];
    assert.equal(kind, "AccountKeys");
    const op = fields.op.enroll_slh_dsa_key;
    assert.equal(op.slh_dsa_public_key.length, 96);
    assert.equal(op.possession.length, 16224 * 2);
  } finally {
    stub.restore();
  }
});

test("a signer with no SLH-DSA key cannot enroll one", async () => {
  const s = signer();
  s.slhDsaPublicKey = () => null;
  await assert.rejects(new sdk.AccountKeysClient({}).enrollSlhDsaKey(s), /no SLH-DSA key/);
});

test("an SLH-DSA key of the wrong length is refused", () => {
  assert.throws(() => sdk.enrollSlhDsaKeyOp(new Uint8Array(32), new Uint8Array(1)), /48 bytes/);
});

test("an account address needs the 1952-byte ML-DSA-65 key", async () => {
  await assert.rejects(sdk.accountAddress(new Uint8Array(64)), /1952 bytes/);
  const slot = await sdk.accountAddress(new Uint8Array(1952).fill(3));
  assert.equal(slot.length, 32);
  assert.deepEqual([...slot.subarray(20)], new Array(12).fill(0));
});

test("the account signature JSON is {ml_dsa, slh_dsa?}", () => {
  const one = sdk.accountSignatureJson({ mlDsa: new Uint8Array(3309) });
  assert.deepEqual(Object.keys(one), ["ml_dsa"]);
  assert.throws(() => sdk.accountSignatureJson({ mlDsa: new Uint8Array(64) }), /3309/);
  const two = sdk.accountSignatureJson({ mlDsa: new Uint8Array(3309), slhDsa: new Uint8Array(16224) });
  assert.deepEqual(Object.keys(two), ["ml_dsa", "slh_dsa"]);
});
