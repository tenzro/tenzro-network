"""A typed transaction is signed only over the transaction it was built as."""

import hashlib
import struct

import pytest

from conftest import FakeAccountSigner
from tenzro.account_keys import (
    SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT,
    AccountKeysClient,
    enroll_slh_dsa_key_op,
    require_slh_dsa_leg_op,
    slh_dsa_enrollment_message,
)
from tenzro.wallet import account_address, message_representative
from tenzro.typed_tx import (
    TX_KINDS,
    ChainReadError,
    Envelope,
    SigningPayloadMismatch,
    TypedTransaction,
    TypedTxClient,
    check_signing_payload,
    parse_quantity,
    tx_type,
)

ENV = Envelope(
    chain_id=1337,
    from_=bytes([1]) * 32,
    to=bytes([2]) * 32,
    nonce=7,
    gas_limit=500000,
    gas_price=1,
    timestamp=1000,
    valid_until=2000,
)


def _plain_digest(encoded: str) -> str:
    return hashlib.sha256(
        struct.pack("<Q", 1337) + ENV.from_ + ENV.to + struct.pack("<QQQqq", 7, 500000, 1, 1000, 2000) + encoded.encode()
    ).hexdigest()


def test_a_plain_payload_is_checked_against_the_built_type():
    type_ = tx_type(TypedTransaction(kind="Transfer", fields={"amount": 5}))
    encoded = '{"Transfer":{"amount":5}}'
    digest = _plain_digest(encoded)
    assert check_signing_payload(ENV, type_, {"kind": "plain", "tx_type_json": encoded, "digest": digest}).hex() == digest
    with pytest.raises(SigningPayloadMismatch, match="tx_type"):
        check_signing_payload(ENV, type_, {"kind": "plain", "tx_type_json": '{"Transfer":{"amount":6}}', "digest": digest})
    with pytest.raises(SigningPayloadMismatch, match="tx_type"):
        check_signing_payload(ENV, {"T": {"a": 1}}, {"kind": "plain", "tx_type_json": '{"T":{"a":true}}', "digest": digest})
    with pytest.raises(SigningPayloadMismatch, match="digest"):
        check_signing_payload(ENV, type_, {"kind": "plain", "tx_type_json": encoded, "digest": "00" * 32})


def test_a_typed_action_preimage_must_carry_the_envelope():
    import json

    type_ = {"Payment": {"op": {"set_split": {"rule": None}}}}
    pre = {
        "chain_id": 1337, "from": ENV.from_.hex(), "to": ENV.to.hex(), "nonce": 7, "gas_limit": 500000,
        "gas_price": 1, "timestamp": 1000, "valid_until": 2000, "action": type_,
    }
    text = json.dumps(pre)
    digest = hashlib.sha256(text.encode()).hexdigest()
    assert check_signing_payload(ENV, type_, {"kind": "typed_action", "preimage": text, "digest": digest}).hex() == digest
    bad = json.dumps({**pre, "nonce": 8})
    with pytest.raises(SigningPayloadMismatch, match="nonce"):
        check_signing_payload(ENV, type_, {"kind": "typed_action", "preimage": bad, "digest": hashlib.sha256(bad.encode()).hexdigest()})


def test_every_kind_and_exit_validator():
    assert len(TX_KINDS) == len(set(TX_KINDS)) > 50
    assert tx_type(TypedTransaction(kind="ExitValidator", fields=None)) == "ExitValidator"
    with pytest.raises(ValueError):
        tx_type(TypedTransaction(kind="ExitValidator", fields={}))
    with pytest.raises(ValueError):
        tx_type(TypedTransaction(kind="NotAKind", fields={}))
    for kind in TX_KINDS:
        if kind != "ExitValidator":
            assert tx_type(TypedTransaction(kind=kind, fields={"x": 1})) == {kind: {"x": 1}}


def test_send_asks_for_the_payload_of_the_signers_account(rpc, signer):
    with pytest.raises(RuntimeError, match="stop before signing"):
        TypedTxClient(rpc).send(signer, TypedTransaction(kind="Transfer", fields={"amount": 1}))
    method, params = rpc.sent[-1]
    assert method == "tenzro_getSigningPayload"
    assert params["chain_id"] == 1337 and params["nonce"] == 0
    assert params["valid_until"] - params["timestamp"] == 300_000
    assert params["from"].endswith("0" * 24)


def test_slh_dsa_enrollment_builders():
    assert SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT == b"tenzro/account/slh-dsa-key-enrollment"
    assert slh_dsa_enrollment_message(bytes(32), b"") == bytes(32) + b""
    with pytest.raises(ValueError):
        slh_dsa_enrollment_message(bytes(31), b"")
    op = enroll_slh_dsa_key_op(bytes(48), b"	")
    assert op == {"enroll_slh_dsa_key": {"slh_dsa_public_key": "00" * 48, "possession": "09"}}
    with pytest.raises(ValueError):
        enroll_slh_dsa_key_op(bytes(10), b"	")
    assert require_slh_dsa_leg_op() == {"require_slh_dsa_leg": {}}


class _Node:
    """Answers each method from ``answers``: a value, or an exception raised."""

    endpoint = "http://node.test"

    def __init__(self, answers):
        self.answers = answers
        self.sent = []

    def call(self, method, params=None):
        self.sent.append((method, params))
        a = self.answers.get(method)
        if isinstance(a, Exception):
            raise a
        return a


class _CountingSigner(FakeAccountSigner):
    @property
    def signed_count(self):
        return len(self.signed)


@pytest.mark.parametrize(
    "answers, what",
    [
        ({"tenzro_getNonce": "0x5", "eth_chainId": RuntimeError("unavailable")}, "chain id"),
        ({"tenzro_getNonce": RuntimeError("unavailable"), "eth_chainId": "0x3444"}, "nonce"),
        ({"tenzro_getNonce": "0x5", "eth_chainId": "0xzz"}, "chain id"),
        ({"tenzro_getNonce": "1_0", "eth_chainId": "0x3444"}, "nonce"),
        ({"tenzro_getNonce": "0x5", "eth_chainId": None}, "chain id"),
    ],
)
def test_a_failed_or_malformed_read_is_an_error_not_a_signed_transaction(answers, what):
    node = _Node({**answers, "eth_gasPrice": "0x3b9aca00"})
    signer = _CountingSigner()
    with pytest.raises(ChainReadError, match=f"^could not read the {what} from http://node.test: "):
        TypedTxClient(node).send(signer, TypedTransaction(kind="Transfer", fields={"amount": 1}))
    assert signer.signed_count == 0
    assert "tenzro_getSigningPayload" not in [m for m, _ in node.sent]


def test_the_envelope_carries_the_nonce_and_chain_id_the_node_reports():
    node = _Node({"tenzro_getNonce": "0x5", "eth_chainId": "0x3444", "eth_gasPrice": "0x3b9aca00"})
    node.answers["tenzro_getSigningPayload"] = RuntimeError("stop before signing")
    with pytest.raises(RuntimeError, match="stop before signing"):
        TypedTxClient(node).send(_CountingSigner(), TypedTransaction(kind="Transfer", fields={"amount": 1}))
    _, params = node.sent[-1]
    assert params["nonce"] == 5 and params["chain_id"] == 13380


def test_a_quantity_is_hex_or_an_error():
    assert parse_quantity("0x3444") == 13380
    assert parse_quantity("ff") == 255
    for bad in ["", "0x", "0x+1", "0x1g", " 0x1", "1_0", None, 5]:
        with pytest.raises(ValueError):
            parse_quantity(bad)


def test_a_keystore_change_does_not_name_a_chain_the_node_did_not_report():
    from tenzro.keystore import KeystoreClient

    node = _Node(
        {
            "tenzro_getKeystore": {"account": "0x01", "keystore": {"roots": []}, "commitment": "0x02", "on_chain": True},
            "eth_chainId": RuntimeError("unavailable"),
        }
    )
    with pytest.raises(ChainReadError, match="could not read the chain id from http://node.test: unavailable"):
        KeystoreClient(node).prepare("0x01", {"Freeze": {}})



def test_the_slh_dsa_key_is_enrolled_with_its_own_proof_of_possession(monkeypatch):
    sent = []

    def send(self, signer, tx):
        sent.append(tx)
        return "0xenrol"

    monkeypatch.setattr(TypedTxClient, "send", send)
    signer = FakeAccountSigner(bytes([4]) * 1952, slh_dsa_key=bytes([8]) * 48)
    assert AccountKeysClient(_Node({})).enroll_slh_dsa_key(signer) == "0xenrol"
    slot = account_address(bytes([4]) * 1952)
    assert signer.signed == [
        message_representative(SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT, slh_dsa_enrollment_message(slot, bytes([8]) * 48))
    ]
    assert sent[0].kind == "AccountKeys"
    assert sent[0].fields == {"op": enroll_slh_dsa_key_op(bytes([8]) * 48, bytes([2]) * 16224)}


def test_a_signer_without_an_slh_dsa_key_cannot_enroll_one():
    with pytest.raises(ValueError, match="no SLH-DSA key"):
        AccountKeysClient(_Node({})).enroll_slh_dsa_key(FakeAccountSigner())
