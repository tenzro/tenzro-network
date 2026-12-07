"""The hardware signer: no hardware, no key; the ML-DSA-65 account key signs as authority, and the
P-256 device key only attests and signs for external protocols (DPoP)."""

import base64
import hashlib
import json
import sys

import pytest

from tenzro.signer import DeviceKeySigner, HardwareDpopProver, NoHardwareSigner, jwk_thumbprint, open_hardware_signer
from tenzro.wallet import SIGNATURE_PREFIX, AccountSigner, message_representative


class FakeAccountKey:
    """Stands in for the native binding's AccountKey: a fixed ML-DSA-65 key and signature."""

    backend = "tpm"

    def __init__(self):
        self.signed = []

    def public_key(self):
        return bytes([5]) * 1952

    def sign(self, representative):
        self.signed.append(representative)
        return bytes([6]) * 3309


class FakeDeviceKey:
    """Stands in for the native binding's DeviceKey: fixed P-256 public key, fixed signature."""

    backend = "tpm"
    label = "test"

    def __init__(self):
        self.digests = []

    def public_key(self):
        return b"\x04" + bytes([1]) * 32 + bytes([2]) * 32

    def sign_digest(self, digest):
        self.digests.append(digest)
        return bytes([9]) * 64

    def attest(self):
        return "tpm", b"evidence", self.public_key()


def _b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_without_hardware_there_is_no_key(monkeypatch):
    monkeypatch.setitem(sys.modules, "tenzro_device_key", None)
    with pytest.raises(NoHardwareSigner, match="no software key"):
        open_hardware_signer("agent")
    with pytest.raises(ValueError):
        open_hardware_signer("")


def test_the_account_key_signs_the_message_representative_with_ml_dsa_only():
    account = FakeAccountKey()
    signer = DeviceKeySigner(account, FakeDeviceKey())
    assert isinstance(signer, AccountSigner)
    assert signer.ml_dsa_public_key() == bytes([5]) * 1952
    assert signer.slh_dsa_public_key() is None
    m_prime = message_representative(b"tenzro/tx", b"msg")
    legs = signer.sign(m_prime)
    assert legs.ml_dsa == bytes([6]) * 3309 and legs.slh_dsa is None
    assert account.signed == [m_prime]


def test_the_device_key_attests_and_signs_only_for_external_protocols():
    key = FakeDeviceKey()
    signer = DeviceKeySigner(FakeAccountKey(), key)
    assert signer.attest().evidence == b"evidence"
    assert signer.external_public_key() == bytes([1]) * 32 + bytes([2]) * 32
    assert signer.sign_external(b"http message") == bytes([9]) * 64
    assert key.digests == [hashlib.sha256(b"http message").digest()]
    with pytest.raises(ValueError, match="ML-DSA-65"):
        signer.sign_external(SIGNATURE_PREFIX + b"anything")
    assert key.digests == [hashlib.sha256(b"http message").digest()]


def test_a_dpop_proof_is_es256_over_the_hardware_device_key_and_bound_to_the_token():
    key = FakeDeviceKey()
    prover = HardwareDpopProver(DeviceKeySigner(FakeAccountKey(), key))
    proof = prover.proof("POST", "https://node.example", "token")
    header, payload, sig = proof.split(".")
    h = json.loads(_b64(header))
    p = json.loads(_b64(payload))
    assert h["typ"] == "dpop+jwt" and h["alg"] == "ES256" and h["jwk"]["kty"] == "EC"
    assert p["htm"] == "POST" and p["htu"] == "https://node.example"
    assert _b64(p["ath"]) == hashlib.sha256(b"token").digest()
    assert _b64(sig) == bytes([9]) * 64
    assert key.digests[-1] == hashlib.sha256(f"{header}.{payload}".encode()).digest()
    assert prover.jkt() == jwk_thumbprint(h["jwk"])
