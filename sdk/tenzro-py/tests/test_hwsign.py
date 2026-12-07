"""Signing vectors (sdk/fixtures/signing/composite.txt): the message representative every leg signs
and the account slot of an ML-DSA-65 key."""

import hashlib

import pytest
from conftest import FIXTURES

from tenzro.wallet import (
    LABEL_MLDSA65,
    SIGNATURE_PREFIX,
    account_address,
    message_representative,
)

LINES = [l.split("|") for l in (FIXTURES / "signing" / "composite.txt").read_text().splitlines() if l and not l.startswith("#")]
REPRESENTATIVES = [l[1:] for l in LINES if l[0] == "representative"]
ACCOUNTS = [l[1:] for l in LINES if l[0] == "account"]


def test_the_vectors_are_present():
    assert len(REPRESENTATIVES) >= 5 and len(ACCOUNTS) >= 2


def test_every_representative_is_the_one_the_node_verifies():
    for context, message_hex, expected in REPRESENTATIVES:
        m_prime = message_representative(context.encode(), bytes.fromhex(message_hex))
        assert m_prime.hex() == expected, context
        assert m_prime.startswith(SIGNATURE_PREFIX + LABEL_MLDSA65)
        assert m_prime.endswith(hashlib.sha512(bytes.fromhex(message_hex)).digest())


def test_the_account_slot_commits_to_the_ml_dsa_key_only():
    for public_key, slot in ACCOUNTS:
        vk = bytes.fromhex(public_key)
        assert len(vk) == 1952
        assert account_address(vk).hex() == slot
        assert account_address(vk)[20:] == bytes(12)
        assert account_address(vk)[:20] == hashlib.sha256(b"tenzro/account" + b"\x03" + vk).digest()[:20]


def test_a_key_of_another_length_has_no_account():
    with pytest.raises(ValueError, match="1952"):
        account_address(bytes(64))


def test_a_context_longer_than_255_bytes_is_refused():
    with pytest.raises(ValueError):
        message_representative(bytes(256), b"m")


class SoftwareTestSigner:
    """A test double that really signs with ML-DSA-65 (the SDK itself holds no software key)."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import mldsa

        self._key = mldsa.MLDSA65PrivateKey.generate()
        self._pub = self._key.public_key().public_bytes_raw()

    def ml_dsa_public_key(self):
        return self._pub

    def slh_dsa_public_key(self):
        return None

    def sign(self, m_prime):
        from tenzro.wallet import AccountSignatureLegs

        return AccountSignatureLegs(ml_dsa=self._key.sign(m_prime, LABEL_MLDSA65))


def test_an_account_signature_verifies_under_the_fips_204_context_of_the_label():
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from tenzro.wallet import ML_DSA_65_SIGNATURE_LEN, sign_account

    signer = SoftwareTestSigner()
    sig = sign_account(signer, b"tenzro/tx", b"hello")
    raw = bytes.fromhex(sig["ml_dsa"])
    assert len(raw) == ML_DSA_65_SIGNATURE_LEN and set(sig) == {"ml_dsa"}
    vk = mldsa.MLDSA65PublicKey.from_public_bytes(signer.ml_dsa_public_key())
    m_prime = message_representative(b"tenzro/tx", b"hello")
    vk.verify(raw, m_prime, LABEL_MLDSA65)
    with pytest.raises(InvalidSignature):
        vk.verify(raw, message_representative(b"tenzro/x402", b"hello"), LABEL_MLDSA65)
    with pytest.raises(InvalidSignature):
        vk.verify(raw, m_prime, b"")
    assert len(account_address(signer.ml_dsa_public_key())) == 32


def test_the_root_helpers_sign_the_challenge_digest_under_the_account_owner_context():
    from tenzro.agents import machine_root_authorization, machine_root_step_up, root_approval
    from tenzro.wallet import ACCOUNT_OWNER_SIGNATURE_CONTEXT
    from conftest import FakeAccountSigner

    signer = FakeAccountSigner(bytes([4]) * 1952)
    digest = "ab" * 32
    challenge = {"challenge_id": "ch-1", "challenge_hex": "0x" + digest}
    expected = message_representative(ACCOUNT_OWNER_SIGNATURE_CONTEXT, bytes.fromhex(digest))
    assert machine_root_authorization(challenge, signer) == {"challenge_id": "ch-1", "signature": {"ml_dsa": "01" * 3309}}
    approval = root_approval(challenge, signer)
    assert approval["root_public_key"] == list(bytes([4]) * 1952) and approval["signature"] == {"ml_dsa": "01" * 3309}
    step = machine_root_step_up({"step_up": {"account": "aa", "nonce": "bb", "challenge_hex": digest}}, signer)
    assert step == {"account": "aa", "nonce": "bb", "root_public_key": (bytes([4]) * 1952).hex(), "signature": {"ml_dsa": "01" * 3309}}
    assert signer.signed == [expected, expected, expected]
    with pytest.raises(ValueError, match="challenge_hex"):
        machine_root_step_up({"account": "aa", "nonce": "bb"}, signer)
