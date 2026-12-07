"""Operations on the keys of the signer's own account."""

from __future__ import annotations

from typing import Any

from .rpc import RpcClient
from .typed_tx import TypedTransaction, TypedTxClient
from .wallet import (
    SLH_DSA_PUBLIC_KEY_LEN,
    AccountSigner,
    account_address,
    message_representative,
)

#: Signature context of the proof that the key holds the SLH-DSA key being enrolled.
SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT = b"tenzro/account/slh-dsa-key-enrollment"


def slh_dsa_enrollment_message(account_slot: bytes, slh_dsa_public_key: bytes) -> bytes:
    """The account slot of the sender's ML-DSA-65 key followed by the new SLH-DSA key: what the new key signs."""
    if len(account_slot) != 32:
        raise ValueError(f"an account slot is 32 bytes, got {len(account_slot)}")
    return bytes(account_slot) + bytes(slh_dsa_public_key)


def enroll_slh_dsa_key_op(slh_dsa_public_key: bytes, possession: bytes) -> dict[str, Any]:
    """The ``op`` of an ``AccountKeys`` transaction that enrolls (or replaces) the account's SLH-DSA key."""
    if len(slh_dsa_public_key) != SLH_DSA_PUBLIC_KEY_LEN:
        raise ValueError(f"an SLH-DSA key is {SLH_DSA_PUBLIC_KEY_LEN} bytes, got {len(slh_dsa_public_key)}")
    if not possession:
        raise ValueError("the proof of possession is empty")
    return {"enroll_slh_dsa_key": {"slh_dsa_public_key": bytes(slh_dsa_public_key).hex(), "possession": bytes(possession).hex()}}


def require_slh_dsa_leg_op() -> dict[str, Any]:
    """The ``op`` of an ``AccountKeys`` transaction that makes every signature for the account carry the SLH-DSA leg."""
    return {"require_slh_dsa_leg": {}}


class AccountKeysClient:
    def __init__(self, rpc: RpcClient):
        self._rpc = rpc

    def enroll_slh_dsa_key(self, signer: AccountSigner) -> Any:
        """Enroll the signer's SLH-DSA key as the account's second signature key, or replace the enrolled one.

        The signer signs the proof of possession (its SLH-DSA leg) and the transaction; no key leaves the hardware.
        """
        key = signer.slh_dsa_public_key()
        if not key:
            raise ValueError("the signer holds no SLH-DSA key to enroll")
        slot = account_address(signer.ml_dsa_public_key())
        m_prime = message_representative(SLH_DSA_KEY_ENROLLMENT_SIGNATURE_CONTEXT, slh_dsa_enrollment_message(slot, key))
        possession = signer.sign(m_prime).slh_dsa
        if not possession:
            raise ValueError("the signer did not sign with its SLH-DSA key")
        return TypedTxClient(self._rpc).send(
            signer, TypedTransaction(kind="AccountKeys", fields={"op": enroll_slh_dsa_key_op(key, possession)})
        )
