"""Account addresses and account signatures.

The authority of a Tenzro account is one ML-DSA-65 key. It names the account
and signs everything the account does. A key that lives long and signs rarely
(an identity root, a validator, a bridge signer) carries a second key,
SLH-DSA-SHAKE-192s, and both signatures must verify. Both sign the same
message representative (:func:`message_representative`) of a context and a
message, each under its own FIPS context string.

A passkey, a TPM or the Secure Enclave signs with P-256 only, so each is a
device that unlocks or derives the ML-DSA-65 key and attests the hardware;
none of them is authority and this module has no form for one.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

#: Fixed prefix of every message representative.
SIGNATURE_PREFIX = b"TenzroSignature2026"

#: Label of ML-DSA-65 over a SHA-512 pre-hash: part of the message
#: representative and the FIPS 204 context string of the ML-DSA-65 leg.
LABEL_MLDSA65 = b"TENZRO-MLDSA65-SHA512"

#: FIPS 205 context string of the SLH-DSA leg.
LABEL_SLH_DSA = b"TENZRO-SLHDSA-SHAKE192S-SHA512"

#: Length of an ML-DSA-65 verifying key.
ML_DSA_65_PUBLIC_KEY_LEN = 1952
#: Length of an ML-DSA-65 signature.
ML_DSA_65_SIGNATURE_LEN = 3309
#: Length of an SLH-DSA-SHAKE-192s verifying key.
SLH_DSA_PUBLIC_KEY_LEN = 48
#: Length of an SLH-DSA-SHAKE-192s signature.
SLH_DSA_SIGNATURE_LEN = 16224

#: Key type tag of an ML-DSA-65 account key in the address preimage.
_ACCOUNT_KEY_ML_DSA_65 = 3

#: Signature context of a ledger transaction.
TRANSACTION_SIGNATURE_CONTEXT = b"tenzro/tx"

#: Signature context of a root's custody approval.
ACCOUNT_OWNER_SIGNATURE_CONTEXT = b"tenzro/rpc/account-owner"


@dataclass(frozen=True)
class AccountSignatureLegs:
    """The legs of an account signature: the ML-DSA-65 signature (3309 bytes) and, for a key
    with an SLH-DSA key, the SLH-DSA leg (16224 bytes)."""

    ml_dsa: bytes
    slh_dsa: bytes | None = None


@runtime_checkable
class AccountSigner(Protocol):
    """The signer of a Tenzro account.

    ``ml_dsa_public_key`` is the ML-DSA-65 verifying key (1952 bytes) that names the account.
    ``slh_dsa_public_key`` is the SLH-DSA-SHAKE-192s key (48 bytes) when the key has one, else
    ``None``. ``sign(m_prime)`` returns the ML-DSA-65 signature over ``m_prime`` under
    ``LABEL_MLDSA65`` and, when the key has an SLH-DSA key, the SLH-DSA leg over ``m_prime``
    under ``LABEL_SLH_DSA``. The key is held by hardware or derived from it for one operation;
    there is no software implementation.
    """

    def ml_dsa_public_key(self) -> bytes: ...

    def slh_dsa_public_key(self) -> bytes | None: ...

    def sign(self, m_prime: bytes) -> AccountSignatureLegs: ...


def account_address(ml_dsa_public_key: bytes) -> bytes:
    """The 32-byte account slot of an ML-DSA-65 key.

    ``SHA-256("tenzro/account" || 0x03 || vk)[:20]`` followed by 12 zero bytes, identical to the
    node's ``account_slot``. The address commits to the ML-DSA-65 key only, so enrolling or
    replacing an SLH-DSA key never moves an account.
    """
    if len(ml_dsa_public_key) != ML_DSA_65_PUBLIC_KEY_LEN:
        raise ValueError(
            f"ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_KEY_LEN} bytes, got {len(ml_dsa_public_key)}"
        )
    digest = hashlib.sha256(b"tenzro/account" + bytes([_ACCOUNT_KEY_ML_DSA_65]) + bytes(ml_dsa_public_key)).digest()
    return digest[:20] + bytes(12)


def message_representative(context: bytes, message: bytes) -> bytes:
    """``Prefix || Label || len(ctx) || ctx || SHA-512(message)``, the bytes every leg signs."""
    if len(context) > 255:
        raise ValueError("a signature context is at most 255 bytes")
    return SIGNATURE_PREFIX + LABEL_MLDSA65 + bytes([len(context)]) + context + hashlib.sha512(message).digest()


def account_signature_json(legs: AccountSignatureLegs) -> dict:
    """The JSON form of an account signature, as ``tenzro_sendRawTransaction`` takes it:
    ``{"ml_dsa": hex}``, with ``"slh_dsa": hex`` when the key has an SLH-DSA leg."""
    if len(legs.ml_dsa) != ML_DSA_65_SIGNATURE_LEN:
        raise ValueError(f"an ML-DSA-65 signature is {ML_DSA_65_SIGNATURE_LEN} bytes, got {len(legs.ml_dsa)}")
    out: dict = {"ml_dsa": bytes(legs.ml_dsa).hex()}
    if legs.slh_dsa is not None:
        if len(legs.slh_dsa) != SLH_DSA_SIGNATURE_LEN:
            raise ValueError(f"an SLH-DSA signature is {SLH_DSA_SIGNATURE_LEN} bytes, got {len(legs.slh_dsa)}")
        out["slh_dsa"] = bytes(legs.slh_dsa).hex()
    return out


def sign_account(signer: AccountSigner, context: bytes, message: bytes) -> dict:
    """``signer``'s account signature over ``message`` under ``context``, in its JSON form."""
    return account_signature_json(signer.sign(message_representative(context, message)))
