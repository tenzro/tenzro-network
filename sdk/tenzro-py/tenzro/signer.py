"""The one way this SDK gets a signing key: the machine's hardware.

The optional native module ``tenzro_device_key`` (``pip install
tenzro[device]``, built from ``sdk/tenzro-py/native``) drives the TPM 2.0
(Linux ``/dev/tpmrm0``, Windows TBS) or the Apple Secure Enclave. Its
``AccountKey`` is the ML-DSA-65 key that signs as Tenzro authority. Its
``DeviceKey`` is the hardware P-256 key, used only for attestation evidence
and for ES256 in external protocols (DPoP, HTTP message signatures); nothing
it signs is Tenzro authority. Neither exports a private key. On a machine
with neither a TPM nor a Secure Enclave, :func:`open_hardware_signer` raises
:class:`NoHardwareSigner`. There is no software key.

A passkey is a login and unlock device in a browser; it is not a signer here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .wallet import SIGNATURE_PREFIX, AccountSignatureLegs

NO_HARDWARE = (
    "no hardware signer is available: Python needs the tenzro_device_key module "
    "(pip install tenzro[device]) and a TPM 2.0 or Secure Enclave; there is no software key"
)


class NoHardwareSigner(RuntimeError):
    """This machine has no hardware key this SDK can sign with."""


@dataclass(frozen=True)
class HardwareAttestation:
    """Attestation evidence from the key's hardware, in the vendor's own format (a TPM quote, an
    enclave binding). It is evidence about the P-256 device key, not authority."""

    backend: str
    evidence: bytes
    #: Uncompressed SEC1 P-256 public key (65 bytes) the evidence is about.
    public_key: bytes


def _native() -> Any:
    try:
        import tenzro_device_key
    except ImportError:
        return None
    return tenzro_device_key


def platform_backend() -> str | None:
    """``"tpm"``, ``"secure-enclave"``, or ``None`` when there is no key hardware (or no native module)."""
    native = _native()
    return native.platform_backend() if native is not None else None


class DeviceKeySigner:
    """An :class:`tenzro.wallet.AccountSigner` over this machine's TPM or Secure Enclave.

    The ML-DSA-65 ``AccountKey`` signs as authority. The P-256 ``DeviceKey`` gives attestation
    evidence and ES256 signatures for external protocols only. The hardware key has no SLH-DSA
    key, so :meth:`slh_dsa_public_key` is ``None``.
    """

    def __init__(self, account: Any, device: Any):
        self._account = account
        self._device = device

    @property
    def backend(self) -> str:
        return self._device.backend

    @property
    def label(self) -> str:
        return self._device.label

    def ml_dsa_public_key(self) -> bytes:
        """The ML-DSA-65 verifying key (1952 bytes) that names the account."""
        return bytes(self._account.public_key())

    def slh_dsa_public_key(self) -> bytes | None:
        return None

    def sign(self, m_prime: bytes) -> AccountSignatureLegs:
        """The ML-DSA-65 signature over the message representative ``m_prime``; no SLH-DSA leg."""
        return AccountSignatureLegs(ml_dsa=bytes(self._account.sign(bytes(m_prime))))

    def external_public_key(self) -> bytes:
        """The hardware P-256 public key as ``x || y`` (64 bytes), for external protocols (DPoP,
        HTTP message signatures). It is not a Tenzro account key."""
        return bytes(self._device.public_key())[1:65]

    def external_public_key_jwk(self) -> dict[str, str]:
        """The hardware P-256 public key as a JWK, for DPoP proofs and DID documents."""
        pk = bytes(self._device.public_key())
        return {"kty": "EC", "crv": "P-256", "x": _b64url(pk[1:33]), "y": _b64url(pk[33:65])}

    def sign_external(self, data: bytes) -> bytes:
        """ES256 over ``data`` for an external protocol that fixes that format: raw low-S
        ``r || s`` over ``SHA-256(data)``. It is never Tenzro authority: ``data`` that begins with
        the Tenzro signature prefix is refused."""
        if bytes(data).startswith(SIGNATURE_PREFIX):
            raise ValueError("a Tenzro message representative is signed with the ML-DSA-65 key, not the P-256 device key")
        return bytes(self._device.sign_digest(hashlib.sha256(data).digest()))

    def attest(self) -> HardwareAttestation:
        backend, evidence, public_key = self._device.attest()
        return HardwareAttestation(backend=backend, evidence=bytes(evidence), public_key=bytes(public_key))

    def describe(self) -> dict[str, str]:
        if self.backend == "secure-enclave":
            return {"kind": "tee", "backend": "apple-secure-enclave"}
        return {"kind": "tee", "backend": "windows-tpm" if sys.platform == "win32" else "linux-tpm"}


def set_key_namespace(namespace: str) -> None:
    """Open every later key under a node's key namespace (its ``hardware_key_namespace``).

    A machine that runs several nodes gives each its own namespace; a process
    that uses one node's keys (an agent runtime beside its serving node) sets
    that node's namespace once, before it opens any key.
    """
    native = _native()
    if native is None or native.platform_backend() is None:
        raise NoHardwareSigner(NO_HARDWARE)
    native.set_key_namespace(namespace)


def open_hardware_signer(label: str) -> DeviceKeySigner:
    """Open the labelled hardware key of this machine, creating it on first use."""
    if not label:
        raise ValueError("a device key needs a non-empty label")
    native = _native()
    if native is None or native.platform_backend() is None:
        raise NoHardwareSigner(NO_HARDWARE)
    try:
        return DeviceKeySigner(native.AccountKey.open(label), native.DeviceKey.open(label))
    except Exception as e:  # the binding raises with the hardware's reason
        raise NoHardwareSigner(str(e)) from e


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk_thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 thumbprint of a P-256 JWK (external protocol: DPoP)."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}, separators=(",", ":"), sort_keys=True
    )
    return _b64url(hashlib.sha256(canonical.encode()).digest())


class HardwareDpopProver:
    """Mints ES256 DPoP proofs (RFC 9449) with the hardware P-256 device key. DPoP is an external
    protocol that fixes ES256; the proof is not Tenzro authority."""

    def __init__(self, signer: DeviceKeySigner):
        self._signer = signer
        self._jwk = signer.external_public_key_jwk()

    def jkt(self) -> str:
        return jwk_thumbprint(self._jwk)

    def proof(self, htm: str, htu: str, access_token: str) -> str:
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self._jwk}
        payload = {
            "jti": str(uuid.uuid4()),
            "htm": htm,
            "htu": htu,
            "iat": int(time.time()),
            "ath": _b64url(hashlib.sha256(access_token.encode()).digest()),
        }
        signing_input = (
            _b64url(json.dumps(header, separators=(",", ":")).encode())
            + "."
            + _b64url(json.dumps(payload, separators=(",", ":")).encode())
        )
        signature = self._signer.sign_external(signing_input.encode())
        return signing_input + "." + _b64url(signature)
