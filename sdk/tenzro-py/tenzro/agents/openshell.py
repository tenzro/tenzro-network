"""OpenShell sandboxes on Tenzro: the Terms a sandbox's agent is delegated under, the
provider credential the gateway attaches, and the signed records of what the Tenzro
extensions decided, verified offline.

Terms are held by Tenzro and approved by the controller's ML-DSA-65 key (a passkey may unlock it). The policy's ``tenzro``
network middleware takes no config: it only routes the sandbox's traffic through the
extensions, which read the agent's Terms from Tenzro on every decision.

Every decision is a tenzro-types agent audit entry, signed by the serving node's hardware
identity key in a batch: the identity signs the Merkle root of the batch, and each entry carries
its path to that root. An entry is ``{"body": <hex of the entry JSON>, "signature": <hex of the
RecordSignature JSON>}``; entries of one session are numbered from 0, each chained to the leaf
hash of the one before, and the session's root is the MMR root of their leaf hashes. A session
is named by SHA-256("tenzro/openshell/session/v1" || 0x00 || gateway || 0x00 || name), the name
being a sandbox, or the agent's DID for its model calls.

Verifying signatures needs the ``cryptography`` package, 50 or later, for ML-DSA-65 and the
``slh-dsa`` package for SLH-DSA-SHAKE-192s (``pip install tenzro[verify]``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import time
from functools import lru_cache
from typing import Any

from ..rpc import RpcClient
from ..wallet import (
    LABEL_MLDSA65,
    LABEL_SLH_DSA,
    ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN,
    SLH_DSA_PUBLIC_KEY_LEN,
    SLH_DSA_SIGNATURE_LEN,
    message_representative,
)
from .terms import AgentTerms, Authorize, delegate_agent

SESSION_DOMAIN = b"tenzro/openshell/session/v1\x00"
_BATCH_ROOT_CONTEXT = b"tenzro/session/batch-root"
_MAX_BATCH_PATH = 40
#: How far a batch's signing time may differ from the time of a record in it, ms.
_BATCH_SKEW_MS = 60_000

#: The middleware name the Tenzro supervisor middleware registers under.
OPENSHELL_TENZRO_MIDDLEWARE = "tenzro"

#: The payment rails a sandbox may use, as Terms name them.
OPENSHELL_PAYMENT_PROTOCOLS = ("x402", "mpp", "ap2")

#: The sandbox annotation that names the agent a sandbox runs.
OPENSHELL_AGENT_ANNOTATION = "tenzro.agent"

#: The response header that carries the signed record of a model call.
OPENSHELL_RECEIPT_HEADER = "x-tenzro-receipt"

_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)$")
_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")


def openshell_terms(policy: dict[str, Any], grant: dict[str, Any], options: dict[str, Any]) -> AgentTerms:
    """The Terms to ask Tenzro for, from an explicit ``grant``, checked against the sandbox
    ``policy``: the policy routes through exactly one ``tenzro`` middleware, which carries no
    config and does not fail open, and every payment service is an endpoint of its network
    policy. Refuses open limits or payees, rails Terms do not know and wildcard models. Every
    sandbox may be created and reach its endpoints; policy changes, tool calls, inference and
    payments are granted only when asked for."""
    mws = [m for m in (policy.get("network_middlewares") or {}).values() if (m or {}).get("middleware") == OPENSHELL_TENZRO_MIDDLEWARE]
    if not mws:
        raise ValueError("the policy has no tenzro middleware")
    if len(mws) > 1:
        raise ValueError("the policy names the tenzro middleware twice")
    if "config" in mws[0]:
        raise ValueError("the tenzro middleware takes no config: Terms stay on Tenzro")
    if "on_error" in mws[0] and mws[0]["on_error"] != "fail_closed":
        raise ValueError("the tenzro middleware must fail closed")
    models = list(grant.get("models") or [])
    if any(not m or "*" in m for m in models):
        raise ValueError("models must be named")
    pay = grant.get("payments") or {}
    protocols = [p.lower() for p in pay.get("protocols") or []]
    for p in protocols:
        if p not in OPENSHELL_PAYMENT_PROTOCOLS:
            raise ValueError(f"payment protocol {p} is not one of {', '.join(OPENSHELL_PAYMENT_PROTOCOLS)}")
    payees: list[str] = []
    if protocols and pay.get("any_payee") is not True:
        payees = list(pay.get("payees") or [])
        if not payees:
            raise ValueError("name the payees or set any_payee")
        for a in payees:
            if not isinstance(a, str) or not _ADDRESS.match(a):
                raise ValueError(f"payee {a} is not a 20-byte hex address")
        payees = [a.lower() for a in payees]
    services = list(pay.get("services") or [])
    if services and not protocols:
        raise ValueError("payment services need a payment rail")
    hosts = {
        ep["host"].lower()
        for np in (policy.get("network_policies") or {}).values()
        for ep in (np.get("endpoints") or [])
    }
    for s in services:
        if s.lower() not in hosts:
            raise ValueError(f"payment service {s} is not an endpoint of the network policy")
    for k in ("max_transaction_value", "max_daily_spend"):
        v = grant.get(k)
        if not isinstance(v, str) or not _DECIMAL.match(v):
            raise ValueError(f"{k} is not a canonical decimal")
    if int(grant["max_transaction_value"]) > int(grant["max_daily_spend"]):
        raise ValueError("max_transaction_value is above max_daily_spend")
    secs = grant.get("expires_in_secs")
    if not isinstance(secs, int) or isinstance(secs, bool) or secs <= 0:
        raise ValueError("expires_in_secs must be a positive whole number")
    operations = ["sandbox", "fetch"]
    if grant.get("policy_changes") is True:
        operations.append("sandbox.policy")
    if grant.get("tools") is True:
        operations.append("tool")
    if models:
        operations.append("inference")
    if protocols:
        operations.append("pay")
    now_ms = options.get("now_ms")
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    terms: dict[str, Any] = {
        "controller_did": options["controller_did"],
        "agent_name": options["agent_name"],
        "delegation_scope": {
            "max_transaction_value": grant["max_transaction_value"],
            "max_daily_spend": grant["max_daily_spend"],
            "allowed_operations": operations,
            "allowed_payment_protocols": protocols,
            "allowed_chains": list(grant.get("chains") or ["tenzro"]),
            "allowed_models": models,
            "allowed_counterparties": payees,
        },
        "capabilities": list(options.get("capabilities") or []),
        "serving_nodes": list(options["serving_nodes"]),
        "expires_at_ms": now_ms + secs * 1000,
    }
    if options.get("min_distinct_operators") is not None:
        terms["min_distinct_operators"] = options["min_distinct_operators"]
    return terms  # type: ignore[return-value]


def openshell_session_id(gateway: str, name: str) -> str:
    """The session id of ``name`` (a sandbox, or an agent DID) on ``gateway``, hex."""
    return hashlib.sha256(SESSION_DOMAIN + gateway.encode() + b"\x00" + name.encode()).hexdigest()


def mint_openshell_credential(
    rpc: RpcClient,
    account_address: str,
    policy: dict[str, Any],
    grant: dict[str, Any],
    options: dict[str, Any],
    authorize: Authorize,
) -> dict[str, Any]:
    """Delegate the sandbox's agent under the Terms ``grant`` asks for, approved by the
    controller's key (``authorize``), and return the provider record and annotation its
    sandbox is created with. The provider's one credential, ``TENZRO_AGENT_TOKEN``, is the
    agent's DID: the Tenzro credential driver mints a short-lived token from it on every
    resolve, and neither reaches the sandbox's environment."""
    terms = openshell_terms(policy, grant, options)
    delegated = delegate_agent(rpc, account_address, terms, authorize)
    did = ((delegated or {}).get("identity") or {}).get("did")
    if not did:
        raise ValueError("the node returned no agent DID")
    return {
        "agent_did": did,
        "provider": {"name": "tenzro", "type": "tenzro", "credentials": {"TENZRO_AGENT_TOKEN": did}},
        "annotation": {OPENSHELL_AGENT_ANNOTATION: did},
        "delegated": delegated,
    }


def parse_openshell_entries(text: str) -> list[dict[str, str]]:
    """Signed entries from JSON Lines (one per line) or a JSON array."""
    t = text.strip()
    rows = json.loads(t) if t.startswith("[") else [json.loads(line) for line in t.splitlines() if line.strip()]
    out = []
    for i, r in enumerate(rows):
        if not isinstance(r, dict) or not isinstance(r.get("body"), str) or not isinstance(r.get("signature"), str):
            raise ValueError(f"entry {i} is not a signed entry")
        out.append({"body": r["body"], "signature": r["signature"]})
    return out


def _strip(h: str) -> str:
    return h[2:] if h.startswith("0x") else h


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _bag(peaks: list[bytes]) -> bytes:
    if not peaks:
        return bytes(32)
    acc = peaks[-1]
    for p in reversed(peaks[:-1]):
        acc = _node(p, acc)
    return acc


def _ml_dsa_verify(vk: bytes, ctx: bytes, msg: bytes, sig: bytes) -> bool:
    if len(vk) != ML_DSA_65_PUBLIC_KEY_LEN or len(sig) != ML_DSA_65_SIGNATURE_LEN:
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as e:
        raise RuntimeError(
            "verifying OpenShell records needs cryptography 50 or later for ML-DSA-65: pip install tenzro[verify]"
        ) from e
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(vk).verify(sig, msg, ctx)
        return True
    except InvalidSignature:
        return False


def _slh_dsa_verify(vk: bytes, ctx: bytes, msg: bytes, sig: bytes) -> bool:
    if len(vk) != SLH_DSA_PUBLIC_KEY_LEN or len(sig) != SLH_DSA_SIGNATURE_LEN:
        return False
    try:
        import slhdsa
    except ImportError as e:
        raise RuntimeError(
            "this identity has an SLH-DSA key, and verifying its records needs the slh-dsa package: pip install tenzro[verify]"
        ) from e
    return slhdsa.PublicKey.from_digest(vk, slhdsa.shake_192s).verify_pure(msg, sig, ctx)


def _bytes(v: Any, what: str) -> bytes:
    if not isinstance(v, list) or any(not isinstance(x, int) or isinstance(x, bool) or not 0 <= x <= 255 for x in v):
        raise ValueError(f"{what} is not a byte array")
    return bytes(v)


def _batch_leaf(body: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + b"tenzro/batch/leaf/v1" + struct.pack(">Q", len(body)) + body).digest()


def _batch_split(n: int) -> int:
    """The largest power of two below ``n`` (``n >= 2``): where a batch tree splits."""
    return 1 << ((n - 1).bit_length() - 1)


def _batch_fold(index: int, count: int, leaf: bytes, path: list[bytes]) -> bytes | None:
    """The batch root a leaf at ``index`` of ``count`` folds to along ``path``, or None for a malformed proof."""
    if count == 1:
        return leaf if not path else None
    if not path:
        return None
    top, rest = path[-1], path[:-1]
    k = _batch_split(count)
    if index < k:
        left = _batch_fold(index, k, leaf, rest)
        return None if left is None else _node(left, top)
    right = _batch_fold(index - k, count - k, leaf, rest)
    return None if right is None else _node(top, right)


def _batch_root_message(ml_dsa: bytes, slh_dsa: bytes | None, signed_at_ms: int, count: int, root: bytes) -> bytes:
    """What the identity key signs for a batch: the identity, the time, the count and the root."""
    m = struct.pack("<I", len(ml_dsa)) + ml_dsa
    m += (b"\x01" + struct.pack("<I", len(slh_dsa)) + slh_dsa) if slh_dsa is not None else b"\x00"
    return m + struct.pack("<Q", signed_at_ms) + struct.pack("<I", count) + root


def _hex_field(v: Any, what: str) -> bytes:
    if not isinstance(v, str):
        raise ValueError(f"{what} is not hex")
    try:
        return bytes.fromhex(_strip(v))
    except ValueError as e:
        raise ValueError(f"{what} is not hex") from e


@lru_cache(maxsize=256)
def _ml_dsa_root_verifies(ml_dsa: bytes, m: bytes, sig: bytes) -> bool:
    return _ml_dsa_verify(ml_dsa, LABEL_MLDSA65, message_representative(_BATCH_ROOT_CONTEXT, m), sig)


@lru_cache(maxsize=256)
def _slh_dsa_root_verifies(slh_dsa: bytes, m: bytes, sig: bytes) -> bool:
    return _slh_dsa_verify(slh_dsa, LABEL_SLH_DSA, message_representative(_BATCH_ROOT_CONTEXT, m), sig)


def verify_openshell_signature(body: bytes, signature: bytes, at_ms: int, identity: dict[str, Any]) -> None:
    """Check one record signature over ``body`` made at ``at_ms``: ``identity`` (``{"ml_dsa": hex}``
    with ``"slh_dsa": hex`` when it has an SLH-DSA key) signed the Merkle root of a batch that holds
    ``body`` at the path the signature carries, with ML-DSA-65 and, for an identity with an SLH-DSA
    key, the SLH-DSA leg too, and the batch was signed within the clock skew of the record.
    Raises ``ValueError`` when anything fails."""
    try:
        s = json.loads(signature)
    except ValueError as e:
        raise ValueError("the signature is not a record signature") from e
    batched = (s or {}).get("batched") if isinstance(s, dict) else None
    proof = (batched or {}).get("proof")
    root = (batched or {}).get("root")
    if not isinstance(proof, dict) or not isinstance(root, dict):
        raise ValueError("the signature is not a record signature")
    index, count, raw_path = proof.get("index"), proof.get("count"), proof.get("path")
    if (
        not isinstance(raw_path, list)
        or len(raw_path) > _MAX_BATCH_PATH
        or not all(isinstance(n, int) and not isinstance(n, bool) for n in (index, count))
        or count < 1
        or not 0 <= index < count
    ):
        raise ValueError("the batch proof is malformed")
    path = [_bytes(n, "a batch proof node") for n in raw_path]
    if any(len(n) != 32 for n in path):
        raise ValueError("the batch proof is malformed")
    signed_root = _bytes(root.get("root"), "the batch root")
    folded = _batch_fold(index, count, _batch_leaf(body), path)
    if folded is None or folded != signed_root or count != root.get("count"):
        raise ValueError("the batch proof does not verify")
    signed_at = root.get("signed_at_ms")
    if not isinstance(signed_at, int) or isinstance(signed_at, bool):
        raise ValueError("the batch names no signing time")
    if signed_at > at_ms + _BATCH_SKEW_MS:
        raise ValueError("the batch was signed in the future")
    if signed_at + _BATCH_SKEW_MS < at_ms:
        raise ValueError("the batch was signed before the record was made")
    sig = root.get("signature")
    if not isinstance(sig, dict) or not isinstance(sig.get("ml_dsa"), str):
        raise ValueError("the batch root carries no ML-DSA-65 signature")
    ml_dsa = _hex_field(identity.get("ml_dsa"), "the identity's ML-DSA-65 key")
    slh_dsa = _hex_field(identity["slh_dsa"], "the identity's SLH-DSA key") if identity.get("slh_dsa") else None
    sig_slh = _hex_field(sig["slh_dsa"], "the SLH-DSA leg") if sig.get("slh_dsa") is not None else None
    m = _batch_root_message(ml_dsa, slh_dsa, signed_at, count, signed_root)
    if not _ml_dsa_root_verifies(ml_dsa, m, _hex_field(sig["ml_dsa"], "the ML-DSA-65 signature")):
        raise ValueError("the record signature does not verify under the identity")
    if sig_slh is not None and slh_dsa is None:
        raise ValueError("an SLH-DSA leg is present for an identity with no SLH-DSA key")
    if slh_dsa is not None and sig_slh is None:
        raise ValueError("the identity has an SLH-DSA key, so the record signature must carry the SLH-DSA leg")
    if slh_dsa is not None and not _slh_dsa_root_verifies(slh_dsa, m, sig_slh):
        raise ValueError("the record signature does not verify under the identity")


def _decode(body: bytes, i: int) -> dict[str, Any]:
    try:
        return json.loads(body)
    except ValueError as e:
        raise ValueError(f"entry {i} is not an agent audit entry") from e


def _leaf(body: bytes, signature: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + struct.pack("<Q", len(body)) + body + signature).digest()


def _record(e: dict[str, Any], leaf: str) -> dict[str, Any]:
    r = {
        "session_id": _strip(str(e["session_id"])).lower(),
        "seq": e["seq"],
        "at_ms": e["at_ms"],
        "agent": e["agent"],
        "kind": e["kind"],
        "action": e["action"],
        "outcome": e["outcome"],
        "detail": e["detail"],
        "leaf": leaf,
    }
    for k in ("linked_tx", "image", "call"):
        if k in e:
            r[k] = e[k]
    return r


def verify_openshell_session(
    entries: list[dict[str, str]],
    identity: dict[str, Any],
    session_id: str | None = None,
) -> dict[str, Any]:
    """Verify a session from its entries alone, as the extensions' own verifier does: every
    entry signed in a batch ``identity`` signed, numbered from 0 with no gap, of one
    session and one agent, each chained to the leaf hash of the entry before it. Returns
    ``{session_id, agent, count, root, entries}``."""
    if not entries:
        raise ValueError("the session has no entries")
    session = _strip(session_id).lower() if session_id else None
    agent = None
    prev = "00" * 32
    peaks: list[tuple[int, bytes]] = []
    out = []
    for i, entry in enumerate(entries):
        body = bytes.fromhex(_strip(entry["body"]))
        signature = bytes.fromhex(_strip(entry["signature"]))
        e = _decode(body, i)
        try:
            verify_openshell_signature(body, signature, e["at_ms"], identity)
        except ValueError as err:
            raise ValueError(f"entry {i}: {err}") from err
        if e.get("seq") != i:
            raise ValueError(f"entry {i} is numbered {e.get('seq')}")
        if _strip(str(e.get("prev"))).lower() != prev:
            raise ValueError(f"entry {i} does not chain to the entry before it")
        sid = _strip(str(e["session_id"])).lower()
        session = session or sid
        if sid != session:
            raise ValueError(f"entry {i} names another session")
        agent = agent if agent is not None else e["agent"]
        if e["agent"] != agent:
            raise ValueError(f"entry {i} names another agent")
        leaf = _leaf(body, signature)
        prev = leaf.hex()
        h, node = 0, leaf
        while peaks and peaks[-1][0] == h:
            node = _node(peaks.pop()[1], node)
            h += 1
        peaks.append((h, node))
        out.append(_record(e, prev))
    return {
        "session_id": session,
        "agent": agent,
        "count": len(out),
        "root": _bag([p for _, p in peaks]).hex(),
        "entries": out,
    }


def verify_openshell_receipt(header: str, identity: dict[str, Any]) -> dict[str, Any]:
    """Verify the signed record a model call returns in ``x-tenzro-receipt`` (base64url of the
    signed entry's JSON): its signature only, as one entry of the agent's session."""
    h = header.strip()
    raw = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    entry = parse_openshell_entries(json.dumps([raw]))[0]
    body = bytes.fromhex(_strip(entry["body"]))
    signature = bytes.fromhex(_strip(entry["signature"]))
    e = _decode(body, 0)
    verify_openshell_signature(body, signature, e["at_ms"], identity)
    return _record(e, _leaf(body, signature).hex())


def openshell_payments(session: dict[str, Any]) -> list[dict[str, Any]]:
    """The payments of a verified session, in order: every ``spend`` entry (action
    ``"<rail> <url>"``) and every model call that names the settlement of its charge."""
    out = []
    for e in session["entries"]:
        if e["kind"] == "spend":
            rail, sep, target = e["action"].partition(" ")
            if not sep or not rail:
                raise ValueError(f"entry {e['seq']} names no payment rail")
        elif e["kind"] == "model_call" and e.get("linked_tx"):
            rail, target = "inference", e["action"]
        else:
            continue
        out.append(
            {
                "seq": e["seq"],
                "at_ms": e["at_ms"],
                "rail": rail,
                "target": target,
                "outcome": e["outcome"],
                "linked_tx": e.get("linked_tx"),
            }
        )
    return out
