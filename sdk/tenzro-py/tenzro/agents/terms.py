"""Delegated agents: Terms, and actions within them.

An agent has exactly one root (an ML-DSA-65 account key, unlocked by a passkey or held in
a machine's TPM/Secure Enclave); its authority is only its consensus Terms, granted by that
root. The root approves Terms (and every change to them, and revocation) through a custody
challenge on its account, answered by ``authorize`` with the root's account signature. Inside its Terms the agent acts with
its access token through a serving node (:func:`agent_act`), which signs with
its hardware key only within the Terms in chain state; the VM checks them
again at execution.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypedDict

from ..rpc import RpcClient
from ..typed_tx import TypedTransaction, TypedTxClient
from ..wallet import ACCOUNT_OWNER_SIGNATURE_CONTEXT, AccountSigner, sign_account


class ServingNodeRef(TypedDict, total=False):
    """A serving node assigned to a delegated agent."""

    machine_did: str
    operator_did: str
    #: Thumbprint of the node's key for this agent.
    dpop_jkt: str


class CounterpartyKyc(TypedDict):
    min_tier: int
    registry: str


class DelegationScope(TypedDict, total=False):
    #: Wei, canonical decimal.
    max_transaction_value: str
    #: Wei, canonical decimal.
    max_daily_spend: str
    allowed_operations: list[str]
    allowed_payment_protocols: list[str]
    allowed_chains: list[str]
    allowed_models: list[str]
    #: Addresses (hex) the agent may pay.
    allowed_counterparties: list[str]
    #: The KYC tier every counterparty the agent pays must hold.
    counterparty_kyc: CounterpartyKyc
    #: The most the facilitator and relayer lines of a settlement the agent opens may take, basis points.
    max_split_fee_bps: int


class _AgentTermsRequired(TypedDict):
    controller_did: str
    agent_name: str
    serving_nodes: list[ServingNodeRef]


class AgentTerms(_AgentTermsRequired, total=False):
    """What a controller approves for a delegated agent."""

    delegation_scope: DelegationScope
    capabilities: list[str]
    min_distinct_operators: int
    expires_at_ms: int


class AgentPayment(TypedDict):
    """The payment an agent's ``pay`` action makes."""

    payment_id: str
    #: SHA-256 of the request paid for, hex.
    request_digest: str
    #: The payee's quote digest, hex, or 64 zeros for none.
    quote_digest: str


class AgentStepUp(TypedDict):
    """The root's approval of one held action (``agent_step_up``).

    ``account``, ``nonce`` and ``root_public_key`` (the root's ML-DSA-65 key,
    1952 bytes) are hex; ``signature`` is the root's account signature over the
    challenge digest under the account-owner context: ``{"ml_dsa": hex}``, with
    ``"slh_dsa": hex`` when the root has an SLH-DSA key (:func:`machine_root_step_up`).
    """

    account: str
    nonce: str
    root_public_key: str
    signature: dict[str, Any]


class AgentActRequest(TypedDict, total=False):
    """One action a delegated agent asks its serving node to take."""

    operation: str
    #: Recipient address, hex, when the action moves value.
    counterparty: str
    #: Value moved, wei, decimal.
    amount: str
    #: Chain; ``tenzro`` when omitted.
    chain: str
    payment_protocol: str
    model: str
    #: Asset moved other than TNZO: a token id, ``0x`` hex.
    asset: str
    #: USD price of the value moved, micro-units; required with ``asset``.
    usd_e6: int
    #: For ``pay``: what the payment pays for.
    payment: AgentPayment
    #: The controller's step-up of this exact action, when its terms hold it:
    #: the root signs the challenge a refused attempt returns in the error's
    #: ``data.step_up``, and the same action is sent again with it.
    step_up: AgentStepUp


#: Answers a custody challenge (``tenzro_createCustodyChallenge``'s result) with
#: ``{challenge_id, signature}``: the controller's account signature over the
#: challenge digest (:func:`machine_root_authorization`). A passkey may unlock
#: the controller's key; it signs nothing itself.
Authorize = Callable[[dict[str, Any]], dict[str, Any]]


def _sign_challenge_digest(signer: AccountSigner, challenge_hex: str) -> dict[str, Any]:
    return sign_account(signer, ACCOUNT_OWNER_SIGNATURE_CONTEXT, bytes.fromhex(challenge_hex.removeprefix("0x")))


def machine_root_authorization(challenge: dict[str, Any], signer: AccountSigner) -> dict[str, Any]:
    """The ``authorization`` of a custody ``challenge``, signed by the root's ``signer``: pass
    ``lambda c: machine_root_authorization(c, signer)`` as ``authorize``."""
    return {"challenge_id": challenge["challenge_id"], "signature": _sign_challenge_digest(signer, challenge["challenge_hex"])}


def machine_root_step_up(step_up: dict[str, Any], signer: AccountSigner) -> AgentStepUp:
    """The ``step_up`` a root gives a held action, from the error data ``tenzro_agentAct`` returned.
    Send the same action again with the result as its ``step_up``."""
    s = step_up.get("step_up", step_up)
    for name in ("account", "nonce", "challenge_hex"):
        if not isinstance(s.get(name), str):
            raise ValueError(f"step_up.{name} is missing")
    return {
        "account": s["account"],
        "nonce": s["nonce"],
        "root_public_key": bytes(signer.ml_dsa_public_key()).hex(),
        "signature": _sign_challenge_digest(signer, s["challenge_hex"]),
    }


def _completed_terms(challenge: dict[str, Any]) -> dict[str, Any]:
    delegation = challenge.get("delegation")
    if not delegation:
        raise ValueError("the node returned no completed delegation terms")
    return delegation


def delegate_agent(rpc: RpcClient, account_address: str, terms: AgentTerms, authorize: Authorize) -> Any:
    """Delegate an agent under ``terms``, approved by the controller's key.

    The node completes each serving node's key and returns a challenge over
    the completed terms; ``authorize`` signs it. The serving nodes deliver the
    agent's access tokens; the result says how each delivery went.
    """
    challenge = rpc.call(
        "tenzro_createCustodyChallenge",
        {"account_address": account_address, "operation": "delegate_agent", "delegation": terms},
    )
    delegation = _completed_terms(challenge)
    return rpc.call("tenzro_onboardDelegatedAgent", {"delegation": delegation, "authorization": authorize(challenge)})


def update_agent_terms(
    rpc: RpcClient, account_address: str, agent_did: str, terms: AgentTerms, rotate_tokens: bool, authorize: Authorize
) -> Any:
    """Replace a delegated agent's terms approved by the controller's key; the agent's DID stays the same."""
    challenge = rpc.call(
        "tenzro_createCustodyChallenge",
        {
            "account_address": account_address,
            "operation": "update_agent_terms",
            "agent_did": agent_did,
            "delegation": terms,
            "rotate_tokens": rotate_tokens,
        },
    )
    delegation = _completed_terms(challenge)
    return rpc.call(
        "tenzro_updateAgentTerms",
        {
            "agent_did": agent_did,
            "delegation": delegation,
            "rotate_tokens": rotate_tokens,
            "authorization": authorize(challenge),
        },
    )


#: The reason a revocation records when none is given.
DEFAULT_REVOCATION_REASON = "revoked by its root"


def revocation_target(did: str, reason: str) -> bytes:
    """What a root signs to revoke ``did`` for ``reason``: the target of a ``revoke_identity``
    custody challenge, SHA-256("tenzro/identity-revocation/v1" || len || did || len || reason)
    with 4-byte big-endian lengths."""
    import hashlib

    h = hashlib.sha256(b"tenzro/identity-revocation/v1")
    for field in (did.encode(), reason.encode()):
        h.update(len(field).to_bytes(4, "big"))
        h.update(field)
    return h.digest()


#: Gas a ``RevokeIdentity`` transaction is sent with: the root's approval check and room for the
#: agents a root revocation reaches.
REVOCATION_GAS_LIMIT = 1_000_000


class RootApproval(TypedDict):
    """A root's signature over a ``revoke_identity`` challenge, as a ``RevokeIdentity`` carries it."""

    #: The root's ML-DSA-65 key (1952 bytes) as a list of byte values.
    root_public_key: list[int]
    #: The account signature over the challenge in its JSON form: ``{"ml_dsa": hex}``, with
    #: ``"slh_dsa": hex`` when the root has an SLH-DSA key.
    signature: dict[str, Any]


def root_approval(challenge: dict[str, Any], signer: AccountSigner) -> RootApproval:
    """A root's approval of a ``revoke_identity`` custody ``challenge`` with its ML-DSA-65 ``signer``."""
    return {
        "root_public_key": list(signer.ml_dsa_public_key()),
        "signature": _sign_challenge_digest(signer, challenge["challenge_hex"]),
    }


def revoke_identity(
    rpc: RpcClient,
    signer: AccountSigner,
    account_address: str,
    did: str,
    approve: Callable[[Any], RootApproval],
    reason: str = DEFAULT_REVOCATION_REASON,
    approver_did: str | None = None,
) -> Any:
    """Revoke an identity with its root's approval: a root revokes itself, a delegated agent is revoked
    by the controller its terms name, and a machine a root registered by that root
    (``account_address`` is the approving root's account, ``approver_did`` the root, ``did`` by default).

    ``approve`` signs the ``revoke_identity`` challenge, which covers ``did`` and ``reason``. The approval
    goes into a ``RevokeIdentity`` transaction signed by ``signer`` (any account may send it; the approval
    authorises it) and submitted with ``tenzro_revokeIdentity``. Every validator re-verifies it; once it is
    in a block every node treats the identity as revoked and revokes its tokens, and revoking a root also
    revokes its agents."""
    challenge = rpc.call(
        "tenzro_createCustodyChallenge",
        {
            "account_address": account_address,
            "operation": "revoke_identity",
            "target_hex": revocation_target(did, reason).hex(),
        },
    )
    root = approve(challenge)

    def unhex(field: str) -> list[int]:
        return list(bytes.fromhex(challenge[field].removeprefix("0x")))

    op = {
        "did": did,
        "reason": reason,
        "approver_did": approver_did or did,
        "approval": {
            "account": unhex("account_address"),
            "nonce": unhex("nonce_hex"),
            "root_public_key": root["root_public_key"],
            "signature": root["signature"],
        },
    }
    tx = TypedTransaction(kind="RevokeIdentity", fields={"op": op}, gas_limit=REVOCATION_GAS_LIMIT)
    return TypedTxClient(rpc).send_via("tenzro_revokeIdentity", signer, tx)


def agent_act(rpc: RpcClient, action: AgentActRequest) -> Any:
    """One action as a delegated agent; ``rpc`` carries the agent's access credential on a serving node."""
    return rpc.call("tenzro_agentAct", dict(action))


def agent_voucher(rpc: RpcClient, channel_id: str, cumulative_amount: int) -> Any:
    """The agent's next cumulative voucher on a channel its wallet funded, signed by the serving node for the agent."""
    return rpc.call("tenzro_agentVoucher", {"channel_id": channel_id, "cumulative_amount": str(cumulative_amount)})
