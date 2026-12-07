"""The digest a machine root signs for a ballot is the chain's."""

from tenzro.root_ballot import governance_ballot_digest


def test_the_ballot_digest_matches_the_chains():
    digest = governance_ballot_digest(13380, b"\x11" * 32, b"\xab" * 32, True, b"\x22" * 32, b"\x05" * 16)
    assert digest.hex() == "abd80d4f82e156035c7fb34ff7eb4709bceaa3df026d5f354900bcbaad11d4f1"


def test_a_machine_root_signs_its_ballot_as_its_ml_dsa_key():
    from conftest import FakeAccountSigner

    from tenzro.root_ballot import ACCOUNT_OWNER_SIGNATURE_CONTEXT, machine_root_ballot
    from tenzro.wallet import message_representative

    signer = FakeAccountSigner(bytes([4]) * 1952)
    ballot = machine_root_ballot(signer, 13380, "ab" * 32, True, "22" * 32)
    assert ballot["root_public_key"] == list(bytes([4]) * 1952)
    assert ballot["signature"] == {"ml_dsa": "01" * 3309}
    assert len(signer.signed) == 1
    assert signer.signed[0].startswith(message_representative(ACCOUNT_OWNER_SIGNATURE_CONTEXT, b"")[:-64])
