"""The EIP-191 portable proof envelope check: published envelopes, signed ones and every refusal."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import portable_proof_builder as pb
import pytest
from agent_evidence_verify import evmsig, portable_proof as pp

SUITE = Path(__file__).parent / "data" / "authority-dispatch" / "proofable-2026-11-23"
PUBLISHED = json.loads((SUITE / "portable-proofs.json").read_text(encoding="utf-8"))
PUBLISHER = "0xa41494e1e5f9e5eaf786961e6ef84cd1a3071eec"
PIN = frozenset({pb.address(pb.KEY)})


def _signed() -> dict:
    return pb.envelope({"kind": "agent-job-authority-decision", "outcome": "ALLOW"})


def test_every_published_envelope_verifies_under_its_publisher():
    for envelope in PUBLISHED:
        verdict = pp.verify(envelope, frozenset({PUBLISHER}))
        assert verdict == {"valid": True, "signer": PUBLISHER, "errors": []}


def test_a_published_envelope_fails_without_a_pin_or_under_another_pin():
    assert pp.verify(PUBLISHED[0], frozenset())["errors"] == [
        "no signer is pinned, so no signature is trusted"]
    other = pp.verify(PUBLISHED[0], PIN)
    assert not other["valid"] and other["errors"] == [f"signer {PUBLISHER} is not a pinned signer"]


def test_a_signed_envelope_verifies_and_names_its_signer():
    verdict = pp.verify(_signed(), PIN)
    assert verdict == {"valid": True, "signer": pb.address(pb.KEY), "errors": []}


def test_content_changed_with_the_qhash_recomputed_fails_only_on_the_signature():
    envelope = copy.deepcopy(PUBLISHED[1])
    content = json.loads(envelope["data"]["content"])
    content["outcome"] = "DENY"
    envelope["data"]["content"] = json.dumps(content)
    envelope["qHash"] = pp.qhash(envelope)
    errors = pp.verify(envelope, frozenset({PUBLISHER}))["errors"]
    assert errors[0] == "the recovered signer is not walletAddress"
    assert all("qHash" not in error for error in errors)


def test_a_flipped_signature_byte_fails():
    envelope = copy.deepcopy(PUBLISHED[1])
    raw = bytearray.fromhex(envelope["signature"][2:])
    raw[10] ^= 1
    envelope["signature"] = "0x" + raw.hex()
    assert not pp.verify(envelope, frozenset({PUBLISHER}))["valid"]


def test_the_high_s_twin_of_a_valid_signature_is_refused():
    envelope = copy.deepcopy(PUBLISHED[1])
    raw = bytes.fromhex(envelope["signature"][2:])
    s = evmsig.N - int.from_bytes(raw[32:64], "big")
    twin = raw[:32] + s.to_bytes(32, "big") + bytes([55 - raw[64]])
    envelope["signature"] = "0x" + twin.hex()
    verdict = pp.verify(envelope, frozenset({PUBLISHER}))
    assert verdict["signer"] == PUBLISHER
    assert verdict["errors"] == [
        "signature s is above n/2 (EIP-2); only the low-s form is accepted"]


@pytest.mark.parametrize(("change", "error"), [
    (lambda e: e.update(qHash="0x" + "0" * 64), "qHash does not match the canonical subset"),
    (lambda e: e.update(qHash="0xABC"), "qHash is not a 32-byte lower-case hex value"),
    (lambda e: e.update(signatureMethod="eip1271"), "signatureMethod is 'eip1271', not 'eip191'"),
    (lambda e: e.update(did="did:web:example.invalid"),
     "did is not a did:pkh:eip155 identifier with a 20-byte address"),
    (lambda e: e.update(did=e["did"].replace(":8453:", ":1:")),
     "the did's chain 1 is not the envelope's chainId"),
    (lambda e: e.update(did=e["did"][:-1] + ("0" if e["did"][-1] != "0" else "1")),
     "the did's address is not walletAddress"),
    (lambda e: e.update(signature="0x1234"), "signature is not 65 hex bytes"),
    (lambda e: e.update(signature="0x" + "00" * 64 + "1b"), "no public key recovers from the signature"),
    (lambda e: e.update(chain="eip155:8453"), "qHash cannot be recomputed: the EIP-191 profile needs "
     "a positive integer chainId and no chain member"),
    (lambda e: e.update(chainId=True), "qHash cannot be recomputed: the EIP-191 profile needs a "
     "positive integer chainId and no chain member"),
    (lambda e: e.pop("verifierIds"), "qHash cannot be recomputed: the envelope has no verifierIds member"),
    (lambda e: e.update(verifierIds="ownership-basic"),
     "the signer message cannot be rebuilt: verifierIds is not a list of strings"),
    (lambda e: e.update(signedTimestamp=1.5),
     "qHash cannot be recomputed: a non-integer number has no canonical form in this profile"),
])
def test_each_broken_member_is_named(change, error):
    envelope = _signed()
    change(envelope)
    verdict = pp.verify(envelope, PIN)
    assert not verdict["valid"]
    assert error in verdict["errors"]


def test_a_wallet_that_is_no_address_is_named():
    envelope = _signed()
    envelope["walletAddress"] = "wallet"
    errors = pp.verify(envelope, PIN)["errors"]
    assert "the did's address is not walletAddress" in errors
    assert "the signer message cannot be rebuilt: walletAddress is not a 20-byte hex address" in errors


def test_a_float_timestamp_with_an_integer_value_is_refused_in_the_message():
    envelope = _signed()
    envelope["signedTimestamp"] = float(envelope["signedTimestamp"])
    assert ("the signer message cannot be rebuilt: signedTimestamp is not an integer"
            in pp.verify(envelope, PIN)["errors"])


def test_an_envelope_that_is_not_an_object_is_refused():
    assert pp.verify(["not", "an", "envelope"], PIN) == {
        "valid": False, "signer": None, "errors": ["the envelope is not a JSON object"]}


def test_canonical_orders_by_code_point_and_normalises():
    assert pp.canonical({"b": [1, None, True, False], "a": "é", "B": 2.0}) == (
        '{"B":2,"a":"é","b":[1,null,true,false]}')


def test_canonical_refuses_what_it_has_no_form_for():
    with pytest.raises(pp.EnvelopeError, match="non-integer"):
        pp.canonical(0.5)
    with pytest.raises(pp.EnvelopeError, match="one key"):
        pp.canonical({"é": 1, "é": 2})
    with pytest.raises(pp.EnvelopeError, match="no canonical JSON form"):
        pp.canonical({1, 2})


@pytest.mark.parametrize(("value", "expected"), [
    ("did:pkh:eip155:8453:0x" + "Ab" * 20, (8453, "0x" + "ab" * 20)),
    ("did:pkh:eip155:0:0x" + "ab" * 20, None),
    ("did:pkh:eip155:08453:0x" + "ab" * 20, None),
    ("did:pkh:eip155:x:0x" + "ab" * 20, None),
    ("did:pkh:eip155:8453:0xabc", None),
    ("did:pkh:solana:1:0x" + "ab" * 20, None),
    (42, None),
])
def test_did_address(value, expected):
    assert pp.did_address(value) == expected


def test_normal_address():
    assert pp.normal_address("0x" + "AB" * 20) == "0x" + "ab" * 20
    assert pp.normal_address("did:pkh:eip155:1:0x" + "CD" * 20) == "0x" + "cd" * 20
    assert pp.normal_address("agent:planner") is None
    assert pp.normal_address(None) is None
