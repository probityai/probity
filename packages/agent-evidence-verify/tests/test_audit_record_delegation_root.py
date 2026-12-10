"""What a retained record's delegation root reports: the curve, the key's thumbprint and the binding.

tests/data/audit-record-delegation-root copies members R25 to R28 of corpora/vectors-agent-audit-record
of probityai/agent-evidence-vectors at 24d609dfbe. A key set root names the key the chain verifier
held and no party, so the reader reports ``binding`` as ``not-established`` whatever the key set
holds, and ``keyThumbprint`` only for a set of one key (the RFC 7638 thumbprint). R13 is judged in
test_audit_record.py against the published member. The corpus scoring reads an omitted binding as
not established and an unequal thumbprint as a disagreement; this reader reports both, so nothing
is left to be read.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify import adjudicate
from agent_evidence_verify.adapters import _audit_record_reader as reader
from agent_evidence_verify.adapters import audit_record

DATA = Path(__file__).parent / "data" / "audit-record-delegation-root"
MANIFEST = json.loads((DATA / "MANIFEST.json").read_text(encoding="utf-8"))
MEMBERS = {entry["draftId"]: entry for entry in MANIFEST["vectors"]}
PROPOSED = reader.TEXT_PROPOSED_05

ED25519_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
P256 = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
}
#: RFC 7638 Section 3.1's example is an RSA key; the EC thumbprint below is the SHA-256 of the
#: members crv, kty, x, y in that order, computed here from the bytes and not from the reader.
P256_THUMBPRINT = base64.urlsafe_b64encode(
    hashlib.sha256(
        json.dumps({k: P256[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":")).encode()
    ).digest()
).rstrip(b"=").decode()


def _root(jwks: Any) -> dict[str, Any]:
    """The root a retention entry carrying ``jwks`` as its delegation-root element reports."""
    material = json.dumps(jwks).encode()
    value = base64.b64encode(material).decode()
    entry = {"validationData": [{"for": "delegation-root", "value": value}]}
    state = reader._Retained(entry, reader._instant("2026-11-01T10:00:00Z"), "", [],
                             root_digest=hashlib.sha256(material).hexdigest())
    reader._dating_delegation_root(state)
    return state.delegation_root


def _judge(entry: dict[str, Any]) -> dict[str, Any]:
    artifacts = {}
    for name, rel in (("record", entry["file"]), ("trust", "MANIFEST.json")):
        data = (DATA / rel).read_bytes()
        artifacts[name] = {"path": rel, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    assessment = {"claim_type": audit_record.CLAIM_TYPE, "record": "record", "trust": "trust",
                  "shape": "retained", "revision": PROPOSED}
    case = {"schema_version": "probity-case/v1", "case_id": entry["id"], "artifacts": artifacts}
    policy = {"schema_version": "probity-policy/v1", "assessments": {entry["id"]: assessment}}
    return adjudicate(case, policy, DATA)


def test_the_members_are_the_four_the_corpus_proposes() -> None:
    assert sorted(MEMBERS) == ["R25", "R26", "R27", "R28"]
    assert {e["proposed"]["revision"] for e in MEMBERS.values()} == {
        "draft-gilda-audit-agent-audit-record-05"}


@pytest.mark.parametrize("draft_id", sorted(MEMBERS))
def test_member_dating_equals_what_the_corpus_declares(draft_id: str) -> None:
    entry = MEMBERS[draft_id]
    check = _judge(entry)["checks"][0]
    assert check["dating"] == entry["expected"]["dating"]
    assert check["verdict"] == entry["expected"]["verdict"]


def test_a_p256_key_set_reports_its_curve_thumbprint_and_no_binding() -> None:
    root = MEMBERS["R25"]["expected"]["dating"]["delegationRoot"]
    assert root == {"algorithm": "P-256", "binding": "not-established", "result": "established",
                    "keyThumbprint": "Yt-C6O77Lc2PzQQFvQCgB4ZPtIFpPZ_B3M_jpwd5et0"}
    assert _judge(MEMBERS["R25"])["checks"][0]["dating"]["delegationRoot"] == root


def test_the_thumbprint_is_the_rfc_7638_one_of_the_key() -> None:
    assert _root({"keys": [P256]}) == {
        "result": "established", "algorithm": "P-256", "keyThumbprint": P256_THUMBPRINT,
        "binding": "not-established"}


def test_an_okp_key_hashes_crv_kty_x() -> None:
    key = {"kty": "OKP", "crv": "Ed25519", "x": ED25519_X, "kid": "a", "use": "sig"}
    want = base64.urlsafe_b64encode(hashlib.sha256(
        ('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % ED25519_X).encode()).digest()).rstrip(b"=").decode()
    assert _root({"keys": [key]})["keyThumbprint"] == want


def test_a_set_of_several_keys_of_one_curve_reports_no_thumbprint_and_no_binding() -> None:
    other = {**P256, "x": "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0"}
    root = _root({"keys": [P256, other]})
    assert root == {"result": "established", "algorithm": "P-256", "binding": "not-established"}


@pytest.mark.parametrize("jwks", [
    {"keys": [P256, {"kty": "OKP", "crv": "Ed25519", "x": ED25519_X}]},
    {"keys": [{"kty": "OKP", "crv": "X25519", "x": ED25519_X}]},
    {"keys": []},
])
def test_a_set_naming_no_single_curve_is_unreadable_and_reports_nothing(jwks: dict) -> None:
    with pytest.raises(reader.Malformed, match="entry-delegation-root-unreadable"):
        _root(jwks)


@pytest.mark.parametrize("constant", [float("nan"), float("inf"), float("-inf")])
def test_a_key_set_holding_a_json_constant_is_unreadable(constant: float) -> None:
    other = {**P256, "x": "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0", "ext": constant}
    with pytest.raises(reader.Malformed, match="entry-delegation-root-unreadable"):
        _root({"keys": [P256, other]})


@pytest.mark.parametrize("member", [{"x": 5}, {"x": None}, {"x": ["a"]}, {"y": 7}])
def test_a_single_key_whose_hashed_member_is_no_string_is_unreadable(member: dict) -> None:
    with pytest.raises(reader.Malformed, match="entry-delegation-root-unreadable"):
        _root({"keys": [{**P256, **member}]})


@pytest.mark.parametrize("jwks", [
    {"keys": [P256]},
    {"keys": [P256, {**P256, "x": "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0"}]},
    {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": ED25519_X}]},
    {"keys": [{**P256, "alg": "ES256", "kid": "claims-a-binding", "binding": "established"}]},
])
def test_no_key_set_binds_its_key_to_a_party(jwks: dict) -> None:
    """Whatever the key set carries, even a member that names a binding, reports not-established."""
    assert _root(jwks)["binding"] == "not-established"


def test_a_root_the_record_does_not_carry_reports_the_result_alone() -> None:
    state = reader._Retained({"validationData": []}, reader._instant("2026-11-01T10:00:00Z"), "", [])
    reader._dating_delegation_root(state)
    assert state.delegation_root == {"result": "not-established"}
