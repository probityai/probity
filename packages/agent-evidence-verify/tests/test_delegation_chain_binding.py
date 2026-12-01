"""``delegation_chain_binding/v1``: each hop of a record's OCSF delegation chain bound to a parent it narrows.

The vectors under ``tests/data/delegation-chain-binding`` are written by ``scripts/gen-delegation-chain-vectors.py``
with authored expectations; every expected decision and reason below is read from that MANIFEST.json, none from the
verifier. ``identity-digests.json`` there is a pinned subset of the shared identity-digest vectors, which hold the
hop fingerprint to the same rule set as every other identity digest.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify import adjudicate
from agent_evidence_verify.adapters import delegation_chain_binding as dcb
from agent_evidence_verify.cli import main
from agent_evidence_verify.common import CaseError

PACKAGE = Path(__file__).resolve().parents[1]
DATA = Path(__file__).resolve().parent / "data" / "delegation-chain-binding"
MANIFEST = json.loads((DATA / "MANIFEST.json").read_text(encoding="utf-8"))
MEMBERS = {entry["id"]: entry for entry in MANIFEST["members"]}
IDENTITY = json.loads((DATA / "identity-digests.json").read_text(encoding="utf-8"))
REASONS = {"chain_bound_and_narrowing", "scope_widened", "audience_outside_parent", "expiry_extended",
           "record_absent", "record_uid_reused", "record_without_delegation", "parent_unbound",
           "fingerprint_algorithm_unsupported", "fingerprint_serialization_unsupported",
           "fingerprint_encoding_unsupported", "parent_absent", "parent_differs", "scopes_not_comparable",
           "audience_not_comparable", "expiry_not_comparable", "chain_uid_repeated", "root_unpinned",
           "record_delegation_is_pinned_root", "record_is_root_unpinned"}


def _load(member: str) -> tuple[dict, dict, Path]:
    root = DATA / "cases" / member
    case = json.loads((root / "case.json").read_text(encoding="utf-8"))
    policy = json.loads((root / "policy.json").read_text(encoding="utf-8"))
    return case, policy, root


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("gen_delegation_chain_vectors",
                                                  PACKAGE / "scripts" / "gen-delegation-chain-vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- the vectors -----------------------------------------------------------------------------------------------


def test_the_manifest_pins_every_member_file() -> None:
    for entry in MANIFEST["members"]:
        for binding in entry["files"]:
            data = (DATA / binding["path"]).read_bytes()
            assert (len(data), hashlib.sha256(data).hexdigest()) == (binding["bytes"], binding["sha256"])
    assert MANIFEST["claim_type"] == dcb.CLAIM_TYPE


def test_the_written_files_are_the_generator_output() -> None:
    # The identity subset is checked against its source by the generator's --check run in CI.
    for path, data in _generator().build(identity=False).items():
        assert path.read_bytes() == data, path


@pytest.mark.parametrize("member", [m for m in MEMBERS if MEMBERS[m]["expected"]["decision"] != "refused"])
def test_every_member_decides_as_declared(member: str) -> None:
    case, policy, root = _load(member)
    result = adjudicate(case, policy, root)
    expected = MEMBERS[member]["expected"]
    assert (result["decision"], result["reason"]) == (expected["decision"], expected["reason"])
    assert result["scope"]["limit"] == dcb.LIMIT


@pytest.mark.parametrize("member", [m for m in MEMBERS if MEMBERS[m]["expected"]["decision"] == "refused"])
def test_every_malformed_member_is_refused_without_a_verdict(member: str) -> None:
    case, policy, root = _load(member)
    with pytest.raises(CaseError):
        adjudicate(case, policy, root)


def test_every_reason_is_produced_by_some_member() -> None:
    produced = {entry["expected"]["reason"] for entry in MANIFEST["members"] if "reason" in entry["expected"]}
    assert produced == REASONS


def test_the_widened_copy_is_never_supported() -> None:
    for member in ("widened-copy-of-the-parent", "widened-copy-beside-the-real-parent"):
        case, policy, root = _load(member)
        assert adjudicate(case, policy, root)["decision"] != "supported"


def test_the_bound_chain_reports_each_hop_and_the_root() -> None:
    case, policy, root = _load("bound-chain")
    checks = adjudicate(case, policy, root)["checks"]
    assert [(c["id"], c.get("hop"), c["status"]) for c in checks] == [
        ("parent_binding", 0, "pass"), ("scopes", 0, "pass"), ("audience", 0, "pass"), ("expiry", 0, "pass"),
        ("parent_binding", 1, "pass"), ("scopes", 1, "pass"), ("audience", 1, "pass"), ("expiry", 1, "pass"),
        ("root", None, "pass")]
    assert checks[-1] == {"id": "root", "uid": "dl-root-1", "issuer_uid": "https://sts.example.com", "hops": 2,
                          "status": "pass"}
    assert checks[0]["objects_with_parent_uid"] == 1


def test_the_parent_is_selected_by_fingerprint_not_by_first_uid() -> None:
    case, policy, root = _load("widened-copy-beside-the-real-parent")
    result = adjudicate(case, policy, root)
    binding = result["checks"][0]
    assert binding["status"] == "pass" and binding["objects_with_parent_uid"] == 2
    assert result["checks"][1] == {"id": "scopes", "hop": 0, "child_uid": "dl-leaf-1", "parent_uid": "dl-mid-1",
                                   "status": "fail", "reason": "scope_widened", "extra": ["orders:write"]}


def test_a_parent_outside_the_domain_is_named_in_the_check() -> None:
    case, policy, root = _load("parent-outside-the-identity-domain")
    assert adjudicate(case, policy, root)["checks"][0]["recomputed"] == ["out_of_domain:float"]


def test_the_walk_stops_at_the_first_unbound_parent() -> None:
    case, policy, root = _load("relinked-middle")
    checks = adjudicate(case, policy, root)["checks"]
    assert [c["id"] for c in checks] == ["parent_binding"]


def test_the_example_is_the_bound_chain_and_decides_through_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    example = PACKAGE / "examples" / "delegation-chain-binding"
    for name in ("case.json", "policy.json", "events.json"):
        assert (example / name).read_bytes() == (DATA / "cases" / "bound-chain" / name).read_bytes()
    code = main([str(example / "case.json"), "--policy", str(example / "policy.json"), "--json"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "supported"


def test_an_unreadable_export_is_not_established(tmp_path: Path) -> None:
    case, policy, root = _load("bound-chain")
    shutil.copy(root / "case.json", tmp_path / "case.json")
    result = adjudicate(case, policy, tmp_path)
    assert (result["decision"], result["reason"]) == ("not_established", "events_unavailable")


# -- the fingerprint against the shared identity-digest vectors -------------------------------------------------


@pytest.mark.parametrize("vector", [v for v in IDENTITY["cases"] if "digest" in v["expected"]],
                         ids=lambda v: v["id"])
def test_the_fingerprint_is_the_identity_digest(vector: dict) -> None:
    (value,) = json.loads(vector["input"])
    assert "sha256:" + dcb.identity_sha256(value).hex() == vector["expected"]["digest"]


@pytest.mark.parametrize("vector", [v for v in IDENTITY["cases"] if "reason" in v["expected"]],
                         ids=lambda v: v["id"])
def test_the_fingerprint_refuses_what_the_identity_digests_refuse(vector: dict) -> None:
    value = json.loads(vector["input"])[0]
    with pytest.raises(dcb.OutOfDomain) as refused:
        dcb.identity_sha256(value)
    assert refused.value.reason == vector["expected"]["reason"]


def test_the_identity_subset_covers_every_refusal_reason_but_the_unreachable_ones() -> None:
    reasons = {v["expected"]["reason"] for v in IDENTITY["cases"] if "reason" in v["expected"]}
    assert reasons == {"float", "integer_out_of_range", "member_name_not_ascii", "lone_surrogate", "too_deep"}


@pytest.mark.parametrize(("value", "reason"), [
    ({1: "a"}, "unsupported_type"),
    ({"a": {1, 2}}, "unsupported_type"),
    ([[[0]]], None),
])
def test_admission_of_values_json_cannot_spell(value: Any, reason: str | None) -> None:
    if reason is None:
        assert len(dcb.identity_sha256(value)) == 32
        return
    with pytest.raises(dcb.OutOfDomain) as refused:
        dcb.identity_sha256(value)
    assert refused.value.reason == reason


def test_an_array_64_deep_is_admitted_and_65_deep_is_not() -> None:
    value: Any = 0
    for _ in range(64):
        value = [value]
    assert len(dcb.identity_sha256(value)) == 32
    with pytest.raises(dcb.OutOfDomain) as refused:
        dcb.identity_sha256([value])
    assert refused.value.reason == "too_deep"


def test_the_date_time_siblings_are_the_only_attributes_left_out() -> None:
    parent = {"uid": "p", "created_time": 1, "created_time_dt": "x", "expiration_time_dt": "y", "custom": [2, 1]}
    assert dcb.fingerprint_input(parent) == {"uid": "p", "created_time": 1, "custom": [2, 1]}
    expected = hashlib.sha256(b'{"created_time":1,"custom":[2,1],"uid":"p"}').digest()
    assert dcb.parent_fingerprint(parent) == expected


# -- reading one fingerprint -----------------------------------------------------------------------------------

DIGEST = bytes(range(32))


def _fingerprint(**members: Any) -> dict:
    return dcb._fingerprint({"algorithm_id": 3, "serialization_id": 2, "value": DIGEST.hex(), **members}, "fp")


@pytest.mark.parametrize("members", [
    {"encoding_id": 1, "value": DIGEST.hex().upper()},
    {"encoding_id": 2, "value": base64.b64encode(DIGEST).decode()},
    {"encoding_id": 3, "value": base64.urlsafe_b64encode(DIGEST).decode().rstrip("=")},
    {"value": DIGEST.hex()},
])
def test_each_encoding_names_the_same_bytes(members: dict) -> None:
    assert dcb._named_bytes(_fingerprint(**members)) == (DIGEST, None)


@pytest.mark.parametrize(("members", "reason"), [
    ({"algorithm_id": 4}, "fingerprint_algorithm_unsupported"),
    ({"serialization_id": 1}, "fingerprint_serialization_unsupported"),
    ({"encoding_id": 0}, "fingerprint_encoding_unsupported"),
    ({"encoding_id": 99, "encoding": "anything"}, "fingerprint_encoding_unsupported"),
    ({"value": DIGEST.hex()[:-1]}, "fingerprint_encoding_unsupported"),
])
def test_a_fingerprint_this_claim_cannot_read_leaves_the_hop_open(members: dict, reason: str) -> None:
    assert dcb._named_bytes(_fingerprint(**members)) == (None, reason)


@pytest.mark.parametrize("members", [
    {"encoding_id": 1, "value": DIGEST.hex()[:-2]},
    {"encoding_id": 2, "value": base64.b64encode(DIGEST).decode().rstrip("=")},
    {"encoding_id": 3, "value": base64.urlsafe_b64encode(DIGEST).decode()},
    {"encoding_id": 3, "value": base64.urlsafe_b64encode(DIGEST[:31]).decode().rstrip("=")},
])
def test_a_value_its_declared_encoding_cannot_hold_is_refused(members: dict) -> None:
    with pytest.raises(CaseError):
        dcb._named_bytes(_fingerprint(**members))


@pytest.mark.parametrize("members", [
    {"algorithm": "SHA-1"},
    {"serialization": "JWS"},
    {"encoding_id": 1, "encoding": "Base64"},
    {"encoding": "Hex"},
    {"algorithm_id": 21},
    {"algorithm_id": True},
    {"serialization_id": "2"},
    {"value": ""},
    {"note": "x"},
])
def test_a_malformed_fingerprint_is_refused(members: dict) -> None:
    with pytest.raises(CaseError):
        _fingerprint(**members)


def test_other_carries_a_caption_of_the_producers_choice() -> None:
    record = _fingerprint(algorithm_id=99, algorithm="BLAKE3")
    assert dcb._named_bytes(record) == (None, "fingerprint_algorithm_unsupported")


# -- reading one delegation and one export ---------------------------------------------------------------------


@pytest.mark.parametrize("delegation", [
    [],
    {"uid": ""},
    {"uid": "d", "parent_uid": 3},
    {"uid": "d", "audience": ""},
    {"uid": "d", "issuer_uid": None},
    {"uid": "d", "created_time_dt": 5},
    {"uid": "d", "created_time": 1.0},
    {"uid": "d", "expiration_time": True},
    {"uid": "d", "scopes": "orders:read"},
    {"uid": "d", "scopes": [""]},
    {"uid": "d", "approvers": {"uid": "u"}},
    {"uid": "d", "approvers": ["u"]},
])
def test_a_delegation_that_is_not_the_ocsf_object_is_refused(delegation: Any) -> None:
    with pytest.raises(CaseError):
        dcb._delegation(delegation, "delegation")


@pytest.mark.parametrize("raw", [
    b'[1]',
    b'[{"metadata": []}]',
    b'[{"metadata": {"uid": 7}}]',
    b'[{"delegation": {"uid": "d", "uid": "e"}}]',
    b'[{"time": 9007199254740992}]',
])
def test_an_export_that_is_not_an_array_of_events_is_refused(raw: bytes) -> None:
    with pytest.raises(CaseError):
        dcb._events(raw)


def test_an_event_without_metadata_is_read_and_never_the_record() -> None:
    events = dcb._events(b'[{"class_uid": 6003}, {"metadata": {"version": "1.11.0-dev"}}]')
    assert dcb._record(events, "evt") == (None, "record_absent")


@pytest.mark.parametrize("root", [
    {"uid": "dl-root-1"},
    {"issuer_uid": ""},
    {"issuer_uid": "https://sts.example.com", "uid": 1},
    {"issuer_uid": "https://sts.example.com", "tenant": "t"},
])
def test_a_malformed_root_pin_is_refused(root: dict) -> None:
    case, policy, artifact_root = _load("bound-chain")
    policy["assessments"]["bound-chain"]["root"] = root
    with pytest.raises(CaseError):
        adjudicate(case, policy, artifact_root)


def test_the_record_uid_must_be_text() -> None:
    case, policy, artifact_root = _load("bound-chain")
    policy["assessments"]["bound-chain"]["record_uid"] = 1
    with pytest.raises(CaseError):
        adjudicate(case, policy, artifact_root)
