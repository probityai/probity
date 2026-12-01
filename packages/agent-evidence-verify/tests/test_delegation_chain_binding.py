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
from hypothesis import given
from hypothesis import strategies as st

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
           "record_delegation_is_pinned_root", "record_is_root_unpinned", "root_uid_reused",
           "root_fingerprint_unreadable"}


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
    # Only OutOfDomain is expected: any other exception escapes as a crash, which the mutation script never counts as
    # a kill.
    value = json.loads(vector["input"])[0]
    with pytest.raises(dcb.OutOfDomain) as refused:
        dcb.identity_sha256(value)
    assert refused.value.reason == vector["expected"]["reason"]


@pytest.mark.parametrize("vector", [v for v in IDENTITY["cases"] if "reason" in v["expected"]],
                         ids=lambda v: v["id"])
def test_admission_refuses_what_the_identity_digests_refuse(vector: dict) -> None:
    # The admission itself, with no serializer behind it: a mutant that opens a guard is refused by nothing, so the
    # killer fails on DID NOT RAISE, never on the serializer's own refusal.
    value = json.loads(vector["input"])[0]
    with pytest.raises(dcb.OutOfDomain) as caught:
        dcb._admit(value, 0)
    assert caught.value.reason == vector["expected"]["reason"]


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


def test_null_and_the_booleans_are_admitted_as_themselves() -> None:
    assert dcb.identity_sha256([None, True, False, {"n": None}]) == hashlib.sha256(
        b'[null,true,false,{"n":null}]').digest()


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
    {"encoding_id": 3, "value": base64.urlsafe_b64encode(DIGEST).decode()},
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
    {"encoding_id": 3, "value": base64.urlsafe_b64encode(DIGEST).decode().rstrip("=")},
    {"encoding_id": 3, "value": base64.urlsafe_b64encode(DIGEST[:31]).decode()},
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


def test_a_malformed_fingerprint_nothing_else_reads_is_refused_when_the_export_is_read() -> None:
    # The stray names a parent that is neither on the walk nor a root, so only the read of the export sees it (the
    # vector malformed-fingerprint-off-the-walk names the root's uid, which the root rule also reads).
    stray = {"uid": "dl-other-1", "parent_uid": "dl-elsewhere-1",
             "parent_fingerprint": {"algorithm_id": 3, "serialization_id": 2, "encoding_id": 1, "value": "not-hex"}}
    with pytest.raises(CaseError):
        dcb._events(json.dumps([{"delegation": stray}]).encode())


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


# -- one object, one key: numbers keep their type (a float twin never hides a parent) -----------------------------


@pytest.mark.parametrize(("left", "right"), [
    (1, 1.0), (0, -0.0), (0.0, -0.0), (True, 1), (False, 0), (None, False), ("1", 1),
    (2**53 - 1, float(2**53 - 1)), (-(2**53 - 1), float(-(2**53 - 1))), ([1], [1.0]), ({"a": 1}, {"a": 1.0}),
    ({"a": [{"b": 1}]}, {"a": [{"b": 1.0}]}), ([1, 2], [2, 1]),
], ids=lambda value: json.dumps(value))
def test_the_identity_key_tells_types_apart(left: Any, right: Any) -> None:
    assert dcb.identity_key(left) != dcb.identity_key(right)


def test_the_identity_key_ignores_member_order_only() -> None:
    assert dcb.identity_key({"a": 1, "b": [2, 3]}) == dcb.identity_key({"b": [2, 3], "a": 1})


def test_the_identity_key_refuses_what_json_cannot_spell() -> None:
    with pytest.raises(TypeError):
        dcb.identity_key({1, 2})


JSON_VALUES = st.recursive(
    st.none() | st.booleans() | st.integers(min_value=-(2**60), max_value=2**60)
    | st.floats(allow_nan=False, allow_infinity=False) | st.text(max_size=4),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=3), inner, max_size=3),
    max_leaves=12)


@given(JSON_VALUES, JSON_VALUES)
def test_the_identity_key_agrees_with_a_second_reader(left: Any, right: Any) -> None:
    # The second reader is Python's own JSON writer with sorted members, which keeps 1 and 1.0 apart; RFC 8785
    # bytes are not a reader of type and are never used to key an object.
    same_text = json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    assert (dcb.identity_key(left) == dcb.identity_key(right)) == same_text
    assert dcb.identity_key(json.loads(json.dumps(left))) == dcb.identity_key(left)


def _as_floats(value: Any) -> Any:
    """``value`` with every integer written as the float of the same number (RFC 8785 writes both alike)."""
    if isinstance(value, bool) or not isinstance(value, int | list | dict):
        return value
    if isinstance(value, int):
        return float(value)
    if isinstance(value, list):
        return [_as_floats(item) for item in value]
    return {name: _as_floats(item) for name, item in value.items()}


def _holds_an_integer(value: Any) -> bool:
    if isinstance(value, list):
        return any(_holds_an_integer(item) for item in value)
    if isinstance(value, dict):
        return any(_holds_an_integer(item) for item in value.values())
    return isinstance(value, int) and not isinstance(value, bool)


@given(JSON_VALUES.filter(_holds_an_integer))
def test_a_number_written_as_a_float_is_another_value(value: Any) -> None:
    assert dcb.identity_key(_as_floats(value)) != dcb.identity_key(value)


@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize(("over_scoped", "expected"), [(False, ("supported", "chain_bound_and_narrowing")),
                                                       (True, ("contradicted", "scope_widened"))])
def test_a_float_twin_never_hides_the_bound_parent(first: bool, over_scoped: bool, expected: tuple,
                                                   tmp_path: Path) -> None:
    member = "float-twin-hides-no-contradiction" if over_scoped else "float-twin-before-the-bound-parent"
    case, policy, root = _load(member)
    events = json.loads((root / "events.json").read_bytes())
    twin, rest = events[0], events[1:]
    assert twin["delegation"]["approvers"][0]["type_id"] == 1.0
    reordered = [twin, *rest] if first else [*rest, twin]
    result = _adjudicate_events(case, policy, reordered, tmp_path)
    assert (result["decision"], result["reason"]) == expected
    assert result["checks"][0]["objects_with_parent_uid"] == 2


def _adjudicate_events(case: dict, policy: dict, events: list, base: Path) -> dict:
    """Decide ``events`` (an edited vector export) under the vector's case and policy, rebinding the artifact."""
    raw = (json.dumps(events, sort_keys=True, indent=2) + "\n").encode()
    (base / "events.json").write_bytes(raw)
    case = json.loads(json.dumps(case))
    case["artifacts"]["events"].update(length=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    return adjudicate(case, policy, base)


def test_a_record_twin_that_differs_by_number_type_is_another_event() -> None:
    raw = (DATA / "cases" / "record-uid-reused-by-number-type" / "events.json").read_bytes()
    assert [event["severity_id"] for event in json.loads(raw)[-2:]] == [1, 1.0]
    assert dcb._record(dcb._events(raw), "evt-leaf-1") == (None, "record_uid_reused")
    events = dcb._events((DATA / "cases" / "record-exported-twice" / "events.json").read_bytes())
    assert dcb._record(events, "evt-leaf-1") == (events[2], None)


# -- the root: the export binds the root's uid to the root's content and nothing else ------------------------------


@pytest.mark.parametrize("member", ["record-delegation-differs-from-the-pinned-root",
                                    "record-delegation-differs-from-the-pinned-root-by-number-type"])
def test_a_root_uid_bound_to_other_content_is_not_the_pinned_root(member: str) -> None:
    case, policy, root = _load(member)
    result = adjudicate(case, policy, root)
    assert (result["decision"], result["reason"]) == ("not_established", "root_uid_reused")
    assert result["checks"] == [{"id": "root", "uid": "dl-root-1", "issuer_uid": "https://sts.example.com",
                                 "hops": 0, "status": "unavailable", "reason": "root_uid_reused",
                                 "objects_with_other_content": 1, "fingerprints_naming_other_content": [],
                                 "fingerprints_unreadable": []}]


GEN = _generator()
ISSUER = GEN.ISSUER
PIN_UID = {"issuer_uid": ISSUER, "uid": "dl-root-1"}
PIN_ISSUER = {"issuer_uid": ISSUER}


def _decide(events: list, pin: dict, base: Path) -> dict:
    """Decide ``events`` against ``pin``, under the bound-chain vector's case and policy."""
    case, policy, _ = _load("bound-chain")
    policy["assessments"]["bound-chain"]["root"] = pin
    return _adjudicate_events(case, policy, events, base)


def _root_check(result: dict) -> dict:
    return next(check for check in result["checks"] if check["id"] == "root")


def _ev(uid: str | None, delegation: dict, time: int = 1795000070000) -> dict:
    """An event under ``delegation``; with uid None it carries no ``metadata`` at all."""
    out = GEN.event(uid or "unused", delegation, time)
    if uid is None:
        del out["metadata"]
    return out


def _genuine() -> tuple[dict, dict, dict]:
    nodes = GEN.chain()
    return nodes["root"], nodes["middle"], nodes["leaf"]


def _hex(delegation: dict) -> str:
    return GEN.producer_digest(delegation).hex()


@pytest.mark.parametrize("spelling", [
    "absent", "absent-upper", "hex", "hex-upper", "base64", "base64url", "on-an-event-without-metadata",
    "on-two-events"])
def test_a_fingerprint_naming_the_root_uid_with_other_content_is_reuse(spelling: str, tmp_path: Path) -> None:
    # Z1-Z5, Z10, Z11: the record's delegation is the widened impostor renamed to the root's uid, and another child
    # of the root names the real root's content.
    root, _, _ = _genuine()
    impostor = GEN.widened_root(root)
    encoding = spelling if spelling in ("absent", "absent-upper", "hex", "hex-upper", "base64", "base64url") \
        else "absent"
    child = GEN.sibling(GEN.fingerprint(root, encoding))
    riding = {"on-an-event-without-metadata": [_ev(None, child)],
              "on-two-events": [_ev("evt-mid-2", child), _ev("evt-mid-3", child, 1795000071000)]}
    events = [*riding.get(spelling, [_ev("evt-mid-2", child)]), _ev(GEN.RECORD_UID, impostor)]
    result = _decide(events, PIN_UID, tmp_path)
    assert (result["decision"], result["reason"]) == ("not_established", "root_uid_reused")
    check = _root_check(result)
    assert check["fingerprints_naming_other_content"] == [{"child_uid": "dl-mid-2", "named_sha256": _hex(root)}]
    assert check["objects_with_other_content"] == 0


UNREADABLE = {"sha1": "fingerprint_algorithm_unsupported", "sha512": "fingerprint_algorithm_unsupported",
              "serialization-absent": "fingerprint_serialization_unsupported",
              "serialization-other": "fingerprint_serialization_unsupported",
              "encoding-unknown": "fingerprint_encoding_unsupported",
              "encoding-other": "fingerprint_encoding_unsupported",
              "prefixed-no-encoding": "fingerprint_encoding_unsupported"}


@pytest.mark.parametrize("record_is_genuine", [False, True])
@pytest.mark.parametrize("variant", sorted(UNREADABLE))
def test_an_unreadable_fingerprint_naming_the_root_uid_leaves_the_root_open(variant: str, record_is_genuine: bool,
                                                                           tmp_path: Path) -> None:
    # Z6-Z9 (the impostor as the record), and the honest root as the record with a child this claim cannot read.
    root, _, _ = _genuine()
    record = root if record_is_genuine else GEN.widened_root(root)
    child = GEN.sibling(GEN.unreadable_fingerprints(root)[variant])
    result = _decide([_ev("evt-mid-2", child), _ev(GEN.RECORD_UID, record)], PIN_UID, tmp_path)
    assert (result["decision"], result["reason"]) == ("not_established", "root_fingerprint_unreadable")
    check = _root_check(result)
    assert check["fingerprints_unreadable"] == [{"child_uid": "dl-mid-2", "reason": UNREADABLE[variant]}]
    assert (check["objects_with_other_content"], check["fingerprints_naming_other_content"]) == (0, [])


def _hop_payloads() -> dict[str, list]:
    root, middle, leaf = _genuine()
    impostor = GEN.widened_root(root)
    fake_leaf = GEN.fabricated_leaf(impostor)
    fake_middle = {"uid": "dl-mid-1", "issuer_uid": ISSUER, "audience": GEN.AUDIENCE, "parent_uid": "dl-root-1",
                   "parent_fingerprint": GEN.fingerprint(impostor), "scopes": ["admin:*", "orders:read"],
                   "created_time": 1795000060000, "expiration_time": 1795003660000}
    fake_leaf2 = {**fake_leaf, "parent_uid": "dl-mid-1", "parent_fingerprint": GEN.fingerprint(fake_middle)}
    genuine = [_ev("evt-root-1", root), _ev("evt-mid-1", middle), _ev(GEN.RECORD_UID, leaf)]
    return {
        "m1": [_ev("evt-root-1", root), _ev("evt-root-9", impostor), _ev(GEN.RECORD_UID, fake_leaf)],
        "m2": [_ev("evt-mid-1", middle), _ev("evt-root-9", impostor), _ev(GEN.RECORD_UID, fake_leaf)],
        "m3": [_ev("evt-root-1", root), _ev("evt-mid-1", middle), _ev("evt-root-9", impostor),
               _ev("evt-mid-9", fake_middle), _ev(GEN.RECORD_UID, fake_leaf2)],
        "m4": [_ev("evt-root-9", impostor), *genuine],
        "m5": [_ev("evt-mid-2", GEN.sibling(GEN.unreadable_fingerprints(root)["sha1"])), *genuine],
        "m6-b64url": [_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root, "base64url"))), *genuine],
        "m6-other": [_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(impostor))), *genuine],
        "m7": [_ev("evt-root-9", {**root, "created_time_dt": "2026-11-18T08:26:40Z"}), *genuine],
        "m8": [_ev("evt-mid-9", {**middle, "scopes": ["orders:read", "orders:write", "refunds:create"]}), *genuine],
        "m1-alone": [_ev("evt-root-9", impostor), _ev(GEN.RECORD_UID, fake_leaf)],
    }


@pytest.mark.parametrize(("payload", "pin", "hops"), [
    ("m1", "uid", 1), ("m2", "uid", 1), ("m3", "uid", 2), ("m4", "uid", 2), ("m6-other", "uid", 2),
    ("m1", "issuer", 1), ("m2", "issuer", 1), ("m4", "issuer", 2)])
def test_a_root_reached_by_hops_is_held_to_the_same_rule(payload: str, pin: str, hops: int, tmp_path: Path) -> None:
    result = _decide(_hop_payloads()[payload], PIN_UID if pin == "uid" else PIN_ISSUER, tmp_path)
    assert (result["decision"], result["reason"]) == ("not_established", "root_uid_reused")
    assert _root_check(result)["hops"] == hops


@pytest.mark.parametrize("named", ["the-genuine-root", "the-producer-digest-of-the-record"])
def test_a_record_delegation_outside_the_domain_matches_no_fingerprint(named: str, tmp_path: Path) -> None:
    # Z16, Z17: the record's delegation carries a fractional number, so it has no fingerprint, and every readable
    # reference to its uid names other content, even the producer's digest of the record itself.
    root, _, _ = _genuine()
    outside = {**root, "risk_score": 0.5}
    reference = GEN.fingerprint(root if named == "the-genuine-root" else outside)
    result = _decide([_ev("evt-mid-2", GEN.sibling(reference)), _ev(GEN.RECORD_UID, outside)], PIN_UID, tmp_path)
    assert (result["decision"], result["reason"]) == ("not_established", "root_uid_reused")
    assert _root_check(result)["fingerprints_naming_other_content"] == [
        {"child_uid": "dl-mid-2", "named_sha256": reference["value"]}]


def test_the_root_check_reports_its_evidence(tmp_path: Path) -> None:
    root, _, _ = _genuine()
    impostor = GEN.widened_root(root)
    head = {"id": "root", "uid": "dl-root-1", "issuer_uid": ISSUER, "hops": 0, "status": "unavailable"}
    # Z14: the real root rides, and another child names it.
    z14 = _decide([_ev("evt-root-1", root), _ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root))),
                   _ev(GEN.RECORD_UID, impostor)], PIN_UID, tmp_path)
    assert z14["checks"] == [{**head, "reason": "root_uid_reused", "objects_with_other_content": 1,
                              "fingerprints_naming_other_content": [{"child_uid": "dl-mid-2",
                                                                     "named_sha256": _hex(root)}],
                              "fingerprints_unreadable": []}]
    # Z12: one child names the real root, another names it by SHA-1; other content takes precedence.
    sha1_child = GEN.sibling(GEN.unreadable_fingerprints(root)["sha1"], "dl-mid-3")
    z12 = _decide([_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root))), _ev("evt-mid-3", sha1_child),
                   _ev(GEN.RECORD_UID, impostor)], PIN_UID, tmp_path)
    assert z12["checks"] == [{**head, "reason": "root_uid_reused", "objects_with_other_content": 0,
                              "fingerprints_naming_other_content": [{"child_uid": "dl-mid-2",
                                                                     "named_sha256": _hex(root)}],
                              "fingerprints_unreadable": [{"child_uid": "dl-mid-3",
                                                           "reason": "fingerprint_algorithm_unsupported"}]}]


@pytest.mark.parametrize("payload", ["genuine-root-rides", "self-parent"])
def test_an_object_under_the_root_uid_with_other_content_is_reuse(payload: str, tmp_path: Path) -> None:
    # Z13, Z15: another delegation object under the root's uid, at hop 0.
    root, _, _ = _genuine()
    other = root if payload == "genuine-root-rides" else {**root, "parent_uid": "dl-root-1",
                                                           "parent_fingerprint": GEN.fingerprint(root)}
    result = _decide([_ev("evt-root-9", other), _ev(GEN.RECORD_UID, GEN.widened_root(root))], PIN_UID, tmp_path)
    assert (result["decision"], result["reason"]) == ("not_established", "root_uid_reused")
    assert _root_check(result)["objects_with_other_content"] == 1


@pytest.mark.parametrize(("payload", "pin", "expected", "differs"), [
    pytest.param("bound-chain", "uid+sha256", ("supported", "chain_bound_and_narrowing"), None, id="matches"),
    pytest.param("m1-alone", "uid+sha256", ("not_established", "root_unpinned"), ["sha256"], id="does-not-match"),
    pytest.param("impostor-alone", "uid+sha256", ("not_established", "root_unpinned"), ["sha256"],
                 id="impostor-does-not-match"),
    pytest.param("record-is-the-root", "sha256", ("supported", "record_delegation_is_pinned_root"), None,
                 id="zero-hops-without-uid"),
    pytest.param("record-outside-the-domain", "uid+sha256", ("not_established", "root_unpinned"), ["sha256"],
                 id="root-outside-the-domain"),
    pytest.param("bound-chain", "other-issuer+sha256", ("not_established", "root_unpinned"),
                 ["issuer_uid"], id="issuer-differs"),
])
def test_the_root_content_pin(payload: str, pin: str, expected: tuple, differs: list | None, tmp_path: Path) -> None:
    root, middle, leaf = _genuine()
    events = {"bound-chain": [_ev("evt-root-1", root), _ev("evt-mid-1", middle), _ev(GEN.RECORD_UID, leaf)],
              "m1-alone": _hop_payloads()["m1-alone"],
              "impostor-alone": [_ev(GEN.RECORD_UID, GEN.widened_root(root))],
              "record-is-the-root": [_ev(GEN.RECORD_UID, root)],
              "record-outside-the-domain": [_ev(GEN.RECORD_UID, {**root, "risk_score": 0.5})]}[payload]
    pins = {"uid+sha256": {**PIN_UID, "sha256": _hex(root)}, "sha256": {**PIN_ISSUER, "sha256": _hex(root)},
            "other-issuer+sha256": {"issuer_uid": "https://other-sts.example.com", "sha256": _hex(root)}}
    result = _decide(events, pins[pin], tmp_path)
    assert (result["decision"], result["reason"]) == expected
    if differs is not None:
        assert _root_check(result)["differs"] == differs


@pytest.mark.parametrize("spelling", ["upper-case", "63-digits", "65-digits", "prefixed", "trailing-newline",
                                      "not-hex", "empty", "number"])
def test_the_root_content_pin_has_one_spelling(spelling: str) -> None:
    digest = hashlib.sha256(b"root").hexdigest()
    value: Any = {"upper-case": digest.upper(), "63-digits": digest[:-1], "65-digits": digest + "0",
                  "prefixed": "sha256:" + digest, "trailing-newline": digest + "\n", "not-hex": "g" * 64,
                  "empty": "", "number": 7}[spelling]
    case, policy, artifact_root = _load("bound-chain")
    policy["assessments"]["bound-chain"]["root"] = {**PIN_UID, "sha256": value}
    with pytest.raises(CaseError):
        adjudicate(case, policy, artifact_root)


@pytest.mark.parametrize(("member", "differs"), [("root-of-another-issuer", ["issuer_uid"]),
                                                 ("root-uid-not-pinned", ["uid"]),
                                                 ("parent-link-removed-against-a-pinned-root", ["uid"])])
def test_an_unpinned_root_names_the_pin_member_that_differs(member: str, differs: list) -> None:
    case, policy, root = _load(member)
    assert _root_check(adjudicate(case, policy, root))["differs"] == differs


@pytest.mark.parametrize(("payload", "pin", "expected"), [
    ("own-hex", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("own-base64url", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("own-hex-upper", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("uid-only", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("impostor-alone", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("honest-root-with-children", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("honest-root-with-base64url-child", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("datetime-sibling-on-the-record", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("record-outside-the-domain-alone", "uid", ("supported", "record_delegation_is_pinned_root")),
    ("genuine-named-against-the-issuer-pin", "issuer", ("not_established", "record_is_root_unpinned")),
    ("m1-alone", "uid", ("supported", "chain_bound_and_narrowing")),
    ("m6-b64url", "uid", ("supported", "chain_bound_and_narrowing")),
    ("m7", "uid", ("supported", "chain_bound_and_narrowing")),
    ("m8", "uid", ("supported", "chain_bound_and_narrowing")),
])
def test_honest_root_exports_stay_supported(payload: str, pin: str, expected: tuple, tmp_path: Path) -> None:
    # The controls of the round-4 design (section 1.3): what the root rule must keep. impostor-alone and m1-alone are
    # the case only the root.sha256 pin removes (test_the_root_content_pin).
    root, middle, _ = _genuine()
    impostor = GEN.widened_root(root)
    on_impostor = {"own-hex": "hex", "own-base64url": "base64url", "own-hex-upper": "hex-upper"}
    if payload in on_impostor:
        events = [_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(impostor, on_impostor[payload]))),
                  _ev(GEN.RECORD_UID, impostor)]
    elif payload in _hop_payloads():
        events = _hop_payloads()[payload]
    else:
        events = {
            "uid-only": [_ev("evt-mid-2", GEN.sibling(None)), _ev(GEN.RECORD_UID, impostor)],
            "impostor-alone": [_ev(GEN.RECORD_UID, impostor)],
            "honest-root-with-children": [_ev("evt-mid-1", middle),
                                          _ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root))),
                                          _ev(GEN.RECORD_UID, root)],
            "honest-root-with-base64url-child": [_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root, "base64url"))),
                                                 _ev(GEN.RECORD_UID, root)],
            "datetime-sibling-on-the-record": [_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root))),
                                               _ev(GEN.RECORD_UID, {**root,
                                                                    "expiration_time_dt": "2026-11-19T08:26:40.000Z"})],
            "record-outside-the-domain-alone": [_ev(GEN.RECORD_UID, {**root, "risk_score": 0.5})],
            "genuine-named-against-the-issuer-pin": [_ev("evt-mid-2", GEN.sibling(GEN.fingerprint(root))),
                                                     _ev(GEN.RECORD_UID, impostor)],
        }[payload]
    result = _decide(events, PIN_UID if pin == "uid" else PIN_ISSUER, tmp_path)
    assert (result["decision"], result["reason"]) == expected


def test_the_verdict_reads_the_root_check_by_its_id() -> None:
    # A later check that carries hops of its own: a verdict that reads the last check gives the zero-hop reason.
    checks = [{"id": "root", "uid": "r", "hops": 2, "status": "pass"}, {"id": "extra", "hops": 0, "status": "pass"}]
    assert dcb._verdict(checks) == ("supported", "chain_bound_and_narrowing")


@pytest.mark.parametrize("record_first", [True, False])
def test_a_copy_of_the_pinned_root_that_differs_only_in_its_datetime_siblings_is_the_same_delegation(
        record_first: bool, tmp_path: Path) -> None:
    case, policy, root = _load("record-delegation-beside-its-own-copy")
    events = json.loads((root / "events.json").read_bytes())
    result = _adjudicate_events(case, policy, events[::-1] if record_first else events, tmp_path)
    assert (result["decision"], result["reason"]) == ("supported", "record_delegation_is_pinned_root")


def test_a_reused_root_uid_with_only_the_issuer_pinned_stays_unpinned() -> None:
    case, policy, root = _load("record-delegation-differs-from-the-pinned-root")
    policy["assessments"][case["case_id"]]["root"] = {"issuer_uid": "https://sts.example.com"}
    result = adjudicate(case, policy, root)
    assert (result["decision"], result["reason"]) == ("not_established", "record_is_root_unpinned")


# -- Base64 and Base64URL: RFC 4648 with its section 3.2 padding --------------------------------------------------


@given(st.binary(min_size=32, max_size=32))
def test_each_base64_alphabet_is_read_only_in_its_own_padded_spelling(digest: bytes) -> None:
    url, std = base64.urlsafe_b64encode(digest).decode(), base64.b64encode(digest).decode()
    assert dcb._named_bytes(_fingerprint(encoding_id=3, value=url)) == (digest, None)
    assert dcb._named_bytes(_fingerprint(encoding_id=2, value=std)) == (digest, None)
    for encoding, value in ((3, url.rstrip("=")), (2, std.rstrip("="))):
        with pytest.raises(CaseError, match="without the padding RFC 4648 section 3.2 requires"):
            _fingerprint(encoding_id=encoding, value=value)
    if url != std:  # one alphabet's spelling is never read as the other's
        for encoding, value in ((3, std), (2, url)):
            with pytest.raises(CaseError, match="not a value in its declared encoding"):
                _fingerprint(encoding_id=encoding, value=value)


URL = base64.urlsafe_b64encode(DIGEST).decode()


@pytest.mark.parametrize("value", [
    pytest.param(" " + URL, id="leading-space"), pytest.param(URL + "\n", id="trailing-newline"),
    pytest.param(URL[:20] + " " + URL[20:], id="inner-space"), pytest.param(URL[:20] + "\t" + URL[20:], id="inner-tab"),
    pytest.param(URL + "=", id="extra-padding"), pytest.param(URL[:-1] + "%3D", id="percent-encoded-padding"),
    # 32 bytes leave two bits of the last character unused; a spelling that sets them decodes to the same bytes.
    pytest.param(URL[:-2] + chr(ord(URL[-2]) + 1) + "=", id="unused-bits-set"),
    pytest.param(URL.replace("-", "+").replace("_", "/") if ("-" in URL or "_" in URL) else "+" + URL[1:],
                 id="standard-alphabet"),
])
def test_a_base64url_value_with_any_byte_outside_its_spelling_is_refused(value: str) -> None:
    with pytest.raises(CaseError):
        _fingerprint(encoding_id=3, value=value)


# -- a sha256: prefix: open when no encoding is declared, malformed when one is ----------------------------------


@pytest.mark.parametrize(("encoding", "value"), [
    (1, "sha256:" + DIGEST.hex()), (2, "sha256:" + base64.b64encode(DIGEST).decode()),
    (3, "sha256:" + base64.urlsafe_b64encode(DIGEST).decode()),
])
def test_a_prefixed_value_in_a_declared_encoding_is_malformed(encoding: int, value: str) -> None:
    with pytest.raises(CaseError):
        _fingerprint(encoding_id=encoding, value=value)


def test_a_prefixed_value_with_no_declared_encoding_leaves_the_hop_open() -> None:
    record = _fingerprint(value="sha256:" + DIGEST.hex())
    assert dcb._named_bytes(record) == (None, "fingerprint_encoding_unsupported")


# -- the Date/Time siblings: OCSF datetime_t, never compared with their integers ----------------------------------


@pytest.mark.parametrize("value", [
    "2026-11-19T08:26:40.000Z", "2026-11-19t08:26:40z", "2026-11-19 08:26:40.520789Z", "2026-11-19T08:26:40",
    "2026-11-19T08:26:40+05:30", "2026-11-19T08:26:40.5-00:00", "2099-01-01T00:00:00.000Z",
])
def test_a_datetime_sibling_in_any_ocsf_datetime_t_spelling_is_read(value: str) -> None:
    delegation = {"uid": "d", "expiration_time": 1795000420000, "expiration_time_dt": value, "created_time_dt": value}
    assert dcb._delegation(delegation, "delegation") is delegation


@pytest.mark.parametrize("value", [
    "2026-11-19T08:26:40.000Z\n", " 2026-11-19T08:26:40.000Z", "2026-11-19T08:26:40.000Z ",
    "2026-11-19\t08:26:40Z", "2026-11-19  08:26:40Z", "\uff12026-11-19T08:26:40Z", "2026-11-19T08:26:40.Z",
    "2026-11-19", "2026-11-19T08:26Z", "2026-11-19T08:26:40+0530", "2026-11-19T08:26:40GMT", "", None, 1795000420000,
])
def test_a_datetime_sibling_outside_ocsf_datetime_t_is_refused(value: Any) -> None:
    with pytest.raises(CaseError, match="datetime_t"):
        dcb._delegation({"uid": "d", "created_time_dt": value}, "delegation")


def test_a_datetime_sibling_that_disagrees_with_its_integer_is_not_compared(tmp_path: Path) -> None:
    # Decided in the claim document ("What it does not show"): the decision reads the integers only.
    case, policy, root = _load("bound-chain")
    events = json.loads((root / "events.json").read_bytes())
    events[2]["delegation"]["expiration_time_dt"] = "2099-01-01T00:00:00.000Z"
    events[1]["delegation"]["created_time_dt"] = "1970-01-01T00:00:00.000Z"
    result = _adjudicate_events(case, policy, events, tmp_path)
    assert (result["decision"], result["reason"]) == ("supported", "chain_bound_and_narrowing")
    assert "not compared with the integers" in dcb.LIMIT


# -- the stated grammar: every string the claim types is nonempty, and null is no OCSF value ---------------------


@pytest.mark.parametrize("name", ["uid", "parent_uid", "issuer_uid", "audience", "scopes", "created_time",
                                  "expiration_time", "approvers", "parent_fingerprint", *dcb.DATETIME_SIBLINGS])
def test_a_typed_attribute_carried_as_null_is_refused(name: str) -> None:
    delegation = {"uid": "d", "parent_uid": "p", name: None}
    with pytest.raises(CaseError):
        dcb._delegation(delegation, "delegation")


@pytest.mark.parametrize("delegation", [
    {"uid": "d", "parent_uid": ""}, {"uid": "d", "issuer_uid": ""}, {"uid": "d", "scopes": ["a", ""]},
])
def test_an_empty_string_the_claim_types_is_refused(delegation: dict) -> None:
    with pytest.raises(CaseError):
        dcb._delegation(delegation, "delegation")


@pytest.mark.parametrize("raw", [b'[{"delegation": null}]', b'[{"metadata": null}]',
                                 b'[{"metadata": {"uid": null}}]'])
def test_an_event_carrying_null_where_the_claim_reads_an_object_is_refused(raw: bytes) -> None:
    with pytest.raises(CaseError):
        dcb._events(raw)


# -- the walk itself: a parent that is not bound leaves the walk open (killers assert this, never a crash) --------


@pytest.mark.parametrize(("member", "reason"), [("parent-unbound", "parent_unbound"),
                                               ("parent-absent", "parent_absent")])
def test_a_hop_whose_parent_is_not_bound_leaves_the_walk_open(member: str, reason: str) -> None:
    root = DATA / "cases" / member
    events = dcb._events((root / "events.json").read_bytes())
    record, _ = dcb._record(events, "evt-leaf-1")
    assert record is not None
    checks = dcb.walk(record["delegation"], dcb._pool(events), {"issuer_uid": "https://sts.example.com"})
    assert [(c["id"], c["status"], c.get("reason")) for c in checks] == [("parent_binding", "unavailable", reason)]


def _mutation_script() -> Any:
    spec = importlib.util.spec_from_file_location("mutation_check_delegation_chain",
                                                  PACKAGE / "scripts" / "mutation-check-delegation-chain.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_killer_is_killed_by_a_crash_sentinel(tmp_path: Path) -> None:
    # Slow: every distinct killer runs once under each crash sentinel (one pytest run per sentinel).
    killed, unreached = _mutation_script().sentinel_check(tmp_path)
    assert (killed, unreached) == ([], [])


@pytest.mark.parametrize(("message", "killed"), [
    ("assert ('supported', 'x') == ('not_established', 'parent_unbound')", True),
    ("AssertionError: assert 1 == 2", True),
    ("Failed: DID NOT RAISE <class 'agent_evidence_verify.common.CaseError'>", True),
    ("KeyError: 'hops'", False),
    ("TypeError: 'NoneType' object is not subscriptable", False),
    ("agent_evidence_verify.common.CaseError: events[0].delegation: expected an OCSF delegation object", False),
])
def test_a_killer_that_crashes_does_not_kill(message: str, killed: bool) -> None:
    assert _mutation_script().killed_by_assertion(message) is killed
