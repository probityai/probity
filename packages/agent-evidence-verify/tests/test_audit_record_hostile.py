"""No record makes either audit claim raise, under either text.

Record bytes are the presenter's; the trust document and the revision are the consumer's, and a
defect in those is a CaseError. Everything the presenter can write ends in a decision.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify import adjudicate
from agent_evidence_verify.adapters import _audit_record_reader as reader
from agent_evidence_verify.adapters import audit_principal, audit_record
from agent_evidence_verify.common import CaseError
from audit_record_hostile import (
    HOSTILE,
    HOSTILE_BYTES,
    HOSTILE_TIMES,
    HOSTILE_URLS,
    PUBLIC,
    envelope_bytes,
    signed,
    statement_of,
    variants,
)

TESTS = Path(__file__).parent / "data"
PROPOSED_DATA = TESTS / "audit-record-proposed"
PUBLISHED_DATA = TESTS / "audit-record"
PUBLISHED, PROPOSED = reader.TEXT_PUBLISHED, reader.TEXT_PROPOSED_05


def _manifest(root: Path) -> dict[str, Any]:
    return json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))


def _member(root: Path, draft_id: str) -> tuple[dict[str, Any], Any]:
    entry = next(e for e in _manifest(root)["vectors"] if e["draftId"] == draft_id)
    return entry, json.loads((root / entry["file"]).read_text(encoding="utf-8"))


def _trust(root: Path) -> dict[str, Any]:
    """The corpus trust document with the observer key the variants are signed under."""
    trust = _manifest(root)
    trust["keys"]["observer"]["publicKey"] = PUBLIC
    return trust


def _bind(tmp_path: Path, name: str, data: bytes) -> dict[str, Any]:
    (tmp_path / name).write_bytes(data)
    return {"path": name, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _full(tmp_path: Path, record: bytes, trust: dict[str, Any], revision: str,
          shape: str = "envelope", predicate_type: str | None = None) -> dict:
    artifacts = {"record": _bind(tmp_path, "record.json", record),
                 "trust": _bind(tmp_path, "trust.json", json.dumps(trust).encode())}
    assessment: dict[str, Any] = {"claim_type": audit_record.CLAIM_TYPE, "record": "record",
                                  "trust": "trust", "shape": shape, "revision": revision}
    if predicate_type:
        assessment["predicate_type"] = predicate_type
    return adjudicate({"schema_version": "probity-case/v1", "case_id": "c", "artifacts": artifacts},
                      {"schema_version": "probity-policy/v1", "assessments": {"c": assessment}},
                      tmp_path)


def _alone(tmp_path: Path, record: bytes, revision: str, key: str = PUBLIC) -> dict:
    artifacts = {"envelope": _bind(tmp_path, "envelope.json", record)}
    assessment = {"claim_type": audit_principal.CLAIM_TYPE, "envelope": "envelope",
                  "observer_public_key": key, "revision": revision}
    return adjudicate({"schema_version": "probity-case/v1", "case_id": "c", "artifacts": artifacts},
                      {"schema_version": "probity-policy/v1", "assessments": {"c": assessment}},
                      tmp_path)


def _with_issuer(issuer: str) -> dict[str, Any]:
    _, envelope = _member(PROPOSED_DATA, "PR17")
    statement = statement_of(envelope)
    statement["predicate"]["principal"]["issuer"] = issuer
    return statement


@pytest.mark.parametrize("issuer", HOSTILE_URLS, ids=range(len(HOSTILE_URLS)))
def test_an_issuer_the_proposed_text_cannot_parse_is_malformed_in_both_claims(
        issuer: str, tmp_path: Path) -> None:
    """``https://[abc`` and ``https://x]y`` raised ValueError out of adjudicate. Userinfo, a
    backslash, an empty or dot-edged host, and a control or non-ASCII character are refused the
    same way, before any provider is derived from them. PR17 declares a provider: only then is
    an issuer parsed."""
    record = envelope_bytes(_with_issuer(issuer))
    full = _full(tmp_path, record, _trust(PROPOSED_DATA), PROPOSED)
    alone = _alone(tmp_path, record, PROPOSED)
    for result in (full, alone):
        assert (result["decision"], result["reason"]) == ("contradicted", "principal-malformed")
        assert "provider" not in result["checks"][0]


@pytest.mark.parametrize("issuer", HOSTILE_URLS, ids=range(len(HOSTILE_URLS)))
def test_the_published_text_never_parses_the_issuer(issuer: str, tmp_path: Path) -> None:
    """Under -04 the record declaring a provider is refused for that member, whatever its
    issuer holds."""
    record = envelope_bytes(_with_issuer(issuer))
    assert _full(tmp_path, record, _trust(PROPOSED_DATA), PUBLISHED)["reason"] == (
        "principal-member-unknown")
    assert _alone(tmp_path, record, PUBLISHED)["reason"] == "principal-member-unknown"


@pytest.mark.parametrize("text", [PUBLISHED, PROPOSED])
@pytest.mark.parametrize("draft_id", ["PR17", "FR22", "CS55"])
def test_no_variant_of_a_record_raises(draft_id: str, text: str) -> None:
    """Every node of a record replaced by every hostile value, and removed: the full reader,
    for an envelope or each record of a set, and the principal claim each return a verdict."""
    entry, member = _member(PROPOSED_DATA, draft_id)
    trust = _trust(PROPOSED_DATA)
    heads = reader.tree_heads(trust)
    configured = entry.get("predicateType")
    if "records" not in member:
        for _, statement in variants(statement_of(member)):
            record = envelope_bytes(statement)
            audit_record.judge(record, trust, heads, "envelope", configured, text)
            audit_record._within_limit(record)
            audit_principal.verify(record, PUBLIC, text)
        return
    statements = [statement_of(envelope) for envelope in member["records"]]
    originals = [signed(statement) for statement in statements]
    for index, original in enumerate(statements):
        for _, statement in variants(original):
            records = list(originals)
            records[index] = signed(statement)
            bundle = json.dumps({**member, "records": records}).encode()
            audit_record.judge(bundle, trust, heads, "set", configured, text)


@pytest.mark.parametrize("draft_id", ["R1", "R13"])
def test_no_variant_of_a_retained_record_raises(draft_id: str) -> None:
    """The retention entry is unsigned, so every node of it is the presenter's."""
    entry, member = _member(PUBLISHED_DATA, draft_id)
    trust = _manifest(PUBLISHED_DATA)
    heads = reader.tree_heads(trust)
    for _, retention in variants(member["retention"]):
        bundle = json.dumps({**member, "retention": retention}).encode()
        audit_record.judge(bundle, trust, heads, "retained", entry.get("predicateType"))
    for _, envelope in variants(member["envelope"]):
        bundle = json.dumps({**member, "envelope": envelope}).encode()
        audit_record.judge(bundle, trust, heads, "retained", entry.get("predicateType"))


@pytest.mark.parametrize("text", [PUBLISHED, PROPOSED])
@pytest.mark.parametrize("shape", audit_record.SHAPES)
@pytest.mark.parametrize("record", HOSTILE_BYTES, ids=range(len(HOSTILE_BYTES)))
def test_no_bytes_make_either_claim_raise(record: bytes, shape: str, text: str,
                                          tmp_path: Path) -> None:
    assert _full(tmp_path, record, _trust(PROPOSED_DATA), text, shape)["decision"] == "contradicted"
    assert _alone(tmp_path, record, text)["decision"] in ("contradicted", "not_established")


def test_the_hostile_set_reaches_the_time_members() -> None:
    """The record variants cover the time members only if the base records carry them."""
    carried = ""
    for draft_id in ("PR17", "FR22", "CS55"):
        _, member = _member(PROPOSED_DATA, draft_id)
        for envelope in member.get("records", [member]):
            carried += base64.b64decode(envelope["payload"]).decode()
    for name in ("reportedAt", "evaluatedAt", "issuedAt", "expiresAt", "lastResult", "deadline"):
        assert f'"{name}"' in carried, name
    assert set(HOSTILE_TIMES) <= {v for v in HOSTILE if isinstance(v, str)}


def _set_member(draft_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    _, member = _member(PROPOSED_DATA, draft_id)
    return member, [statement_of(envelope) for envelope in member["records"]]


def _set_bytes(member: dict[str, Any], statements: list[dict[str, Any]]) -> bytes:
    return json.dumps({**member, "records": [signed(s) for s in statements]}).encode()


@pytest.mark.parametrize("decision", ["", "x", 5, [], None], ids=range(5))
def test_a_set_record_whose_decision_is_no_object_refuses_the_set(decision: Any,
                                                                  tmp_path: Path) -> None:
    """In 0.10.0 each of these raised AttributeError out of adjudicate: the record was refused,
    and the consumption limit then read from it was not."""
    entry, member = _member(PUBLISHED_DATA, "CS53")
    statements = [statement_of(envelope) for envelope in member["records"]]
    statements[0]["predicate"]["decision"] = decision
    trust = _trust(PUBLISHED_DATA)
    result = _full(tmp_path, _set_bytes(member, statements), trust, PUBLISHED, "set",
                   entry.get("predicateType"))
    assert (result["decision"], result["reason"]) == ("contradicted", "set-record-malformed")


def test_a_sequence_gap_of_any_size_is_counted_and_listed_in_part(tmp_path: Path) -> None:
    """A seq of 2**53 - 1 made the set check build one list entry per missing number."""
    member, statements = _set_member("CS55")
    held = copy.deepcopy(statements)
    for index, statement in enumerate(held):
        statement["predicate"]["sequence"] = {"boundary": "b", "seq": 2**53 - 1 - 5 * index}
    result = _full(tmp_path, _set_bytes(member, held), _trust(PROPOSED_DATA), PUBLISHED, "set")
    joint = result["checks"][0]["set"]
    assert joint["verdict"] == "valid"
    assert joint["missing"] == [{"boundary": "b", "seq": n}
                                for n in range(1, reader.MAX_MISSING + 1)]
    assert joint["missingCount"] == 2**53 - 1 - len(held)


@pytest.mark.parametrize(("held", "room", "listed", "count"), [
    ([1, 2, 3], 10, [], 0), ([3], 10, [1, 2], 2), ([2, 5, 6], 10, [1, 3, 4], 3),
    ([2, 5, 9], 2, [1, 3], 6), ([4], 0, [], 3),
])
def test_the_gaps_of_a_series(held: list[int], room: int, listed: list[int], count: int) -> None:
    gaps, total = reader._gaps("b", held, room)
    assert ([g["seq"] for g in gaps], total) == (listed, count)


def test_a_short_gap_list_carries_no_count(tmp_path: Path) -> None:
    member, statements = _set_member("CS55")
    held = copy.deepcopy(statements)
    for index, statement in enumerate(held):
        statement["predicate"]["sequence"] = {"boundary": "b", "seq": 3 + index}
    result = _full(tmp_path, _set_bytes(member, held), _trust(PROPOSED_DATA), PUBLISHED, "set")
    assert result["checks"][0]["set"]["missing"] == [{"boundary": "b", "seq": 1},
                                                     {"boundary": "b", "seq": 2}]
    assert "missingCount" not in result["checks"][0]["set"]


def _retained(change: dict[str, Any], tmp_path: Path) -> dict:
    _, member = _member(PUBLISHED_DATA, "R1")
    bundle = {**member, "retention": {**member["retention"], **change}}
    return _full(tmp_path, json.dumps(bundle).encode(), _manifest(PUBLISHED_DATA), PUBLISHED,
                 "retained")


@pytest.mark.parametrize("change", [
    {"anchors": [{"kind": [], "origin": "retainer", "proof": ""}]},
    {"anchors": [{"kind": "rfc3161", "origin": {}, "proof": ""}]},
    {"validationData": 5}, {"validationData": True},
])
def test_a_retention_entry_of_an_unreadable_shape_is_refused(change: dict,
                                                             tmp_path: Path) -> None:
    """An unhashable anchor kind or origin, and a validationData that is no collection,
    raised TypeError out of adjudicate."""
    dating = _retained(change, tmp_path)["checks"][0]["dating"]
    assert dating["entry"] == "malformed"


def test_delegation_root_material_nested_past_the_parser_is_unreadable() -> None:
    material = b"[" * 100000
    entry = {"validationData": [{"for": "delegation-root",
                                 "value": base64.b64encode(material).decode()}]}
    state = reader._Retained(entry, reader._instant("2026-11-01T10:00:00Z"), "", [],
                             root_digest=hashlib.sha256(material).hexdigest())
    with pytest.raises(reader.Malformed, match="entry-delegation-root-unreadable"):
        reader._dating_delegation_root(state)


@pytest.mark.parametrize("stamp", ["yesterday", 5, None])
def test_a_trust_document_with_an_unreadable_tree_head_time_is_refused(
        stamp: Any, tmp_path: Path) -> None:
    """The time was read only when an anchor validated against the head, and then raised the
    reader's own exception out of adjudicate. It is the consumer's document: a CaseError."""
    _, member = _member(PUBLISHED_DATA, "R1")
    trust = _manifest(PUBLISHED_DATA)
    trust["anchorTrust"]["treeHeads"][0]["timestamp"] = stamp
    with pytest.raises(CaseError, match="anchorTrust unreadable"):
        _full(tmp_path, json.dumps(member).encode(), trust, PUBLISHED, "retained")


@pytest.mark.parametrize("error", reader.UNHANDLED)
def test_a_defect_a_rule_did_not_name_is_a_refusal(error: type[Exception], tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """The floor under the rules, in both claims and in the set checks."""
    def broken(*_: Any, **__: Any) -> None:
        raise error("unforeseen")

    record = envelope_bytes(_with_issuer("https://dev-1.okta.com"))
    member, statements = _set_member("CS55")
    with monkeypatch.context() as patched:
        patched.setattr(reader, "derived_identity_provider", broken)
        assert _full(tmp_path, record, _trust(PROPOSED_DATA), PROPOSED)["reason"] == (
            "unhandled-shape")
        assert _alone(tmp_path, record, PROPOSED)["reason"] == f"unhandled-shape:{error.__name__}"
    monkeypatch.setattr(reader, "consumption_set_findings", broken)
    result = _full(tmp_path, _set_bytes(member, statements), _trust(PROPOSED_DATA), PUBLISHED,
                   "set")
    assert result["reason"] == "set-unhandled-shape"
