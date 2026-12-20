"""The exception check refuses a malformed body as ``exception_malformed``, and no check raises out of the verifier.

Whoever holds a record signing key writes any JSON into a record, so every member a check reads is type-checked first,
and a journal line whose check raises anyway is refused (``record_check_raised``), never a traceback.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from probity_records import authority, governance, journal, quorum
from probity_records.authority import Trust
from probity_records.authority_vectors import (
    AT,
    EXC_POLICY,
    GATE,
    PAY,
    exception_parts,
    grant_predicate,
    one_grant,
)
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import sign_envelope
from probity_records.journal import Journal, verify_journal
from probity_records.records import TOOL_CALL_RECORD

POLICIES = {"pay": PAY, "exceptions": EXC_POLICY}
JSON = st.recursive(st.none() | st.booleans() | st.integers(-(2**53) + 1, 2**53 - 1) | st.text(max_size=8),
                    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=6), inner, max_size=3),
                    max_leaves=8)


def _valid() -> tuple[dict[str, Any], dict[str, Any]]:
    pred, evidence = exception_parts()
    return pred, copy.deepcopy(evidence)


def _check(pred: dict[str, Any], evidence: dict[str, Any]) -> list[str]:
    return governance.verify_exception_evidence(pred, evidence, POLICIES, AT)


def test_a_valid_exception_holds() -> None:
    assert _check(*_valid()) == []


# Every input the design read found raising (KeyError, ValueError, AttributeError, TypeError, ConstraintError), and the
# siblings of each: the code names the member, so a shape check that stopped early names another one.
MALFORMED = [
    ("body-a-list", lambda e: e.__setitem__("exception", [1]), "exception_malformed:body"),
    ("body-a-text", lambda e: e.__setitem__("exception", "x"), "exception_malformed:body"),
    ("notBefore-missing", lambda e: e["exception"].pop("notBefore"), "exception_malformed:members"),
    ("scope-missing", lambda e: e["exception"].pop("scope"), "exception_malformed:members"),
    ("member-extra", lambda e: e["exception"].__setitem__("extra", 1), "exception_malformed:members"),
    ("notBefore-outside-grammar", lambda e: e["exception"].__setitem__("notBefore", "2026-01-01"),
     "exception_malformed:notBefore"),
    ("expiresAt-a-number", lambda e: e["exception"].__setitem__("expiresAt", 5), "exception_malformed:expiresAt"),
    ("expiresAt-no-offset", lambda e: e["exception"].__setitem__("expiresAt", "2026-12-31T00:00:00"),
     "exception_malformed:expiresAt"),
    ("owner-a-number", lambda e: e["exception"].__setitem__("owner", 7), "exception_malformed:owner"),
    ("owner-empty", lambda e: e["exception"].__setitem__("owner", ""), "exception_malformed:owner_or_rationale"),
    ("policyId-a-list", lambda e: e["exception"].__setitem__("policyId", ["exceptions"]),
     "exception_malformed:policyId"),
    ("scope-a-text", lambda e: e["exception"].__setitem__("scope", "refund"), "exception_malformed:scope"),
    ("scope-extra-member", lambda e: e["exception"]["scope"].__setitem__("when", []), "exception_malformed:scope"),
    ("scope-tool-a-list", lambda e: e["exception"]["scope"].__setitem__("tool", ["refund"]),
     "exception_malformed:scope.tool"),
    ("scope-args-a-list", lambda e: e["exception"]["scope"].__setitem__("args", ["a"]),
     "exception_malformed:scope.args"),
    ("scope-arg-a-number", lambda e: e["exception"]["scope"]["args"].__setitem__("amount_cents", 5),
     "exception_malformed:scope.args.amount_cents"),
    ("scope-arg-unknown-type", lambda e: e["exception"]["scope"]["args"].__setitem__("currency", {"type": "nope"}),
     "exception_malformed:scope.args.currency"),
    # a parsed body handed in directly (a signed line holding it is refused at the read, EX21)
    ("scope-max-past-2-53", lambda e: e["exception"]["scope"]["args"]["amount_cents"].__setitem__("max", 2**60),
     "exception_malformed:canonical"),
    ("quorum-a-list", lambda e: e.__setitem__("quorum", [1]), "exception_malformed:quorum"),
    ("quorum-a-text", lambda e: e.__setitem__("quorum", "approved"), "exception_malformed:quorum"),
    ("quorum-absent", lambda e: e.pop("quorum"), "exception_malformed:quorum"),
]


@pytest.mark.parametrize(("edit", "code"), [(e, c) for _, e, c in MALFORMED], ids=[i for i, _, _ in MALFORMED])
def test_a_malformed_exception_is_refused_by_its_code_and_never_raises(edit, code: str) -> None:  # type: ignore[no-untyped-def]
    pred, evidence = _valid()
    edit(evidence)
    assert _check(pred, evidence) == [code]


@pytest.mark.parametrize("policy", ["exceptions", 7, ["exceptions"], None])
def test_a_quorum_whose_policy_is_not_an_object_names_no_policy(policy: Any) -> None:
    pred, evidence = _valid()
    evidence["quorum"]["policy"] = policy
    found = _check(pred, evidence)
    assert found[0] == "exception_approved_under_another_policy"
    assert found[-1] == "exception_quorum_failed:quorum_policy_not_pinned"


@pytest.mark.parametrize("member", sorted(governance.EXCEPTION_MEMBERS))
@settings(max_examples=60, deadline=None)
@given(value=JSON)
def test_any_json_in_any_exception_member_gives_a_verdict(member: str, value: Any) -> None:
    pred, evidence = _valid()
    evidence["exception"][member] = value
    found = _check(pred, evidence)
    assert isinstance(found, list) and all(isinstance(p, str) for p in found)


@settings(max_examples=80, deadline=None)
@given(body=JSON, quorum_evidence=JSON)
def test_any_json_as_the_body_or_the_quorum_gives_a_verdict(body: Any, quorum_evidence: Any) -> None:
    pred, evidence = _valid()
    evidence["exception"], evidence["quorum"] = body, quorum_evidence
    assert isinstance(_check(pred, evidence), list)


@pytest.mark.parametrize("value", [[1], "x", 7, None, True])
def test_quorum_evidence_that_is_not_an_object_names_no_pinned_policy(value: Any) -> None:
    assert quorum.verify_evidence(value, {"pay": PAY}, "00" * 32, AT) == "quorum_policy_not_pinned"


@pytest.mark.parametrize("quorum_value", [[1], "x", 7])
def test_a_workflow_step_with_a_quorum_that_is_not_an_object_is_refused(quorum_value: Any) -> None:
    pred = governance.step_predicate(kind="approval", subject_digest="ab" * 32, actor="ops")
    pred["quorum"] = quorum_value
    assert governance.check_step(pred, {"pay": PAY}, AT) == ["step_quorum_failed:quorum_policy_not_pinned"]


# ---- the journal never raises --------------------------------------------------------------------------------------

def _journal(tmp_path, predicates: list[dict[str, Any]]) -> None:  # type: ignore[no-untyped-def]
    j = Journal(tmp_path, GATE, clock=FixedClock(from_datetime(datetime.fromisoformat(AT))))
    for pred in predicates:
        j.append(TOOL_CALL_RECORD, "tool-call:c1", str(pred.get("argsSha256")), pred)


def _trust() -> Trust:
    from probity_records.authority_vectors import GROOT

    return Trust(grant_root_key_ids=frozenset({GROOT.key_id}), quorum_policies=POLICIES, waive_revocation=True)


def test_a_malformed_exception_in_a_signed_journal_line_fails_the_run_and_names_the_shape(tmp_path) -> None:  # type: ignore[no-untyped-def]
    pred, _ = exception_parts()
    pred["authority"]["exception"].pop("scope")
    _journal(tmp_path, [pred])
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert report["verdict"] == "FAIL"
    assert report["failures"][0] == "line_1:exception_malformed:members"


def test_a_check_that_raises_refuses_its_line_and_never_the_verifier(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _journal(tmp_path, [grant_predicate(one_grant(), AT)])

    def raises(*args: Any) -> None:
        raise RuntimeError("a check that raised")

    monkeypatch.setitem(authority.CHECKS, authority.GRANT_ALLOW, raises)
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert report["verdict"] == "FAIL"
    assert "line_1:record_check_raised:RuntimeError" in report["failures"]


def test_a_workflow_step_check_that_raises_refuses_its_line(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    j = Journal(tmp_path, GATE, clock=FixedClock(from_datetime(datetime.fromisoformat(AT))))
    j.append(governance.GOVERNANCE_STEP, "step", "ab" * 32,
             governance.step_predicate(kind="intake", subject_digest="ab" * 32, actor="ops"))

    def raises(*args: Any) -> list[str]:
        raise KeyError("policy")

    monkeypatch.setattr(journal, "check_step", raises)
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert report["failures"] == ["line_1:record_check_raised:KeyError"]


@pytest.mark.parametrize("predicate", [[1], "text", 7])
def test_a_signed_statement_whose_predicate_is_not_an_object_is_refused(tmp_path, predicate: Any) -> None:  # type: ignore[no-untyped-def]
    content = {"_type": "https://in-toto.io/Statement/v1", "predicate": predicate, "predicateType": TOOL_CALL_RECORD,
               "subject": []}
    envelope = sign_envelope(GATE, json.dumps(content, sort_keys=True, separators=(",", ":")).encode())
    (tmp_path / "journal.jsonl").write_text(json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n")
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert report["failures"] == ["line_1:record_statement_malformed"]


@pytest.mark.parametrize(("member", "value"), [("permitId", ["p"]), ("permitId", {"p": 1}), ("outcome", ["x"])])
def test_an_unhashable_member_never_raises_out_of_the_run_level_rules(tmp_path, member: str, value: Any) -> None:  # type: ignore[no-untyped-def]
    pred = grant_predicate(one_grant(), AT)
    intent = {**copy.deepcopy(pred), "phase": "effect", "decision": None, member: value}
    _journal(tmp_path, [{**pred, member: value} if member == "permitId" else pred, intent])
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert report["verdict"] == "FAIL"
    assert all(isinstance(f, str) and "record_check_raised" not in f for f in report["failures"])


NOT_TEXT = [["p"], {"p": 1}, 7, 1.5, True]


@pytest.mark.parametrize("value", NOT_TEXT)
@pytest.mark.parametrize(("line", "member"), [(1, "permitId"), (2, "permitId"), (1, "reason")])
def test_a_permit_id_or_reason_that_is_not_text_refuses_its_line_by_name(tmp_path, line: int, member: str,  # type: ignore[no-untyped-def]
                                                                         value: Any) -> None:
    """The line is refused where the reader first takes the member, so no set, map or slice ever reads it."""
    pred = grant_predicate(one_grant(), AT)
    records = [pred, {**pred, "phase": "intent", "decision": None, "reason": None, "authority": None}]
    records[line - 1] = {**records[line - 1], member: value}
    _journal(tmp_path, records)
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert f"line_{line}:record_member_invalid:{member}" in report["failures"]
    assert not any("record_check_raised" in f for f in report["failures"])
    assert len(report["statements"]) == 1


@pytest.mark.parametrize("value", NOT_TEXT)
@pytest.mark.parametrize("member", ["permitId", "reason"])
def test_check_signed_record_denies_a_permit_id_or_reason_that_is_not_text(member: str, value: Any) -> None:
    from probity_records.authority_vectors import line

    got = authority.check_signed_record(line({**grant_predicate(one_grant(), AT), member: value}, AT),
                                        [GATE.public_pem()], [], _trust())
    assert (got["decision"], got["problems"]) == ("deny", [f"record_member_invalid:{member}"])


@pytest.mark.parametrize("drop", [False, True])
def test_an_intent_on_no_permit_names_its_open_intent_null(tmp_path, drop: bool) -> None:  # type: ignore[no-untyped-def]
    intent = {**grant_predicate(one_grant(), AT), "phase": "intent", "decision": None, "permitId": None}
    _journal(tmp_path, [{k: v for k, v in intent.items() if not (drop and k == "permitId")}])
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert report["failures"] == ["line_1:intent_without_permit", "line_1:open_intent_no_effect_record:null"]


@pytest.mark.parametrize("context", [["x"], {"reconciliation": ["x"]}, {"reconciliation": "absent"}])
def test_a_reconciled_retry_whose_answer_is_not_an_object_has_no_final_absent_answer(tmp_path, context: Any) -> None:  # type: ignore[no-untyped-def]
    pred = grant_predicate(one_grant(), AT)
    _journal(tmp_path, [pred, {**pred, "reason": journal.RECONCILED_RETRY, "context": context}])
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=_trust())
    assert "line_2:reconciled_retry_without_final_absent_answer" in report["failures"]
    assert not any("record_check_raised" in f for f in report["failures"])
