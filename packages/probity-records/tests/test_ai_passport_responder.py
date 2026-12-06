"""AI Passport Revocation Check v1: the responder's answer.

The conformance suite's 33 responder vectors (vendored under interop/servicenow-ai-passport at ServiceNow/ai-passport
90c13ce), compared as the suite's own ``compare_response`` compares them; then the request forms section 4 refuses
(a repeated parameter among them, which a mapping would have collapsed), the revocation rows' clocks, and parents.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from probity_records import ai_passport_responder as ar
from probity_records.grants import micros

PACKAGE = Path(__file__).resolve().parents[1]
INTEROP = PACKAGE / "interop" / "servicenow-ai-passport"
SUITE_SHA256 = "4fa945f2352f1235ae8a76cd75ecba42cf3256104bb4e11a797dcb6430f1a80e"
NOW = "2026-10-15T14:03:11Z"
T0 = micros(NOW)
S = 1_000_000
AUTH = "https://idp.example.net/tenant-42"
OTHER = "https://other.example.net/tenant-7"


def _vectors() -> list[dict[str, Any]]:
    raw = (INTEROP / "revocation-check.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUITE_SHA256
    vectors: list[dict[str, Any]] = json.loads(raw)["responder"]
    return vectors


def _adapter() -> Any:
    spec = importlib.util.spec_from_file_location("servicenow_adapter", INTEROP / "adapter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _matches(expected: dict[str, Any], got: dict[str, Any]) -> bool:
    """conformance/run.py compare_response: status, every expected body member of its type, no unexpected reason, and
    every named header present."""
    if got.get("status") != expected["status"]:
        return False
    if "body" in expected:
        body = got.get("body")
        if not isinstance(body, dict):
            return False
        if any(k not in body or body[k] != v or type(body[k]) is not type(v) for k, v in expected["body"].items()):
            return False
        if "reason" not in expected["body"] and "reason" in body:
            return False
    names = {h.lower() for h in got.get("headers") or {}}
    return all(h.lower() in names for h in expected.get("headers_present", []))


def test_the_suite_has_33_responder_vectors() -> None:
    assert len(_vectors()) == 33


@pytest.mark.parametrize("vector", _vectors(), ids=lambda v: v["id"])
def test_every_responder_vector_gets_its_answer(vector: dict[str, Any]) -> None:
    got = _adapter().respond_case({"role": "responder", "id": vector["id"], "state": vector["state"],
                                   "request": vector["request"]})  # fmt: skip
    assert _matches(vector["expected_response"], got), got


def _records() -> dict[str, ar.Subject]:
    return {"alice": ar.Subject((ar.Issued(3),), 12, bindings=(ar.Binding(AUTH, "a1"), ar.Binding(AUTH, "old", True)))}


def body_of(query: str, records: dict[str, ar.Subject] | None = None, **kw: Any) -> Any:
    reply = ar.answer(records if records is not None else _records(), query, NOW, **kw)
    return reply.status, reply.json()


# --- section 4: the request (F9) --------------------------------------------------------------------------------------


@pytest.mark.parametrize("query", [
    "subject=alice&subject=alice", "subject=alice&subject=bob", "su%62ject=alice&subject=alice",
    "authority=https%3A%2F%2Fidp.example.net%2Ftenant-42&identifier=a1&identifier=a1", "", "subject", "subject=",
    "subject=alice&", "&subject=alice", "subject=al%ZZ", "subject=al%", "subject=%ff", "subject=a b", "subject=é",
    "subject=alice&authority=x&identifier=y", "authority=https%3A%2F%2Fidp.example.net", "identifier=a1", "x=1",
    "=alice", "subject=c#frag", "subject=c%23x#", "subject=[c]", "subject=c&%73ubject=c", "subject=x%2",
    "subject=%c0%ae", "SUBJECT=c", "subject=c&authority=x",
])  # fmt: skip
def test_a_request_outside_section_4_is_400(query: str) -> None:
    reply = ar.answer(_records(), query, NOW)
    assert (reply.status, reply.body, reply.json()) == (400, b"", None)


def test_a_responder_that_does_not_answer_by_identity_400s_an_identity_request() -> None:
    query = "authority=https%3A%2F%2Fidp.example.net%2Ftenant-42&identifier=a1"
    assert body_of(query, by_identity=False)[0] == 400
    assert body_of("subject=alice", by_identity=False)[0] == 200


def test_names_and_values_are_percent_decoded() -> None:
    status, got = body_of("su%62ject=al%69ce")
    assert status == 200 and got["subject"] == "alice" and got["revoked"] is False


def test_a_plus_is_a_plus() -> None:
    assert body_of("subject=a+b")[1]["subject"] == "a+b"


def test_parameters_reads_the_wire_form() -> None:
    assert ar.parameters("a=1&b=%2F") == {"a": "1", "b": "/"}
    assert ar.parameters("a=1&a=2") is None and ar.parameters(5) is None  # type: ignore[arg-type]


@pytest.mark.parametrize("query", ["=alice", "a%zz=1", "%ff=1"])
def test_parameters_refuses_a_member_whose_name_is_empty_or_does_not_decode(query: str) -> None:
    assert ar.parameters(query) is None


def test_every_200_is_json_and_carries_the_default_directive() -> None:
    reply = ar.answer(_records(), "subject=alice", NOW)
    assert reply.status == 200 and dict(reply.headers) == {"Cache-Control": "max-age=60", "Content-Type": "application/json"}


def test_a_non_ascii_subject_is_written_as_utf8_not_escaped() -> None:
    reply = ar.answer(_records(), "subject=%C3%A9", NOW)
    assert reply.status == 200 and '"subject":"\u00e9"'.encode() in reply.body and b"\\u00e9" not in reply.body


def test_every_200_carries_its_directive() -> None:
    reply = ar.answer(_records(), "subject=alice", NOW, max_age_s=30)
    assert ("Cache-Control", "max-age=30") in reply.headers and reply.status == 200


# --- identity (section 3.1) -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("authority, identifier, subject, reason", [
    (AUTH, "a1", "alice", None), (AUTH, "old", None, "binding_revoked"), (AUTH, "none", None, "unresolved_identity"),
    ("not-a-uri", "a1", None, "unresolved_identity"),
])  # fmt: skip
def test_an_identity_resolves_to_one_active_binding(authority: str, identifier: str, subject: str | None,
                                                    reason: str | None) -> None:  # fmt: skip
    status, got = body_of(f"authority={quote(authority, safe='')}&identifier={identifier}")
    assert status == 200 and got["subject"] == subject and got.get("reason") == reason


@pytest.mark.parametrize("identifier", ["a1", "old"], ids=["active", "withdrawn"])
def test_an_identity_names_its_authority_and_not_the_identifier_alone(identifier: str) -> None:
    status, got = body_of(f"authority={quote(OTHER, safe='')}&identifier={identifier}")
    assert (status, got["subject"], got["reason"]) == (200, None, "unresolved_identity")


@pytest.mark.parametrize("identifier", ["a1", "old"], ids=["active", "withdrawn"])
@pytest.mark.parametrize("authority", [AUTH + "-evil", AUTH + "/x", AUTH[:-1]], ids=["longer", "below", "shorter"])
def test_an_identity_matches_its_authority_whole_not_as_a_prefix(authority: str, identifier: str) -> None:
    status, got = body_of(f"authority={quote(authority, safe='')}&identifier={identifier}")
    assert (status, got["subject"], got["reason"]) == (200, None, "unresolved_identity")


@pytest.mark.parametrize("identifier", ["a1", "old"], ids=["active", "withdrawn"])
@pytest.mark.parametrize("authority", ["not-a-uri", "https://idp x", "https://idp.example.net/tenant 42"],
                         ids=["no-scheme", "space-in-host", "space-in-path"])  # fmt: skip
def test_an_authority_that_is_not_an_absolute_uri_never_resolves_a_binding(authority: str, identifier: str) -> None:
    bindings = (ar.Binding(authority, "a1"), ar.Binding(authority, "old", True))
    records = {"alice": ar.Subject((ar.Issued(3),), 12, bindings=bindings)}
    _, got = body_of(f"authority={quote(authority, safe='')}&identifier={identifier}", records)
    assert got["subject"] is None and got["reason"] == "unresolved_identity"


def test_a_subject_holding_the_same_active_binding_twice_is_still_that_one_subject() -> None:
    records = {"alice": ar.Subject((ar.Issued(1),), 1, bindings=(ar.Binding(AUTH, "a1"), ar.Binding(AUTH, "a1")))}
    status, got = body_of("authority=https%3A%2F%2Fidp.example.net%2Ftenant-42&identifier=a1", records)
    assert (status, got["subject"], got["revoked"], got["state_version"]) == (200, "alice", False, 1) and "reason" not in got


def test_an_identity_bound_to_two_subjects_is_ambiguous() -> None:
    records = {"a": ar.Subject((ar.Issued(1),), 1, bindings=(ar.Binding(AUTH, "x"),)),
               "b": ar.Subject((ar.Issued(1),), 1, bindings=(ar.Binding(AUTH, "x"),))}  # fmt: skip
    _, got = body_of("authority=https%3A%2F%2Fidp.example.net%2Ftenant-42&identifier=x", records)
    assert got["subject"] is None and got["reason"] == "ambiguous_identity" and got["state_version"] == 0


# --- revocation rows and their clocks ---------------------------------------------------------------------------------


@pytest.mark.parametrize("row, revoked", [
    (ar.Revocation("withdrawn_by_operator", T0 - S), True),
    (ar.Revocation("withdrawn_by_operator", T0 + 3600 * S), True),
    (ar.Revocation("withdrawn_by_operator", T0 - 2 * S, T0 - S), False),
    (ar.Revocation("withdrawn_by_operator", T0 - 2 * S, T0), False),
    (ar.Revocation("withdrawn_by_operator", T0 - 2 * S, T0 + S), True),
])  # fmt: skip
def test_a_row_revokes_from_when_it_is_written_and_a_lift_counts_from_its_instant(row: ar.Revocation,
                                                                                   revoked: bool) -> None:  # fmt: skip
    records = {"alice": ar.Subject((ar.Issued(3),), 12, (row,))}
    assert body_of("subject=alice", records)[1]["revoked"] is revoked


def test_the_latest_active_row_gives_the_reason() -> None:
    rows = (ar.Revocation("governance_withdrawn", T0 - 9 * S), ar.Revocation("accountability_lapsed", T0 - S))
    assert body_of("subject=alice", {"alice": ar.Subject((ar.Issued(3),), 12, rows)})[1]["reason"] == "accountability_lapsed"


@pytest.mark.parametrize("issued, reason", [
    ((), "no_passport_issued"), ((ar.Issued(1, superseded=True),), "no_active_passport"),
    ((ar.Issued(1, T0),), "no_active_passport"), ((ar.Issued(1, T0 + 1),), None),
    ((ar.Issued(1, T0 - S), ar.Issued(2, T0 + S)), None),
])  # fmt: skip
def test_a_subject_with_no_current_passport_is_revoked(issued: tuple[ar.Issued, ...], reason: str | None) -> None:
    got = body_of("subject=alice", {"alice": ar.Subject(issued, 3)})[1]
    assert got.get("reason") == reason and got["revoked"] is (reason is not None)


def test_an_unknown_subject_is_200_revoked_never_404() -> None:
    status, got = body_of("subject=nobody")
    assert (status, got["revoked"], got["reason"], got["state_version"]) == (200, True, "no_passport_issued", 0)


def test_a_raised_floor_names_revision_withdrawn() -> None:
    got = body_of("subject=alice", {"alice": ar.Subject((ar.Issued(5),), 3, floor=5)})[1]
    assert (got["revoked"], got["min_required_revision"], got["reason"]) == (False, 5, "revision_withdrawn")


# --- parents (section 3.2) --------------------------------------------------------------------------------------------


class _CountingRecords(dict[str, ar.Subject]):
    """Records that count each read, so a parent walk that never ends fails as an assertion, not by running out of memory."""

    reads = 0

    def __getitem__(self, key: str) -> ar.Subject:
        self.reads += 1
        assert self.reads <= 100, "the parent walk did not end"
        return super().__getitem__(key)


@pytest.mark.parametrize("parent", [ar.UNRESOLVABLE, "missing", "self", ["p"], {"issuer": "x"}])
def test_a_parent_that_cannot_be_resolved_revokes(parent: Any) -> None:
    records = _CountingRecords({"self": ar.Subject((ar.Issued(1),), 2, parent=parent)})
    got = body_of("subject=self", records)[1]
    assert got["revoked"] is True and got["reason"] == "parent_revoked"


def test_a_long_valid_parent_chain_is_followed_to_its_top() -> None:
    records = {f"s{i}": ar.Subject((ar.Issued(1),), 1, parent=f"s{i + 1}" if i < 2000 else None) for i in range(2001)}
    got = body_of("subject=s0", records)[1]
    assert (got["revoked"], got["state_version"]) == (False, 2001) and "reason" not in got


def test_a_revoked_top_of_a_long_chain_revokes_its_deepest_deployment() -> None:
    records = {f"s{i}": ar.Subject((ar.Issued(1),), 1, parent=f"s{i + 1}" if i < 30 else None) for i in range(31)}
    records["s30"] = ar.Subject((ar.Issued(1),), 1, (ar.Revocation("withdrawn_by_operator", T0 - S),))
    assert body_of("subject=s0", records)[1]["reason"] == "parent_revoked"


def test_a_parent_cycle_ends_revoked() -> None:
    records = _CountingRecords({"a": ar.Subject((ar.Issued(1),), 1, parent="b"), "b": ar.Subject((ar.Issued(1),), 1, parent="a")})
    assert body_of("subject=a", records)[1]["revoked"] is True


@pytest.mark.parametrize("parents", [{"a": "b", "b": "a"}, {"self": "self"}], ids=["two-cycle", "self-cycle"])
def test_a_parent_cycle_ends_after_a_number_of_reads_linear_in_its_length(parents: dict[str, str]) -> None:
    records = _CountingRecords({name: ar.Subject((ar.Issued(1),), 1, parent=parent) for name, parent in parents.items()})
    got = body_of(f"subject={next(iter(parents))}", records)[1]
    assert got["revoked"] is True and got["reason"] == "parent_revoked" and records.reads <= 2 * len(parents) + 2


def test_a_clear_parent_adds_its_state_version_and_keeps_the_childs_floor() -> None:
    records = {"child": ar.Subject((ar.Issued(1),), 4, floor=2, parent="p"), "p": ar.Subject((ar.Issued(1),), 7, floor=5)}
    got = body_of("subject=child", records)[1]
    assert (got["revoked"], got["state_version"], got["min_required_revision"]) == (False, 11, 2)


def test_a_revoked_child_keeps_its_own_reason_over_its_parents() -> None:
    row = (ar.Revocation("withdrawn_by_operator", T0 - S),)
    records = {"child": ar.Subject((ar.Issued(1),), 4, row, parent="p"),
               "p": ar.Subject((ar.Issued(1),), 7, (ar.Revocation("governance_withdrawn", T0 - S),))}  # fmt: skip
    assert body_of("subject=child", records)[1]["reason"] == "withdrawn_by_operator"


@pytest.mark.parametrize("query, subject", [("subject=x%20y", "x y"), ("subject=c;subject=d", "c;subject=d"),
                                            ("subject=%00", "\x00"), ("subject=c%23frag", "c#frag")])  # fmt: skip
def test_a_query_value_is_read_whole_and_decoded_once(query: str, subject: str) -> None:
    status, got = body_of(query)
    assert status == 200 and got["subject"] == subject
