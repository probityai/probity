"""idp_log_witness/v1 with provider ``entra``, over Microsoft Graph signIn exports.

The two exports in tests/data/idp-log-witness-entra are authored. Their member names follow the
Graph signIn resource: the beta export with every sign-in type is the one the reader reads, and the
v1.0 interactive export is kept as an input it must refuse. Every id in them is made up. No tenant
produced them.

The records are members PR1 (a user delegation) and PR2 (a system delegation) of the agent audit
record corpus with the principal's issuer, client and subject replaced by Entra-shaped values, and
signed again under the key of audit_record_hostile.

Each tamper case changes one thing in an export that backs its record and states the one answer
the change must give.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify import adjudicate
from agent_evidence_verify.common import CaseError
from audit_record_hostile import (
    HOSTILE,
    HOSTILE_BYTES,
    LONG_URLS,
    PUBLIC,
    envelope_bytes,
    statement_of,
    variants,
)

TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "data" / "idp-log-witness-entra"
CORPUS = TESTS / "data" / "audit-principal"
FULL = json.loads((FIXTURES / "export-beta-all-types.json").read_text(encoding="utf-8"))
V1 = json.loads((FIXTURES / "export-v1-interactive.json").read_text(encoding="utf-8"))

TENANT = "5f0c9a52-7d1e-4b8a-9c33-1a2b3c4d5e6f"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
USER_APP = "7a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
USER = "b3c4d5e6-f708-4192-a3b4-c5d6e7f80912"
SERVICE_APP = "1e2f3a4b-5c6d-4e7f-8091-a2b3c4d5e6f7"
SERVICE = "c9d8e7f6-a5b4-4c3d-9e2f-1a0b9c8d7e6f"
OTHER = "0a0b0c0d-1111-4222-8333-944455566677"
#: The shape of the sub claim in Microsoft's UserInfo example: pairwise, and no object id.
PAIRWISE = "OLu859SGc2Sr9ZsqbkG-QbeLgJlb41KcdiPoLYNpSFA"
ALL_TYPES = ["interactiveUser", "nonInteractiveUser", "servicePrincipal", "managedIdentity"]
WINDOW = {"start": "2026-09-19T10:00:00Z", "end": "2026-09-19T12:00:00Z"}
#: Rows of the export with every sign-in type, newest first as Graph lists them.
SERVICE_ROW, USER_ROW = 0, 1
USER_ID = "66ea54eb-0000-4ee5-be62-000000000001"
SERVICE_ID = "2d9b1f40-0000-4a11-9c00-000000000002"
NIL = "00000000-0000-0000-0000-000000000000"
#: The four forms in which an id is not there: the member missing, null, empty and the nil GUID.
ABSENT_FORMS = [KeyError, None, "", NIL]


def record(kind: str = "user", subject: str | None = None, client: str | None = None,
           issuer: str = ISSUER) -> bytes:
    """A signed record whose principal is a user's (PR1) or a service principal's (PR2)."""
    name, default_client, default_subject = (
        ("PR1", USER_APP, USER) if kind == "user" else ("PR2", SERVICE_APP, SERVICE))
    manifest = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))
    file = next(e["file"] for e in manifest["vectors"] if e["draftId"] == name)
    statement = statement_of(json.loads((CORPUS / file).read_text(encoding="utf-8")))
    principal = statement["predicate"]["principal"]
    principal.update(issuer=issuer, clientId=client or default_client,
                     subject=subject or default_subject)
    if kind == "user":
        statement["predicate"]["delegation"]["subject"] = principal["subject"]
    return envelope_bytes(statement)


def _case(tmp_path: Path, records: list[bytes], export: bytes,
          assessment: dict[str, Any]) -> tuple[dict, dict]:
    files = {f"r{i}.json": data for i, data in enumerate(records)} | {"export.json": export}
    artifacts = {}
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
        artifacts[name] = {"path": name, "length": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()}
    base = {"claim_type": "idp_log_witness/v1",
            "envelopes": [f"r{i}.json" for i in range(len(records))],
            "observer_public_key": PUBLIC, "idp_export": "export.json", "provider": "entra",
            "issuer": ISSUER, "export_window": WINDOW, "export_sign_in_types": ALL_TYPES}
    base.update(assessment)
    case = {"schema_version": "probity-case/v1", "case_id": "c1", "artifacts": artifacts}
    policy = {"schema_version": "probity-policy/v1", "assessments": {
        "c1": {k: v for k, v in base.items() if v is not None}}}
    return case, policy


def judge(tmp_path: Path, records: list[bytes], export: Any, raw: bytes | None = None,
          **assessment: Any) -> dict:
    data = raw if raw is not None else json.dumps(export).encode()
    case, policy = _case(tmp_path, records, data, assessment)
    return adjudicate(case, policy, tmp_path)


def outcome(result: dict) -> tuple[str, str]:
    return result["decision"], result["reason"]


SUPPORTED = ("supported", "issuances_reconciled")


def contradicted(code: str) -> tuple[str, str]:
    return "contradicted", code


def left_open(code: str) -> tuple[str, str]:
    return "not_established", code


def edited(index: int, **members: Any) -> dict:
    """The full export with one row's members replaced; ``KeyError`` removes a member."""
    export = copy.deepcopy(FULL)
    for name, value in members.items():
        if value is KeyError:
            del export["value"][index][name]
        else:
            export["value"][index][name] = value
    return export


def failed(code: Any = 50126) -> dict:
    return {"errorCode": code, "failureReason": "Invalid credentials", "additionalDetails": None}


def second_row(index: int, **members: Any) -> dict:
    """The full export plus a copy of one row under another id."""
    export = copy.deepcopy(FULL)
    row = copy.deepcopy(export["value"][index])
    row.update(id=OTHER, **members)
    export["value"].append(row)
    return export


# --------------------------------------------------------------------------
# The known-good exports.
# --------------------------------------------------------------------------

def test_both_records_reconcile_against_the_export_with_every_type(tmp_path: Path) -> None:
    result = judge(tmp_path, [record("user"), record("service")], FULL)
    assert outcome(result) == SUPPORTED
    assert [c.get("backing_events") for c in result["checks"][:2]] == [[USER_ID], [SERVICE_ID]]
    assert result["checks"][-1] == {"id": "unobserved_issuances", "status": "pass", "events": []}
    assert result["scope"]["tenant"] == TENANT
    assert result["scope"]["export_sign_in_types"] == sorted(ALL_TYPES)
    assert "records an authentication request" in result["scope"]["limit"]


def test_the_documented_three_queries_merge_into_one_export(tmp_path: Path) -> None:
    """Graph does not take one filter for user and app sign-in types together, so the documented
    export is the user query, the servicePrincipal query and the managedIdentity query, each run
    to its last page, with their value arrays concatenated."""
    def query(types: set[str]) -> list[dict]:
        return [r for r in FULL["value"] if set(r["signInEventTypes"]) <= types]
    managed_app = "abcdabcd-1111-4222-8333-944455566677"
    managed = copy.deepcopy(FULL["value"][SERVICE_ROW]) | {
        "id": OTHER, "appId": managed_app, "signInEventTypes": ["managedIdentity"],
        "servicePrincipalId": OTHER}
    merged = (query({"interactiveUser", "nonInteractiveUser"}) + query({"servicePrincipal"})
              + [managed])
    records = [record("user"), record("service"),
               record("service", client=managed_app, subject=OTHER)]
    assert outcome(judge(tmp_path, records, merged)) == SUPPORTED
    # The service query left out of the merge while the declaration still names its type: the
    # reader cannot see the gap, which is why the declaration must name only queries that ran.
    without = query({"interactiveUser", "nonInteractiveUser"}) + [managed]
    assert outcome(judge(tmp_path, [record("service")], without)) == contradicted(
        "issuance-unlogged")
    assert outcome(judge(tmp_path, [record("service")], without, export_sign_in_types=[
        "interactiveUser", "nonInteractiveUser", "managedIdentity"])) == left_open(
        "sign-in-types-uncovered")


def test_a_bare_array_is_the_same_export(tmp_path: Path) -> None:
    """A bare array names no version; its coverage is the declaration's, so an empty one declared
    with every type says nothing was logged."""
    assert outcome(judge(tmp_path, [record()], FULL["value"])) == SUPPORTED
    assert outcome(judge(tmp_path, [record()], [])) == contradicted("issuance-unlogged")


# --------------------------------------------------------------------------
# Only the beta resource is read: a v1.0 entry names no tenant and no kind.
# --------------------------------------------------------------------------

DECLARATIONS = [["interactiveUser"], ["interactiveUser", "nonInteractiveUser"],
                ["interactiveUser", "nonInteractiveUser", "servicePrincipal"], ALL_TYPES]


@pytest.mark.parametrize("declared", DECLARATIONS)
@pytest.mark.parametrize("export", [lambda: V1, lambda: V1["value"]], ids=["response", "array"])
def test_a_v1_export_refuses_under_every_declaration(
        tmp_path: Path, export: Callable[[], Any], declared: list[str]) -> None:
    with pytest.raises(CaseError):
        judge(tmp_path, [record()], export(), export_sign_in_types=declared)


BETA_CONTEXT = "https://graph.microsoft.com/beta/$metadata#auditLogs/signIns"


def responded(context: Any, rows: list[dict]) -> dict:
    return {"@odata.context": context, "value": copy.deepcopy(rows)}


def test_an_empty_v1_response_refuses(tmp_path: Path) -> None:
    """No row is there to say its version, so the response's context must: a v1.0 response can
    never hold all four types, and an empty one must not say every sign-in is missing."""
    export = responded("https://graph.microsoft.com/v1.0/$metadata#auditLogs/signIns", [])
    with pytest.raises(CaseError, match="context"):
        judge(tmp_path, [record()], export, export_sign_in_types=ALL_TYPES)


@pytest.mark.parametrize("context", [
    BETA_CONTEXT, "https://graph.microsoft.us/beta/$metadata#auditLogs/signIns"])
def test_a_beta_context_on_any_host_is_read(tmp_path: Path, context: str) -> None:
    assert outcome(judge(tmp_path, [record()], responded(context, FULL["value"]))) == SUPPORTED


@pytest.mark.parametrize("rows", [FULL["value"], []], ids=["full", "empty"])
@pytest.mark.parametrize("context", [
    "https://graph.microsoft.com/v1.0/$metadata#auditLogs/signIns",
    "https://graph.microsoft.com/Beta/$metadata#auditLogs/signIns",
    "https://graph.microsoft.com/beta/$metadata#users",
    "https://graph.microsoft.com/beta/auditLogs/signIns",
    "https://graph.microsoft.com/beta/not-metadata#auditLogs/signIns",
    "https://graph.microsoft.com/beta/$metadata#auditLogs/signIns()",
    "https://graph.microsoft.com/beta/$metadata#auditLogs/signIns(id,appId)",
    "https://graph.microsoft.com/beta/$metadata#auditLogs/signIns(id)/x",
    "http://graph.microsoft.com/beta/$metadata#auditLogs/signIns",
    "/beta/$metadata#auditLogs/signIns",
    "https://graph.microsoft.com/beta/$metadata?x=1#auditLogs/signIns",
    "https://graph.microsoft.com/beta/$metadata?#auditLogs/signIns",
    " https://graph.microsoft.com/beta/$metadata#auditLogs/signIns",
    "https://graph.microsoft.com/beta/$meta\tdata#auditLogs/signIns",
    "HTTPS://graph.microsoft.com/beta/$metadata#auditLogs/signIns",
    "https://[graph/beta/$metadata#auditLogs/signIns",
    "", 5, None,
])
def test_a_context_of_another_version_or_shape_refuses(tmp_path: Path, context: Any,
                                                       rows: list[dict]) -> None:
    with pytest.raises(CaseError, match="context"):
        judge(tmp_path, [record()], responded(context, rows))


@pytest.mark.parametrize("rows", [FULL["value"], []], ids=["full", "empty"])
def test_a_response_without_its_context_refuses(tmp_path: Path, rows: list[dict]) -> None:
    with pytest.raises(CaseError, match="context"):
        judge(tmp_path, [record()], {"value": copy.deepcopy(rows)})


@pytest.mark.parametrize("declared", [["interactiveUser"], ALL_TYPES])
@pytest.mark.parametrize("user", [USER, KeyError])
@pytest.mark.parametrize("tenant", [TENANT, KeyError, OTHER])
@pytest.mark.parametrize("bare", [False, True])
def test_a_row_without_types_refuses_whatever_else_it_carries(
        tmp_path: Path, tenant: Any, user: Any, declared: list[str], bare: bool) -> None:
    export = edited(USER_ROW, signInEventTypes=KeyError, resourceTenantId=tenant, userId=user)
    with pytest.raises(CaseError, match="has no signInEventTypes"):
        judge(tmp_path, [record()], export["value"] if bare else export,
              export_sign_in_types=declared)


@pytest.mark.parametrize("declared", DECLARATIONS)
@pytest.mark.parametrize("tenant", [None, "", NIL, KeyError, TENANT, OTHER])
@pytest.mark.parametrize("types", [[], None])
@pytest.mark.parametrize(("kind", "row"), [("user", USER_ROW), ("service", SERVICE_ROW)])
def test_a_beta_row_that_names_no_tenant_never_backs_a_record(
        tmp_path: Path, kind: str, row: int, types: Any, tenant: Any,
        declared: list[str]) -> None:
    """A row that carries signInEventTypes is a beta row by its own bytes, whatever the value; an
    empty or null value names no kind and is refused, never read as a v1.0 row."""
    export = edited(row, signInEventTypes=types, resourceTenantId=tenant)
    with pytest.raises(CaseError, match="signInEventTypes"):
        judge(tmp_path, [record(kind)], export, export_sign_in_types=declared)


@pytest.mark.parametrize("declared", [["interactiveUser"], ALL_TYPES])
@pytest.mark.parametrize("types", [
    [], None, [""], ["", "interactiveUser"], ["interactiveUser", None], "interactiveUser", {}, 5,
    ["interactiveUser", "interactiveUser"], [None], ["bogus"], ["noninteractiveUser"],
    ["InteractiveUser"], ["interactiveUser", "bogus"],
])
@pytest.mark.parametrize(("kind", "row"), [("user", USER_ROW), ("service", SERVICE_ROW)])
def test_signin_event_types_that_are_no_category_list_refuse(
        tmp_path: Path, kind: str, row: int, types: Any, declared: list[str]) -> None:
    with pytest.raises(CaseError, match="signInEventTypes"):
        judge(tmp_path, [record(kind)], edited(row, signInEventTypes=types),
              export_sign_in_types=declared)


def test_the_empty_set_is_no_user_kind(tmp_path: Path) -> None:
    """Every kind holds the empty set, so an empty list must be refused before the kinds are
    tested, or the row would back the record."""
    export = edited(USER_ROW, signInEventTypes=[])
    with pytest.raises(CaseError, match="signInEventTypes"):
        judge(tmp_path, [record("user")], export, export_sign_in_types=["interactiveUser"])


def test_an_app_row_of_both_app_types_is_an_app_row(tmp_path: Path) -> None:
    export = edited(SERVICE_ROW, signInEventTypes=["servicePrincipal", "managedIdentity"])
    assert outcome(judge(tmp_path, [record("service")], export)) == SUPPORTED


def test_a_row_returned_by_two_queries_refuses_the_merge(tmp_path: Path) -> None:
    """A row of both kinds is returned by the user query and by the servicePrincipal query, so
    the merge of the documented queries holds its id twice and is refused."""
    mixed = copy.deepcopy(FULL)
    mixed["value"][USER_ROW]["signInEventTypes"] = ["interactiveUser", "servicePrincipal"]

    def query(types: set[str]) -> list[dict]:
        return [r for r in mixed["value"] if set(r["signInEventTypes"]) & types]
    merged = query({"interactiveUser", "nonInteractiveUser"}) + query({"servicePrincipal"})
    assert len(merged) == 3
    with pytest.raises(CaseError, match="twice"):
        judge(tmp_path, [record()], merged)


@pytest.mark.parametrize("issuer", [
    f"https://sts.windows.net/{TENANT}/",
    f"https://login.microsoftonline.us/{TENANT}/v2.0",
    f"https://login.microsoftonline.com/{TENANT.upper()}/v2.0",
])
def test_each_entra_issuer_form_names_its_tenant(tmp_path: Path, issuer: str) -> None:
    result = judge(tmp_path, [record(issuer=issuer)], FULL, issuer=issuer)
    assert outcome(result) == SUPPORTED
    assert result["scope"]["tenant"] == TENANT


def test_the_case_of_a_guid_carries_nothing(tmp_path: Path) -> None:
    export = edited(USER_ROW, id=USER_ID.upper(), appId=USER_APP.upper(), userId=USER.upper(),
                    resourceTenantId=TENANT.upper())
    result = judge(tmp_path, [record()], export)
    assert outcome(result) == SUPPORTED
    assert result["checks"][0]["backing_events"] == [USER_ID]
    export = edited(SERVICE_ROW, servicePrincipalId=SERVICE.upper())
    assert outcome(judge(tmp_path, [record("service")], export)) == SUPPORTED


def test_a_managed_identity_sign_in_backs_its_service_principal(tmp_path: Path) -> None:
    export = edited(SERVICE_ROW, signInEventTypes=["managedIdentity"])
    assert outcome(judge(tmp_path, [record("service")], export)) == SUPPORTED


# --------------------------------------------------------------------------
# Tamper cases: one change to the export that backed the record.
# --------------------------------------------------------------------------

def _without(index: int) -> dict:
    export = copy.deepcopy(FULL)
    del export["value"][index]
    return export


TAMPERED: list[tuple[str, str, Callable[[], dict], tuple[str, str]]] = [
    ("row removed", "user", lambda: _without(USER_ROW), contradicted("issuance-unlogged")),
    ("success turned into a failure", "user",
     lambda: edited(USER_ROW, status=failed()), contradicted("issuance-refused")),
    ("success turned into an interrupt", "user",
     lambda: edited(USER_ROW, status=failed(50140)), contradicted("issuance-refused")),
    ("another application", "user",
     lambda: edited(USER_ROW, appId=OTHER), contradicted("issuance-unlogged")),
    ("another user", "user",
     lambda: edited(USER_ROW, userId=OTHER), contradicted("issuance-principal-mismatch")),
    ("user id removed", "user",
     lambda: edited(USER_ROW, userId=KeyError), left_open("subject-not-comparable")),
    ("user id emptied to the nil id", "user",
     lambda: edited(USER_ROW, userId="00000000-0000-0000-0000-000000000000"),
     left_open("subject-not-comparable")),
    ("user row relabelled as a service sign-in", "user",
     lambda: edited(USER_ROW, signInEventTypes=["servicePrincipal"]),
     left_open("subject-not-comparable")),
    ("user row relabelled as another service principal's sign-in", "user",
     lambda: edited(USER_ROW, signInEventTypes=["servicePrincipal"], servicePrincipalId=OTHER),
     contradicted("issuance-principal-mismatch")),
    ("a type of no known kind yet", "user",
     lambda: edited(USER_ROW, signInEventTypes=["unknownFutureValue"]),
     left_open("subject-not-comparable")),
    ("another service principal", "service",
     lambda: edited(SERVICE_ROW, servicePrincipalId=OTHER, appId=SERVICE_APP),
     contradicted("issuance-principal-mismatch")),
    ("service row relabelled as a user sign-in", "service",
     lambda: edited(SERVICE_ROW, signInEventTypes=["nonInteractiveUser"], userId=OTHER),
     contradicted("issuance-principal-mismatch")),
    ("moved past the skew", "user",
     lambda: edited(USER_ROW, createdDateTime="2026-09-19T11:05:01Z"),
     contradicted("issuance-unlogged")),
    ("moved before the skew", "user",
     lambda: edited(USER_ROW, createdDateTime="2026-09-19T10:54:59Z"),
     contradicted("issuance-unlogged")),
    ("another tenant's sign-in", "user",
     lambda: edited(USER_ROW, resourceTenantId=OTHER), left_open("tenant-not-comparable")),
]


@pytest.mark.parametrize(("kind", "export", "expected"),
                         [t[1:] for t in TAMPERED], ids=[t[0] for t in TAMPERED])
def test_a_tampered_export_does_not_back_the_record(
        tmp_path: Path, kind: str, export: Callable[[], dict], expected: tuple[str, str]) -> None:
    assert outcome(judge(tmp_path, [record(kind)], FULL)) == SUPPORTED
    result = judge(tmp_path, [record(kind)], export())
    assert outcome(result) == expected
    assert result["checks"][0]["backing_events"] == []


def test_a_sign_in_at_the_edge_of_the_skew_backs_the_record(tmp_path: Path) -> None:
    export = edited(USER_ROW, createdDateTime="2026-09-19T11:05:00Z")
    assert outcome(judge(tmp_path, [record()], export)) == SUPPORTED


def _page(**members: Any) -> dict:
    return copy.deepcopy(FULL) | members


def _twice(**changed: Any) -> dict:
    export = copy.deepcopy(FULL)
    export["value"].append(copy.deepcopy(export["value"][USER_ROW]) | changed)
    return export


REFUSED: list[tuple[str, Callable[[], Any]]] = [
    ("one page of several", lambda: _page(**{
        "@odata.nextLink": "https://graph.microsoft.com/beta/auditLogs/signIns?$skiptoken=1"})),
    ("an empty next link", lambda: _page(**{"@odata.nextLink": None})),
    ("a next link under another name", lambda: _page(nextLink="https://graph.example/next")),
    ("an array of pages", lambda: [copy.deepcopy(FULL)]),
    ("no value", lambda: {"@odata.context": FULL["@odata.context"]}),
    ("value not an array", lambda: _page(value={})),
    ("a row that is not an object", lambda: ["row"]),
    ("a sign-in twice", _twice),
    ("one id for two sign-ins", lambda: _twice(userId=OTHER)),
    ("one id in two cases", lambda: _twice(id=USER_ID.upper())),
    ("errorCode false", lambda: edited(USER_ROW, status=failed(False))),
    ("errorCode true", lambda: edited(USER_ROW, status=failed(True))),
    ("errorCode as text", lambda: edited(USER_ROW, status=failed("0"))),
    ("errorCode as a fraction", lambda: edited(USER_ROW, status=failed(0.0))),
    ("errorCode null", lambda: edited(USER_ROW, status=failed(None))),
    ("status without errorCode", lambda: edited(USER_ROW, status={"failureReason": None})),
    ("no status", lambda: edited(USER_ROW, status=KeyError)),
    ("no appId", lambda: edited(USER_ROW, appId=KeyError)),
    ("an empty appId", lambda: edited(USER_ROW, appId="")),
    ("a null appId", lambda: edited(USER_ROW, appId=None)),
    # The nil id is how Graph writes an absent id: it is refused like the other absent forms,
    # never read as a row of no client that silently stops backing the record.
    ("the nil appId", lambda: edited(USER_ROW, appId="00000000-0000-0000-0000-000000000000")),
    ("no id", lambda: edited(USER_ROW, id=KeyError)),
    ("no time", lambda: edited(USER_ROW, createdDateTime=KeyError)),
    ("a time with no offset", lambda: edited(USER_ROW, createdDateTime="2026-09-19T11:00:01")),
    ("userId a number", lambda: edited(USER_ROW, userId=5)),
    ("types as one string", lambda: edited(USER_ROW, signInEventTypes="interactiveUser")),
    ("a type that is not a string", lambda: edited(USER_ROW, signInEventTypes=[["x"]])),
    ("a row with no types among rows with them",
     lambda: edited(USER_ROW, signInEventTypes=KeyError)),
    ("empty types", lambda: edited(USER_ROW, signInEventTypes=[])),
    ("agent as text", lambda: edited(USER_ROW, agent="notAgentic")),
    ("agentType as a list", lambda: edited(USER_ROW, agent={"agentType": []})),
    # A row of no use to any record is still part of the export.
    ("a malformed row for another application",
     lambda: second_row(USER_ROW, appId=OTHER, status=failed("0"))),
]


@pytest.mark.parametrize("export", [t[1] for t in REFUSED], ids=[t[0] for t in REFUSED])
def test_a_malformed_or_partial_export_refuses_without_a_verdict(
        tmp_path: Path, export: Callable[[], Any]) -> None:
    with pytest.raises(CaseError):
        judge(tmp_path, [record()], export())


@pytest.mark.parametrize("raw", [b for b in HOSTILE_BYTES if b != b"[]"])
def test_bytes_that_are_no_export_refuse(tmp_path: Path, raw: bytes) -> None:
    with pytest.raises(CaseError):
        judge(tmp_path, [record()], None, raw=raw)


def test_an_empty_export_is_an_export_that_logged_nothing(tmp_path: Path) -> None:
    assert outcome(judge(tmp_path, [record()], [])) == contradicted("issuance-unlogged")


def test_export_bytes_changed_after_binding_refuse(tmp_path: Path) -> None:
    case, policy = _case(tmp_path, [record()], json.dumps(FULL).encode(), {})
    data = json.dumps(FULL).replace(USER, OTHER).encode()
    (tmp_path / "export.json").write_bytes(data)
    with pytest.raises(CaseError, match="binding_mismatch"):
        adjudicate(case, policy, tmp_path)


# --------------------------------------------------------------------------
# The subject: the log carries object ids and never the pairwise sub.
# --------------------------------------------------------------------------

def test_a_pairwise_subject_is_never_called_another_subject(tmp_path: Path) -> None:
    result = judge(tmp_path, [record(subject=PAIRWISE)], FULL)
    assert outcome(result) == left_open("subject-not-comparable")
    assert result["checks"][0]["status"] == "unknown"


def test_a_pairwise_subject_with_no_sign_in_by_its_client_is_unlogged(tmp_path: Path) -> None:
    result = judge(tmp_path, [record(subject=PAIRWISE)], _without(USER_ROW))
    assert outcome(result) == contradicted("issuance-unlogged")


def test_a_pairwise_subject_with_only_refusals_for_its_client_is_refused(tmp_path: Path) -> None:
    export = edited(USER_ROW, status=failed())
    result = judge(tmp_path, [record(subject=PAIRWISE)], export)
    assert outcome(result) == contradicted("issuance-refused")


def test_a_user_principal_name_is_not_a_subject(tmp_path: Path) -> None:
    export = edited(USER_ROW, userPrincipalName="alice@example.org")
    result = judge(tmp_path, [record(subject="alice@example.org")], export)
    assert outcome(result) == left_open("subject-not-comparable")


@pytest.mark.parametrize("types", [["interactiveUser"], ["nonInteractiveUser"]])
def test_the_client_id_never_stands_in_for_a_user(tmp_path: Path, types: list[str]) -> None:
    export = edited(USER_ROW, signInEventTypes=types)
    result = judge(tmp_path, [record("service", subject=USER_APP, client=USER_APP)], export)
    assert outcome(result) == contradicted("issuance-principal-mismatch")


def test_a_user_row_that_also_names_a_service_principal_backs_only_the_user(
        tmp_path: Path) -> None:
    export = edited(USER_ROW, servicePrincipalId=OTHER)
    result = judge(tmp_path, [record("service", subject=OTHER, client=USER_APP)], export)
    assert outcome(result) == contradicted("issuance-principal-mismatch")


def test_an_application_id_is_never_the_subject_of_an_app_only_sign_in(tmp_path: Path) -> None:
    """No token's oid or sub carries the appId; the service principal's object id is the subject.
    A record that names its client as its subject is not backed by the client's own row."""
    result = judge(tmp_path, [record("service", subject=SERVICE_APP)], FULL)
    assert outcome(result) == contradicted("issuance-principal-mismatch")
    assert result["checks"][0]["backing_events"] == []


def test_an_app_only_row_does_not_back_a_delegation_that_names_the_app(tmp_path: Path) -> None:
    """One application signs in for a user and as itself: a record naming the app as its subject
    is backed by neither row."""
    export = edited(USER_ROW, appId=SERVICE_APP)
    result = judge(tmp_path, [record("user", client=SERVICE_APP, subject=SERVICE_APP)], export)
    assert outcome(result) == contradicted("issuance-principal-mismatch")
    # The user's own record still reconciles with the user row.
    assert outcome(judge(tmp_path, [record("user", client=SERVICE_APP)], export)) == SUPPORTED


@pytest.mark.parametrize("absent", ["", None, "00000000-0000-0000-0000-000000000000", KeyError])
def test_an_app_only_row_that_names_no_service_principal_names_no_subject(
        tmp_path: Path, absent: Any) -> None:
    """The client id never stands in for the missing servicePrincipalId, so a genuine record is
    left open, as a user row without userId leaves it."""
    export = edited(SERVICE_ROW, servicePrincipalId=absent)
    result = judge(tmp_path, [record("service")], export)
    assert outcome(result) == left_open("subject-not-comparable")
    assert result["checks"][0]["backing_events"] == []


@pytest.mark.parametrize("types", [["servicePrincipal", "interactiveUser"],
                                   ["nonInteractiveUser", "managedIdentity"],
                                   ["interactiveUser", "unknownFutureValue"],
                                   ["unknownFutureValue"]])
@pytest.mark.parametrize(("kind", "row", "member"), [
    ("user", USER_ROW, "servicePrincipalId"), ("service", SERVICE_ROW, "userId")])
def test_a_row_of_both_kinds_or_a_future_kind_names_no_subject(
        tmp_path: Path, types: list[str], kind: str, row: int, member: str) -> None:
    """Which member names the principal of a row of mixed or future kind is not known, so the
    other member is never read as another subject of the record."""
    export = edited(row, signInEventTypes=types, **{member: OTHER})
    result = judge(tmp_path, [record(kind)], export)
    assert outcome(result) == left_open("subject-not-comparable")


def test_a_success_naming_no_subject_outranks_a_refusal_beside_it(tmp_path: Path) -> None:
    """The unnamed success may be the record's own, so the refusal contradicts nothing."""
    export = second_row(USER_ROW, status=failed())
    del export["value"][USER_ROW]["userId"]
    result = judge(tmp_path, [record()], export)
    assert outcome(result) == left_open("subject-not-comparable")


def test_a_refusal_of_the_subject_beside_another_users_success_is_refused(
        tmp_path: Path) -> None:
    export = second_row(USER_ROW, userId=OTHER)
    export["value"][USER_ROW]["status"] = failed()
    assert outcome(judge(tmp_path, [record()], export)) == contradicted("issuance-refused")


# --------------------------------------------------------------------------
# Every id member is a GUID, one of the four absent forms, or a refusal.
# --------------------------------------------------------------------------

def unreadable(guid: str) -> list[Any]:
    """Values of an id member that are neither a GUID nor an absent form."""
    return [" " + guid, guid + " ", "{" + guid + "}", guid.replace("-", ""), "null", 5, []]


@pytest.mark.parametrize("value", unreadable(SERVICE))
def test_an_unreadable_service_principal_id_refuses(tmp_path: Path, value: Any) -> None:
    """Text that is not a GUID is no object id: compared as written, it would name another
    subject and contradict a genuine record."""
    with pytest.raises(CaseError, match="servicePrincipalId"):
        judge(tmp_path, [record("service")], edited(SERVICE_ROW, servicePrincipalId=value))


@pytest.mark.parametrize("value", unreadable(USER))
def test_an_unreadable_user_id_refuses(tmp_path: Path, value: Any) -> None:
    with pytest.raises(CaseError, match="userId"):
        judge(tmp_path, [record("user")], edited(USER_ROW, userId=value))


@pytest.mark.parametrize("value", [*ABSENT_FORMS, " ", "0", " " + USER_APP, "{" + USER_APP + "}",
                                   USER_APP.replace("-", ""), "null"])
def test_an_app_id_that_is_no_application_id_is_refused(tmp_path: Path, value: Any) -> None:
    """A row that names no readable client cannot be the record's, and dropping it silently would
    read the gap it leaves as a sign-in the provider never logged."""
    with pytest.raises(CaseError, match="appId"):
        judge(tmp_path, [record("user")], edited(USER_ROW, appId=value))


@pytest.mark.parametrize("value", [" " + TENANT, "{" + TENANT + "}", "null", 5])
def test_an_unreadable_tenant_id_refuses(tmp_path: Path, value: Any) -> None:
    with pytest.raises(CaseError, match="resourceTenantId"):
        judge(tmp_path, [record("user")], edited(USER_ROW, resourceTenantId=value))


@pytest.mark.parametrize("value", [*ABSENT_FORMS, "x", " " + USER_ID, 5])
def test_a_sign_in_id_that_is_no_guid_or_absent_refuses(tmp_path: Path, value: Any) -> None:
    with pytest.raises(CaseError, match=r"\.id"):
        judge(tmp_path, [record("user")], edited(USER_ROW, id=value))


def test_every_absent_form_of_an_optional_id_is_one_absence(tmp_path: Path) -> None:
    """Missing, null, empty and the nil GUID are one absence: each leaves the record open the same
    way, and none of them is read as an id."""
    def results(kind: str, row: int, member: str) -> set[tuple[str, str]]:
        return {outcome(judge(tmp_path, [record(kind)], edited(row, **{member: form})))
                for form in ABSENT_FORMS}
    assert results("user", USER_ROW, "userId") == {left_open("subject-not-comparable")}
    assert results("service", SERVICE_ROW, "servicePrincipalId") == {
        left_open("subject-not-comparable")}
    for kind, row in (("user", USER_ROW), ("service", SERVICE_ROW)):
        assert results(kind, row, "resourceTenantId") == {left_open("tenant-not-comparable")}


@pytest.mark.parametrize("client", ["{" + USER_APP + "}", "reconciler"])
def test_a_record_client_that_is_no_guid_is_unlogged(tmp_path: Path, client: str) -> None:
    """An Entra token's client is an application GUID, so a record naming any other client claims
    an issuance no row can show, and an export of every type says none was logged."""
    result = judge(tmp_path, [record("user", client=client)], FULL)
    assert outcome(result) == contradicted("issuance-unlogged")


# --------------------------------------------------------------------------
# A missing entry is a finding only where the export could have held it.
# --------------------------------------------------------------------------

ABSENCES = [t for t in TAMPERED if t[1] == "user"]


@pytest.mark.parametrize("missing", ALL_TYPES)
@pytest.mark.parametrize("export", [t[2] for t in ABSENCES], ids=[t[0] for t in ABSENCES])
def test_with_one_type_undeclared_no_missing_entry_is_a_finding(
        tmp_path: Path, export: Callable[[], dict], missing: str) -> None:
    declared = [t for t in ALL_TYPES if t != missing]
    result = judge(tmp_path, [record()], export(), export_sign_in_types=declared)
    assert outcome(result) == left_open("sign-in-types-uncovered")


@pytest.mark.parametrize("window", [
    {"start": "2026-09-19T10:55:01Z", "end": "2026-09-19T12:00:00Z"},
    {"start": "2026-09-19T10:00:00Z", "end": "2026-09-19T11:04:59Z"},
])
def test_a_window_that_stops_within_the_skew_leaves_a_missing_entry_open(
        tmp_path: Path, window: dict) -> None:
    result = judge(tmp_path, [record()], _without(USER_ROW), export_window=window)
    assert outcome(result) == left_open("issuance-outside-window")
    # An entry that is there still backs the record.
    assert outcome(judge(tmp_path, [record()], FULL, export_window=window)) == SUPPORTED


def test_a_window_that_reaches_the_skew_exactly_covers_a_missing_entry(tmp_path: Path) -> None:
    window = {"start": "2026-09-19T10:55:00Z", "end": "2026-09-19T11:05:00Z"}
    result = judge(tmp_path, [record()], _without(USER_ROW), export_window=window)
    assert outcome(result) == contradicted("issuance-unlogged")


# --------------------------------------------------------------------------
# An entry not tied to the pinned tenant is evidence of nothing, and is not
# dropped either: where it may be the record's own, the record stays open.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("tenant", [OTHER, "", None, "00000000-0000-0000-0000-000000000000",
                                    KeyError])
@pytest.mark.parametrize(("kind", "row"), [("user", USER_ROW), ("service", SERVICE_ROW)])
def test_a_sign_in_not_tied_to_the_tenant_leaves_the_record_open(
        tmp_path: Path, tenant: Any, kind: str, row: int) -> None:
    """A row that names another resource tenant, or none, neither backs the record nor vanishes
    so that the record reads as unlogged."""
    result = judge(tmp_path, [record(kind)], edited(row, resourceTenantId=tenant))
    assert outcome(result) == left_open("tenant-not-comparable")
    assert result["checks"][0]["backing_events"] == []


def test_the_users_home_tenant_does_not_tie_a_row_to_the_issuer(tmp_path: Path) -> None:
    export = edited(USER_ROW, resourceTenantId=OTHER, homeTenantId=TENANT)
    assert outcome(judge(tmp_path, [record()], export)) == left_open("tenant-not-comparable")


def test_a_foreign_row_with_no_subject_leaves_the_record_open(tmp_path: Path) -> None:
    export = edited(USER_ROW, resourceTenantId=OTHER, userId=KeyError)
    assert outcome(judge(tmp_path, [record()], export)) == left_open("tenant-not-comparable")


def test_a_pairwise_subject_beside_a_foreign_success_is_open(tmp_path: Path) -> None:
    export = edited(USER_ROW, resourceTenantId=OTHER)
    result = judge(tmp_path, [record(subject=PAIRWISE)], export)
    assert outcome(result) == left_open("tenant-not-comparable")


@pytest.mark.parametrize(("members", "expected"), [
    # Another user's success elsewhere is not this subject's, and the tenant's own log is silent.
    ({"userId": OTHER}, contradicted("issuance-unlogged")),
    # A refusal elsewhere cannot be the record's issuance, and is no refusal by this tenant.
    ({"status": failed()}, contradicted("issuance-unlogged")),
])
def test_a_foreign_row_that_cannot_be_the_records_own_is_not_evidence(
        tmp_path: Path, members: dict, expected: tuple[str, str]) -> None:
    export = edited(USER_ROW, resourceTenantId=OTHER, **members)
    assert outcome(judge(tmp_path, [record()], export)) == expected


def test_a_foreign_row_does_not_outrank_a_backing_row(tmp_path: Path) -> None:
    export = second_row(USER_ROW, resourceTenantId=OTHER)
    result = judge(tmp_path, [record()], export)
    assert outcome(result) == SUPPORTED
    assert result["checks"][0]["backing_events"] == [USER_ID]


def test_a_foreign_success_of_the_subject_outranks_a_mismatch(tmp_path: Path) -> None:
    """The tenant's own row names another user, but the record's own may be the foreign one."""
    export = second_row(USER_ROW, resourceTenantId=OTHER)
    export["value"][USER_ROW]["userId"] = OTHER
    assert outcome(judge(tmp_path, [record()], export)) == left_open("tenant-not-comparable")


def test_a_foreign_row_leaves_an_uncovered_export_uncovered(tmp_path: Path) -> None:
    result = judge(tmp_path, [record()], edited(USER_ROW, resourceTenantId=OTHER),
                   export_sign_in_types=["interactiveUser"])
    assert outcome(result) == left_open("sign-in-types-uncovered")


def test_a_contradiction_outranks_an_open_record(tmp_path: Path) -> None:
    records = [record(subject=PAIRWISE), record("service", subject=OTHER)]
    assert outcome(judge(tmp_path, records, FULL)) == contradicted("issuance-principal-mismatch")


# --------------------------------------------------------------------------
# Issuances to agents that no record accounts for.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("agent", [
    {"agentType": "agenticAppInstance"},
    {"agentType": "agenticApp"},
    {"agentType": "unknownFutureValue"},
    {"agentType": "notAgentic", "agentSubjectType": "agentIDuser"},
    {"agentType": "notAgentic", "agentSubjectType": "agentIdentityBlueprintPrincipal"},
    {"agentSubjectType": "agenticApp"},
    {"agentType": "bogus", "agentSubjectType": "agenticAppInstance"},
])
def test_an_agent_sign_in_no_record_accounts_for_is_reported(tmp_path: Path,
                                                             agent: dict) -> None:
    result = judge(tmp_path, [record()], edited(SERVICE_ROW, agent=agent))
    assert outcome(result) == SUPPORTED
    assert result["checks"][-1] == {"id": "unobserved_issuances", "status": "unknown",
                                    "events": [SERVICE_ID]}


@pytest.mark.parametrize("tenant", [OTHER, KeyError])
def test_an_agent_sign_in_not_tied_to_the_tenant_is_still_reported(tmp_path: Path,
                                                                   tenant: Any) -> None:
    """The row is no evidence about a record, but it is a logged issuance no record accounts for;
    it must not disappear from the check."""
    other_app = "abcdabcd-1111-4222-8333-944455566677"
    agent = {"agentType": "agenticAppInstance", "agentSubjectType": "agenticAppInstance"}
    export = second_row(SERVICE_ROW, appId=other_app, servicePrincipalId=other_app,
                        resourceTenantId=tenant, agent=agent)
    if tenant is KeyError:
        del export["value"][-1]["resourceTenantId"]
    result = judge(tmp_path, [record("service")], export)
    assert outcome(result) == SUPPORTED
    assert result["checks"][-1] == {"id": "unobserved_issuances", "status": "unknown",
                                    "events": [OTHER]}


def test_an_unclassified_foreign_success_leaves_the_agents_unknown(tmp_path: Path) -> None:
    export = second_row(SERVICE_ROW, appId=OTHER, resourceTenantId=OTHER, agent=None)
    result = judge(tmp_path, [record("service")], export)
    assert result["checks"][-1] == {"id": "unobserved_issuances", "status": "unknown",
                                    "events": []}


def test_a_service_principal_is_not_by_that_alone_an_agent(tmp_path: Path) -> None:
    result = judge(tmp_path, [record()], FULL)
    assert result["checks"][-1]["status"] == "pass"


@pytest.mark.parametrize("agent", [
    None, KeyError, {},
    # agentSubjectType alone can mark an agent, so one member saying notAgentic is not enough.
    {"agentType": "notAgentic"},
    {"agentSubjectType": "notAgentic"},
    {"agentType": "notAgentic", "agentSubjectType": None},
    # A value the enum does not define says nothing either way.
    {"agentType": "bogus"},
    {"agentType": "bogus", "agentSubjectType": "notAgentic"},
    {"agentType": "notAgentic", "agentSubjectType": "bogus"},
    {"agentType": "NotAgentic", "agentSubjectType": "notAgentic"},
])
def test_a_success_that_does_not_say_what_it_is_leaves_the_agents_unknown(
        tmp_path: Path, agent: Any) -> None:
    result = judge(tmp_path, [record()], edited(SERVICE_ROW, agent=agent))
    assert result["checks"][-1] == {"id": "unobserved_issuances", "status": "unknown",
                                    "events": []}


# --------------------------------------------------------------------------
# The consumer's side.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("issuer", [
    "https://login.microsoftonline.com/common/v2.0",
    "https://login.microsoftonline.com/organizations/v2.0",
    "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0",
    f"https://idp.example.org/{TENANT}/v2.0",
    f"https://login.microsoftonline.com.evil.example/{TENANT}/v2.0",
    f"https://login.microsoftonline.com/{TENANT}/oauth2/default",
    f"http://login.microsoftonline.com/{TENANT}/v2.0",
    "https://[abc",
])
def test_an_issuer_that_names_no_entra_tenant_refuses(tmp_path: Path, issuer: str) -> None:
    with pytest.raises(CaseError, match="assessment.issuer"):
        judge(tmp_path, [record()], FULL, issuer=issuer)


@pytest.mark.parametrize("declared", [
    [], "interactiveUser", ["interactiveUser", "interactiveUser"], ["unknownFutureValue"],
    [["interactiveUser"]], [1], {"interactiveUser": True}, 5,
])
def test_a_bad_declaration_of_types_refuses(tmp_path: Path, declared: Any) -> None:
    with pytest.raises(CaseError, match="export_sign_in_types"):
        judge(tmp_path, [record()], FULL, export_sign_in_types=declared)


def test_entra_requires_the_declaration(tmp_path: Path) -> None:
    with pytest.raises(CaseError, match="export_sign_in_types"):
        judge(tmp_path, [record()], FULL, export_sign_in_types=None)


@pytest.mark.parametrize("provider", ["auth0", "okta"])
def test_no_other_provider_reads_the_declaration(tmp_path: Path, provider: str) -> None:
    with pytest.raises(CaseError, match="export_sign_in_types"):
        judge(tmp_path, [record()], [], provider=provider)


@pytest.mark.parametrize("provider", [["entra"], {"entra": 1}, 5, "Entra"])
def test_a_provider_that_is_no_known_name_refuses(tmp_path: Path, provider: Any) -> None:
    with pytest.raises(CaseError, match="assessment.provider"):
        judge(tmp_path, [record()], FULL, provider=provider)


# --------------------------------------------------------------------------
# Totality: no value anywhere in an export makes the reader raise, and none of
# them in a member the verdict rests on backs the record.
# --------------------------------------------------------------------------

#: The members of the backing row that decide whether it backs the record.
DECIDING = [("appId",), ("userId",), ("createdDateTime",), ("status",), ("status", "errorCode")]


def test_no_value_in_an_export_makes_the_reader_raise(tmp_path: Path) -> None:
    data = record()
    one_row = {"@odata.context": FULL["@odata.context"], "value": [FULL["value"][USER_ROW]]}
    raised, wrongly_backed, judged = [], [], 0
    for path, export in variants(one_row, [h for h in HOSTILE if h not in LONG_URLS]):
        judged += 1
        try:
            result = judge(tmp_path, [data], export)
        except CaseError:
            continue
        except Exception as error:  # noqa: BLE001 - totality counts what escaped
            raised.append(f"{path}: {type(error).__name__}: {error}")
            continue
        if path[:2] == ("value", 0) and path[2:] in DECIDING and outcome(result) == SUPPORTED:
            node: Any = export
            for step in path:
                node = node.get(step) if isinstance(node, dict) else node[step]
            # The hostile set holds 0, which is the success code the row already has.
            if not (path[-1] == "errorCode" and type(node) is int and node == 0):
                wrongly_backed.append(f"{path}: {node!r}")
    assert raised == []
    assert wrongly_backed == []
    assert judged > 1000
