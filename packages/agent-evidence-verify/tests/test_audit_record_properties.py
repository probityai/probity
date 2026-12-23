"""The guarantees of the two audit-record claims, as properties over generated inputs.

Each property is judged over ``audit_record_domain.items`` (every node of nine members replaced by
every hostile value at the nodes the text-dependent rules read, a stride elsewhere), never over a
list of examples:

- totality: no input makes either claim raise, under either text;
- the text is the consumer's alone: every check names the text the consumer chose, and nothing a
  record carries selects another;
- under the published text the reader reads every input as 0.10.0 did, except the closed list of
  changes made since (``_explained_by_a_delta``);
- the proposed text reads a record as the published text does unless the record carries what a
  pinned proposal page speaks to (``_out_of_reach_of_the_proposal``): an evaluatedAt, an
  identityProvider or pinnedThumbprint, an input exactly maxAge old, a record at a held deadline;
- both claims run one principal rule.
"""

from __future__ import annotations

import base64
import datetime
import functools
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify import adjudicate
from agent_evidence_verify.adapters import _audit_record_reader as reader
from agent_evidence_verify.adapters import audit_principal, audit_record
from agent_evidence_verify.common import CaseError
from audit_record_domain import (
    BASELINE,
    MEMBERS,
    PRINCIPAL_TIME_PATHS,
    Item,
    digest,
    entry,
    fingerprint,
    items,
    old_principal_reading,
    trust,
)
from audit_record_hostile import (
    HOSTILE_URLS,
    KEY,
    PUBLIC,
    envelope_bytes,
    signed,
    statement_of,
)

PUBLISHED, PROPOSED = reader.TEXT_PUBLISHED, reader.TEXT_PROPOSED_05
TEXTS = (PUBLISHED, PROPOSED)
IDS = [draft_id for _, draft_id in MEMBERS]
ROOT = {draft_id: root for root, draft_id in MEMBERS}
DATA = Path(__file__).parent / "data"


def _decision_of_full(check: dict[str, Any]) -> tuple[str, str]:
    """What ``agent_audit_record/v1`` decides from its one check (audit_record.adjudicate)."""
    if check["status"] == "pass":
        return "supported", "record_conforms"
    return "contradicted", check["first_code"]


def _decision_of_alone(report: audit_principal.Report) -> tuple[str, str]:
    """What ``audit_principal/v1`` decides from its report (audit_principal.adjudicate)."""
    if report.verdict == "absent":
        return "not_established", "principal_absent"
    if report.verdict != "valid":
        return "contradicted", report.codes[0]
    return "supported", "principal_conforms"


@functools.cache
def _judged(draft_id: str) -> list[tuple[Item, dict[str, Any]]]:
    """Every input of the member, judged by both claims under both texts. A raise is recorded
    as ``("RAISE", <type>)`` so the totality property can count it."""
    root = ROOT[draft_id]
    document = trust(root)
    heads = reader.tree_heads(document)
    predicate_type = entry(root, draft_id).get("predicateType")
    out = []
    for item in items(root, draft_id):
        result: dict[str, Any] = {}
        for text in TEXTS:
            try:
                check = audit_record.judge(item.raw, document, heads, item.shape, predicate_type,
                                           text)
                result["full", text] = (_decision_of_full(check), check)
            except Exception as error:  # noqa: BLE001 - totality counts what escaped
                result["full", text] = (("RAISE", type(error).__name__), None)
            try:
                report = audit_principal.verify(item.envelope, PUBLIC, text)
                result["alone", text] = (_decision_of_alone(report),
                                         audit_principal.report_check(report, text))
            except Exception as error:  # noqa: BLE001
                result["alone", text] = (("RAISE", type(error).__name__), None)
        out.append((item, result))
    return out


def _show(item: Item) -> str:
    value = "<removed>" if item.removed else repr(item.value)[:60]
    return f"{item.member} {item.path} = {value}"


# --------------------------------------------------------------------------
# Totality, and the consumer's text.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("draft_id", IDS)
def test_no_input_makes_either_claim_raise_under_either_text(draft_id: str) -> None:
    raised = [f"{_show(item)}: {claim} {text} {decision}" for item, result in _judged(draft_id)
              for (claim, text), (decision, _) in result.items() if decision[0] == "RAISE"]
    assert raised == []


@pytest.mark.parametrize("draft_id", IDS)
def test_every_check_names_the_text_the_consumer_chose(draft_id: str) -> None:
    """The domain writes both revision tokens into every node; no record bytes move the text a
    check reports, or put a provider into a check under the published text."""
    wrong = []
    for item, result in _judged(draft_id):
        for (claim, text), (_, check) in result.items():
            if check is not None and check["revision"] != text:
                wrong.append(f"{_show(item)}: {claim} under {text} reports {check['revision']}")
            if check is not None and text == PUBLISHED and "provider" in check:
                wrong.append(f"{_show(item)}: {claim} carries a provider under {text}")
    assert wrong == []


# --------------------------------------------------------------------------
# Under the published text, every input reads as 0.10.0 read it, but for the closed list.
# --------------------------------------------------------------------------

@functools.cache
def _baseline() -> dict[str, Any]:
    return json.loads(BASELINE.read_text(encoding="utf-8"))


def _principal_time_read_differs(item: Item) -> bool:
    """Delta 2: the principal claim reads each time of the principal rule as the full reader
    does, RFC 3339 only, where 0.10.0's claim read what ``fromisoformat`` reads. An input whose
    time the two readings read differently, refused by one or read as another instant, may
    move the principal claim's decision, in either direction."""
    if item.node not in PRINCIPAL_TIME_PATHS or item.removed:
        return False
    try:
        rfc3339 = reader._instant(item.value)
    except reader.Malformed:
        rfc3339 = None
    return old_principal_reading(item.value) != rfc3339


def _names_a_transaction_at_zero(item: Item) -> bool:
    """An input of the varied record settles an amount of 0 and names a transaction (CS57)."""
    try:
        entries = item.statements[item.varied]["predicate"]["evaluation"]["inputs"]
    except (KeyError, TypeError):
        return False
    for each in entries if isinstance(entries, list) else []:
        try:
            settled = each["consumption"]["settled"]
            amount, transaction = settled["amount"], settled["transaction"]
        except (KeyError, TypeError):
            continue
        if type(amount) is int and amount == 0 and (
                isinstance(transaction, str) and transaction != ""):
            return True
    return False


def _explained_by_a_delta(claim: str, item: Item, old_reason: str,
                          new: tuple[tuple[str, str], dict[str, Any] | None]) -> bool:
    """The closed list of changes made since 0.10.0 under the published text, on an input whose
    trust document and case are valid. Delta 1, an input 0.10.0 raised on, is excluded before
    this is asked; delta 4 reads the trust document, which is fixed here. Deltas 1 to 5 are
    0.11.0's."""
    (decision, reason), check = new
    old_decision = {"record_conforms": "supported", "principal_conforms": "supported",
                    "principal_absent": "not_established"}.get(old_reason, "contradicted")
    if old_reason.startswith("unhandled-shape") and decision == old_decision:
        return True  # delta 3: a named code of the same verdict
    if claim == "alone" and _principal_time_read_differs(item):
        return True  # delta 2
    refusal = "set-record-malformed" if item.shape == "set" else "consumption-value-invalid"
    if claim == "full" and reason == refusal and _names_a_transaction_at_zero(item):
        return True  # delta 6: a transaction named at a settled amount of 0 (Section 5.9)
    # Delta 5: a set listing more than MAX_MISSING gaps. 0.10.0 built one entry per gap.
    return check is not None and check.get("set", {}).get("missingCount", 0) > reader.MAX_MISSING


def test_the_baseline_was_judged_over_this_domain() -> None:
    """The 0.10.0 readings were produced over exactly these inputs: rerun the generator,
    ``python tests/audit_record_domain.py <0.10.0 src> tests/data/audit-record-baseline/0.10.0.json``,
    whenever the domain changes."""
    table = _baseline()
    for root, draft_id in MEMBERS:
        assert table["members"][draft_id]["digest"] == digest(list(items(root, draft_id))), draft_id


@pytest.mark.parametrize("draft_id", IDS)
def test_the_published_text_reads_every_input_as_0_10_0_did(draft_id: str) -> None:
    table = _baseline()
    reasons = table["reasons"]
    rows = table["members"][draft_id]["rows"]
    judged = _judged(draft_id)
    assert len(rows) == len(judged)
    unexplained = []
    for (full_index, alone_index, *prints), (item, result) in zip(rows, judged, strict=True):
        for claim, old_reason, old_print in (("full", reasons[full_index], prints[0]),
                                             ("alone", reasons[alone_index], prints[1])):
            if old_reason.startswith("RAISE"):
                continue  # delta 1: the totality property judges the new decision
            new = result[claim, PUBLISHED]
            if new[0][1] == old_reason and fingerprint(claim, new[1]) == old_print:
                continue
            if not _explained_by_a_delta(claim, item, old_reason, new):
                unexplained.append(f"{_show(item)}: {claim} 0.10.0 {old_reason} -> {new[0]}"
                                   + (" (same reason, the check moved)"
                                      if new[0][1] == old_reason else ""))
    assert unexplained == []


# --------------------------------------------------------------------------
# The proposed text reads a record as the published text does, unless the record carries
# what a pinned proposal page speaks to.
# --------------------------------------------------------------------------

def _carries_a_proposed_member(statement: Any) -> bool:
    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    if not isinstance(predicate, dict):
        return False
    decision, principal = predicate.get("decision"), predicate.get("principal")
    return (isinstance(decision, dict) and "evaluatedAt" in decision) or (
        isinstance(principal, dict)
        and ("identityProvider" in principal or "pinnedThumbprint" in principal))


def _read(value: Any) -> datetime.datetime | None:
    try:
        return reader._instant(value)
    except reader.Malformed:
        return None


def _reported_at(statement: Any) -> datetime.datetime | None:
    try:
        return _read(statement["predicate"]["decision"]["reportedAt"])
    except (KeyError, TypeError):
        return None


def _has_an_input_exactly_max_age_old(statement: Any) -> bool:
    """An input whose age at decision.reportedAt equals its maxAge (FR2 and its sibling)."""
    reference = _reported_at(statement)
    try:
        entries = statement["predicate"]["evaluation"]["inputs"]
    except (KeyError, TypeError):
        return False
    if reference is None or not isinstance(entries, list):
        return False
    for each in entries:
        if not isinstance(each, dict) or isinstance(each.get("maxAge"), bool):
            continue
        produced = _read(each.get("lastResult"))
        if produced is not None and isinstance(each.get("maxAge"), int) and (
                (reference - produced).total_seconds() == each["maxAge"]):
            return True
    return False


def _deadlines(node: Any) -> list[datetime.datetime]:
    if isinstance(node, dict):
        found = [_read(node["deadline"])] if "deadline" in node else []
        return [*found, *(d for value in node.values() for d in _deadlines(value))]
    if isinstance(node, list):
        return [d for value in node for d in _deadlines(value)]
    return []


def _dated_at_a_deadline(statements: tuple) -> bool:
    """A record of the set dated exactly at a deadline a record of it holds (CS54, CS55)."""
    deadlines = {d for statement in statements for d in _deadlines(statement) if d is not None}
    return any(_reported_at(statement) in deadlines for statement in statements)


def _out_of_reach_of_the_proposal(item: Item) -> bool:
    """Where a pinned page of the proposed text speaks, and the two texts may differ: an
    evaluatedAt (FR21 to FR27), an identityProvider or pinnedThumbprint (PR17 to PR27), an
    input exactly maxAge old (the boundary), a record of a set at a held deadline (CS55)."""
    return not (any(_carries_a_proposed_member(s) or _has_an_input_exactly_max_age_old(s)
                    for s in item.statements)
                or (item.shape == "set" and _dated_at_a_deadline(item.statements)))


@pytest.mark.parametrize("draft_id", IDS)
def test_the_proposed_text_changes_no_verdict_no_pinned_page_speaks_to(draft_id: str) -> None:
    """An issuer the proposed grammar does not admit, on a principal that declares no
    identityProvider, is principal-malformed under -05 and conforms under -04: the grammar is
    a rule of the derivation, which runs only for a declared provider (the principal page,
    Section 2), and no text applies it to every issuer."""
    moved = []
    for item, result in _judged(draft_id):
        if not _out_of_reach_of_the_proposal(item):
            continue
        for claim in ("full", "alone"):
            published, proposed = result[claim, PUBLISHED][0], result[claim, PROPOSED][0]
            if published != proposed:
                moved.append(f"{_show(item)}: {claim} {published} -> {proposed}")
    assert moved == []


# --------------------------------------------------------------------------
# One principal rule.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("text", TEXTS)
@pytest.mark.parametrize("draft_id", IDS)
def test_both_claims_run_one_principal_rule(draft_id: str, text: str) -> None:
    """A principal-* reason of either claim is the reason of the other, unless the full claim
    refused first on a rule the principal claim does not run; when both pass they report one
    provider."""
    apart = []
    for item, result in _judged(draft_id):
        if item.shape != "envelope":
            continue
        (full, full_check), (alone, alone_check) = result["full", text], result["alone", text]
        one_reason = not full[1].startswith("principal-") or alone == full
        refused_first = not alone[1].startswith("principal-") or full[0] == "contradicted"
        if not (one_reason and refused_first):
            apart.append(f"{_show(item)}: full {full}, alone {alone}")
        elif full[0] == alone[0] == "supported" and (
                full_check.get("provider") != alone_check.get("provider")):
            apart.append(f"{_show(item)}: provider {full_check.get('provider')} and "
                         f"{alone_check.get('provider')}")
    assert apart == []


# --------------------------------------------------------------------------
# The proposed issuer grammar runs only for a declared provider.
# --------------------------------------------------------------------------

def _principal_record(issuer: str, **members: Any) -> bytes:
    """PR17 with its identityProvider removed and ``issuer`` written, plus ``members``."""
    envelope = json.loads((DATA / "audit-record-proposed" /
                           entry("audit-record-proposed", "PR17")["file"]).read_text())
    statement = statement_of(envelope)
    principal = statement["predicate"]["principal"]
    principal.pop("identityProvider")
    principal.update(issuer=issuer, **members)
    return envelope_bytes(statement)


def _both(record: bytes, text: str) -> tuple[tuple[str, str], tuple[str, str]]:
    document = trust("audit-record-proposed")
    check = audit_record.judge(record, document, reader.tree_heads(document), "envelope", None,
                               text)
    return _decision_of_full(check), _decision_of_alone(audit_principal.verify(record, PUBLIC,
                                                                                 text))


#: Issuers the proposed grammar does not admit and the https rule of both texts does: an IDN
#: host, userinfo, an empty port, a percent-encoded host, and each hostile URL.
UNPARSED_ISSUERS = ["https://b\u00fccher.example", "https://u@idp.example", "https://idp.example:/",
                    "https://id%70.example", *HOSTILE_URLS]


@pytest.mark.parametrize("issuer", UNPARSED_ISSUERS, ids=range(len(UNPARSED_ISSUERS)))
def test_an_issuer_of_a_principal_that_declares_no_provider_is_not_parsed(issuer: str) -> None:
    record = _principal_record(issuer)
    assert _both(record, PROPOSED) == _both(record, PUBLISHED)


@pytest.mark.parametrize("issuer", UNPARSED_ISSUERS, ids=range(len(UNPARSED_ISSUERS)))
def test_a_pinned_thumbprint_alone_does_not_parse_the_issuer(issuer: str) -> None:
    """The pin compares two thumbprints and derives nothing from the issuer."""
    pin = json.loads((DATA / "audit-record-proposed" / entry("audit-record-proposed", "PR17")[
        "file"]).read_text())
    thumbprint = statement_of(pin)["predicate"]["principal"]["keyThumbprint"]
    record = _principal_record(issuer, pinnedThumbprint=thumbprint)
    with_pin = _both(record, PROPOSED)
    assert with_pin == _both(_principal_record(issuer), PROPOSED)


@pytest.mark.parametrize(("port", "conforms"), [("0", True), ("65535", True), ("65536", False),
                                                 ("99999", False)])
def test_a_declared_provider_reads_the_port_range(port: str, conforms: bool) -> None:
    record = _principal_record(f"https://dev-1.okta.com:{port}/oauth2/default",
                               identityProvider="okta")
    expected = ((("supported", "record_conforms"), ("supported", "principal_conforms"))
                if conforms else (("contradicted", "principal-malformed"),) * 2)
    assert _both(record, PROPOSED) == expected


def test_two_identity_providers_in_one_principal_are_refused_by_both_claims() -> None:
    """A repeated member name: the full reader's duplicate check and the principal claim's
    I-JSON parse each refuse it, under the text that admits the member."""
    envelope = json.loads((DATA / "audit-record-proposed" /
                           entry("audit-record-proposed", "PR17")["file"]).read_text())
    payload = reader.canonical_bytes(statement_of(envelope))
    assert payload.count(b'"identityProvider":"okta"') == 1
    payload = payload.replace(b'"identityProvider":"okta"',
                              b'"identityProvider":"entra","identityProvider":"okta"')
    record = json.dumps({"payloadType": reader.PAYLOAD_TYPE,
                         "payload": base64.b64encode(payload).decode(),
                         "signatures": [{"sig": base64.b64encode(KEY.sign(
                             reader.pae(reader.PAYLOAD_TYPE, payload))).decode()}]}).encode()
    full, alone = _both(record, PROPOSED)
    assert full[0] == alone[0] == "contradicted"


def test_the_records_of_a_set_in_either_order_reach_one_set_result() -> None:
    for root, draft_id in (("audit-record", "CS53"), ("audit-record-proposed", "CS54")):
        member = json.loads((DATA / root / entry(root, draft_id)["file"]).read_text())
        document = trust(root)
        statements = [statement_of(e) for e in member["records"]]
        for text in TEXTS:
            results = []
            for order in (statements, statements[::-1]):
                raw = json.dumps({**member, "records": [signed(s) for s in order]}).encode()
                check = audit_record.judge(raw, document, reader.tree_heads(document), "set",
                                           None, text)
                results.append((check["set"]["verdict"], check["set"]["codes"]))
            assert results[0] == results[1], (draft_id, text)


# --------------------------------------------------------------------------
# The boundaries the two texts draw, one microsecond either side.
# --------------------------------------------------------------------------

AT = reader._instant("2026-11-01T10:00:00Z")
MICRO = datetime.timedelta(microseconds=1)


def _stamp(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@pytest.mark.parametrize(("offset", "stale_04", "stale_05"), [
    (-MICRO, False, False), (datetime.timedelta(0), False, True), (MICRO, True, True)])
def test_an_input_maxage_old_is_fresh_under_04_and_stale_under_05(
        offset: datetime.timedelta, stale_04: bool, stale_05: bool) -> None:
    produced = AT - datetime.timedelta(seconds=3600) - offset
    entry_ = {"input": "standing-source", "lastResult": _stamp(produced), "maxAge": 3600}
    assert reader._entry_unavailable(entry_, AT, PUBLISHED) is stale_04
    assert reader._entry_unavailable(entry_, AT, PROPOSED) is stale_05


@pytest.mark.parametrize(("offset", "ends_04", "ends_05"), [
    (-MICRO, False, False), (datetime.timedelta(0), True, False), (MICRO, True, True)])
def test_a_record_at_the_deadline_releases_the_hold_under_04_only(
        offset: datetime.timedelta, ends_04: bool, ends_05: bool) -> None:
    later = {"decision": {"reportedAt": _stamp(AT + offset)}}
    assert reader._hold_ended(later, AT, PUBLISHED) is ends_04
    assert reader._hold_ended(later, AT, PROPOSED) is ends_05


@pytest.mark.parametrize("gaps", [999, 1000, 1001])
def test_a_gap_list_is_exact_to_max_missing_and_counted_past_it(gaps: int) -> None:
    listed, total = reader._gaps("b", [gaps + 1], reader.MAX_MISSING)
    assert total == gaps
    assert [g["seq"] for g in listed] == list(range(1, min(gaps, reader.MAX_MISSING) + 1))


@pytest.mark.parametrize("gaps", [999, 1000, 1001])
def test_a_set_reports_missing_count_only_past_max_missing(gaps: int, tmp_path: Path) -> None:
    member = json.loads((DATA / "audit-record-proposed" /
                         entry("audit-record-proposed", "CS54")["file"]).read_text())
    statements = [statement_of(e) for e in member["records"]]
    for index, statement in enumerate(statements):
        statement["predicate"]["sequence"] = {"boundary": "b", "seq": gaps + 1 + index}
    raw = json.dumps({**member, "records": [signed(s) for s in statements]}).encode()
    document = trust("audit-record-proposed")
    joint = audit_record.judge(raw, document, reader.tree_heads(document), "set", None,
                               PUBLISHED)["set"]
    assert len(joint["missing"]) == min(gaps, reader.MAX_MISSING)
    assert joint.get("missingCount") == (gaps if gaps > reader.MAX_MISSING else None)


# --------------------------------------------------------------------------
# The text is the consumer's: chosen by name, exactly.
# --------------------------------------------------------------------------

def _adjudicate(claim: str, revision: Any, tmp_path: Path) -> dict:
    member = entry("audit-record-proposed", "PR17")
    data = (DATA / "audit-record-proposed" / member["file"]).read_bytes()
    manifest = (DATA / "audit-record-proposed" / "MANIFEST.json").read_bytes()

    def bind(name: str, raw: bytes) -> dict[str, Any]:
        (tmp_path / name).write_bytes(raw)
        return {"path": name, "length": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    if claim == "full":
        artifacts = {"record": bind("record.json", data), "trust": bind("trust.json", manifest)}
        assessment: dict[str, Any] = {"claim_type": audit_record.CLAIM_TYPE, "record": "record",
                                      "trust": "trust", "shape": "envelope"}
    else:
        artifacts = {"envelope": bind("envelope.json", data)}
        assessment = {"claim_type": audit_principal.CLAIM_TYPE, "envelope": "envelope",
                      "observer_public_key": json.loads(manifest)["keys"]["observer"]["publicKey"]}
    if revision is not _ABSENT:
        assessment["revision"] = revision
    return adjudicate({"schema_version": "probity-case/v1", "case_id": "c", "artifacts": artifacts},
                      {"schema_version": "probity-policy/v1", "assessments": {"c": assessment}},
                      tmp_path)


_ABSENT = object()
NOT_A_TEXT = [PUBLISHED.upper(), PROPOSED.upper(), f" {PUBLISHED}", f"{PUBLISHED} ",
              f"{PROPOSED}\n", f"{PROPOSED}\u200b", f"\ufeff{PUBLISHED}", PUBLISHED[:-1],
              "draft-gilda-audit-agent-audit-record-05", None, True, 4, 5.0, [PUBLISHED],
              {"text": PUBLISHED}]


@pytest.mark.parametrize("claim", ["full", "alone"])
@pytest.mark.parametrize("revision", NOT_A_TEXT, ids=range(len(NOT_A_TEXT)))
def test_a_revision_that_is_not_exactly_a_text_is_the_consumers_error(
        claim: str, revision: Any, tmp_path: Path) -> None:
    """``null`` is not absence: a consumer who writes a revision names one."""
    with pytest.raises(CaseError, match="assessment.revision"):
        _adjudicate(claim, revision, tmp_path)


@pytest.mark.parametrize("claim", ["full", "alone"])
@pytest.mark.parametrize(("revision", "text"), [(_ABSENT, PUBLISHED), (PUBLISHED, PUBLISHED),
                                                (PROPOSED, PROPOSED)])
def test_every_decision_names_its_text_and_the_pinned_pages(claim: str, revision: Any, text: str,
                                                            tmp_path: Path) -> None:
    result = _adjudicate(claim, revision, tmp_path)
    assert result["scope"]["revision"] == text
    assert result["checks"][0]["revision"] == text
    if text == PROPOSED:
        assert result["scope"]["proposed_texts"] == reader.PROPOSED_05_TEXTS
    else:
        assert "proposed_texts" not in result["scope"]


def test_the_pinned_pages_are_the_pages_the_proposed_members_cite() -> None:
    manifest = json.loads((DATA / "audit-record-proposed" / "MANIFEST.json").read_text())
    cited = {e["proposed"]["text"] for e in manifest["vectors"] if "proposed" in e}
    assert cited == set(reader.PROPOSED_05_TEXTS)
    assert all(len(digest_) == 64 for digest_ in reader.PROPOSED_05_TEXTS.values())
