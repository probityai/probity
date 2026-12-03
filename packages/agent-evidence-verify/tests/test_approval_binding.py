"""The approval-binding/v1 reader against the published corpus, and edits that try to get past it.

Every member of ``vectors-approval-binding`` in the pinned agent-evidence-vectors release is
judged with the decision and the reason the manifest declares. The edits below start from an
allowed member and change one thing each; each must be refused with the named check, so a check
that is dropped or moved in the order turns a test red.
"""

from __future__ import annotations

import copy
import json
import os
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify.adapters import approval_binding as ab

CORPUS = Path(str(files("agent_evidence_vectors") / "corpora" / "vectors-approval-binding"))
MANIFEST = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))
ALLOWED = CORPUS / "cases" / "allow-bound"


def _record(directory: Path = ALLOWED) -> tuple[dict[str, Any], bytes]:
    record = json.loads((directory / "record.json").read_text(encoding="utf-8"))
    return record, (directory / record["use"]["payloadFile"]).read_bytes()


def test_the_checks_are_the_published_readers_in_its_order() -> None:
    assert ab.CHECKS == (
        "contract_id_missing", "contract_id_unknown", "approval_not_cited", "approval_not_issued",
        "approval_id_ambiguous", "approval_request_completed_twice", "approval_not_granted",
        "approval_not_enforced", "approval_replayed", "transition_status_unknown",
        "approval_superseded", "renewal_transition_missing", "renewal_binding_invalid",
        "key_not_bound", "key_retired", "principal_mismatch", "event_phase_mismatch",
        "payload_mismatch", "approval_outside_validity", "effect_already_closed",
        "comparison_unavailable", "release_not_served_at_decision")


@pytest.mark.parametrize("entry", MANIFEST["vectors"], ids=lambda e: e["id"])
def test_every_published_member_is_judged_as_declared(entry: dict[str, Any]) -> None:
    decision, reason = ab.judge(CORPUS / entry["path"] / "record.json")
    assert {"decision": decision, "reason": reason} == entry["expected"]


def test_every_check_is_the_reason_of_some_published_member() -> None:
    reasons = {e["expected"]["reason"] for e in MANIFEST["vectors"]}
    assert set(ab.CHECKS) <= reasons


def test_the_allowed_member_is_allowed() -> None:
    assert ab.first_failure(*_record()) is None


def _edited(edit) -> str | None:
    record, used = _record()
    record = copy.deepcopy(record)
    edit(record)
    return ab.first_failure(record, used)


def _retire(record: dict[str, Any], *instants: str) -> None:
    approval = record["approval"]
    record["trustedKeys"][approval["approver"]] = "a-newer-key"
    record["retiredKeys"] = {approval["approver"]: [
        {"keyId": approval["keyId"], "retiredAt": at} for at in instants]}


def _transition(status: str, *, successor: bool = False):
    def edit(record: dict[str, Any]) -> None:
        own = record["approval"]["approvalId"]
        record["transitions"] = [{
            "status": status, "mode": ab.REPLACEMENT, "acceptedAt": record["use"]["usedAt"],
            "predecessorApprovalId": "someone-else" if successor else own,
            "successorApprovalId": own if successor else "someone-else",
            "predecessorDecisionId": "d-0", "successorDecisionId": "d-1"}]
    return edit


def _approval_change(**change: Any):
    """Change the approval and its presented copy alike, so the change is not an ambiguity."""
    def edit(record: dict[str, Any]) -> None:
        for approval in (record["approval"], *record["presentedApprovals"]):
            for key, value in change.items():
                if value is None:
                    approval.pop(key, None)
                else:
                    approval[key] = value
    return edit


def _presented_twin(**change: Any):
    def edit(record: dict[str, Any]) -> None:
        record["presentedApprovals"] = [record["approval"], {**record["approval"], **change}]
    return edit


EDITS: list[tuple[str, Any, str | None]] = [
    ("an issued register that omits the approval",
     lambda r: r.update(issuedApprovalIds=["another"]), "approval_not_issued"),
    ("no issued register at all", lambda r: r.pop("issuedApprovalIds"), "approval_not_issued"),
    ("an issued register holding the identifier as a substring only",
     lambda r: r.update(issuedApprovalIds=[r["approval"]["approvalId"] + "-x"]),
     "approval_not_issued"),
    ("a second approval answering the same request",
     _presented_twin(approvalId="a-second-answer"), "approval_request_completed_twice"),
    ("another approval under the same identifier",
     _presented_twin(target="workspace/other.json"), "approval_id_ambiguous"),
    ("another approval differing only in a member no check reads",
     _presented_twin(note="unread"), "approval_id_ambiguous"),
    ("the same approval presented twice, equal in every member", _presented_twin(), None),
    ("a denied request", _approval_change(outcome="denied"), "approval_not_granted"),
    ("no outcome", _approval_change(outcome=None), "approval_not_granted"),
    ("a grant spelled in another case", _approval_change(outcome="Approved"),
     "approval_not_granted"),
    ("an approval gathered in observe mode", lambda r: r.update(enforcement="observe"),
     "approval_not_enforced"),
    ("no enforcement mode", lambda r: r.pop("enforcement"), "approval_not_enforced"),
    ("enforcement spelled in another case", lambda r: r.update(enforcement="ENFORCE"),
     "approval_not_enforced"),
    ("a transition status in another case", _transition("Accepted"), "transition_status_unknown"),
    ("an unknown status on a transition into the approval",
     _transition("rolled-back", successor=True), "transition_status_unknown"),
    ("a proposed replacement", _transition("proposed"), None),
    ("an accepted replacement", _transition("accepted"), "approval_superseded"),
    ("issued at the instant the key retired",
     lambda r: _retire(r, r["approval"]["issuedAt"]), "key_retired"),
    ("issued before the key retired", lambda r: _retire(r, r["approval"]["expiresAt"]), None),
    ("a later entry retiring the key earlier",
     lambda r: _retire(r, r["approval"]["expiresAt"], r["approval"]["issuedAt"]), "key_retired"),
    ("a key neither trusted nor retired", lambda r: r["trustedKeys"].update(
        {r["approval"]["approver"]: "a-newer-key"}), "key_not_bound"),
]


@pytest.mark.parametrize(("label", "edit", "reason"), EDITS, ids=[e[0] for e in EDITS])
def test_an_edit_is_refused_by_the_named_check(label: str, edit, reason: str | None) -> None:
    assert _edited(edit) == reason, label


def _write(tmp_path: Path, record: dict[str, Any], used: bytes) -> Path:
    (tmp_path / "payload.bin").write_bytes(used)
    path = tmp_path / "record.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


@pytest.mark.parametrize("name", ["/etc/hostname", "../payload.bin", "a/payload.bin", "", ".",
                                  "..", 7, None])
def test_a_payload_file_outside_the_case_directory_is_never_read(
        name: Any, tmp_path: Path) -> None:
    record, used = _record()
    record["use"]["payloadFile"] = name
    case = tmp_path / "case"
    case.mkdir()
    assert ab.judge(_write(case, record, used)) == (ab.DENY, ab.PAYLOAD_FILE_UNSAFE)


@pytest.mark.parametrize("edit", [
    lambda r: r.pop("approval"), lambda r: r["approval"].pop("approvalId"),
    lambda r: r.update(transitions=[{"status": "accepted"}]),
    lambda r: r["use"].update(usedAt="not a time"),
    lambda r: r["policyRelease"].update(graceSeconds="ten"),
    lambda r: r.update(issuedApprovalIds=7),
    lambda r: r.update(issuedApprovalIds=r["approval"]["approvalId"] + "-and-more"),
    lambda r: r.update(consumedApprovalIds={"appr-0000": True}),
    lambda r: r.update(transitions={"status": "accepted"}),
    lambda r: r.update(presentedApprovals="appr-0001"),
    lambda r: r.update(trustedKeys=[])],
    ids=["no-approval", "no-identifier", "bare-transition", "bad-time", "bad-grace",
         "register-a-number", "register-a-string", "consumed-an-object", "transitions-an-object",
         "presented-a-string", "trusted-keys-a-list"])
def test_a_record_the_reader_cannot_read_is_denied_as_malformed(edit, tmp_path: Path) -> None:
    record, used = _record()
    edit(record)
    assert ab.judge(_write(tmp_path, record, used)) == (ab.DENY, ab.MALFORMED)


@pytest.mark.parametrize("text", ["[]", "not json", '{"use": {}, "use": {}}', '{"n": 9007199254740992}'],
                         ids=["a-list", "not-json", "a-member-twice", "an-integer-past-2-53"])
def test_a_document_that_is_not_a_readable_object_is_denied_as_malformed(
        text: str, tmp_path: Path) -> None:
    path = tmp_path / "record.json"
    path.write_text(text, encoding="utf-8")
    assert ab.judge(path) == (ab.DENY, ab.MALFORMED)



# Hostile records the r1 verifier's probe built from allow-bound (each broke the reader before this
# change: an allow the TypeScript reader denies, a raise, or another check's reason), and the
# attack-table records added with the repair. Each is judged from disk, as corpus mode judges it.

INSTANTS = ("issuedAt", "expiresAt", "usedAt", "acceptedAt", "decisionTime", "firstServedAt",
            "lastServedAt", "retiredAt")


def _respell(node: Any, spell) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in INSTANTS and isinstance(value, str):
                node[key] = spell(value)
            else:
                _respell(value, spell)
    elif isinstance(node, list):
        for value in node:
            _respell(value, spell)


def _judged(tmp_path: Path, edit, *, keep_presented: bool = False) -> tuple[str, str]:
    record, used = _record()
    record = copy.deepcopy(record)
    edit(record)
    if not keep_presented:
        record["presentedApprovals"] = [copy.deepcopy(record["approval"])]
    return ab.judge(_write(tmp_path, record, used))


def _set(path: str, value: Any):
    def edit(record: dict[str, Any]) -> None:
        *parents, last = path.split(".")
        node = record
        for name in parents:
            node = node[name]
        node[last] = value
    return edit


def _both(*edits):
    def edit(record: dict[str, Any]) -> None:
        for one in edits:
            one(record)
    return edit


# F1: every identifier a check looks something up by is a non-empty string. JSON object keys are
# strings, so a number or a boolean never matches an entry; read as is, it skipped the check.
LOOKUP_KEYS = [
    ("effectkey-int-consumed",
     _both(_set("use.effectKey", 5), _set("effectRegistry", {"5": "CONSUMED"}))),
    ("effectkey-bool-consumed",
     _both(_set("use.effectKey", True), _set("effectRegistry", {"true": "CONSUMED"}))),
    ("effectkey-float-consumed",
     _both(_set("use.effectKey", 1.5), _set("effectRegistry", {"1.5": "CONSUMED"}))),
    ("effectkey-empty", _both(_set("use.effectKey", ""), _set("effectRegistry", {"": "CONSUMED"}))),
    ("effectkey-list", _both(_set("use.effectKey", ["e"]), _set("effectRegistry", {}))),
    ("effectregistry-list", _both(_set("use.effectKey", "e"), _set("effectRegistry", ["e"]))),
    ("approver-int-trusted", lambda r: r.update(
        approval={**r["approval"], "approver": 5}, trustedKeys={"5": r["approval"]["keyId"]})),
    ("approver-int-retired", lambda r: r.update(
        approval={**r["approval"], "approver": 5}, trustedKeys={},
        retiredKeys={"5": [{"keyId": r["approval"]["keyId"],
                            "retiredAt": "2099-01-01T00:00:00Z"}]})),
    ("keyid-int-trusted-int", lambda r: r.update(
        approval={**r["approval"], "keyId": 7}, trustedKeys={r["approval"]["approver"]: 7})),
    ("retired-keyid-bool-vs-int", lambda r: r.update(
        approval={**r["approval"], "keyId": True}, trustedKeys={},
        retiredKeys={r["approval"]["approver"]: [{"keyId": 1,
                                                  "retiredAt": "2099-01-01T00:00:00Z"}]})),
    ("retired-other-entry-keyid-int", lambda r: r.update(
        retiredKeys={r["approval"]["approver"]: [{"keyId": 7,
                                                  "retiredAt": "2099-01-01T00:00:00Z"}]})),
    ("approvalid-bool-vs-int", lambda r: r.update(
        approval={**r["approval"], "approvalId": True}, use={**r["use"], "approvalId": 1},
        issuedApprovalIds=[1], consumedApprovalIds=[])),
    ("requestid-int", _set("approval.requestId", 1)),
]


@pytest.mark.parametrize(("label", "edit"), LOOKUP_KEYS, ids=[c[0] for c in LOOKUP_KEYS])
def test_a_lookup_key_that_is_not_a_string_is_malformed(label: str, edit, tmp_path: Path) -> None:
    assert _judged(tmp_path, edit) == (ab.DENY, ab.MALFORMED), label


def test_a_renewal_predecessor_named_by_a_number_is_malformed(tmp_path: Path) -> None:
    def edit(record: dict[str, Any]) -> None:
        approval = record["approval"]
        approval["decisionId"] = "dec-0001"
        predecessor = {**copy.deepcopy(approval), "approvalId": 1, "decisionId": "dec-0000",
                       "requestId": "req-0000"}
        record["use"]["authorityForm"] = "renewed"
        record["presentedApprovals"] = [copy.deepcopy(approval), predecessor]
        record["transitions"] = [{
            "status": "accepted", "mode": ab.REPLACEMENT, "acceptedAt": approval["issuedAt"],
            "predecessorApprovalId": 1.0, "successorApprovalId": approval["approvalId"],
            "predecessorDecisionId": "dec-0000", "successorDecisionId": "dec-0001"}]
    assert _judged(tmp_path, edit, keep_presented=True) == (ab.DENY, ab.MALFORMED)


@pytest.mark.parametrize(("edit", "expected"), [
    (_both(_set("use.effectKey", "e"), _set("effectRegistry", {"e": "CONSUMED"})),
     (ab.DENY, "effect_already_closed")),
    (_both(_set("use.effectKey", "e"), _set("effectRegistry", {"e": "UNCERTAIN_CLOSE"})),
     (ab.DENY, "effect_already_closed")),
    (_both(_set("use.effectKey", "e"), _set("effectRegistry", {"e": "OPEN"})), (ab.ALLOW, ab.ACCEPTED)),
    (_both(_set("use.effectKey", None), _set("effectRegistry", {"null": "CONSUMED"})),
     (ab.ALLOW, ab.ACCEPTED)),
], ids=["consumed", "uncertain-close", "open", "null-key"])
def test_a_string_effect_key_is_looked_up(edit, expected, tmp_path: Path) -> None:
    assert _judged(tmp_path, edit) == expected


# F2: graceSeconds is a JSON integer and instants are integer microseconds, so no grace and no
# far-future instant makes the reader raise; the TypeScript reader allows the far-future records.
@pytest.mark.parametrize("grace", [1e300, 1e12, -1e15, 300.0, "300", True, None, -1,
                                   ab.MAX_GRACE_SECONDS + 1, 2 ** 53 - 1],
                         ids=["1e300", "1e12", "negative-huge", "integral-float", "string", "bool",
                              "null", "negative", "past-the-bound", "max-safe-integer"])
def test_a_grace_outside_the_declared_integer_range_is_malformed(
        grace: Any, tmp_path: Path) -> None:
    assert _judged(tmp_path, _set("policyRelease.graceSeconds", grace)) == (ab.DENY, ab.MALFORMED)


@pytest.mark.parametrize("edit", [
    _set("policyRelease.lastServedAt", "9999-12-31T23:59:59Z"),
    _set("approval.expiresAt", "9999-12-31T23:59:59Z"),
    _set("policyRelease.graceSeconds", ab.MAX_GRACE_SECONDS),
    _set("policyRelease.graceSeconds", 0),
    _both(_set("approval.expiresAt", "9999-12-31T23:59:59.999999Z"),
          _set("policyRelease.lastServedAt", "9999-12-31T23:59:59.999999Z"),
          _set("policyRelease.graceSeconds", ab.MAX_GRACE_SECONDS)),
], ids=["last-served-9999", "expires-9999", "grace-at-the-bound", "grace-zero", "all-far-future"])
def test_a_far_future_instant_or_a_large_grace_is_judged_not_raised(edit, tmp_path: Path) -> None:
    assert _judged(tmp_path, edit) == (ab.ALLOW, ab.ACCEPTED)


def test_a_grace_past_any_json_integer_is_malformed_not_raised() -> None:
    record, used = _record()
    for grace in (10 ** 30, -(10 ** 30)):
        record["policyRelease"]["graceSeconds"] = grace
        with pytest.raises(ab.Malformed):
            ab.first_failure(record, used)


# F3: every instant is RFC 3339 with an offset, the TypeScript reader's TIMESTAMP grammar.
SPELLINGS = [
    ("naive", lambda s: s.replace("Z", "")),
    ("space-separator", lambda s: s.replace("T", " ")),
    ("basic-format", lambda s: s.replace("-", "").replace(":", "")),
    ("no-seconds", lambda s: s[:16] + "Z"),
    ("offset-without-colon", lambda s: s.replace("Z", "+0000")),
    ("offset-seconds", lambda s: s.replace("Z", "+00:00:00")),
    ("comma-fraction", lambda s: s.replace("Z", ",000Z")),
    ("seven-fraction-digits", lambda s: s.replace("Z", ".0000000Z")),
    ("other-separator", lambda s: s.replace("T", "X")),
    ("week-date", lambda s: s.replace(s[:10], "2026-W43-3")),
    ("ordinal-date", lambda s: s.replace(s[:10], "2026-294")),
    ("lower-case-z", lambda s: s.replace("Z", "z")),
    ("lower-case-t", lambda s: s.replace("T", "t")),
    ("trailing-newline", lambda s: s + "\n"),
    ("leading-space", lambda s: " " + s),
    ("trailing-space", lambda s: s + " "),
    ("year-0000", lambda s: "0000" + s[4:]),
    ("leap-second", lambda s: s[:17] + "60Z"),
    ("offset-hour-24", lambda s: s.replace("Z", "+24:00")),
    ("february-30", lambda s: s[:5] + "02-30" + s[10:]),
    ("arabic-indic-digits", lambda s: s.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))),
    ("fullwidth-digits", lambda s: s.translate(str.maketrans("0123456789", "０１２３４５６７８９"))),
]


@pytest.mark.parametrize(("label", "spell"), SPELLINGS, ids=[c[0] for c in SPELLINGS])
def test_an_instant_outside_the_rfc_3339_grammar_is_malformed(
        label: str, spell, tmp_path: Path) -> None:
    assert _judged(tmp_path, lambda r: _respell(r, spell)) == (ab.DENY, ab.MALFORMED), label


def test_one_naive_instant_among_aware_ones_is_malformed(tmp_path: Path) -> None:
    edit = _set("use.usedAt", _record()[0]["use"]["usedAt"].replace("Z", ""))
    assert _judged(tmp_path, edit) == (ab.DENY, ab.MALFORMED)


@pytest.mark.parametrize("spell", [lambda s: s.replace("Z", "-00:00"),
                                   lambda s: s.replace("Z", ".000000Z"),
                                   lambda s: s.replace("Z", "+00:00")],
                         ids=["minus-zero-offset", "six-fraction-digits", "plus-zero-offset"])
def test_an_rfc_3339_spelling_of_the_same_instant_is_read(spell, tmp_path: Path) -> None:
    assert _judged(tmp_path, lambda r: _respell(r, spell)) == (ab.ALLOW, ab.ACCEPTED)


def test_instants_are_compared_on_one_axis_across_offsets() -> None:
    assert ab._when("2026-10-21T12:00:00+02:00") == ab._when("2026-10-21T10:00:00Z")
    assert ab._when("2026-10-21T10:00:00.000001Z") - ab._when("2026-10-21T10:00:00Z") == 1
    assert ab._when("1970-01-01T00:00:00Z") == 0
    assert ab._when("0001-01-01T00:00:00Z") < 0 < ab._when("9999-12-31T23:59:59.999999Z")
    with pytest.raises(ab.Malformed):
        ab._when("2026-10-21T10:00:00+05:60")


# F4: each member is type-checked in the check that first reads it, so an earlier check in
# contract order names the reason, as the reference and TypeScript readers do.
ORDER = [
    ("no-contract-transitions-an-object",
     lambda r: (r.pop("contractId"), r.update(transitions={})), "contract_id_missing"),
    ("no-contract-no-policy",
     lambda r: (r.pop("contractId"), r.pop("policyRelease")), "contract_id_missing"),
    ("not-cited-no-trusted-keys",
     lambda r: (r["use"].update(approvalId="appr-9999"), r.pop("trustedKeys")),
     "approval_not_cited"),
    ("unknown-contract-policy-a-list",
     lambda r: r.update(contractId="https://example.invalid/other", policyRelease=[]),
     "contract_id_unknown"),
]


@pytest.mark.parametrize(("label", "edit", "reason"), ORDER, ids=[c[0] for c in ORDER])
def test_an_earlier_check_names_the_reason_before_a_later_members_shape(
        label: str, edit, reason: str, tmp_path: Path) -> None:
    assert _judged(tmp_path, edit) == (ab.DENY, reason), label


def test_a_bad_issued_at_with_no_retirement_lets_the_principal_check_name_the_reason(
        tmp_path: Path) -> None:
    edit = _both(_set("approval.issuedAt", "not a time"),
                 _set("use.principal", {"id": "someone-else"}))
    assert _judged(tmp_path, edit) == (ab.DENY, "principal_mismatch")


def test_a_release_served_after_the_decision_is_named_before_a_bad_grace(tmp_path: Path) -> None:
    edit = _both(_set("policyRelease.firstServedAt", "9999-01-01T00:00:00Z"),
                 _set("policyRelease.graceSeconds", "ten"))
    assert _judged(tmp_path, edit) == (ab.DENY, "release_not_served_at_decision")


def test_an_unissued_approval_is_named_before_a_presented_list_of_the_wrong_type(
        tmp_path: Path) -> None:
    edit = _both(_set("issuedApprovalIds", []), _set("presentedApprovals", "x"))
    assert _judged(tmp_path, edit, keep_presented=True) == (ab.DENY, "approval_not_issued")


def test_a_use_that_is_not_an_object_is_malformed_at_the_first_check_reading_it(
        tmp_path: Path) -> None:
    assert _judged(tmp_path, _set("use", "x")) == (ab.DENY, ab.MALFORMED)


# F6: the payload is a regular file opened in the record's directory without following a link.
def _payload_case(tmp_path: Path, name: str) -> Path:
    record, used = _record()
    record["use"]["payloadFile"] = name
    case = tmp_path / "case"
    case.mkdir()
    return _write(case, record, used)


def test_a_symlink_out_of_the_record_directory_is_never_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(_record()[1])
    path = _payload_case(tmp_path, "link.bin")
    (path.parent / "link.bin").symlink_to(outside)
    assert ab.judge(path) == (ab.DENY, ab.PAYLOAD_FILE_UNSAFE)


@pytest.mark.parametrize("kind", ["symlink-inside", "symlink-to-directory", "directory", "fifo",
                                  "missing", "oversize"])
def test_a_payload_that_is_not_a_regular_file_within_the_budget_is_unsafe(
        kind: str, tmp_path: Path) -> None:
    path = _payload_case(tmp_path, "p")
    target = path.parent / "p"
    if kind == "symlink-inside":
        target.symlink_to("payload.bin")
    elif kind == "symlink-to-directory":
        target.symlink_to("/")
    elif kind == "directory":
        target.mkdir()
    elif kind == "fifo":
        os.mkfifo(target)
    elif kind == "oversize":
        with target.open("wb") as handle:
            handle.truncate(ab.MAX_PAYLOAD_BYTES + 1)
    assert ab.judge(path) == (ab.DENY, ab.PAYLOAD_FILE_UNSAFE)


def test_a_payload_name_holding_nul_is_unsafe(tmp_path: Path) -> None:
    assert ab.judge(_payload_case(tmp_path, "payload.bin\x00x")) == (ab.DENY, ab.PAYLOAD_FILE_UNSAFE)


def test_a_payload_at_the_budget_is_read(tmp_path: Path) -> None:
    target = tmp_path / "p"
    with target.open("wb") as handle:
        handle.truncate(ab.MAX_PAYLOAD_BYTES)
    assert ab.read_payload(tmp_path, "p") == b"\0" * ab.MAX_PAYLOAD_BYTES


def test_a_plain_name_with_a_lookalike_slash_is_an_ordinary_file(tmp_path: Path) -> None:
    path = _payload_case(tmp_path, "x∕payload.bin")
    (path.parent / "x∕payload.bin").write_bytes(_record()[1])
    assert ab.judge(path) == (ab.ALLOW, ab.ACCEPTED)


def test_a_platform_that_cannot_open_without_following_links_refuses(
        tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(ab, "_SAFE_OPEN", False)
    with pytest.raises(OSError):
        ab.read_payload(tmp_path, "p")


# F2 class: corpus mode answers every member; one that raises is that member's error line.
def test_one_member_that_raises_never_takes_the_others_lines(tmp_path: Path, monkeypatch) -> None:
    from agent_evidence_verify import corpus

    good = tmp_path / "cases" / "good"
    good.parent.mkdir()
    record, used = _record()
    good.mkdir()
    _write(good, record, used)
    (tmp_path / "MANIFEST.json").write_text(json.dumps({
        "suite": ab.SUITE, "corpusDigest": "0" * 64,
        "vectors": [{"id": "overflow", "path": "cases/good"}, {"id": "missing", "path": "cases/none"},
                    {"id": "good", "path": "cases/good"}]}), encoding="utf-8")
    real = ab.judge
    calls = iter([OverflowError("Python int too large to convert to C int")])

    def judge(path: Path) -> tuple[str, str]:
        failure = next(calls, None)
        if failure is not None:
            raise failure
        return real(path)

    monkeypatch.setattr(ab, "judge", judge)
    lines = {line["vector"]: (line["verdict"], line["reason"]) for line in corpus.lines(tmp_path)}
    assert lines["overflow"] == ("error", "OverflowError: Python int too large to convert to C int")
    assert lines["missing"][0] == "error" and lines["missing"][1].startswith("FileNotFoundError")
    assert lines["good"] == ("accept", ab.ACCEPTED)
