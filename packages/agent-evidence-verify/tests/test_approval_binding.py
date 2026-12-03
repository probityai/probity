"""The approval-binding/v1 reader against the published corpus, and edits that try to get past it.

Every member of ``vectors-approval-binding`` in the pinned agent-evidence-vectors release is
judged with the decision and the reason the manifest declares. The edits below start from an
allowed member and change one thing each; each must be refused with the named check, so a check
that is dropped or moved in the order turns a test red.
"""

from __future__ import annotations

import copy
import json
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


def test_a_document_that_is_not_an_object_is_denied_as_malformed(tmp_path: Path) -> None:
    path = tmp_path / "record.json"
    path.write_text("[]", encoding="utf-8")
    assert ab.judge(path) == (ab.DENY, ab.MALFORMED)
