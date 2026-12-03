"""Approval binding: is this approval bound to the exact use it is presented for.

The reader judges an ``approval-binding/v1`` record and names the first check
that fails, in the fixed order of ``CHECKS``, which is the order of the
published reference reader (agent-evidence-vectors ``approvalbinding.py``). A
record that passes all of them is ``allow`` with reason ``bound``. Every denied
record carries an approval that a verifier checking only its own signature,
payload digest and expiry would accept.

* An approval is judged only when the server issued it: its identifier is in
  ``issuedApprovalIds`` (``approval_not_issued``). An approval the client built
  and presented, however well formed, is not one.
* One request is answered once: no other presented approval completes the same
  ``requestId`` under another identifier (``approval_request_completed_twice``).
* The approval's ``outcome`` is a grant, ``approved`` or
  ``approved-with-corrections`` (``approval_not_granted``), and the record's
  ``enforcement`` is ``enforce``: an approval gathered in an observe or monitor
  mode never gated the call (``approval_not_enforced``). An absent member is
  neither.
* Every transition naming the approval, as predecessor or successor, carries a
  status the contract defines, ``proposed`` or ``accepted``; any other is
  refused rather than read as not accepted, which would let a replaced approval
  through (``transition_status_unknown``).
* The approval's key is its approver's trusted key, or a key listed for that
  approver in ``retiredKeys`` (``key_not_bound``). A retired key signed the
  approval before the earliest ``retiredAt`` any entry naming it gives; an
  approval issued at or after that instant is refused (``key_retired``).

Two refusals come before the checks and are this reader's own, shared with the
TypeScript reader in ``node/probity-records-verify``: a ``payloadFile`` that is
not a plain file name in the record's directory is never opened
(``payload_file_unsafe``), and a record whose members do not have the shapes the
checks read is denied as ``approval_binding_malformed``. A failed policy lookup
is a deny: "not checked" is never read as "matched".
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ..identifiers import identifier, same_identifier
from ..json_input import parse_json

SUITE = "approval-binding/v1"
CONTRACT_ID = identifier("agent-evidence-vectors/contract/approval-binding/v1")
ALLOW, DENY = "allow", "deny"
ACCEPTED = "bound"
PAYLOAD_FILE_UNSAFE = "payload_file_unsafe"
MALFORMED = "approval_binding_malformed"
MAX_RECORD_BYTES = 1 << 20
CHECKS = (
    "contract_id_missing", "contract_id_unknown", "approval_not_cited", "approval_not_issued",
    "approval_id_ambiguous", "approval_request_completed_twice", "approval_not_granted",
    "approval_not_enforced", "approval_replayed", "transition_status_unknown",
    "approval_superseded", "renewal_transition_missing", "renewal_binding_invalid",
    "key_not_bound", "key_retired", "principal_mismatch", "event_phase_mismatch",
    "payload_mismatch", "approval_outside_validity", "effect_already_closed",
    "comparison_unavailable", "release_not_served_at_decision",
)
BOUND_FIELDS = ("event", "payloadSha256", "phase", "principal", "target", "tool")
REPLACEMENT = "exclusive-replacement"
GRANTS = ("approved", "approved-with-corrections")
# The statuses a transition may carry; any other is refused, never read as not accepted.
TRANSITION_STATUSES = ("proposed", "accepted")
CLOSED_EFFECT_STATES = ("CONSUMED", "UNCERTAIN_CLOSE")
# Members the checks iterate or look up in; each must have this JSON type when present, so a
# string register is never searched by substring and an object is never iterated by its keys.
LIST_MEMBERS = ("issuedApprovalIds", "consumedApprovalIds", "presentedApprovals", "transitions")
OBJECT_MEMBERS = ("approval", "use", "policyRelease", "trustedKeys")


class Malformed(ValueError):
    """The record does not have the shape the checks read."""


def _when(value: Any) -> datetime:
    if not isinstance(value, str):
        raise Malformed(f"instant: expected a string, got {type(value).__name__}")
    return datetime.fromisoformat(value)


def _list(record: dict[str, Any], name: str) -> list[Any]:
    return record.get(name, [])  # type: ignore[no-any-return]


def _accepted_into(record: dict[str, Any]) -> list[dict[str, Any]]:
    approval, used = record["approval"], _when(record["use"]["usedAt"])
    return [t for t in _list(record, "transitions")
            if t["status"] == "accepted" and t["successorApprovalId"] == approval["approvalId"]
            and _when(t["acceptedAt"]) <= used]


def _binds(record: dict[str, Any], approval: dict[str, Any], transition: dict[str, Any]) -> bool:
    # Identical copies are one predecessor; differing records under one identifier are none,
    # so the list order never picks between them.
    candidates: list[dict[str, Any]] = []
    for presented in _list(record, "presentedApprovals"):
        if presented["approvalId"] == transition["predecessorApprovalId"] and (
                presented not in candidates):
            candidates.append(presented)
    if len(candidates) != 1 or transition["mode"] != REPLACEMENT:
        return False
    predecessor, decision = candidates[0], approval.get("decisionId")
    return bool(
        decision is not None and transition["successorDecisionId"] == decision
        and transition["predecessorDecisionId"] == predecessor.get("decisionId")
        and decision != predecessor.get("decisionId")
        and all(predecessor.get(f) == approval.get(f) for f in BOUND_FIELDS))


def _ambiguous(record: dict[str, Any]) -> bool:
    approval = record["approval"]
    return any(other["approvalId"] == approval["approvalId"] and other != approval
               for other in _list(record, "presentedApprovals"))


def _completed_twice(record: dict[str, Any]) -> bool:
    approval = record["approval"]
    return any(other["requestId"] == approval["requestId"]
               and other["approvalId"] != approval["approvalId"]
               for other in _list(record, "presentedApprovals"))


def _transition_status_unknown(record: dict[str, Any]) -> bool:
    approval_id = record["approval"]["approvalId"]
    return any(t["status"] not in TRANSITION_STATUSES
               and approval_id in (t["predecessorApprovalId"], t["successorApprovalId"])
               for t in _list(record, "transitions"))


def _superseded(record: dict[str, Any]) -> bool:
    approval, used = record["approval"], _when(record["use"]["usedAt"])
    return any(t["status"] == "accepted" and t["predecessorApprovalId"] == approval["approvalId"]
               and _when(t["acceptedAt"]) <= used for t in _list(record, "transitions"))


def _renewal_invalid(record: dict[str, Any]) -> bool:
    if record["use"].get("authorityForm") != "renewed":
        return False
    accepted = _accepted_into(record)
    return bool(accepted) and not any(_binds(record, record["approval"], t) for t in accepted)


def _retired_at(record: dict[str, Any]) -> datetime | None:
    """The earliest instant any ``retiredKeys`` entry retires the approval's key, or None.

    Every entry naming the key is read, never only the first, so a later entry that retires
    the key earlier is not hidden behind an earlier one.
    """
    approval = record["approval"]
    retired = record.get("retiredKeys", {})
    if not isinstance(retired, dict):
        raise Malformed("retiredKeys: expected an object")
    entries = retired.get(approval["approver"], [])
    if not isinstance(entries, list):
        raise Malformed("retiredKeys: expected a list per approver")
    instants = [_when(e["retiredAt"]) for e in entries if e["keyId"] == approval["keyId"]]
    return min(instants) if instants else None


def _key_unbound(record: dict[str, Any]) -> bool:
    approval = record["approval"]
    return (record["trustedKeys"].get(approval["approver"]) != approval["keyId"]
            and _retired_at(record) is None)


def _key_retired(record: dict[str, Any]) -> bool:
    retired = _retired_at(record)
    return retired is not None and _when(record["approval"]["issuedAt"]) >= retired


def _served(record: dict[str, Any]) -> bool:
    release, decided = record["policyRelease"], _when(record["decisionTime"])
    grace = timedelta(seconds=release["graceSeconds"])
    return _when(release["firstServedAt"]) <= decided <= _when(release["lastServedAt"]) + grace


def _payload_matches(record: dict[str, Any], used: bytes) -> bool:
    approval, use = record["approval"], record["use"]
    return bool(use["tool"] == approval["tool"] and use["target"] == approval["target"]
                and hashlib.sha256(used).hexdigest() == approval["payloadSha256"])


def _effect_closed(record: dict[str, Any]) -> bool:
    key = record["use"].get("effectKey")
    return key is not None and record.get("effectRegistry", {}).get(key) in CLOSED_EFFECT_STATES


def _check_shape(record: dict[str, Any]) -> None:
    for name in LIST_MEMBERS:
        if not isinstance(record.get(name, []), list):
            raise Malformed(f"{name}: expected a list")
    for name in OBJECT_MEMBERS:
        if not isinstance(record.get(name), dict):
            raise Malformed(f"{name}: expected an object")


def first_failure(record: dict[str, Any], used: bytes) -> str | None:
    """The first check in ``CHECKS`` the record fails, or None.

    Raises ``Malformed``, ``KeyError``, ``TypeError`` or ``ValueError`` on a record whose
    members do not have the shapes the checks read; ``judge`` denies such a record.
    """
    _check_shape(record)
    approval, use = record["approval"], record["use"]
    failures: dict[str, Callable[[], bool]] = {
        "contract_id_missing": lambda: "contractId" not in record,
        "contract_id_unknown": lambda: not same_identifier(record.get("contractId", CONTRACT_ID),
                                                           CONTRACT_ID),
        "approval_not_cited": lambda: use.get("approvalId") != approval["approvalId"],
        "approval_not_issued": lambda: approval["approvalId"] not in _list(
            record, "issuedApprovalIds"),
        "approval_id_ambiguous": lambda: _ambiguous(record),
        "approval_request_completed_twice": lambda: _completed_twice(record),
        "approval_not_granted": lambda: approval.get("outcome") not in GRANTS,
        "approval_not_enforced": lambda: record.get("enforcement") != "enforce",
        "approval_replayed": lambda: approval["approvalId"] in _list(
            record, "consumedApprovalIds"),
        "transition_status_unknown": lambda: _transition_status_unknown(record),
        "approval_superseded": lambda: _superseded(record),
        "renewal_transition_missing": lambda: use.get("authorityForm") == "renewed"
        and not _accepted_into(record),
        "renewal_binding_invalid": lambda: _renewal_invalid(record),
        "key_not_bound": lambda: _key_unbound(record),
        "key_retired": lambda: _key_retired(record),
        "principal_mismatch": lambda: use["principal"] != approval["principal"],
        "event_phase_mismatch": lambda: (use["event"], use["phase"]) != (
            approval["event"], approval["phase"]),
        "payload_mismatch": lambda: not _payload_matches(record, used),
        "approval_outside_validity": lambda: not (
            _when(approval["issuedAt"]) <= _when(use["usedAt"]) < _when(approval["expiresAt"])),
        "effect_already_closed": lambda: _effect_closed(record),
        "comparison_unavailable": lambda: record["policyRelease"]["lookup"] != "ok",
        "release_not_served_at_decision": lambda: not _served(record),
    }
    return next((name for name in CHECKS if failures[name]()), None)


def _payload_name(record: dict[str, Any]) -> str | None:
    """The payload's file name when it is a plain name in the record's directory, else None."""
    use = record.get("use")
    name = use.get("payloadFile") if isinstance(use, dict) else None
    if not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\\" in name:
        return None
    return name


def judge(record_path: Path) -> tuple[str, str]:
    """(decision, reason) for the ``record.json`` at ``record_path``.

    A document that is not JSON within the size and depth limits raises; a JSON document that
    is not a record the checks can read is denied, never allowed.
    """
    record = parse_json(record_path.read_bytes(), max_bytes=MAX_RECORD_BYTES,
                        max_depth=32, max_nodes=32768)
    if not isinstance(record, dict):
        return DENY, MALFORMED
    name = _payload_name(record)
    if name is None:
        return DENY, PAYLOAD_FILE_UNSAFE
    used = (record_path.parent / name).read_bytes()
    try:
        failure = first_failure(record, used)
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        return DENY, MALFORMED
    return (ALLOW, ACCEPTED) if failure is None else (DENY, failure)
