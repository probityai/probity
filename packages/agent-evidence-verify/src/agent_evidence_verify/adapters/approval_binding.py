"""Approval binding: is this approval bound to the exact use it is presented for.

The reader judges an ``approval-binding/v1`` record and names the first check
that fails, in the fixed order of ``CHECKS``, which is the order of the
published reference reader (agent-evidence-vectors ``approvalbinding.py``) and
of the TypeScript reader in ``node/probity-records-verify``. A record that
passes all of them is ``allow`` with reason ``bound``. Every denied record
carries an approval that a verifier checking only its own signature, payload
digest and expiry would accept.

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

This reader reads members more strictly than the reference reader and the
TypeScript reader. Most rules below deny a record one of them allows; the
I-JSON rule turns a raise into a deny, and per-check typing changes which check
names the reason, never allow into deny:

* Each member is type-checked inside the check that first reads it, so the
  first failing check in contract order names the reason; a member of the wrong
  JSON type is denied there as ``approval_binding_malformed``. A register
  (``issuedApprovalIds``, ``consumedApprovalIds``) is a list, never a string
  searched by substring or an object searched by key; ``trustedKeys``,
  ``retiredKeys``, ``effectRegistry`` and ``policyRelease`` are objects.
* Every identifier a check looks something up by is a non-empty string:
  ``approval.approvalId``, ``approval.requestId``, ``approval.approver``,
  ``approval.keyId``, the ``keyId`` of every ``retiredKeys`` entry it reads, a
  transition's ``predecessorApprovalId`` when it is looked up among the
  presented approvals, and ``use.effectKey`` when present and not null. JSON
  object keys are strings, so a key of another type would never match an entry
  and would skip the check it serves.
* Every instant is an RFC 3339 date-time with an explicit offset, at most six
  fraction digits, years 0001 to 9999 (the TypeScript reader's ``TIMESTAMP``
  grammar), read as integer microseconds since the epoch. A naive time names no
  instant. ``graceSeconds`` is a JSON integer from 0 to ``MAX_GRACE_SECONDS``
  (366 days); a negative or larger grace is malformed. Integer arithmetic
  cannot overflow, so no instant or grace makes the reader raise, and a valid
  instant in year 9999 is judged like any other.
* A document that is not I-JSON (a member named twice, an integer outside
  +-(2**53 - 1)) is denied as ``approval_binding_malformed``; the other two
  readers raise on it.

The reference reader raises on most of these records, and the TypeScript reader
coerces lookup keys with ``String()``, reads ``graceSeconds`` with ``Number()``,
searches a string register by substring and defaults the payload name.

Before the checks, when ``use`` is an object, its ``payloadFile`` must be a
plain file name in the record's directory naming a regular file of at most
``MAX_PAYLOAD_BYTES``; it is opened relative to that directory without
following a symbolic link. Any other name or file, a missing one included, is
denied as ``payload_file_unsafe`` and never read. There is no default name. A
failed policy lookup is a deny: "not checked" is never read as "matched".
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

from ..common import CaseError
from ..identifiers import identifier, same_identifier
from ..json_input import parse_json

SUITE = "approval-binding/v1"
CONTRACT_ID = identifier("agent-evidence-vectors/contract/approval-binding/v1")
ALLOW, DENY = "allow", "deny"
ACCEPTED = "bound"
PAYLOAD_FILE_UNSAFE = "payload_file_unsafe"
MALFORMED = "approval_binding_malformed"
MAX_RECORD_BYTES = 1 << 20
MAX_PAYLOAD_BYTES = 1 << 24
# The longest grace a policy release may declare: a year and a day. The contract states no bound;
# this one is ours, and a grace outside 0..MAX_GRACE_SECONDS is malformed, never extended.
MAX_GRACE_SECONDS = 366 * 86400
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
# RFC 3339 section 5.6 date-time with the offset required: ASCII digits, upper-case T and Z, at
# most six fraction digits. Matched with fullmatch, so a trailing newline is not read as the end.
INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
                     r"(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:[0-9]{2})")
_EPOCH_DAY = date(1970, 1, 1).toordinal()
_MICROS = 10 ** 6
# Opening the payload relative to the record's directory without following a link needs these;
# a platform without them gets an error, never an open that follows links.
_SAFE_OPEN = (all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_DIRECTORY"))
              and os.open in os.supports_dir_fd)


class Malformed(ValueError):
    """The record does not have the shape the checks read."""


def _object(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Malformed(f"{where}: expected an object")
    return value


def _array(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise Malformed(f"{where}: expected a list")
    return value


def _key(value: Any, where: str) -> str:
    """An identifier a check looks something up by: a non-empty string, never coerced."""
    if not isinstance(value, str) or not value:
        raise Malformed(f"{where}: expected a non-empty string")
    return value


def _when(value: Any) -> int:
    """An RFC 3339 date-time with an offset, as integer microseconds since the epoch."""
    match = INSTANT.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise Malformed(f"instant: expected an RFC 3339 date-time with an offset, got {value!r}")
    year, month, day, hour, minute, second = (int(match.group(n)) for n in range(1, 7))
    fraction, zone = match.group(7) or "", match.group(8)
    try:
        days = date(year, month, day).toordinal() - _EPOCH_DAY
    except ValueError as exc:
        raise Malformed(f"instant: no such date in {value!r}") from exc
    if hour > 23 or minute > 59 or second > 59:
        raise Malformed(f"instant: no such time in {value!r}")
    offset = 0
    if zone != "Z":
        off_hour, off_minute = int(zone[1:3]), int(zone[4:6])
        if off_hour > 23 or off_minute > 59:
            raise Malformed(f"instant: no such offset in {value!r}")
        offset = (1 if zone[0] == "+" else -1) * (off_hour * 3600 + off_minute * 60)
    seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset
    return seconds * _MICROS + int(fraction.ljust(6, "0"))


def _grace(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (
            0 <= value <= MAX_GRACE_SECONDS):
        raise Malformed(f"policyRelease.graceSeconds: expected a JSON integer from 0 to "
                        f"{MAX_GRACE_SECONDS}, got {value!r:.40}")
    return value


def _list(record: dict[str, Any], name: str) -> list[Any]:
    return _array(record.get(name, []), name)


def _approval_id(record: dict[str, Any]) -> str:
    return _key(_object(record["approval"], "approval")["approvalId"], "approval.approvalId")


def _used_at(record: dict[str, Any]) -> int:
    return _when(_object(record["use"], "use")["usedAt"])


def _transitions(record: dict[str, Any]) -> list[dict[str, Any]]:
    return [_object(t, "transitions[]") for t in _list(record, "transitions")]


def _accepted_into(record: dict[str, Any]) -> list[dict[str, Any]]:
    approval_id, used = _approval_id(record), _used_at(record)
    return [t for t in _transitions(record)
            if t["status"] == "accepted" and t["successorApprovalId"] == approval_id
            and _when(t["acceptedAt"]) <= used]


def _binds(record: dict[str, Any], approval: dict[str, Any], transition: dict[str, Any]) -> bool:
    # Identical copies are one predecessor; differing records under one identifier are none,
    # so the list order never picks between them.
    candidates: list[dict[str, Any]] = []
    for presented in _list(record, "presentedApprovals"):
        presented = _object(presented, "presentedApprovals[]")
        if presented["approvalId"] == _key(
                transition["predecessorApprovalId"], "transitions[].predecessorApprovalId") and (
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
    approval = _object(record["approval"], "approval")
    return any(_object(other, "presentedApprovals[]")["approvalId"] == _approval_id(record)
               and other != approval for other in _list(record, "presentedApprovals"))


def _completed_twice(record: dict[str, Any]) -> bool:
    approval = _object(record["approval"], "approval")
    return any(_object(other, "presentedApprovals[]")["requestId"]
               == _key(approval["requestId"], "approval.requestId")
               and other["approvalId"] != _approval_id(record)
               for other in _list(record, "presentedApprovals"))


def _transition_status_unknown(record: dict[str, Any]) -> bool:
    approval_id = _approval_id(record)
    return any(t["status"] not in TRANSITION_STATUSES
               and approval_id in (t["predecessorApprovalId"], t["successorApprovalId"])
               for t in _transitions(record))


def _superseded(record: dict[str, Any]) -> bool:
    approval_id, used = _approval_id(record), _used_at(record)
    return any(t["status"] == "accepted" and t["predecessorApprovalId"] == approval_id
               and _when(t["acceptedAt"]) <= used for t in _transitions(record))


def _renewal_invalid(record: dict[str, Any]) -> bool:
    if _object(record["use"], "use").get("authorityForm") != "renewed":
        return False
    accepted = _accepted_into(record)
    approval = _object(record["approval"], "approval")
    return bool(accepted) and not any(_binds(record, approval, t) for t in accepted)


def _approver_and_key(record: dict[str, Any]) -> tuple[str, str]:
    approval = _object(record["approval"], "approval")
    return (_key(approval["approver"], "approval.approver"),
            _key(approval["keyId"], "approval.keyId"))


def _retired_at(record: dict[str, Any]) -> int | None:
    """The earliest instant any ``retiredKeys`` entry retires the approval's key, or None.

    Every entry naming the key is read, never only the first, so a later entry that retires
    the key earlier is not hidden behind an earlier one.
    """
    approver, key_id = _approver_and_key(record)
    retired = _object(record.get("retiredKeys", {}), "retiredKeys")
    entries = [_object(e, "retiredKeys[][]")
               for e in _array(retired.get(approver, []), "retiredKeys[]")]
    instants = [_when(e["retiredAt"]) for e in entries
                if _key(e["keyId"], "retiredKeys[][].keyId") == key_id]
    return min(instants) if instants else None


def _key_unbound(record: dict[str, Any]) -> bool:
    approver, key_id = _approver_and_key(record)
    trusted = _object(record["trustedKeys"], "trustedKeys")
    return trusted.get(approver) != key_id and _retired_at(record) is None


def _key_retired(record: dict[str, Any]) -> bool:
    # issuedAt is read only when a retirement applies, so a bad issuedAt is reported by the
    # check that first needs it, as in the other readers.
    retired = _retired_at(record)
    return retired is not None and _when(
        _object(record["approval"], "approval")["issuedAt"]) >= retired


def _payload_matches(record: dict[str, Any], used: bytes | None) -> bool:
    approval, use = _object(record["approval"], "approval"), _object(record["use"], "use")
    if used is None:
        raise Malformed("use: no payload was read")
    return bool(use["tool"] == approval["tool"] and use["target"] == approval["target"]
                and hashlib.sha256(used).hexdigest() == approval["payloadSha256"])


def _outside_validity(record: dict[str, Any]) -> bool:
    approval = _object(record["approval"], "approval")
    used = _used_at(record)
    return not _when(approval["issuedAt"]) <= used < _when(approval["expiresAt"])


def _effect_closed(record: dict[str, Any]) -> bool:
    key = _object(record["use"], "use").get("effectKey")
    if key is None:
        return False
    key = _key(key, "use.effectKey")
    registry = _object(record.get("effectRegistry", {}), "effectRegistry")
    return registry.get(key) in CLOSED_EFFECT_STATES


def _policy_release(record: dict[str, Any]) -> dict[str, Any]:
    return _object(record["policyRelease"], "policyRelease")


def _served(record: dict[str, Any]) -> bool:
    # Read in the other readers' order: lastServedAt and graceSeconds only once firstServedAt holds.
    release, decided = _policy_release(record), _when(record["decisionTime"])
    return _when(release["firstServedAt"]) <= decided <= (
        _when(release["lastServedAt"]) + _grace(release["graceSeconds"]) * _MICROS)


def first_failure(record: dict[str, Any], used: bytes | None) -> str | None:
    """The first check in ``CHECKS`` the record fails, or None.

    ``used`` is the payload's bytes. Raises ``Malformed`` (or ``KeyError`` or ``TypeError``) at
    the first check that reads a member the record lacks or holds with another JSON type;
    ``judge`` denies such a record as ``approval_binding_malformed``.
    """
    approval, use = record["approval"], record["use"]
    failures: dict[str, Callable[[], bool]] = {
        "contract_id_missing": lambda: "contractId" not in record,
        "contract_id_unknown": lambda: not same_identifier(record.get("contractId", CONTRACT_ID),
                                                           CONTRACT_ID),
        "approval_not_cited": lambda: _object(use, "use").get("approvalId") != _approval_id(
            record),
        "approval_not_issued": lambda: _approval_id(record) not in _list(
            record, "issuedApprovalIds"),
        "approval_id_ambiguous": lambda: _ambiguous(record),
        "approval_request_completed_twice": lambda: _completed_twice(record),
        "approval_not_granted": lambda: approval.get("outcome") not in GRANTS,
        "approval_not_enforced": lambda: record.get("enforcement") != "enforce",
        "approval_replayed": lambda: _approval_id(record) in _list(record, "consumedApprovalIds"),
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
        "approval_outside_validity": lambda: _outside_validity(record),
        "effect_already_closed": lambda: _effect_closed(record),
        "comparison_unavailable": lambda: _policy_release(record)["lookup"] != "ok",
        "release_not_served_at_decision": lambda: not _served(record),
    }
    return next((name for name in CHECKS if failures[name]()), None)


def _payload_name(use: dict[str, Any]) -> str | None:
    """The payload's file name when it is a plain name in the record's directory, else None."""
    name = use.get("payloadFile")
    if (not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\\" in name
            or "\x00" in name):
        return None
    return name


def read_payload(directory: Path, name: str) -> bytes | None:
    """The bytes of the regular file ``name`` in ``directory``, or None when it is not one.

    The file is opened relative to the directory, never through a symbolic link (``O_NOFOLLOW``)
    and never blocking on a FIFO (``O_NONBLOCK``); anything but a regular file of at most
    ``MAX_PAYLOAD_BYTES`` bytes, or a name that does not exist, is None.
    """
    if not _SAFE_OPEN:
        raise OSError("this platform cannot open a payload without following symbolic links")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=dir_fd)
    except OSError:
        return None
    finally:
        os.close(dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        size = 0
        while size <= MAX_PAYLOAD_BYTES:
            chunk = os.read(fd, MAX_PAYLOAD_BYTES + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return None if size > MAX_PAYLOAD_BYTES else b"".join(chunks)
    finally:
        os.close(fd)


def judge(record_path: Path) -> tuple[str, str]:
    """(decision, reason) for the ``record.json`` at ``record_path``.

    Only a record file that cannot be read raises (``OSError``). A document that is not I-JSON
    within the size and depth limits (a member named twice, an integer outside +-(2**53 - 1)) or
    is not a record the checks can read is denied as ``approval_binding_malformed``, never
    allowed.
    """
    try:
        record = parse_json(record_path.read_bytes(), max_bytes=MAX_RECORD_BYTES,
                            max_depth=32, max_nodes=32768)
    except CaseError:
        return DENY, MALFORMED
    if not isinstance(record, dict):
        return DENY, MALFORMED
    use, used = record.get("use"), None
    if isinstance(use, dict):
        name = _payload_name(use)
        used = None if name is None else read_payload(record_path.parent, name)
        if used is None:
            return DENY, PAYLOAD_FILE_UNSAFE
    try:
        failure = first_failure(record, used)
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        return DENY, MALFORMED
    return (ALLOW, ACCEPTED) if failure is None else (DENY, failure)
