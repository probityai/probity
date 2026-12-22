"""The constants and helpers the journal refresh claim files share (a plain module, no tests).
"""

from __future__ import annotations

import hashlib
import itertools
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import probity_records
from probity_records import Journal, JournalHead
from probity_records import journal as journal_module
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import (
    admitted_loads,
    exact_int,
    sign_envelope,
    statement,
    unb64,
)
from probity_records.journal import GENESIS, JOURNAL_FILE, timestamp

CLOCK = FixedClock(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
AT = timestamp(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/t"
WAIVED = Trust(waive_revocation=True)
LOCK_FILE = JOURNAL_FILE + ".lock"
UNREADABLE = "journal_line_unreadable"
INADMISSIBLE = "journal_append_inadmissible"
STRUCTURAL = ("jcs_refused", "record_statement_malformed", "seq_mismatch", "chain_broken")
VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "shared"
RECORD_VECTORS = ("authority.json", "exceptions.json", "authority_fuzz.json")
_EXAMPLES = itertools.count()


def _note(journal: Journal, i: int, **kwargs: Any) -> dict[str, Any]:
    return journal.append(TYPE, f"s{i}", "0" * 64, {"phase": "note", "i": i}, **kwargs)


def _file(directory: Path) -> Path:
    return directory / JOURNAL_FILE


def _bytes(directory: Path) -> bytes:
    return _file(directory).read_bytes() if _file(directory).exists() else b""


def _write(directory: Path, data: bytes) -> None:
    with _file(directory).open("ab") as fh:
        fh.write(data)


def _line(signer: Any, predicate: dict[str, Any], *, name: str = "foreign") -> bytes:
    """A signed envelope line, serialised as the journal serialises its own, with any predicate the caller wants."""
    body = statement(name, "0" * 64, TYPE, predicate)
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    envelope = sign_envelope(signer, payload)
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def _next(signer: Any, head: JournalHead, **members: Any) -> bytes:
    """The line that continues ``head``, with any of its members replaced (``seq``, ``prev``, ``at`` or others)."""
    predicate: dict[str, Any] = {"phase": "note", "i": "foreign", "at": AT, "prev": head.digest, "seq": head.seq + 1}
    predicate.update(members)
    return _line(signer, predicate)


def _digest(line: bytes) -> str:
    return hashlib.sha256(line[:-1] if line.endswith(b"\n") else line).hexdigest()


def _refused(call: Any) -> Any:
    """Run ``call``; it must raise the package's unreadable-line refusal, never answer and never raise another error."""
    try:
        answer = call()
    except Exception as exc:  # noqa: BLE001 - the type is the claim
        assert type(exc).__name__ == "JournalLineUnreadable", repr(exc)
        assert type(exc) is journal_module.JournalLineUnreadable is probity_records.JournalLineUnreadable
        assert not isinstance(exc, ValueError)  # not the caller's mistake
        assert str(exc).startswith(f"{UNREADABLE}: "), str(exc)
        return exc
    raise AssertionError(f"answered {answer!r} while the journal holds a line it cannot admit")


def _inadmissible(call: Any) -> Any:
    try:
        answer = call()
    except Exception as exc:  # noqa: BLE001 - the type is the claim
        assert type(exc).__name__ == "JournalAppendInadmissible", repr(exc)
        assert type(exc) is journal_module.JournalAppendInadmissible is probity_records.JournalAppendInadmissible
        assert isinstance(exc, ValueError)
        assert str(exc).startswith(f"{INADMISSIBLE}: "), str(exc)
        return exc
    raise AssertionError(f"wrote {answer!r}, a line no reader admits")


def _members(exc: Any) -> tuple[int, int, str, int, str]:
    return exc.offset, exc.line, exc.reason, exc.size, exc.sha256


def _expect_refusal(exc: Any, *, offset: int, line: int, reason: str, refused: bytes) -> None:
    assert _members(exc) == (offset, line, reason, len(refused), _digest(refused))
    for shown in (str(offset), str(line), reason, str(len(refused)), _digest(refused)):
        assert shown in str(exc), (shown, str(exc))


def _scan(data: bytes) -> tuple[str, Any]:
    """THE ORACLE: a full scan of a journal's bytes from byte 0, written here from the claim's text and calling nothing
    of journal.py. ``("head", JournalHead)`` or ``("refused", (offset, line, reason, size, sha256))``."""
    seq, head, offset = 0, GENESIS, 0
    while True:
        end = data.find(b"\n", offset)
        if end < 0:  # a torn tail, or the end
            return "head", JournalHead(seq, head)
        line = data[offset:end + 1]
        body = line[:-1]
        if body.strip():
            reason = None
            try:
                envelope = admitted_loads(body)
                assert isinstance(envelope, dict)
                stated = admitted_loads(unb64(envelope["payload"]))
                assert isinstance(stated, dict)
                predicate = stated["predicate"]
                assert isinstance(predicate, dict)
            except Exception:  # noqa: BLE001 - every failure to read is one reason
                reason = "parse"
            else:
                if not (exact_int(predicate.get("seq")) and predicate["seq"] == seq + 1):
                    reason = "seq"
                elif not (type(predicate.get("prev")) is str and predicate["prev"] == head):
                    reason = "prev"
            if reason is not None:
                return "refused", (offset, seq + 1, reason, len(line), hashlib.sha256(body).hexdigest())
            seq, head = seq + 1, hashlib.sha256(body).hexdigest()
        offset = end + 1


def _answer(journal: Journal) -> tuple[str, Any]:
    try:
        return "head", journal.head()
    except Exception as exc:  # noqa: BLE001 - compared below
        assert type(exc).__name__ == "JournalLineUnreadable", repr(exc)
        assert str(exc).startswith(f"{UNREADABLE}: ")
        return "refused", _members(exc)


def _failures_of(report: dict[str, Any], i: int) -> list[str]:
    return [f for f in report["failures"] if f.startswith(f"line_{i}:")]
