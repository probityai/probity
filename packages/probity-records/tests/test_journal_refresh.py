"""The journal's cached head admits a whole line before it moves past it.

THE CLAIM (frozen; the code is written against it and never edits this file):

- A whole line of ``journal.jsonl`` (bytes up to and including a line feed) is admitted after the cached state
  (seq, head) when its body (the line without that line feed) holds only ASCII whitespace (not a line), or when, in
  this order: ``core.admitted_loads`` reads it as an object whose ``payload`` ``core.unb64`` decodes to bytes
  ``admitted_loads`` reads as an object whose ``predicate`` is an object (else reason ``parse``); ``predicate["seq"]``
  is an exact int (``core.exact_int``) one more than the cached seq (else ``seq``); ``predicate["prev"]`` is a str
  equal to the cached head, 64 zeros before the first line (else ``prev``). Bytes after the last line feed are a torn
  tail, not a line.
- The first whole line outside that set stops every reader of the cache: ``Journal.head``, ``append``, ``gap`` and
  ``checkpoint`` raise ``JournalLineUnreadable`` (message prefix ``journal_line_unreadable: ``; members ``offset``,
  where the admitted lines end, ``line``, the position the refused line would take, ``reason``, ``size``, the refused
  line's byte count with its line feed, and ``sha256``, the hex digest of its body) and ``witness.LagGate`` answers
  ``journal_line_unreadable``. Nothing is written, no torn tail is cut, and every later call refuses again while the
  bytes are the same: an instance's answer is a function of the file's bytes, as a fresh instance's is.
- A file replaced or cut under an instance is read again from its start.
- Every cache read and advance is under the journal's lock: checkpoint, gap and the lag gate wait for it.
- The writer admits its own line by the same predicate: a line no reader admits is refused before the lock file is
  opened (``JournalAppendInadmissible``, a ``ValueError`` whose message starts ``journal_append_inadmissible: ``), and
  a line that grows past the reader's byte limit once signed is refused before it is written.
"""

from __future__ import annotations

import base64
import copy
import fcntl
import hashlib
import itertools
import json
import math
import multiprocessing
import os
import pickle
import threading
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import probity_records
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test
from probity_records import Journal, JournalHead, Signer, verify_journal
from probity_records import journal as journal_module
from probity_records import witness as w
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import admitted_loads, exact_int, sign_envelope, statement, unb64
from probity_records.journal import GAP_TYPE, GENESIS, JOURNAL_FILE, TORN_TAIL_TYPE, timestamp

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


# ---- helpers --------------------------------------------------------------------------------------------------------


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


# ---- the reported defect --------------------------------------------------------------------------------------------


def test_a_retry_after_an_unreadable_last_line_does_not_land_on_the_stale_head(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    _note(journal, 0)
    _note(journal, 1)
    stale = journal.head()
    _write(tmp_path, b"{}\n")
    before = _bytes(tmp_path)
    first = _refused(lambda: _note(journal, 2, expect_head=stale.digest))
    again = _refused(lambda: _note(journal, 2, expect_head=stale.digest))
    assert _members(first) == _members(again) == (len(before) - 3, 3, "parse", 3, _digest(b"{}"))
    assert _bytes(tmp_path) == before
    _refused(lambda: _note(journal, 2))  # an unconditional append refuses alike
    assert _bytes(tmp_path) == before


def test_head_after_an_unreadable_last_line_never_names_the_line_before_it(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    _note(journal, 0)
    stale = journal.head()
    _write(tmp_path, b"{}\n")
    answers = [_members(_refused(journal.head)) for _ in range(3)]
    assert answers == [answers[0]] * 3
    fresh = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    assert _members(_refused(fresh.head)) == answers[0]
    assert answers[0][:3] == (len(_bytes(tmp_path)) - 3, stale.seq + 1, "parse")


# ---- encoding and case ----------------------------------------------------------------------------------------------

_SEQ_SPELLINGS = [("2", "seq"), (2.0, "seq"), (2.5, "seq"), (True, "seq"), (None, "seq"), (1, "seq"), (3, "seq"),
                  (2**53 - 1, "seq"), (2**53 + 1, "parse")]
_PREV_SPELLINGS = ["upper", "space", "base64", "short", "int", "missing", "genesis"]


def test_a_seq_or_prev_in_another_spelling_is_refused_and_moves_nothing(tmp_path: Path) -> None:
    signer = Signer.generate()
    cases: list[tuple[str, Any, str]] = [("seq", v, why) for v, why in _SEQ_SPELLINGS]
    cases += [("prev", v, "prev") for v in _PREV_SPELLINGS]
    for n, (member, value, why) in enumerate(cases):
        directory = tmp_path / f"c{n}"
        journal = Journal(directory, signer, clock=CLOCK)
        _note(journal, 0)
        head = journal.head()
        if member == "seq":
            line = _next(signer, head, seq=value) if value is not None else _line(
                signer, {"phase": "note", "at": AT, "prev": head.digest})
        else:
            spelled = {"upper": head.digest.upper(), "space": head.digest + " ",
                       "base64": base64.b64encode(bytes.fromhex(head.digest)).decode(), "short": head.digest[:63],
                       "int": int(head.digest[:12], 16), "genesis": GENESIS}
            line = _line(signer, {"phase": "note", "at": AT, "seq": 2}) if value == "missing" else _next(
                signer, head, prev=spelled[value])
        offset = len(_bytes(directory))
        _write(directory, line)
        before = _bytes(directory)
        for _ in range(2):
            exc = _refused(journal.head)
            _expect_refusal(exc, offset=offset, line=2, reason=why, refused=line)
        _refused(lambda j=journal: _note(j, 1))
        assert _bytes(directory) == before, (member, value)


# ---- whitespace and separators --------------------------------------------------------------------------------------


def test_blank_lines_a_crlf_line_and_a_torn_tail_are_read_as_every_reader_reads_them(tmp_path: Path) -> None:
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    _note(journal, 0)
    head = journal.head()
    for blank in (b"\n", b" \n", b"\t\n", b"\r\n", b"\x0b\n", b"\x0c\n", b" \t\r\x0b\x0c \n"):
        _write(tmp_path, blank)
        assert journal.head() == head  # not a line: the head stays
    crlf = _next(signer, head)[:-1] + b"\r\n"
    _write(tmp_path, crlf)
    after = journal.head()
    assert after == JournalHead(2, hashlib.sha256(crlf[:-1]).hexdigest())  # the CR is in the digest
    assert Journal(tmp_path, signer, clock=CLOCK).head() == after
    _note(journal, 2)
    report = verify_journal(tmp_path, [signer.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert report["verdict"] == "PASS", report["failures"]
    _write(tmp_path, b'{"payload":"tor')
    torn_from = journal.head()
    assert torn_from.seq == 3  # a torn tail is not a line
    _note(journal, 3)  # the append cuts it and signs the torn-tail line first
    lines = _bytes(tmp_path).splitlines()
    assert json.loads(base64.b64decode(json.loads(lines[-2])["payload"]))["predicateType"] == TORN_TAIL_TYPE
    assert journal.head().seq == 5
    for spaced in ("\u00a0", "\u2028", "\ufeff", "\u3000"):
        directory = tmp_path / f"u{ord(spaced):x}"
        other = Journal(directory, signer, clock=CLOCK)
        _note(other, 0)
        offset = len(_bytes(directory))
        line = spaced.encode() + b"\n"
        _write(directory, line)
        _expect_refusal(_refused(other.head), offset=offset, line=2, reason="parse", refused=line)


# ---- order and duplicates -------------------------------------------------------------------------------------------


def test_a_replayed_swapped_or_borrowed_line_is_refused_at_its_position(tmp_path: Path) -> None:
    signer = Signer.generate()
    source = tmp_path / "source"
    journal = Journal(source, signer, clock=CLOCK)
    for i in range(3):
        _note(journal, i)
    lines = _bytes(source).splitlines(keepends=True)
    other = tmp_path / "other"
    borrowed_from = Journal(other, signer, clock=CLOCK)
    for i in range(3):
        borrowed_from.append(TYPE, f"other{i}", "0" * 64, {"phase": "note", "i": i})
    borrowed = _bytes(other).splitlines(keepends=True)
    cases = {
        "replayed": (lines + [lines[-1]], 3, 4, "seq"),
        "swapped": ([lines[0], lines[2], lines[1]], 1, 2, "seq"),
        "borrowed": (lines[:2] + [borrowed[2]], 2, 3, "prev"),
        "first twice": ([lines[0], lines[0]], 1, 2, "seq"),
    }
    for name, (content, admitted, position, why) in cases.items():
        directory = tmp_path / name.replace(" ", "-")
        directory.mkdir()
        _file(directory).write_bytes(b"".join(content))
        reader = Journal(directory, signer, clock=CLOCK)
        exc = _refused(reader.head)
        offset = sum(len(x) for x in content[:admitted])
        _expect_refusal(exc, offset=offset, line=position, reason=why, refused=content[admitted])
        assert _scan(b"".join(content)) == ("refused", _members(exc))


# ---- limits, integers and time --------------------------------------------------------------------------------------


def _nested(depth: int) -> Any:
    value: Any = 0
    for _ in range(depth):
        value = [value]
    return value


def _reader_admits(predicate: dict[str, Any]) -> bool:
    body = statement("s", "0" * 64, TYPE, {**predicate, "at": AT, "prev": GENESIS, "seq": 1})
    try:
        admitted_loads(json.dumps(body, sort_keys=True, separators=(",", ":")))
    except ValueError:
        return False
    return True


def test_the_depth_size_and_integer_limits_bind_the_writer_as_they_bind_the_reader(tmp_path: Path) -> None:
    signer = Signer.generate()
    deepest = max(d for d in range(1, 200) if _reader_admits({"deep": _nested(d)}))
    assert not _reader_admits({"deep": _nested(deepest + 1)})
    journal = Journal(tmp_path / "deep", signer, clock=CLOCK)
    journal.append(TYPE, "s", "0" * 64, {"deep": _nested(deepest)})
    assert journal.head().seq == 1 == Journal(tmp_path / "deep", signer, clock=CLOCK).head().seq
    fresh = tmp_path / "deeper"
    deeper = Journal(fresh, signer, clock=CLOCK)
    exc = _inadmissible(lambda: deeper.append(TYPE, "s", "0" * 64, {"deep": _nested(deepest + 1)}))
    assert "TooDeep" in str(exc)
    assert not _file(fresh).exists() and not (fresh / LOCK_FILE).exists()
    # a payload under the reader's byte limit whose base64 envelope line is past it: refused before it is written
    big = tmp_path / "big"
    sized = Journal(big, signer, clock=CLOCK)
    _note(sized, 0)
    before = _bytes(big)
    _inadmissible(lambda: sized.append(TYPE, "s", "0" * 64, {"blob": "a" * (16 * 1024 * 1024)}))
    assert _bytes(big) == before
    assert sized.head().seq == 1
    # seq is compared exactly: the largest exact int at position two is refused for seq, one past it is unreadable
    for value, why in ((2**53 - 1, "seq"), (2**53, "parse"), (-(2**53) + 1, "seq")):
        directory = tmp_path / f"seq{abs(value)}{'n' if value < 0 else ''}"
        reader = Journal(directory, signer, clock=CLOCK)
        _note(reader, 0)
        offset = len(_bytes(directory))
        line = _next(signer, reader.head(), seq=value)
        _write(directory, line)
        _expect_refusal(_refused(reader.head), offset=offset, line=2, reason=why, refused=line)
    # an `at` outside the timestamp grammar is admitted and leaves the clock floor where the last readable one put it
    late = FixedClock(CLOCK.now() + 3_600_000_000_000)
    timed = tmp_path / "timed"
    first = Journal(timed, signer, clock=late)
    _note(first, 0)
    _write(timed, _next(signer, first.head(), at="not a time"))
    behind = Journal(timed, signer, clock=CLOCK)
    assert behind.head().seq == 2
    _note(behind, 2)
    stated = json.loads(base64.b64decode(json.loads(_bytes(timed).splitlines()[-1])["payload"]))
    assert stated["predicate"]["at"] == timestamp(late.now())


# ---- concurrency and crash ------------------------------------------------------------------------------------------


def _writer(directory: str, pem: bytes, name: str, inbox: Any, outbox: Any) -> None:
    """One long-lived writer in its own process: append ``n`` lines on each command, report each outcome."""
    journal = Journal(directory, Signer.from_pem(pem), clock=CLOCK)
    while True:
        command = inbox.get(timeout=120)
        if command is None:
            return
        outcomes = []
        for i in range(command):
            try:
                journal.append(TYPE, name, "0" * 64, {"phase": "note", "writer": name, "i": i})
            except Exception as exc:  # noqa: BLE001 - reported to the parent, which judges it
                outcomes.append((type(exc).__name__, str(exc)[:200], getattr(exc, "offset", None)))
            else:
                outcomes.append(("appended", "", None))
        outbox.put((name, outcomes))


def test_writers_in_three_processes_never_chain_past_an_unreadable_line(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    signer = Signer.generate()
    pem = signer.private_pem()
    inboxes = {name: ctx.Queue() for name in ("a", "b")}
    outbox = ctx.Queue()
    procs = [ctx.Process(target=_writer, args=(str(tmp_path), pem, name, inboxes[name], outbox)) for name in inboxes]
    for proc in procs:
        proc.start()

    def round_(n: int) -> dict[str, list[tuple[str, str, Any]]]:
        for box in inboxes.values():
            box.put(n)
        return dict(outbox.get(timeout=120) for _ in inboxes)

    try:
        for foreign in (b"{}\n", "stale-prev"):
            assert all(o[0] == "appended" for got in round_(6).values() for o in got)
            held = _scan(_bytes(tmp_path))
            assert held[0] == "head"
            if foreign == "stale-prev":  # a whole, signed line whose prev is an older line's digest
                older = _bytes(tmp_path).splitlines()[-3]
                foreign = _next(signer, JournalHead(held[1].seq, hashlib.sha256(older).hexdigest()))
            offset = len(_bytes(tmp_path))
            _write(tmp_path, foreign)
            frozen = _bytes(tmp_path)
            for _ in range(2):
                for got in round_(4).values():  # every writer refuses, every time, and names the same offset
                    assert [o[0] for o in got] == ["JournalLineUnreadable"] * 4, got
                    assert all(o[1].startswith(f"{UNREADABLE}: ") and o[2] == offset for o in got), got
                assert _bytes(tmp_path) == frozen  # no process wrote after the refused line
            (tmp_path / "evidence").mkdir(exist_ok=True)
            (tmp_path / "evidence" / f"aside-{offset}").write_bytes(frozen[offset:])
            with _file(tmp_path).open("r+b") as fh:
                fh.truncate(offset)
        assert all(o[0] == "appended" for got in round_(6).values() for o in got)
    finally:
        for box in inboxes.values():
            box.put(None)
        for proc in procs:
            proc.join(timeout=120)
    assert all(proc.exitcode == 0 for proc in procs)
    report = verify_journal(tmp_path, [signer.public_pem()], trust=WAIVED)
    assert report["records"] == 36
    assert not [f for f in report["failures"] if "chain_broken" in f or "seq_mismatch" in f], report["failures"]
    # a checkpoint taken by one thread while another appends names a count and head the file held
    journal = Journal(tmp_path, signer, clock=CLOCK)
    taken: list[dict[str, Any]] = []
    stop = threading.Event()

    def checkpoints() -> None:
        while not stop.is_set():
            taken.append(journal.checkpoint())

    thread = threading.Thread(target=checkpoints)
    thread.start()
    try:
        for i in range(40):
            _note(journal, i)
    finally:
        stop.set()
        thread.join(timeout=120)
    lines = _bytes(tmp_path).splitlines()
    held = {(n, hashlib.sha256(lines[n - 1]).hexdigest() if n else GENESIS) for n in range(len(lines) + 1)}
    assert taken
    for envelope in taken:
        predicate = json.loads(base64.b64decode(envelope["payload"]))["predicate"]
        assert (predicate["count"], predicate["head"]) in held, predicate


# ---- the second reader ----------------------------------------------------------------------------------------------

_KINDS = ["next", "next", "next", "blank", "crlf", "seq+1", "seq-str", "seq-float", "seq-true", "seq-frac", "prev-up",
          "prev-old", "empty-object", "garbage", "nbsp", "replay", "no-predicate", "payload-not-b64", "big-seq"]


def _draw_line(kind: str, signer: Any, head: JournalHead, last: bytes | None, rnd: bytes) -> bytes:
    if kind == "next":
        return _next(signer, head)
    if kind == "blank":
        return b" \t\n"
    if kind == "crlf":
        return _next(signer, head)[:-1] + b"\r\n"
    if kind == "seq+1":
        return _next(signer, head, seq=head.seq + 2)
    if kind == "seq-str":
        return _next(signer, head, seq=str(head.seq + 1))
    if kind == "seq-float":
        return _next(signer, head, seq=float(head.seq + 1))
    if kind == "seq-true":
        return _next(signer, head, seq=True)
    if kind == "seq-frac":
        return _next(signer, head, seq=head.seq + 0.5)
    if kind == "prev-up":
        return _next(signer, head, prev=head.digest.upper())
    if kind == "prev-old":
        return _next(signer, head, prev=hashlib.sha256(rnd).hexdigest())
    if kind == "empty-object":
        return b"{}\n"
    if kind == "garbage":
        return rnd.replace(b"\n", b"x") + b"\n"
    if kind == "nbsp":
        return "\u00a0".encode() + b"\n"
    if kind == "replay":
        return last if last is not None else b"[]\n"
    if kind == "no-predicate":
        payload = json.dumps({"_type": "x", "predicateType": TYPE}).encode()
        return json.dumps(sign_envelope(signer, payload), separators=(",", ":")).encode() + b"\n"
    if kind == "payload-not-b64":
        return json.dumps({"payload": "!!", "payloadType": "x", "signatures": []}).encode() + b"\n"
    return _next(signer, head, seq=2**53 + 5)  # big-seq


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(kinds=st.lists(st.sampled_from(_KINDS), min_size=1, max_size=8), rnd=st.binary(min_size=1, max_size=24))
def test_the_writers_admission_and_verify_journal_agree_on_every_generated_line(
        tmp_path: Path, kinds: list[str], rnd: bytes) -> None:
    signer = Signer.generate()
    directory = tmp_path / f"example{next(_EXAMPLES)}"  # hypothesis replays an input: each run gets its own directory
    directory.mkdir()
    head, data, last = JournalHead(0, GENESIS), b"", None
    for kind in kinds:
        line = _draw_line(kind, signer, head, last, rnd)
        data += line
        if line[:-1].strip():
            last = line
        if _scan(data)[0] != "head":
            break
        head = _scan(data)[1]
    _file(directory).write_bytes(data)
    answer = _answer(Journal(directory, signer, clock=CLOCK))
    assert answer == _scan(data)
    report = verify_journal(directory, [signer.public_pem()], trust=WAIVED)
    admitted = answer[1].seq if answer[0] == "head" else answer[1][1] - 1
    for i in range(1, admitted + 1):
        assert not [f for f in _failures_of(report, i) if any(k in f for k in STRUCTURAL)], (i, report["failures"])
    if answer[0] == "refused":
        position = answer[1][1]
        refused = [x for x in data.split(b"\n")[:-1] if x.strip()][position - 1] + b"\n"
        seq = None
        try:
            seq = admitted_loads(unb64(admitted_loads(refused[:-1])["payload"]))["predicate"].get("seq")
        except Exception:  # noqa: BLE001 - an unreadable line has no seq
            pass
        if not (seq is True or (isinstance(seq, float) and seq == position)):  # the verifiers' own gap, owned apart
            assert _failures_of(report, position), (position, report["failures"])


# ---- dependency failure ---------------------------------------------------------------------------------------------


@pytest.mark.regression_guard("the base cache already stays whole when a read fails; this holds it there")
def test_a_file_that_cannot_be_read_or_is_deleted_never_leaves_a_half_advanced_cache(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    _note(journal, 0)
    assert journal.head().seq == 1
    other = Journal(tmp_path, signer, clock=CLOCK)
    for i in range(1, 4):
        _note(other, i)
    # the path becomes a directory: every read fails with OSError, as an unreadable file does whoever runs the test
    kept = tmp_path / "kept.jsonl"
    os.replace(_file(tmp_path), kept)
    _file(tmp_path).mkdir()
    with pytest.raises(OSError):
        journal.head()
    with pytest.raises(OSError):
        _note(journal, 9)
    _file(tmp_path).rmdir()
    os.replace(kept, _file(tmp_path))
    assert journal.head() == Journal(tmp_path, signer, clock=CLOCK).head() == JournalHead(4, _scan(_bytes(tmp_path))[1].digest)
    # a read that fails part way: the next readable call answers as a fresh instance does
    for i in range(4, 7):
        _note(other, i)
    real_open, real_read = open, os.read
    path = str(_file(tmp_path))

    class Failing:
        def __init__(self, fh: Any) -> None:
            self.fh, self.served = fh, 0

        def __getattr__(self, name: str) -> Any:
            return getattr(self.fh, name)

        def __enter__(self) -> Failing:
            return self

        def __exit__(self, *exc: Any) -> None:
            self.fh.close()

        def _gate(self, data: Any) -> Any:
            self.served += len(data)
            if self.served > 600:
                raise OSError(5, "Input/output error")
            return data

        def read(self, *a: Any) -> Any:
            return self._gate(self.fh.read(*a))

        def readline(self, *a: Any) -> Any:
            return self._gate(self.fh.readline(*a))

        def __iter__(self) -> Any:
            return self

        def __next__(self) -> Any:
            line = self.fh.readline()
            if not line:
                raise StopIteration
            return self._gate(line)

    def failing_open(file: Any, mode: str = "r", *a: Any, **k: Any) -> Any:
        fh = real_open(file, mode, *a, **k)
        return Failing(fh) if str(file) == path and "r" in mode and "+" not in mode else fh

    reads: dict[int, int] = {}

    def failing_read(fd: int, n: int) -> bytes:
        data = real_read(fd, n)
        if os.path.realpath(f"/proc/self/fd/{fd}") == os.path.realpath(path):
            reads[fd] = reads.get(fd, 0) + len(data)
            if reads[fd] > 600:
                raise OSError(5, "Input/output error")
        return data

    import builtins
    import io
    monkeypatch.setattr(builtins, "open", failing_open)
    monkeypatch.setattr(io, "open", failing_open)
    monkeypatch.setattr(os, "read", failing_read)
    with pytest.raises(OSError):
        journal.head()
    monkeypatch.undo()
    assert journal.head() == Journal(tmp_path, signer, clock=CLOCK).head() == _scan(_bytes(tmp_path))[1]
    _note(journal, 7)
    # deleted: an empty journal, as a fresh instance reads it, and the next line starts the chain again
    _file(tmp_path).unlink()
    assert journal.head() == JournalHead(0, GENESIS)
    _note(journal, 8)
    report = verify_journal(tmp_path, [signer.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert (report["verdict"], report["records"]) == ("PASS", 1), report["failures"]


# ---- the census of the shared vectors -------------------------------------------------------------------------------


def _vector_cases() -> list[tuple[str, str, list[bytes], dict[str, Any]]]:
    out = []
    for path in sorted(VECTORS.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        cases = data if isinstance(data, list) else next((v for v in data.values() if isinstance(v, list)), [])
        for case in cases:
            if not isinstance(case, dict):
                continue
            if isinstance(case.get("journal"), list):
                lines = [(x if isinstance(x, str) else json.dumps(x, sort_keys=True, separators=(",", ":"))).encode()
                         + b"\n" for x in case["journal"]]
            elif path.name in RECORD_VECTORS and "record" in case:
                record = case["record"]
                lines = [(record if isinstance(record, str) else
                          json.dumps(record, sort_keys=True, separators=(",", ":"))).encode() + b"\n"]
            else:
                continue
            out.append((path.name, str(case.get("id")), lines, case.get("expected") or {}))
    return out


def test_census_of_the_shared_vector_journals_admits_every_line_verify_reads_whole(tmp_path: Path) -> None:
    signer = Signer.generate()
    total = refused_lines = 0
    for n, (name, case_id, lines, expected) in enumerate(_vector_cases()):
        failures = [str(f) for f in expected.get("failures") or expected.get("problems") or []]
        accepts = not (expected.get("verdict") == "FAIL" or expected.get("decision") == "deny" or failures)
        directory = tmp_path / f"v{n}"
        directory.mkdir()
        data = b"".join(lines)
        _file(directory).write_bytes(data)
        answer = _answer(Journal(directory, signer, clock=CLOCK))
        assert answer == _scan(data), (name, case_id)
        admitted = answer[1].seq if answer[0] == "head" else answer[1][1] - 1
        for i in range(1, admitted + 1):
            assert not [f for f in failures if f.startswith(f"line_{i}:") and any(k in f for k in STRUCTURAL)], (
                name, case_id, i, failures)
        if accepts:  # a case that expects a refusal is no false refusal when its line is refused: it is not counted
            total += len(lines)
            refused_lines += answer[0] == "refused"
    print(f"CENSUS accepting_lines={total} refused={refused_lines}")  # shown by pytest -rP
    assert total >= 100, total
    assert refused_lines / total <= 0.01, (refused_lines, total)


# ---- membership: admitted lines advance the head one line at a time -------------------------------------------------


@pytest.mark.regression_guard("the base reader already advances over admitted lines; this holds it there")
@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(kinds=st.lists(st.sampled_from(["own", "own", "next", "blank", "crlf", "torn-then-own"]), min_size=1,
                      max_size=10))
def test_generated_admitted_lines_advance_the_head_one_line_at_a_time(tmp_path: Path, kinds: list[str]) -> None:
    signer = Signer.generate()
    directory = tmp_path / f"example{next(_EXAMPLES)}"  # hypothesis replays an input: each run gets its own directory
    journal = Journal(directory, signer, clock=CLOCK)
    head = journal.head()
    assert head == JournalHead(0, GENESIS)
    for n, kind in enumerate(kinds):
        if kind == "own":
            _note(journal, n)
        elif kind == "torn-then-own":
            _write(directory, b'{"pay')
            _note(journal, n)
        else:
            line = {"next": _next(signer, head), "blank": b"  \n",
                    "crlf": _next(signer, head)[:-1] + b"\r\n"}[kind]
            _write(directory, line)
        now = journal.head()
        steps = {"own": 1, "next": 1, "crlf": 1, "blank": 0, "torn-then-own": 2}[kind]
        assert now.seq == head.seq + steps, (kind, head, now)
        assert _scan(_bytes(directory)) == ("head", now)
        assert Journal(directory, signer, clock=CLOCK).head() == now
        head = now


# ---- the differential: every instance where a full scan is ----------------------------------------------------------

_DRAWN: dict[str, int] = {"head": 0, "refused": 0}
_FOREIGN = ["empty-object", "garbage", "seq+1", "seq-str", "seq-float", "seq-true", "prev-up", "prev-old", "replay",
            "nbsp", "short-prev"]


class _Histories(RuleBasedStateMachine):
    """Two long-lived instances and the foreign writers of one directory; after every step each instance, and a fresh
    one, answers what a full scan of the bytes answers."""

    base = ""
    count = 0

    def __init__(self) -> None:
        super().__init__()
        self.root = Path(_Histories.base) / f"h{_Histories.count}"
        _Histories.count += 1
        self.root.mkdir(parents=True)
        self.signer = Signer.generate()
        self.a = Journal(self.root, self.signer, clock=CLOCK)
        self.b = Journal(self.root, self.signer, clock=CLOCK)
        self.n = 0

    def _data(self) -> bytes:
        return _bytes(self.root)

    def _append(self, journal: Journal) -> None:
        before = self._data()
        expected = _scan(before)
        self.n += 1
        if expected[0] == "refused":
            assert _members(_refused(lambda: _note(journal, self.n))) == expected[1]
            assert self._data() == before  # nothing written, no torn tail cut
        else:
            _note(journal, self.n)

    @rule()
    def append_a(self) -> None:
        self._append(self.a)

    @rule()
    def append_b(self) -> None:
        self._append(self.b)

    @rule(kind=st.sampled_from(_FOREIGN), rnd=st.binary(min_size=1, max_size=16))
    def foreign(self, kind: str, rnd: bytes) -> None:
        data = self._data()
        cut = data[:data.rfind(b"\n") + 1]  # a foreign writer appends after the whole lines
        _file(self.root).write_bytes(cut)
        state = _scan(cut)
        head = state[1] if state[0] == "head" else JournalHead(0, GENESIS)
        whole = [x + b"\n" for x in cut.split(b"\n")[:-1] if x.strip()]
        if kind == "short-prev":
            line = _next(self.signer, head, prev=head.digest[:-1])
        else:
            line = _draw_line(kind, self.signer, head, whole[-1] if whole else None, rnd)
        _write(self.root, line)

    @rule(blank=st.sampled_from([b"\n", b" \n", b"\t\r\n"]))
    def blank(self, blank: bytes) -> None:
        _write(self.root, blank)

    @rule()
    def crlf(self) -> None:
        data = self._data()
        state = _scan(data)
        if state[0] == "head":  # the next line, written by a foreign writer with a CR before its line feed
            _file(self.root).write_bytes(data[:data.rfind(b"\n") + 1] + _next(self.signer, state[1])[:-1] + b"\r\n")

    @rule(torn=st.binary(min_size=1, max_size=12).map(lambda b: b.replace(b"\n", b"")).filter(bool))
    def torn_tail(self, torn: bytes) -> None:
        data = self._data()
        _file(self.root).write_bytes(data[:data.rfind(b"\n") + 1] + torn)

    @rule(at=st.floats(min_value=0, max_value=1))
    def truncate(self, at: float) -> None:
        data = self._data()
        with _file(self.root).open("ab") as fh:
            fh.truncate(int(len(data) * at))

    @rule()
    def move_aside(self) -> None:
        state = _scan(self._data())
        if state[0] == "refused":
            offset = state[1][0]
            (self.root / "aside").write_bytes(self._data()[offset:])
            with _file(self.root).open("ab") as fh:
                fh.truncate(offset)

    @rule(lines=st.integers(min_value=0, max_value=4))
    def replace(self, lines: int) -> None:
        other = self.root / f"other{self.n}"
        writer = Journal(other, Signer.generate(), clock=CLOCK)
        for _ in range(lines):
            self.n += 1
            _note(writer, self.n)
        staged = self.root / "staged"
        staged.write_bytes(_bytes(other))
        os.replace(staged, _file(self.root))

    @invariant()
    def every_instance_is_where_a_full_scan_is(self) -> None:
        expected = _scan(self._data())
        _DRAWN[expected[0]] += 1
        fresh = Journal(self.root, self.signer, clock=CLOCK)
        for journal in (self.a, self.b, fresh):
            assert _answer(journal) == expected


def test_generated_file_histories_leave_every_instance_where_a_full_scan_is(tmp_path: Path) -> None:
    _DRAWN.update(head=0, refused=0)
    _Histories.base, _Histories.count = str(tmp_path), 0
    run_state_machine_as_test(_Histories, settings=settings(max_examples=60, stateful_step_count=25, deadline=None))
    assert _DRAWN["head"] > 0 and _DRAWN["refused"] > 0, _DRAWN  # both sides were drawn


# ---- resolved by the bytes ------------------------------------------------------------------------------------------


def test_an_unreadable_line_moved_aside_from_the_reported_offset_lets_the_chain_resume(tmp_path: Path) -> None:
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    for i in range(3):
        _note(journal, i)
    last = journal.head()
    _write(tmp_path, b"{}\n" + _next(signer, JournalHead(4, "0" * 64)) + b'{"torn')
    exc = _refused(journal.head)
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(_bytes(tmp_path)[exc.offset:])
    with _file(tmp_path).open("r+b") as fh:
        fh.truncate(exc.offset)
    fresh = Journal(tmp_path, signer, clock=CLOCK)
    assert journal.head() == fresh.head() == last
    _note(journal, 3, expect_head=last.digest)
    _note(fresh, 4)
    report = verify_journal(tmp_path, [signer.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert (report["verdict"], report["records"]) == ("PASS", 5), report["failures"]


def test_a_torn_tail_after_an_unreadable_line_is_neither_cut_nor_signed(tmp_path: Path) -> None:
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    _note(journal, 0)
    _write(tmp_path, b"{}\n" + b'{"payload":"tor')
    before = _bytes(tmp_path)
    for call in (lambda: _note(journal, 1), journal.head, lambda: journal.gap(dropped=1, after_seq=1, reason="r"),
                 lambda: _note(Journal(tmp_path, signer, clock=CLOCK), 1)):
        exc = _refused(call)
        assert (exc.offset, exc.line, exc.reason) == (len(before) - 3 - 15, 2, "parse")
        assert _bytes(tmp_path) == before  # nothing cut, no torn-tail line written
    assert TORN_TAIL_TYPE.encode() not in before


# ---- a replaced file ------------------------------------------------------------------------------------------------


def _journal_of(directory: Path, signer: Any, names: list[str]) -> bytes:
    writer = Journal(directory, signer, clock=CLOCK)
    for name in names:
        writer.append(TYPE, name, "0" * 64, {"phase": "note"})
    return _bytes(directory)


def test_a_file_replaced_under_the_instance_is_read_again_from_its_start(tmp_path: Path) -> None:
    signer = Signer.generate()
    current = _journal_of(tmp_path / "x", signer, ["aa", "bb", "cc"])
    shapes = {
        "greater": _journal_of(tmp_path / "g", Signer.generate(), ["dd", "ee", "ff", "gg"]),
        "equal": _journal_of(tmp_path / "e", Signer.generate(), ["hh", "ii", "jj"]),
        "smaller": _journal_of(tmp_path / "s", Signer.generate(), ["kk"]),
        "greater, one bad line": _journal_of(tmp_path / "b", Signer.generate(), ["ll", "mm", "nn"]) + b"{}\n",
    }
    assert len(shapes["equal"]) == len(current) != len(shapes["greater"])
    for name, replacement in shapes.items():
        directory = tmp_path / name.replace(" ", "").replace(",", "")
        directory.mkdir()
        _file(directory).write_bytes(current)
        journal = Journal(directory, signer, clock=CLOCK)
        assert journal.head().seq == 3
        staged = directory / "staged"
        staged.write_bytes(replacement)
        os.replace(staged, _file(directory))
        assert _answer(journal) == _answer(Journal(directory, signer, clock=CLOCK)) == _scan(replacement), name


# ---- a same-length rewrite before the head line ---------------------------------------------------------------------


@pytest.mark.regression_guard("the checkpoint already exposes the rewrite; this holds the stated exclusion to it")
def test_a_same_length_rewrite_before_the_head_line_is_caught_by_the_checkpoint(tmp_path: Path) -> None:
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    for name in ("aa", "bb", "cc"):
        journal.append(TYPE, name, "0" * 64, {"phase": "note"})
    pinned = journal.checkpoint()
    lines = _bytes(tmp_path).splitlines(keepends=True)
    rewritten = json.loads(lines[0])
    stated = json.loads(base64.b64decode(rewritten["payload"]))
    stated["subject"][0]["name"] = "zz"
    payload = json.dumps(stated, sort_keys=True, separators=(",", ":")).encode()
    forged = json.dumps(sign_envelope(signer, payload), sort_keys=True, separators=(",", ":")).encode() + b"\n"
    assert len(forged) == len(lines[0]) and forged != lines[0]
    _file(tmp_path).write_bytes(forged + b"".join(lines[1:]))
    report = verify_journal(tmp_path, [signer.public_pem()], pinned, trust=WAIVED)
    assert report["verdict"] == "FAIL"
    assert any("checkpoint_head_mismatch" in f or "chain_broken" in f for f in report["failures"]), report["failures"]


# ---- every caller refuses, under the lock ---------------------------------------------------------------------------


def _waits_for_the_lock(directory: Path, call: Any) -> Any:
    """Hold the journal's lock from another open file description; ``call`` must not finish until it is released."""
    done: list[Any] = []

    def run() -> None:
        try:
            done.append(("answer", call()))
        except Exception as exc:  # noqa: BLE001 - handed back
            done.append(("raised", exc))

    with (directory / LOCK_FILE).open("a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout=1.0)
        assert not done, f"answered without the journal's lock: {done}"
        fcntl.flock(guard, fcntl.LOCK_UN)
    thread.join(timeout=60)
    assert done, "never answered once the lock was released (a second flock in one thread deadlocks)"
    return done[0]


def test_checkpoint_gap_and_the_lag_gate_read_the_head_under_the_lock_and_refuse_alike(tmp_path: Path) -> None:
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    feed = w.Feed(journal, "authority.example/journal", [])
    gate = w.LagGate(feed, max_unwitnessed=100)
    _note(journal, 0)
    assert gate() is None
    # each caller waits for the lock, then reads a head another writer moved
    _note(Journal(tmp_path, signer, clock=CLOCK), 1)
    kind, cp = _waits_for_the_lock(tmp_path, journal.checkpoint)
    assert kind == "answer"
    assert json.loads(base64.b64decode(cp["payload"]))["predicate"]["count"] == 2
    kind, answer = _waits_for_the_lock(tmp_path, gate)
    assert (kind, answer) == ("answer", None)
    _note(Journal(tmp_path, signer, clock=CLOCK), 2)
    kind, line = _waits_for_the_lock(tmp_path, lambda: journal.gap(dropped=2, after_seq=3, reason="r"))
    assert kind == "answer"  # afterSeq 3 is judged against the head under the lock, never a stale cache
    assert json.loads(base64.b64decode(line["payload"]))["predicateType"] == GAP_TYPE
    kind, exc = _waits_for_the_lock(tmp_path, lambda: journal.gap(dropped=1, after_seq=5, reason="r"))
    assert kind == "raised" and isinstance(exc, ValueError) and str(exc).startswith("journal_gap_invalid")
    assert journal.head().seq == 4
    # an unreadable line: every caller refuses alike, under the lock, and nothing is written
    _write(tmp_path, b"{}\n")
    before = _bytes(tmp_path)
    expected = _members(_refused(journal.head))
    for call in (journal.checkpoint, lambda: journal.gap(dropped=1, after_seq=1, reason="r"), journal.head):
        kind, exc = _waits_for_the_lock(tmp_path, call)
        assert kind == "raised" and type(exc).__name__ == "JournalLineUnreadable", repr(exc)
        assert _members(exc) == expected
    kind, answer = _waits_for_the_lock(tmp_path, gate)
    assert (kind, answer) == ("answer", UNREADABLE)
    assert gate() == UNREADABLE
    assert _bytes(tmp_path) == before
    assert not hasattr(journal, "_tail")  # the gate reads the head through the lock, never a private reader


# ---- the writer admits its own line ---------------------------------------------------------------------------------


def test_a_line_no_reader_admits_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    signer = Signer.generate()
    cases: dict[str, tuple[Any, str]] = {
        "nan": ({"v": math.nan}, "Syntax"),
        "infinity": ({"v": math.inf}, "Syntax"),
        "surrogate": ({"v": "\ud800"}, "StringNotScalar"),
        "surrogate key": ({"\udfff": 1}, "StringNotScalar"),
        "noncharacter": ({"v": "\ufdd0"}, "StringNotScalar"),
        "huge": ({"v": 10**400}, "UnsafeInteger"),
        "unsafe": ({"v": 2**53}, "UnsafeInteger"),
        "set": ({"v": {1, 2}}, "not_json:TypeError"),
        "bytes": ({"v": b"x"}, "not_json:TypeError"),
        "int key": ({1: "v", "a": "b"}, "not_json:TypeError"),
    }
    for name, (predicate, detail) in cases.items():
        directory = tmp_path / name.replace(" ", "-")
        journal = Journal(directory, signer, clock=CLOCK)
        exc = _inadmissible(lambda j=journal, p=predicate: j.append(TYPE, "s", "0" * 64, p))
        assert detail in str(exc), (name, str(exc))
        assert not _file(directory).exists() and not (directory / LOCK_FILE).exists(), name
    # a torn tail is not cut by a refused append
    directory = tmp_path / "torn"
    journal = Journal(directory, signer, clock=CLOCK)
    _note(journal, 0)
    _write(directory, b'{"tor')
    before = _bytes(directory)
    _inadmissible(lambda: journal.append(TYPE, "s", "0" * 64, {"v": math.nan}))
    assert _bytes(directory) == before
    # gap: a reason no reader admits is refused before the lock; a reason that is not text is the caller's mistake
    directory = tmp_path / "gap"
    journal = Journal(directory, signer, clock=CLOCK)
    exc = _inadmissible(lambda: journal.gap(dropped=1, after_seq=0, reason="lost \ufdd0"))
    assert "StringNotScalar" in str(exc)
    with pytest.raises(ValueError) as invalid:
        journal.gap(dropped=1, after_seq=0, reason="lost \ud800")
    assert str(invalid.value).startswith("journal_gap_invalid")
    assert not _file(directory).exists() and not (directory / LOCK_FILE).exists()


# ---- the refusal crosses a process pool ------------------------------------------------------------------------------


def _head_in_a_worker(directory: str) -> Any:
    return Journal(directory, Signer.generate(), clock=CLOCK).head()


def test_the_unreadable_line_refusal_crosses_pickle_and_a_process_pool_as_itself(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    _note(journal, 0)
    _write(tmp_path, b"{}\n")
    sent = _refused(journal.head)
    sent.add_note("a note travels with the refusal")
    copies = [copy.copy(sent), copy.deepcopy(sent)]
    copies += [pickle.loads(pickle.dumps(sent, protocol=p)) for p in range(pickle.HIGHEST_PROTOCOL + 1)]
    for got in copies:
        assert type(got) is type(sent) and got.__notes__ == sent.__notes__
        assert (_members(got), got.args, str(got)) == (_members(sent), sent.args, str(sent))
    pool = ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"))
    with pool:
        future = pool.submit(_head_in_a_worker, str(tmp_path))
        remote = _refused(lambda: future.result(timeout=120))
    assert (_members(remote), str(remote)) == (_members(sent), str(sent))
