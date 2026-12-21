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
import json
import math
import multiprocessing
import os
import pickle
import threading
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from journal_lines import (
    AT,
    CLOCK,
    LOCK_FILE,
    TYPE,
    UNREADABLE,
    WAIVED,
    _bytes,
    _digest,
    _expect_refusal,
    _file,
    _inadmissible,
    _line,
    _members,
    _next,
    _note,
    _refused,
    _scan,
    _write,
)
from probity_records import Journal, JournalHead, Signer, verify_journal
from probity_records import witness as w
from probity_records.clock import FixedClock
from probity_records.core import admitted_loads, statement
from probity_records.journal import GAP_TYPE, GENESIS, TORN_TAIL_TYPE, timestamp
from probity_records.sealed import SealedValueRefused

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
    }
    for name, (predicate, detail) in cases.items():
        directory = tmp_path / name.replace(" ", "-")
        journal = Journal(directory, signer, clock=CLOCK)
        exc = _inadmissible(lambda j=journal, p=predicate: j.append(TYPE, "s", "0" * 64, p))
        assert detail in str(exc), (name, str(exc))
        assert not _file(directory).exists() and not (directory / LOCK_FILE).exists(), name
    # a member name that is not text is refused by the key-free checks that run first (value_shape), still before the
    # lock file is opened or anything is written
    directory = tmp_path / "int-key"
    journal = Journal(directory, signer, clock=CLOCK)
    with pytest.raises(SealedValueRefused, match="value_shape"):
        journal.append(TYPE, "s", "0" * 64, {1: "v", "a": "b"})
    assert not _file(directory).exists() and not (directory / LOCK_FILE).exists()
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


def _inadmissible_in_a_worker(directory: str) -> Any:
    journal = Journal(directory, Signer.generate(), clock=CLOCK)
    journal.append(TYPE, "s", "0" * 64, {"v": math.nan})
    return None


def test_the_append_inadmissible_refusal_crosses_pickle_and_a_process_pool_as_itself(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    sent = _inadmissible(lambda: journal.append(TYPE, "s", "0" * 64, {"v": math.nan}))
    sent.add_note("a note travels with the refusal")
    copies = [copy.copy(sent), copy.deepcopy(sent)]
    copies += [pickle.loads(pickle.dumps(sent, protocol=p)) for p in range(pickle.HIGHEST_PROTOCOL + 1)]
    for got in copies:
        assert type(got) is type(sent) and got.__notes__ == sent.__notes__
        assert (got.args, str(got)) == (sent.args, str(sent))
    pool = ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"))
    with pool:
        future = pool.submit(_inadmissible_in_a_worker, str(tmp_path / "w"))
        remote = _inadmissible(lambda: future.result(timeout=120))
    assert (remote.args, str(remote)) == (sent.args, str(sent))


# ---- the durability mark follows the cache ---------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["deleted", "replaced by a shorter file", "cut"])
def test_a_file_replaced_or_cut_under_the_instance_is_synced_again_by_the_next_append(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    for n in range(3):
        _note(journal, n)
    path = _file(tmp_path)
    if how == "deleted":
        path.unlink()
    elif how == "cut":
        path.write_bytes(b"")
    else:
        other = Journal(tmp_path / "other", Signer.generate(), clock=CLOCK)
        _note(other, 0)
        os.replace(_file(tmp_path / "other"), path)
    synced: list[int] = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd))[1])
    _note(journal, 7)
    assert synced, "the bytes of the new file were never made durable: the sync mark outlived the cache"
