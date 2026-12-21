"""The journal refresh claim, second file: the generated, multi-process and corpus proofs of the claim in
``test_journal_refresh.py``, which holds its statement and the example cases. The helpers they share are in
``journal_lines.py``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import multiprocessing
import os
import threading
from pathlib import Path
from typing import Any, Self

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    rule,
    run_state_machine_as_test,
)
from journal_lines import (
    _EXAMPLES,
    CLOCK,
    RECORD_VECTORS,
    STRUCTURAL,
    TYPE,
    UNREADABLE,
    VECTORS,
    WAIVED,
    _answer,
    _bytes,
    _failures_of,
    _file,
    _members,
    _next,
    _note,
    _refused,
    _scan,
    _write,
)
from probity_records import Journal, JournalHead, Signer, verify_journal
from probity_records.core import admitted_loads, sign_envelope, unb64
from probity_records.journal import GENESIS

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
        unreadable: list[str] = []
        try:
            seq = admitted_loads(unb64(admitted_loads(refused[:-1])["payload"]))["predicate"].get("seq")
        except Exception as exc:  # noqa: BLE001 - an unreadable line has no seq; the error is recorded
            unreadable.append(type(exc).__name__)
        if not (seq is True or (isinstance(seq, float) and seq == position)):  # the verifiers' own gap, owned apart
            assert _failures_of(report, position), (position, report["failures"], unreadable)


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

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *exc: object) -> None:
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

_REFUSAL_KINDS = ("jcs_refused", "record_statement_malformed", "record_signature_unverified", "seq_mismatch",
                  "chain_broken")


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


def _expects_refusal(name: str, expected: dict[str, Any], line: int, reason: str) -> bool:
    """Whether the case's own expectation names a refusal of line ``line``: one of the kinds of ``_REFUSAL_KINDS``
    among its failures or problems, for that line (prefix ``line_<i>:`` in a journal case, any entry of a record
    vector). A bad signature excuses a refusal for ``parse`` only: the writer checks no signature, so a well formed
    record that is signed wrongly must be admitted and a refusal of it for seq or prev is a false one."""
    failures = [str(f) for f in expected.get("failures") or expected.get("problems") or []]
    mine = [f for f in failures if name in RECORD_VECTORS or f.startswith(f"line_{line}:")]
    kinds = [k for k in _REFUSAL_KINDS if reason == "parse" or k != "record_signature_unverified"]
    return any(kind in f for f in mine for kind in kinds)


def _census(root: Path) -> tuple[int, list[tuple[str, str, int, str, bool]]]:
    """Every line of every case of the corpus through a fresh journal: the lines read, and one row ``(file, id, line,
    reason, expected)`` per refused case (the lines after a refused line are not judged and not counted)."""
    signer = Signer.generate()
    lines_read = 0
    refused: list[tuple[str, str, int, str, bool]] = []
    for n, (name, case_id, lines, expected) in enumerate(_vector_cases()):
        failures = [str(f) for f in expected.get("failures") or expected.get("problems") or []]
        directory = root / f"v{n}"
        directory.mkdir()
        data = b"".join(lines)
        _file(directory).write_bytes(data)
        answer = _answer(Journal(directory, signer, clock=CLOCK))
        assert answer == _scan(data), (name, case_id)
        lines_read += len(lines)
        admitted = answer[1].seq if answer[0] == "head" else answer[1][1] - 1
        for i in range(1, admitted + 1):
            assert not [f for f in failures if f.startswith(f"line_{i}:") and any(k in f for k in STRUCTURAL)], (
                name, case_id, i, failures)
        if answer[0] == "refused":
            line, reason = answer[1][1], answer[1][2]
            refused.append((name, case_id, line, reason, _expects_refusal(name, expected, line, reason)))
    return lines_read, refused


def test_census_of_the_shared_vector_journals_admits_every_line_verify_reads_whole(tmp_path: Path) -> None:
    lines_read, refused = _census(tmp_path)
    false = [row for row in refused if not row[4]]
    print(f"CENSUS lines={lines_read} refused={len(refused)} false={len(false)}")  # shown by pytest -rP
    for name, case_id, line, reason, _ in refused:
        print(f"CENSUS_REFUSED {name} {case_id} {line} {reason}")
    assert lines_read >= 1000, lines_read
    assert not false, false  # a refused line whose case does not expect that refusal is a false refusal: none allowed


def test_census_refuses_only_the_lines_whose_case_expects_a_refusal(tmp_path: Path) -> None:
    _, refused = _census(tmp_path)
    assert not [row for row in refused if not row[4]], refused
    refused_ids = {(name, case_id) for name, case_id, *_ in refused}
    # a record whose envelope has no readable payload is refused; a well formed one with a bad signature is admitted
    assert {("authority.json", "RA23"), ("authority.json", "RS02")} <= refused_ids, refused_ids
    assert not refused_ids & {("authority.json", "RS03"), ("authority.json", "RS04")}, refused_ids
    # the expectation itself: the signature kind excuses a parse refusal only, the line must be the case's own line
    signed = {"failures": ["record_signature_unverified"]}
    assert _expects_refusal("authority.json", signed, 1, "parse")
    assert not _expects_refusal("authority.json", signed, 1, "seq")
    assert not _expects_refusal("authority.json", signed, 1, "prev")
    seq_off = {"failures": ["line_2:seq_mismatch:x"]}
    assert _expects_refusal("received.json", seq_off, 2, "seq")
    assert not _expects_refusal("received.json", seq_off, 1, "seq")
    assert not _expects_refusal("received.json", {}, 1, "parse")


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
