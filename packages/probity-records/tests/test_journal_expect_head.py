"""A conditional append: ``Journal.append(..., expect_head=)`` appends only when the journal's head is the one expected.

The head is compared under the journal's file lock after it is refreshed from disk, so of two writers in two processes
that read the same head and append against it, exactly one appends and the other is refused with
``JournalHeadMismatch`` naming the head the winner wrote, with nothing of its own on disk.
"""

from __future__ import annotations

import base64
import copy
import enum
import json
import multiprocessing
import pickle
import sys
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from probity_records import (
    Journal,
    JournalHead,
    JournalHeadMismatch,
    Signer,
    refusal_codes,
    verify_journal,
)
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.journal import (
    GENESIS,
    JOURNAL_FILE,
    TORN_TAIL_TYPE,
    _line_hash,
    _shown,
)

CLOCK = FixedClock(from_datetime(datetime(2026, 11, 26, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/t"
WAIVED = Trust(waive_revocation=True)
ROUNDS = 12
INVALID = "journal_expect_head_invalid"
LOCK_FILE = JOURNAL_FILE + ".lock"
HEX = frozenset("0123456789abcdef")


def _note(journal: Journal, i: int, **kwargs: Any) -> dict[str, Any]:
    return journal.append(TYPE, f"s{i}", "0" * 64, {"phase": "note", "i": i}, **kwargs)


def _last_digest(directory: Path) -> str:
    return _line_hash((directory / JOURNAL_FILE).read_bytes().splitlines()[-1])


def test_head_names_the_last_whole_line(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    assert journal.head() == JournalHead(0, GENESIS)
    _note(journal, 0)
    _note(journal, 1)
    assert journal.head() == JournalHead(2, _last_digest(tmp_path))


def test_an_append_that_expects_the_head_by_digest_or_seq_appends_after_it(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    _note(journal, 0, expect_head=GENESIS)
    head = journal.head()
    envelope = _note(journal, 1, expect_head=head.digest)
    assert json.loads(base64.b64decode(envelope["payload"]))["predicate"]["prev"] == head.digest
    _note(journal, 2, expect_head=2)
    assert journal.head().seq == 3


def test_a_stale_expectation_is_refused_naming_the_head_and_writes_nothing(tmp_path: Path) -> None:
    signer = Signer.generate()
    mine, theirs = Journal(tmp_path, signer, clock=CLOCK), Journal(tmp_path, signer, clock=CLOCK)
    seen = mine.head()
    _note(theirs, 0)  # another writer appends first
    before = (tmp_path / JOURNAL_FILE).read_bytes()
    for stale in (seen.digest, seen.seq):
        with pytest.raises(JournalHeadMismatch) as refused:
            _note(mine, 1, expect_head=stale)
        assert refused.value.expected == stale
        assert refused.value.head == JournalHead(1, _last_digest(tmp_path))
        assert str(refused.value).startswith("journal_head_mismatch: ")
    assert (tmp_path / JOURNAL_FILE).read_bytes() == before


@pytest.mark.parametrize("digits", [40, 41, 4300, 4301, 10_000])  # digit counts: pytest ids str() each value
def test_a_seq_expectation_of_any_length_is_refused_as_a_head_mismatch(tmp_path: Path, digits: int) -> None:
    """Any int >= 0 is a seq expectation, so a long one the head does not meet is a ``JournalHeadMismatch`` like any
    other. Its message shows the int by its first 16 digits and its digit count past 40 digits: CPython refuses
    int-to-str past ``sys.get_int_max_str_digits()`` digits (4300 by default), which would replace the refusal."""
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    _note(journal, 0)
    before = (tmp_path / JOURNAL_FILE).read_bytes()
    for value, lead in ((10 ** (digits - 1), "1" + "0" * 15), (10**digits - 1, "9" * 16)):  # both ends of the count
        with pytest.raises(JournalHeadMismatch) as refused:
            _note(journal, 1, expect_head=value)
        assert refused.value.expected == value and refused.value.head == JournalHead(1, _last_digest(tmp_path))
        shown = str(value) if digits <= 40 else f"{lead}... ({digits} digits)"
        assert str(refused.value).startswith(f"journal_head_mismatch: expected {shown}, the head is line 1 with ")
        assert len(repr(refused.value)) < 256
    assert (tmp_path / JOURNAL_FILE).read_bytes() == before


def test_a_long_int_is_shown_by_its_first_digits_and_its_exact_digit_count() -> None:
    cases = [n for d in range(1, 4400, 7) for n in (10**d - 1, 10**d)] + [10**4300 - 1, 10**4300, 10**4300 + 1]
    cases += [n for b in range(1, 14700, 11) for n in (2**b - 1, 2**b)]
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)  # the oracle converts the whole int; the code under test never does
    try:
        texts = {n: str(n) for n in cases}
    finally:
        sys.set_int_max_str_digits(limit)
    for lowest in (limit, sys.int_info.str_digits_check_threshold):
        sys.set_int_max_str_digits(lowest)
        try:
            for n, text in texts.items():
                want = text if len(text) <= 40 else f"{text[:16]}... ({len(text)} digits)"
                assert (_shown(n), _shown(-n)) == (want, f"-{want}" if n else want), len(text)
        finally:
            sys.set_int_max_str_digits(limit)


def _refused_in_a_worker(directory: str, pem: bytes, expect: Any) -> None:
    _note(Journal(directory, Signer.from_pem(pem), clock=CLOCK), 9, expect_head=expect)


@pytest.mark.parametrize("digits", [0, 4301])  # 0: a stale digest; 4301: a seq past CPython's int-to-str limit
def test_a_head_mismatch_crosses_pickle_copy_and_a_process_pool_as_itself(tmp_path: Path, digits: int) -> None:
    """pickle and copy rebuild an exception from its reduce; a caller that appends in a process pool receives the
    refusal rebuilt that way, so it must arrive as the same ``JournalHeadMismatch``, never a rebuild error."""
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    _note(journal, 0)
    expect = 10 ** (digits - 1) if digits else GENESIS
    with pytest.raises(JournalHeadMismatch) as raised:
        _note(journal, 1, expect_head=expect)
    sent = raised.value
    sent.add_note("a note travels with the refusal")
    copies = [copy.copy(sent), copy.deepcopy(sent)]
    # protocols 0 and 1 write an int as decimal text, so they refuse any int past the int-to-str limit, a bare one too
    protocols = range(2 if digits else 0, pickle.HIGHEST_PROTOCOL + 1)
    copies += [pickle.loads(pickle.dumps(sent, protocol=p)) for p in protocols]
    for got in copies:
        assert type(got) is JournalHeadMismatch and got.__notes__ == sent.__notes__
        assert (got.expected, got.head, got.args) == (expect, journal.head(), sent.args)
    pool = ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"))
    with pool, pytest.raises(JournalHeadMismatch) as remote:
        pool.submit(_refused_in_a_worker, str(tmp_path), signer.private_pem(), expect).result(timeout=120)
    assert (remote.value.expected, remote.value.head, remote.value.args) == (expect, journal.head(), sent.args)


def test_a_refused_append_to_an_empty_directory_creates_no_journal_file(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    with pytest.raises(JournalHeadMismatch):
        _note(journal, 0, expect_head=1)
    assert not (tmp_path / JOURNAL_FILE).exists()


@pytest.mark.parametrize("bad", ["", "0" * 63, "A" * 64, "g" * 64, -1, True, 1.0, b"0" * 64, ["0" * 64]])
def test_an_expectation_that_is_neither_a_digest_nor_a_seq_is_the_callers_mistake(tmp_path: Path, bad: Any) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    with pytest.raises((TypeError, ValueError)) as raised:
        _note(journal, 0, expect_head=bad)
    assert not isinstance(raised.value, JournalHeadMismatch)
    assert str(raised.value).startswith(f"{INVALID}: ")
    assert refusal_codes.is_registered(INVALID)
    assert not (tmp_path / JOURNAL_FILE).exists()
    assert not (tmp_path / LOCK_FILE).exists()


def test_a_torn_tail_is_removed_and_the_conditional_append_is_refused_with_the_new_head(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    _note(journal, 0)
    expected = journal.head()
    with (tmp_path / JOURNAL_FILE).open("ab") as fh:
        fh.write(b'{"payload":"tor')  # a writer killed mid-append
    with pytest.raises(JournalHeadMismatch) as refused:
        _note(journal, 1, expect_head=expected.digest)
    lines = (tmp_path / JOURNAL_FILE).read_bytes().splitlines()
    assert len(lines) == 2 and (tmp_path / JOURNAL_FILE).read_bytes().endswith(b"\n")
    torn = json.loads(base64.b64decode(json.loads(lines[1])["payload"]))
    assert torn["predicateType"] == TORN_TAIL_TYPE
    assert refused.value.head == JournalHead(2, _line_hash(lines[1]))
    _note(journal, 1, expect_head=refused.value.head.digest)  # the retry against the head it was given lands
    assert verify_journal(tmp_path, [journal.signer.public_pem()], journal.checkpoint(), trust=WAIVED)["verdict"] \
        == "PASS"


def _racer(directory: str, pem: bytes, name: str, expect: str, ready: Any, go: Any, out: Any) -> None:
    """One writer in its own process: read the head, report it, wait for the other, append against it."""
    journal = Journal(directory, Signer.from_pem(pem), clock=CLOCK)
    seen = journal.head()
    ready.put((name, seen.digest))
    go.wait()
    try:
        journal.append(TYPE, name, "0" * 64, {"phase": "note", "writer": name}, expect_head=expect)
    except JournalHeadMismatch as exc:
        out.put((name, "refused", exc.head.seq, exc.head.digest))
    else:
        out.put((name, "appended", None, None))


def test_two_writers_in_two_processes_that_expect_one_head_exactly_one_appends(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    signer = Signer.generate()
    pem = signer.private_pem()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    _note(journal, 0)
    for _ in range(ROUNDS):
        expect = journal.head()
        ready, out, go = ctx.Queue(), ctx.Queue(), ctx.Event()
        procs = [ctx.Process(target=_racer, args=(str(tmp_path), pem, name, expect.digest, ready, go, out))
                 for name in ("a", "b")]
        for proc in procs:
            proc.start()
        seen = dict(ready.get(timeout=60) for _ in procs)
        assert seen == {"a": expect.digest, "b": expect.digest}  # both read the same head before either appended
        go.set()
        results = {r[0]: r[1:] for r in (out.get(timeout=60) for _ in procs)}
        for proc in procs:
            proc.join(timeout=60)
            assert proc.exitcode == 0
        outcomes = sorted(r[0] for r in results.values())
        assert outcomes == ["appended", "refused"], results
        winner = next(name for name, r in results.items() if r[0] == "appended")
        loser = results["b" if winner == "a" else "a"]
        after = journal.head()
        assert after.seq == expect.seq + 1  # exactly one line was added
        assert loser[1:] == (after.seq, after.digest)  # the refusal names the line the winner wrote
        last = json.loads(base64.b64decode(
            json.loads((tmp_path / JOURNAL_FILE).read_bytes().splitlines()[-1])["payload"]))
        assert last["predicate"]["writer"] == winner and last["predicate"]["prev"] == expect.digest
    report = verify_journal(tmp_path, [signer.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert (report["verdict"], report["records"]) == ("PASS", ROUNDS + 1), report["failures"]


def _is_expectation(value: Any) -> bool:
    """The accepted set, written here and never read from the journal: None, a str of exactly 64 characters each in
    0-9a-f, or an int of 0 or more that is not a bool."""
    if value is None:
        return True
    if type(value) is str:
        return len(value) == 64 and all(c in HEX for c in value)
    return type(value) is int and value >= 0


class _DigestStr(str):
    pass


class _LyingStr(str):
    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


class _Seq(enum.IntEnum):
    ONE = 1


class _LyingInt(int):
    __hash__ = int.__hash__

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


_SUBCLASSES = [_DigestStr("0" * 64), _DigestStr("f" * 64), _LyingStr("0" * 64), _Seq.ONE, _LyingInt(0), _LyingInt(7)]

_ANY_SHAPE = st.one_of(
    st.sampled_from(_SUBCLASSES),
    st.none(),
    st.text(alphabet="0123456789abcdefABCDEFgx \n", min_size=0, max_size=70),
    st.text(alphabet="0123456789abcdef", min_size=64, max_size=64),
    st.text(min_size=64, max_size=64),
    st.integers(min_value=-(2**70), max_value=2**70),
    st.integers(min_value=10**4299, max_value=10**4301),  # across CPython's default int-to-str limit of 4300 digits
    st.integers(min_value=-2, max_value=4),
    st.booleans(),
    st.floats(allow_nan=True),
    st.binary(min_size=0, max_size=70),
    st.lists(st.integers(), max_size=2),
    st.sampled_from(["0" * 64, "f" * 64]),
)


@pytest.mark.parametrize("value", _SUBCLASSES, ids=[type(v).__name__ + str(i) for i, v in enumerate(_SUBCLASSES)])
@pytest.mark.parametrize("lines", [0, 2])
def test_a_subclass_of_str_or_int_is_refused_before_the_lock(tmp_path: Path, value: Any, lines: int) -> None:
    """A str or int subclass (an IntEnum member, a str-derived digest, a class with a lying __eq__) is outside the
    accepted set: it is refused with the registered code before the lock, and a stale append never lands."""
    signer = Signer.generate()
    journal = Journal(tmp_path, signer, clock=CLOCK)
    for i in range(lines):
        _note(journal, i)
    (tmp_path / LOCK_FILE).unlink(missing_ok=True)
    before = (tmp_path / JOURNAL_FILE).read_bytes() if lines else None
    with pytest.raises((TypeError, ValueError)) as raised:
        _note(Journal(tmp_path, signer, clock=CLOCK), lines, expect_head=value)
    assert not isinstance(raised.value, JournalHeadMismatch)
    assert str(raised.value).startswith(f"{INVALID}: ")
    assert not (tmp_path / LOCK_FILE).exists()
    assert ((tmp_path / JOURNAL_FILE).read_bytes() if lines else None) == before


def test_generated_expectations_split_into_appended_and_refused_by_shape(tmp_path: Path) -> None:
    """Expectations of every Python shape against a head this test built: a member appends when the head meets it and
    meets ``JournalHeadMismatch`` when it does not; anything else is the caller's mistake, refused with the registered
    code before the lock file is opened, so nothing of the journal changes and no lock file comes into being."""
    signer = Signer.generate()
    seen = {"member": 0, "outside": 0, "outside_on_empty": 0}
    runs = iter(range(10**6))

    @settings(max_examples=150, deadline=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
    @given(lines=st.integers(min_value=0, max_value=2), data=st.data())
    def check(lines: int, data: st.DataObject) -> None:
        directory = tmp_path / str(next(runs))
        journal = Journal(directory, signer, clock=CLOCK)
        for i in range(lines):
            _note(journal, i)
        (directory / LOCK_FILE).unlink(missing_ok=True)  # an unheld lock file is a sentinel; it comes back on use
        head = JournalHead(lines, _last_digest(directory) if lines else GENESIS)
        value = data.draw(st.one_of(_ANY_SHAPE, st.sampled_from([head.digest, head.seq])), label="expect_head")
        before = (directory / JOURNAL_FILE).read_bytes() if lines else None
        if not _is_expectation(value):
            seen["outside"] += 1
            seen["outside_on_empty"] += not lines
            with pytest.raises((TypeError, ValueError)) as raised:
                _note(Journal(directory, signer, clock=CLOCK), lines, expect_head=value)
            assert not isinstance(raised.value, JournalHeadMismatch)
            assert str(raised.value).startswith(f"{INVALID}: ")
            assert not (directory / LOCK_FILE).exists()
            assert ((directory / JOURNAL_FILE).read_bytes() if lines else None) == before
            assert lines or not (directory / JOURNAL_FILE).exists()
            return
        seen["member"] += 1
        meets = value is None or value == (head.digest if isinstance(value, str) else head.seq)
        writer = Journal(directory, signer, clock=CLOCK)
        if meets:
            envelope = _note(writer, lines, expect_head=value)
            assert json.loads(base64.b64decode(envelope["payload"]))["predicate"]["prev"] == head.digest
            assert writer.head().seq == lines + 1
        else:
            with pytest.raises(JournalHeadMismatch) as refused:
                _note(writer, lines, expect_head=value)
            assert (refused.value.expected, refused.value.head) == (value, head)
            assert ((directory / JOURNAL_FILE).read_bytes() if lines else None) == before

    check()
    assert seen["member"] and seen["outside"] and seen["outside_on_empty"], seen
