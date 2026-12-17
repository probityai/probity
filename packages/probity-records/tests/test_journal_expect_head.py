"""A conditional append: ``Journal.append(..., expect_head=)`` appends only when the journal's head is the one expected.

The head is compared under the journal's file lock after it is refreshed from disk, so of two writers in two processes
that read the same head and append against it, exactly one appends and the other is refused with
``JournalHeadMismatch`` naming the head the winner wrote, with nothing of its own on disk.
"""

from __future__ import annotations

import base64
import json
import multiprocessing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from probity_records import (
    Journal,
    JournalHead,
    JournalHeadMismatch,
    Signer,
    verify_journal,
)
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.journal import GENESIS, JOURNAL_FILE, TORN_TAIL_TYPE, _line_hash

CLOCK = FixedClock(from_datetime(datetime(2026, 11, 26, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/t"
WAIVED = Trust(waive_revocation=True)
ROUNDS = 12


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
    assert not (tmp_path / JOURNAL_FILE).exists()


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
