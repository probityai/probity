"""Erasing a subject inside the signed journal: the erase line is durable before any key is destroyed, an erasure
changes no signed byte, and verify_journal reads a subject as erased only from a signed erase line and a store that
answers destroyed. A key that is merely gone never reads as erased.
"""

from __future__ import annotations

import hashlib
import multiprocessing
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from probity_records import (
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
    seal_value,
    verify_journal,
    witness,
)
from probity_records import sealed as sv
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.erasure import KEPT, PAYLOAD, Rule, Schema
from probity_records.journal import GAP_TYPE, JOURNAL_FILE, Erasure, JournalHeadMismatch
from probity_records.sealed import ErasureRefused

CLOCK = FixedClock(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/note"
ERASE = "https://example.test/erase"
WAIVED = Trust(waive_revocation=True)
ONE = Schema("example-note@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True)))
TWO = Schema("example-pair@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True),
                                Rule("note", PAYLOAD, "agent", personal=True)))
RECORD = {"kind": "note", "name": "Example Person One"}
PAIR = {"kind": "pair", "name": "Example Person One", "note": "Example Agent Note"}


def _parts(root: Path) -> tuple[Journal, FileSubjectKeys, Signer]:
    (root / "keys").mkdir(parents=True, exist_ok=True)
    store = FileSubjectKeys(root / "keys" / "subject-keys.json")
    signer = Signer.generate()
    return Journal(root / "journal", signer, clock=CLOCK, subject_keys=store), store, signer


def _verify(journal: Journal, signers: list[Signer], keys: Any) -> dict[str, Any]:
    return verify_journal(journal.directory, [s.public_pem() for s in signers], journal.checkpoint(), trust=WAIVED,
                          subject_keys=keys)


def _sealed(store: FileSubjectKeys) -> tuple[sv.SealedValue, str]:
    handle = store.create()
    return seal_value(ONE, RECORD, {"user": handle}, store), handle


def _erase(journal: Journal, handles: list[str], **kwargs: Any) -> Erasure:
    return journal.erase(ERASE, "subject", "0" * 64, {"reason": "request of the subject"}, handles, **kwargs)


# ---- two processes -------------------------------------------------------------------------------------------------
def _racer(root: str, role: str, value: Any, handle: str, pem: bytes, go: Any, out: Any) -> None:
    store = FileSubjectKeys(Path(root) / "keys" / "subject-keys.json")
    journal = Journal(Path(root) / "journal", Signer.from_pem(pem), clock=CLOCK, subject_keys=store)
    go.wait()
    try:
        if role == "erase":
            out.put((role, _erase(journal, [handle]).line))
        else:
            out.put((role, journal.append(TYPE, "note", "0" * 64, {"note": value}) and "appended"))
    except SealedValueRefused as exc:
        out.put((role, exc.reason))


def test_an_erase_and_a_sealed_append_in_two_processes_take_one_order(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    seen = set()
    for n in range(12):
        root = tmp_path / str(n)
        journal, store, signer = _parts(root)
        value, handle = _sealed(store)
        journal.append(TYPE, "note", "0" * 64, {"first": value})
        go, out = ctx.Event(), ctx.Queue()
        procs = [ctx.Process(target=_racer, args=(str(root), role, value, handle, signer.private_pem(), go, out))
                 for role in ("erase", "append")]
        for proc in procs:
            proc.start()
        go.set()
        answers = dict(out.get(timeout=60) for _ in procs)
        for proc in procs:
            proc.join(timeout=60)
            assert proc.exitcode == 0
        erase_line = answers["erase"]
        lines = journal.statements()
        values = [i for i, st in enumerate(lines, 1) if "sealedValues" in st["predicate"]]
        assert all(i < erase_line for i in values)  # never a value line after the erase line
        assert answers["append"] in ("appended", "subject_erased")
        seen.add(answers["append"])
        report = verify_journal(journal.directory, [signer.public_pem()], None, trust=WAIVED, subject_keys=store)
        assert report["failures"] == []
        assert {v["status"] for v in report["sealed"]["values"]} == {"erased"}
    assert seen  # each round took one order; which one is the scheduler's


# ---- one process ---------------------------------------------------------------------------------------------------
def test_an_erase_changes_no_byte_of_any_earlier_line_and_the_witness_root_still_matches(tmp_path: Path) -> None:
    journal, store, signer = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    journal.append(TYPE, "note", "0" * 64, {"text": "plain"})
    before = journal.path.read_bytes()
    lines = before.split(b"\n")[:-1]
    root = witness.root([witness.leaf_hash(line) for line in lines])
    done = _erase(journal, [handle])
    assert done.destroyed == [handle] and done.incomplete == [] and done.line == 3
    after = journal.path.read_bytes()
    assert hashlib.sha256(after[:len(before)]).digest() == hashlib.sha256(before).digest()
    assert witness.root([witness.leaf_hash(line) for line in after.split(b"\n")[:len(lines)]]) == root
    report = _verify(journal, [signer], store)
    assert report["verdict"] == "PASS" and report["checkpoint"] == "matches"


def test_an_erased_subject_reports_its_erase_line_time_and_key_store(tmp_path: Path) -> None:
    journal, store, signer = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    done = _erase(journal, [handle])
    report = _verify(journal, [signer], store)
    assert report["verdict"] == "PASS"
    at = journal.statements()[done.line - 1]["predicate"]["at"]  # type: ignore[operator]
    assert report["sealed"]["subjects"] == [{"handle": handle, "status": "erased", "values": 1, "erasedLine": 2,
                                             "erasedAt": at, "keyStore": {"backend": "file"}}]
    assert report["sealed"]["values"] == [{"line": 1, "pointer": "/note", "status": "erased"}]
    bare = _verify(journal, [signer], None)
    assert [s["status"] for s in bare["sealed"]["subjects"]] == ["erase_declared"]


def test_the_erase_line_number_names_its_signer_through_the_signers_report(tmp_path: Path) -> None:
    journal, store, first = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    second = Signer.generate()
    journal.rotate(second)
    done = _erase(journal, [handle])
    report = _verify(journal, [first, second], store)
    assert report["verdict"] == "PASS"
    erased_line = report["sealed"]["subjects"][0]["erasedLine"]
    assert erased_line == done.line
    by_line = {s["line"]: s["signer"]["keyId"] for s in report["signers"]}
    assert by_line[erased_line] != by_line[1]
    assert by_line[erased_line] == verify_journal(journal.directory, [second.public_pem()], None, trust=WAIVED,
                                                  subject_keys=store)["signers"][erased_line - 1]["signer"]["keyId"]


@pytest.mark.parametrize("gone", ["destroyed", "unknown"])
def test_a_key_destroyed_or_unknown_without_an_erase_line_fails_and_never_reads_erased(tmp_path: Path,
                                                                                         gone: str) -> None:
    journal, store, signer = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    if gone == "destroyed":
        store.destroy(handle)
        keys: Any = store
    else:
        keys = FileSubjectKeys(tmp_path / "other" / "subject-keys.json")
        keys.path.parent.mkdir()
        keys.create()
    report = _verify(journal, [signer], keys)
    code = "subject_key_destroyed_without_erasure" if gone == "destroyed" else "subject_key_unknown"
    assert report["verdict"] == "FAIL" and report["failures"] == [f"{code}:{handle}"]
    assert [s["status"] for s in report["sealed"]["subjects"]] == [
        "key_destroyed_without_erasure" if gone == "destroyed" else "subject_key_unknown"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"]


def _crash_after_commit(root: str, handle: str, pem: bytes) -> None:
    store = FileSubjectKeys(Path(root) / "keys" / "subject-keys.json")
    journal = Journal(Path(root) / "journal", Signer.from_pem(pem), clock=CLOCK, subject_keys=store)
    Journal._destroy = lambda self, handles: os._exit(9)  # type: ignore[method-assign,assignment]  # killed here
    _erase(journal, [handle])


def test_a_crash_after_the_erase_line_leaves_erasure_incomplete_until_finish_erasures(tmp_path: Path) -> None:
    journal, store, signer = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    proc = multiprocessing.get_context("spawn").Process(target=_crash_after_commit, args=(str(tmp_path), handle, signer.private_pem()))
    proc.start()
    proc.join(timeout=60)
    assert proc.exitcode == 9
    assert len(store.key(handle)) == 32  # the line is durable; the key is not destroyed yet
    report = _verify(journal, [signer], store)
    assert report["verdict"] == "FAIL" and report["failures"] == [f"erasure_incomplete:{handle}"]
    with pytest.raises(SealedValueRefused) as refused:  # refused from the commit point on
        journal.append(TYPE, "note", "0" * 64, {"again": value})
    assert refused.value.reason == "subject_erased"
    done = journal.finish_erasures()
    assert done == Erasure(None, None, [handle], [])
    assert journal.finish_erasures() == Erasure(None, None, [], [])  # idempotent
    assert _verify(journal, [signer], store)["verdict"] == "PASS"


def test_a_value_under_an_erased_subject_is_refused_at_append_and_fails_in_verify(tmp_path: Path) -> None:
    journal, store, signer = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    _erase(journal, [handle])
    before = journal.path.read_bytes()
    with pytest.raises(SealedValueRefused) as refused:
        journal.append(TYPE, "note", "0" * 64, {"again": value})
    assert refused.value.reason == "subject_erased" and journal.path.read_bytes() == before
    seq, head = journal.head()
    _, line = journal._line(TYPE, "note", "0" * 64, {"again": value.to_json(), "sealedValues": ["/again"]}, seq, head)
    with journal.path.open("ab") as fh:
        fh.write(line)
    for keys in (store, None):
        report = _verify(journal, [signer], keys)
        assert report["verdict"] == "FAIL" and "line_3:sealed_value_refused:subject_erased" in report["failures"]


def test_each_refused_erase_names_one_reason_in_the_decided_order(tmp_path: Path) -> None:
    journal, store, _ = _parts(tmp_path)
    value, handle = _sealed(store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    gone, live = store.create(), store.create()
    store.destroy(gone)
    before = journal.path.read_bytes()
    cases: list[tuple[Any, Any, Any, str]] = [
        ({"erases": []}, "bad", "https://example.test/x", "journal_predicate_reserved_member"),
        ({}, [handle.upper()], GAP_TYPE, "handles_malformed"),
        ({}, [handle, handle], ERASE, "handles_malformed"),
        ({}, handle, ERASE, "handles_malformed"),
        ({}, [], ERASE, "handles_malformed"),
        ({}, [handle], GAP_TYPE,
         "checked_type"),
        ({}, [gone, "f" * 32], ERASE, "subject_key_destroyed"),
        ({}, ["f" * 32], ERASE, "subject_key_unknown"),
        ({"note": value}, [handle], ERASE, "subject_erased"),
    ]
    for predicate, handles, ptype, reason in cases:
        with pytest.raises(ValueError) as refused:
            journal.erase(ptype, "subject", "0" * 64, predicate, handles)
        assert getattr(refused.value, "reason", str(refused.value).split(":")[0]) == reason, (handles, reason)
        assert journal.path.read_bytes() == before
    _erase(journal, [live])
    with pytest.raises(ErasureRefused) as again:
        _erase(journal, [live, handle])
    assert again.value.reason == "subject_already_erased"
    bare = Journal(tmp_path / "bare", Signer.generate(), clock=CLOCK)
    with pytest.raises(ErasureRefused) as absent:
        _erase(bare, [handle])
    assert absent.value.reason == "subject_keys_absent" and not (tmp_path / "bare" / JOURNAL_FILE).exists()


def test_a_conditional_erase_or_sealed_append_meets_expect_head_like_any_append(tmp_path: Path) -> None:
    journal, store, _ = _parts(tmp_path)
    value, handle = _sealed(store)
    stale = journal.head()
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    before = journal.path.read_bytes()
    with pytest.raises(JournalHeadMismatch):
        _erase(journal, [handle], expect_head=stale.digest)
    with pytest.raises(JournalHeadMismatch):
        journal.append(TYPE, "note", "0" * 64, {"again": value}, expect_head=stale.seq)
    assert journal.path.read_bytes() == before and len(store.key(handle)) == 32  # nothing written, nothing destroyed
    journal.append(TYPE, "note", "0" * 64, {"again": value}, expect_head=journal.head().digest)
    assert _erase(journal, [handle], expect_head=journal.head().seq).destroyed == [handle]


def test_a_value_under_two_subjects_reads_partly_erased_after_one_erase(tmp_path: Path) -> None:
    journal, store, signer = _parts(tmp_path)
    user, agent = store.create(), store.create()
    value = seal_value(TWO, PAIR, {"user": user, "agent": agent}, store, subject_role="user")
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    _erase(journal, [agent])
    report = _verify(journal, [signer], store)
    assert report["verdict"] == "PASS"
    assert [v["status"] for v in report["sealed"]["values"]] == ["partly_erased"]
    assert {s["handle"]: s["status"] for s in report["sealed"]["subjects"]} == {user: "live", agent: "erased"}
    [(_, status, opened)] = sv.open_values(journal.statements()[0], store, {agent: 2})
    assert status == "partly_erased" and opened is not None
    assert opened.fields == {"kind": "pair", "name": "Example Person One"} and opened.erased == ("note",)
