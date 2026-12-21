"""Erasing a subject inside the signed journal: the erase line, ``Journal.erase`` and ``Journal.finish_erasures``.

The caller's own signed statement is the erase line; its reserved member ``erases`` names the handles it erases and the
key store's provenance. The line is durable before any key is destroyed, an erasure changes no signed byte, a value
under an erased handle is refused from the erase line on, and verify_journal reads a subject as erased only from a
signed, verified erase line AND a store that answers destroyed: a key that is merely gone never reads as erased. Every
erase call outside the accepted set raises ``ErasureRefused`` with one reason and writes nothing; every erases member
outside it stops the writer (``journal_line_unreadable``, reason ``erases``) and fails verify
(``line_<n>:erasure_refused:<reason>``). Labels come from the mutation each case applies, never from the code under test.
"""

from __future__ import annotations

import ast
import base64
import copy
import json
import os
import pickle
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, settings
from probity_records import (
    DelegationScope,
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
    delegate,
    seal_value,
    verify_journal,
)
from probity_records import journal as jr
from probity_records import sealed as sv
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.erasure import KEPT, PAYLOAD, Rule, Schema
from probity_records.journal import (
    GAP_TYPE,
    JOURNAL_FILE,
    JournalHeadMismatch,
)

CLOCK = FixedClock(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/note"
ERASE = "https://example.test/erase"
WAIVED = Trust(waive_revocation=True)
FILE_STORE = {"backend": "file"}
ONE = Schema("example-note@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True)))
TWO = Schema("example-pair@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True),
                                Rule("note", PAYLOAD, "agent", personal=True)))  # fmt: skip
WHOLE = Schema("example-record@1", (Rule("record", PAYLOAD, "user", personal=True, commit=True),))
RECORD = {"kind": "note", "name": "Example Person One"}
PAIR = {"kind": "pair", "name": "Example Person One", "note": "Example Agent Note"}
VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "shared"
_SETTINGS = settings(max_examples=12, deadline=None,
                     suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])  # fmt: skip


class _StrSub(str):
    pass


class _ListSub(list):  # type: ignore[type-arg]
    pass


class _MemoryKeys:
    """A key store in memory that can be told to fail: ``fail_key`` makes every key read raise, ``fail_destroy`` makes
    every destroy raise (or raise ``destroy_error`` when set)."""

    def __init__(self) -> None:
        self.keys: dict[str, bytes] = {}
        self.destroyed: set[str] = set()
        self.fail_key = False
        self.fail_destroy = False
        self.destroy_error: Exception | None = None

    @property
    def provenance(self) -> dict[str, str]:
        return {"backend": "memory"}

    def create(self) -> str:
        handle = os.urandom(16).hex()
        self.keys[handle] = os.urandom(32)
        return handle

    def key(self, handle: str) -> bytes:
        if self.fail_key:
            raise OSError("the store is offline")
        if handle in self.destroyed:
            raise sv.SubjectKeyError(sv.DESTROYED, handle)
        if handle not in self.keys:
            raise sv.SubjectKeyError(sv.UNKNOWN, handle)
        return self.keys[handle]

    def destroy(self, handle: str) -> None:
        if self.fail_destroy:
            raise self.destroy_error or OSError("the store is offline")
        if handle in self.destroyed:
            return
        if handle not in self.keys:
            raise sv.SubjectKeyError(sv.UNKNOWN, handle)
        del self.keys[handle]
        self.destroyed.add(handle)

    def snapshot(self) -> tuple[dict[str, bytes], set[str]]:
        return dict(self.keys), set(self.destroyed)


class _Setup:
    def __init__(self, root: Path, *, keys: Any = "file", signer: Any = None) -> None:
        (root / "keys").mkdir(parents=True, exist_ok=True)
        self.store: Any = FileSubjectKeys(root / "keys" / "subject-keys.json") if keys == "file" else keys
        self.signer = signer or Signer.generate()
        self.journal = Journal(root / "journal", self.signer, clock=CLOCK, subject_keys=self.store)

    def handle(self) -> str:
        """A fresh handle that holds at least one letter, so an upper-case spelling of it differs from it."""
        while True:
            h = self.store.create()
            if any(c in "abcdef" for c in h):
                return str(h)

    def seal(self, *handles: str) -> tuple[Any, list[str]]:
        if len(handles) == 2:
            return seal_value(TWO, PAIR, {"user": handles[0], "agent": handles[1]}, self.store,
                              subject_role="user"), list(handles)  # fmt: skip
        h = handles[0] if handles else self.handle()
        return seal_value(ONE, RECORD, {"user": h}, self.store), [h]

    def note(self, value: Any, name: str = "note") -> dict[str, Any]:
        return self.journal.append(TYPE, "note", "0" * 64, {name: value})

    def written(self) -> bytes:
        return self.journal.path.read_bytes() if self.journal.path.exists() else b""

    def kept(self) -> Any:
        if isinstance(self.store, FileSubjectKeys):
            return self.store.path.read_bytes() if self.store.path.exists() else b""
        return self.store.snapshot()

    def verify(self, keys: Any = "store", *, checkpoint: bool = True) -> dict[str, Any]:
        return verify_journal(self.journal.directory, [self.signer.public_pem()],
                              self.journal.checkpoint() if checkpoint else None, trust=WAIVED,
                              subject_keys=self.store if keys == "store" else keys)  # fmt: skip

    def predicates(self) -> list[dict[str, Any]]:
        return [dict(st_["predicate"]) for st_ in self.journal.statements()]


def _erase(journal: Journal, handles: Any, **kwargs: Any) -> Any:
    return journal.erase(ERASE, "subject", "0" * 64, {"reason": "request of the subject"}, handles, **kwargs)


def _erasure_refused(call: Callable[[], Any]) -> str:
    """Run ``call``; it must raise ``ErasureRefused`` (a ValueError whose message names the code first). Its reason."""
    try:
        answer = call()
    except Exception as exc:  # noqa: BLE001 - the type is the claim
        assert type(exc).__name__ == "ErasureRefused", repr(exc)
        assert isinstance(exc, ValueError) and str(exc).startswith("erasure_refused: "), str(exc)
        return str(exc.reason)  # type: ignore[attr-defined]
    raise AssertionError(f"the erase was accepted: {answer!r}")


def _unreadable(call: Callable[[], Any]) -> Any:
    """Run ``call``; it must raise the writer's unreadable-line refusal with reason ``erases``."""
    try:
        answer = call()
    except Exception as exc:  # noqa: BLE001 - the type is the claim
        assert type(exc).__name__ == "JournalLineUnreadable", repr(exc)
        assert exc.reason == "erases", exc.reason  # type: ignore[attr-defined]
        return exc
    raise AssertionError(f"the writer went past a line it cannot read its erased handles from: {answer!r}")


def _refused_erase(s: _Setup, handles: Any, reason: str, **kwargs: Any) -> None:
    before, kept = s.written(), s.kept()
    assert _erasure_refused(lambda: _erase(s.journal, handles, **kwargs)) == reason, (handles, reason)
    assert s.written() == before and s.kept() == kept  # nothing written, no key destroyed


def _hand_erase(s: _Setup, member: Any, predicate_type: str = ERASE) -> int:
    """An erase line a key holder writes without the journal's admission: any bytes any signer can produce."""
    with s.journal._lock():
        state, _ = s.journal._refresh()
    _, line = s.journal._line(predicate_type, "subject", "0" * 64, {"reason": "by hand", "erases": member}, state)
    with s.journal.path.open("ab") as fh:
        fh.write(line)
    return int(state.seq) + 1


def _member(*handles: Any, store: Any = None) -> dict[str, Any]:
    """An erases member holding ``handles`` in the order given."""
    return {"handles": list(handles), "keyStore": FILE_STORE if store is None else store}


def _writer_stops(s: _Setup) -> None:
    """append, erase and finish_erasures each refuse reason ``erases``; nothing is written and no key destroyed."""
    value, (h,) = s.seal()
    before, kept = s.written(), s.kept()
    _unreadable(lambda: s.note(value, "after"))
    _unreadable(lambda: _erase(s.journal, [h]))
    _unreadable(s.journal.finish_erasures)
    assert s.written() == before and s.kept() == kept


def _subjects(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {sub["handle"]: sub for sub in report["sealed"]["subjects"]}


def _statuses(report: dict[str, Any]) -> dict[tuple[int, str], str]:
    return {(v["line"], v["pointer"]): v["status"] for v in report["sealed"]["values"]}


@pytest.mark.parametrize("gone", ["destroyed", "unknown"])
def test_a_key_destroyed_or_unknown_without_an_erase_line_fails_and_never_reads_erased(tmp_path: Path,
                                                                                         gone: str) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    if gone == "destroyed":
        s.store.destroy(handle)
        keys: Any = s.store
    else:
        keys = FileSubjectKeys(tmp_path / "other" / "subject-keys.json")
        keys.path.parent.mkdir()
        keys.create()
    report = s.verify(keys)
    code = "subject_key_destroyed_without_erasure" if gone == "destroyed" else "subject_key_unknown"
    assert report["verdict"] == "FAIL" and report["failures"] == [f"{code}:{handle}"]
    assert [sub["status"] for sub in report["sealed"]["subjects"]] == [
        "key_destroyed_without_erasure" if gone == "destroyed" else "subject_key_unknown"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"]


def test_each_refused_erase_names_one_reason_in_the_decided_order(tmp_path: Path) -> None:
    s = _Setup(tmp_path / "main")
    value, (handle,) = s.seal()
    s.note(value)
    gone, live, other = s.store.create(), s.handle(), s.handle()
    s.store.destroy(gone)
    unknown = "0" * 32
    _erase(s.journal, [other])
    stale = s.journal.head()
    s.note(s.seal(live)[0], "live")

    def check(call: Callable[[], Any], kind: str, reason: str) -> None:
        before, kept = s.written(), s.kept()
        with pytest.raises(Exception) as caught:  # the type is judged below
            call()
        assert type(caught.value).__name__ == kind, repr(caught.value)
        got = getattr(caught.value, "reason", None) or str(caught.value).split(":")[0]
        assert got == reason, (kind, reason, str(caught.value))
        assert s.written() == before and s.kept() == kept

    def erase(predicate: Any, handles: Any, ptype: str = ERASE, journal: Journal = s.journal, **kw: Any) -> Any:
        return lambda: journal.erase(ptype, "subject", "0" * 64, predicate, handles, **kw)

    check(erase({"erases": []}, "bad", GAP_TYPE, expect_head="bad"), "ValueError", "journal_expect_head_invalid")
    check(erase({"erases": []}, "bad", GAP_TYPE), "ValueError", "journal_predicate_reserved_member")
    check(erase({"sealedValues": ["/x"]}, [handle], GAP_TYPE), "ValueError", "journal_predicate_reserved_member")
    check(erase({}, [handle.upper()], GAP_TYPE), "ErasureRefused", "handles_malformed")
    check(erase({"note": value}, [handle, handle], GAP_TYPE), "ErasureRefused", "handles_malformed")
    check(erase({"note": value}, [handle], GAP_TYPE), "ErasureRefused", "checked_type")
    bare = Journal(tmp_path / "bare", Signer.generate(), clock=CLOCK)
    check(erase({"note": value}, [handle], journal=bare), "SealedValueRefused", "subject_keys_absent")
    check(erase({"v": float("nan")}, [handle], journal=bare), "ErasureRefused", "subject_keys_absent")
    assert not (tmp_path / "bare" / JOURNAL_FILE).exists() and not (tmp_path / "bare" / (JOURNAL_FILE + ".lock")).exists()
    check(erase({"v": float("nan")}, [unknown]), "JournalAppendInadmissible", "journal_append_inadmissible")
    check(erase({}, [other, gone], expect_head=stale.digest), "JournalHeadMismatch", "journal_head_mismatch")
    check(erase({}, [gone, other]), "ErasureRefused", "subject_already_erased")
    check(erase({}, [gone, unknown]), "ErasureRefused", "subject_key_unknown")  # sorted: the unknown one is read first
    check(erase({}, [gone, "f" * 32]), "ErasureRefused", "subject_key_destroyed")
    check(erase({}, ["f" * 32]), "ErasureRefused", "subject_key_unknown")
    check(erase({"note": value}, [handle]), "SealedValueRefused", "subject_erased")
    assert len(s.store.key(handle)) == 32 and len(s.store.key(live)) == 32


def test_a_conditional_erase_or_sealed_append_meets_expect_head_like_any_append(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    stale = s.journal.head()
    s.note(value)
    before = s.written()
    with pytest.raises(JournalHeadMismatch):
        _erase(s.journal, [handle], expect_head=stale.digest)
    with pytest.raises(JournalHeadMismatch):
        s.journal.append(TYPE, "note", "0" * 64, {"again": value}, expect_head=stale.seq)
    assert s.written() == before and len(s.store.key(handle)) == 32  # nothing written, nothing destroyed
    s.journal.append(TYPE, "note", "0" * 64, {"again": value}, expect_head=s.journal.head().digest)
    assert _erase(s.journal, [handle], expect_head=s.journal.head().seq).destroyed == [handle]


def test_the_journal_that_erased_a_handle_refuses_it_with_no_reread(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    value, (h,) = s.seal()
    s.note(value)
    keys.fail_destroy = True
    done = _erase(s.journal, [h])
    assert done.incomplete == [(h, "subject_keys_unavailable")] and done.destroyed == []
    after_erase = s.written()
    admitted: list[bytes] = []
    real = jr._admit
    monkeypatch.setattr(jr, "_admit", lambda line, state: admitted.append(line) or real(line, state))
    with pytest.raises(SealedValueRefused) as refused:
        s.note(value, "again")
    assert refused.value.reason == "subject_erased"
    assert _erasure_refused(lambda: _erase(s.journal, [h])) == "subject_already_erased"
    assert admitted == [] and s.written() == after_erase  # its own cache held the erase: no line was read again
    keys.fail_destroy = False
    assert s.journal.finish_erasures().destroyed == [h] and h in keys.destroyed


def test_a_subclass_bytes_or_unsized_handles_argument_is_refused_and_never_laundered(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (h,) = s.seal()
    s.note(value)
    for handles in ([_StrSub(h)], [h.encode()], _ListSub([h]), {h}, (x for x in [h]), frozenset([h]), b"", None):
        _refused_erase(s, handles, "handles_malformed")
    loose = sv.SealedValue({"user": _StrSub(h)}, value.kept, value.erasure, value.ciphertexts)
    before = s.written()
    with pytest.raises(SealedValueRefused) as refused:  # a tuple of handles is accepted; the value's member is not
        s.journal.erase(ERASE, "subject", "0" * 64, {"v": loose}, (h,))
    assert refused.value.reason == "handle_malformed" and s.written() == before
    assert len(s.store.key(h)) == 32


def test_finish_erasures_destroys_admitted_erases_then_refuses_the_unreadable_line(tmp_path: Path) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    first, x, y = keys.create(), keys.create(), keys.create()
    keys.fail_destroy = True
    assert _erase(s.journal, [first]).incomplete == [(first, "subject_keys_unavailable")]
    keys.fail_destroy = False
    _hand_erase(s, _member(*sorted((x, y), reverse=True)))  # refused: unsorted
    exc = _unreadable(s.journal.finish_erasures)
    assert (exc.erasure.envelope, exc.erasure.line, exc.erasure.destroyed, exc.erasure.incomplete) == (
        None, None, [first], [])
    assert first in keys.destroyed and x in keys.keys and y in keys.keys  # never a key the refused line names
    for got in (copy.copy(exc), copy.deepcopy(exc), *(pickle.loads(pickle.dumps(exc, protocol=p))
                                                     for p in range(pickle.HIGHEST_PROTOCOL + 1))):  # fmt: skip
        assert got.erasure == exc.erasure and (got.reason, str(got)) == (exc.reason, str(exc))
    with pytest.raises(jr.JournalLineUnreadable) as other:
        s.journal.head()
    assert other.value.erasure is None  # every other raiser carries none


# ---- a short write, an erase line the writer's key did not sign, and verify before the erase reader -----------------
def _short_writes(monkeypatch: pytest.MonkeyPatch, target: Path, then: str) -> list[int]:
    """Make the first ``os.write`` to ``target`` write half its bytes; later writes to it go through (``then`` is
    ``"progress"``), write nothing (``"zero"``) or raise a full disk (``"raise"``) until the patch is undone. Writes to
    any other file (the key store's) are untouched. Returns the byte count each write to ``target`` asked for."""
    real, asked = os.write, []

    def write(fd: int, data: Any) -> int:
        if os.readlink(f"/proc/self/fd/{fd}") != str(target):
            return real(fd, data)
        asked.append(len(data))
        if len(asked) == 1:
            return real(fd, bytes(data)[: len(data) // 2])
        if then == "zero":
            return 0
        if then == "raise":
            raise OSError(28, "No space left on device")
        return real(fd, data)

    monkeypatch.setattr(os, "write", write)
    return asked


@pytest.mark.parametrize("then", ["zero", "raise"])
def test_a_short_write_of_the_erase_line_raises_and_destroys_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                    then: str) -> None:
    s = _Setup(tmp_path)
    value, (h,) = s.seal()
    s.note(value)
    with monkeypatch.context() as m:
        _short_writes(m, s.journal.path, then)
        with pytest.raises(OSError):
            _erase(s.journal, [h])
    assert len(s.store.key(h)) == 32  # the key outlives an erase line that is not whole on disk
    assert not s.written().endswith(b"\n")  # the half line is a torn tail, not a line
    done = _erase(s.journal, [h])  # the retry cuts the torn tail, states it, then erases
    assert done.destroyed == [h] and done.line == 3 and s.written().endswith(b"\n")
    assert [p.get("afterSeq") for p in s.predicates()] == [None, 1, None]
    assert sv.read_key(s.store, h) == sv.DESTROYED


def test_a_write_that_progresses_in_parts_writes_the_whole_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = _Setup(tmp_path)
    value, (h,) = s.seal()
    with monkeypatch.context() as m:
        asked = _short_writes(m, s.journal.path, "progress")
        s.note(value)
        done = _erase(s.journal, [h])
    assert len(asked) == 3 and asked[1] == asked[0] - asked[0] // 2  # the note's line in two writes, the erase's in one
    note, erase = s.predicates()
    assert (note["seq"], "note" in note, erase["seq"], erase["erases"]["handles"]) == (1, True, 2, [h])
    assert done.destroyed == [h] and s.written().endswith(b"\n")


def test_a_short_append_or_torn_tail_line_raises_and_the_next_call_recovers(tmp_path: Path,
                                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    s = _Setup(tmp_path)
    value, (h,) = s.seal()
    with monkeypatch.context() as m:
        _short_writes(m, s.journal.path, "raise")
        with pytest.raises(OSError):
            s.note(value)
    assert s.journal.head().seq == 0  # a short append is not a line
    s.note(value)  # the next append states the half line as a torn tail, cuts it, then writes
    assert [p.get("afterSeq") for p in s.predicates()] == [0, None]
    with s.journal.path.open("ab") as fh:
        fh.write(b'{"torn":')  # a writer killed mid-append
    with monkeypatch.context() as m:
        _short_writes(m, s.journal.path, "zero")  # the first write is the line stating the torn tail
        with pytest.raises(OSError):
            _erase(s.journal, [h])
    assert len(s.store.key(h)) == 32 and s.journal.head().seq == 2
    assert _erase(s.journal, [h]).destroyed == [h]
    assert [p.get("afterSeq") for p in s.predicates()] == [0, None, 2, None]  # the failed call's half line is stated
    assert [p["seq"] for p in s.predicates()] == [1, 2, 3, 4]


def test_a_torn_tail_line_written_in_parts_is_whole_before_the_erase_line(tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    s = _Setup(tmp_path)
    value, (h,) = s.seal()
    s.note(value)
    with s.journal.path.open("ab") as fh:
        fh.write(b'{"torn":')  # a writer killed mid-append
    with monkeypatch.context() as m:
        asked = _short_writes(m, s.journal.path, "progress")  # the line stating the torn tail goes in two writes
        done = _erase(s.journal, [h])
    assert len(asked) == 3 and done.destroyed == [h]
    fresh = Journal(s.journal.directory, s.signer, clock=CLOCK)  # a reader that never saw the writes
    assert fresh.head().seq == 3
    assert [p.get("afterSeq") for p in s.predicates()] == [None, 1, None]
    assert s.predicates()[2]["erases"]["handles"] == [h]


def test_a_short_write_of_a_session_key_certificate_raises_and_a_retry_records_it(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    root = Signer.generate()
    session = delegate(root, _SCOPE, now=_START)
    keys_file = tmp_path / "journal" / jr.KEYS_FILE
    (tmp_path / "journal").mkdir()
    with monkeypatch.context() as m:
        _short_writes(m, keys_file, "zero")
        with pytest.raises(OSError):
            Journal(tmp_path / "journal", session, clock=CLOCK)
    journal = Journal(tmp_path / "journal", session, clock=CLOCK)
    journal.append(TYPE, "note", "0" * 64, {"n": 1})
    assert verify_journal(journal.directory, [root.public_pem()], journal.checkpoint(), trust=WAIVED)["verdict"] == "PASS"


def test_the_erase_that_creates_the_journal_syncs_its_directory_before_any_destroy(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    h = keys.create()
    events: list[str] = []
    real_fsync, real_destroy = os.fsync, keys.destroy

    def fsync(fd: int) -> None:
        events.append(os.readlink(f"/proc/self/fd/{fd}"))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(keys, "destroy", lambda handle: events.append("destroy") or real_destroy(handle))
    assert _erase(s.journal, [h]).destroyed == [h]
    directory = str(s.journal.directory.resolve())
    assert directory in events and events.index(directory) < events.index("destroy"), events


_START = datetime(2026, 12, 18, 11, 0, tzinfo=UTC)
_SCOPE = DelegationScope("record", "ours", "example-tenant", 86400)


def _forged(s: _Setup, member: dict[str, Any], how: str) -> int:
    """An admitted erase line whose signature does not verify under the journal's writer key: a signature of no key
    (``bytes``) or of a key the writer's root never certified (``foreign``)."""
    if how == "foreign":
        own, s.journal.signer = s.journal.signer, Signer.generate()
        try:
            return _hand_erase(s, member)
        finally:
            s.journal.signer = own
    seq = _hand_erase(s, member)
    data = s.written()
    start = data.rstrip(b"\n").rfind(b"\n") + 1
    envelope = json.loads(data[start:])
    envelope["signatures"][0]["sig"] = base64.b64encode(bytes(64)).decode()
    s.journal.path.write_bytes(data[:start] + json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
                               + b"\n")  # fmt: skip
    return seq


@pytest.mark.parametrize("how", ["bytes", "foreign"])
def test_finish_erasures_destroys_no_key_for_an_erase_line_the_writer_key_did_not_sign(tmp_path: Path,
                                                                                        how: str) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    forged, real = keys.create(), keys.create()
    keys.fail_destroy = True
    _erase(s.journal, [real])  # a signed erase whose destroy failed: the roll-forward owes it
    keys.fail_destroy = False
    seq = _forged(s, _member(forged, store={"backend": "memory"}), how)
    done = s.journal.finish_erasures()
    assert forged in keys.keys and forged not in keys.destroyed  # the unsigned line destroys nothing
    assert done.destroyed == [real] and real in keys.destroyed  # and never stops a signed one
    assert done.refused == [(seq, "erase_unverified")] and done.incomplete == []
    assert s.journal.finish_erasures().refused == [(seq, "erase_unverified")] and forged in keys.keys


@pytest.mark.parametrize("same_root", [True, False])
def test_a_fresh_session_key_finishes_an_erase_only_under_the_same_root(tmp_path: Path, same_root: bool) -> None:
    keys = _MemoryKeys()
    root = Signer.generate()
    first = _Setup(tmp_path, keys=keys, signer=delegate(root, _SCOPE, now=_START))
    h = keys.create()
    keys.fail_destroy = True
    seq = _erase(first.journal, [h]).line  # the process dies before its destroy succeeds
    keys.fail_destroy = False
    later = delegate(root if same_root else Signer.generate(), _SCOPE, now=_START)
    restarted = Journal(first.journal.directory, later, clock=CLOCK, subject_keys=keys)
    done = restarted.finish_erasures()
    if same_root:
        assert done.destroyed == [h] and done.refused == [] and h in keys.destroyed
    else:
        assert done.destroyed == [] and done.refused == [(seq, "erase_unverified")] and h in keys.keys


def test_an_erase_signed_by_a_session_key_outside_its_window_is_refused_before_it_is_written(tmp_path: Path) -> None:
    expired = delegate(Signer.generate(), _SCOPE, now=_START - timedelta(days=2))  # ended a day before the clock
    s = _Setup(tmp_path, signer=expired)
    h = s.handle()
    _refused_erase(s, [h], "erase_unverified")
    assert len(s.store.key(h)) == 32


def test_after_a_rotate_to_another_root_finish_erasures_refuses_until_the_root_returns(tmp_path: Path) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    h = keys.create()
    keys.fail_destroy = True
    seq = _erase(s.journal, [h]).line
    keys.fail_destroy = False
    s.journal.rotate(Signer.generate())  # a key under another root, e.g. a human's for one statement
    away = s.journal.finish_erasures()
    assert (away.destroyed, away.refused, h in keys.keys) == ([], [(seq, "erase_unverified")], True)
    s.journal.rotate(s.signer)
    back = s.journal.finish_erasures()
    assert (back.destroyed, back.refused) == ([h], []) and h in keys.destroyed


def test_an_erase_whose_own_line_does_not_verify_is_refused_before_it_is_written(tmp_path: Path) -> None:
    class _Broken:
        """A signer whose signatures its own key does not accept."""

        def __init__(self) -> None:
            self.inner = Signer.generate()
            self.public, self.key_id = self.inner.public, self.inner.key_id

        def public_pem(self) -> bytes:
            return self.inner.public_pem()

        def sign(self, data: bytes) -> bytes:
            return bytes(64)

    s = _Setup(tmp_path, signer=_Broken())
    h = s.handle()
    _refused_erase(s, [h], "erase_unverified")
    assert len(s.store.key(h)) == 32


def test_verify_before_the_erase_reader_fails_every_erase_line_closed(tmp_path: Path) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    value, (h,) = s.seal()
    s.note(value)
    keys.fail_destroy = True
    line = _erase(s.journal, [h]).line  # the key is still present: no reader may call the subject live
    report = s.verify()
    assert report["verdict"] == "FAIL"
    assert f"line_{line}:erasure_refused:erase_not_read" in report["failures"], report["failures"]


# ---- registry and no-skip rows -------------------------------------------------------------------------------------
_TOUCHED_TESTS = ("test_journal_erase.py", "test_refusal_registry.py", "test_reader_text.py")
_SKIPS = {"skip", "skipif", "xfail", "importorskip"}


def _skip_sites(tree: ast.AST) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in _SKIPS:
            yield f"{node.attr} at line {node.lineno}"
        elif isinstance(node, ast.Name) and node.id in _SKIPS:
            yield f"{node.id} at line {node.lineno}"


def test_no_test_of_the_erase_line_skips_or_xfails() -> None:
    here = Path(__file__).resolve().parent
    found = {name: list(_skip_sites(ast.parse((here / name).read_text(encoding="utf-8")))) for name in _TOUCHED_TESTS}
    assert found == {name: [] for name in _TOUCHED_TESTS}
    assert hasattr(jr.Journal, "erase") and hasattr(jr.Journal, "finish_erasures")
