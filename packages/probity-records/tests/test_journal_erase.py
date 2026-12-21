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
import copy
import os
import pickle
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, settings
from probity_records import (
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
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
