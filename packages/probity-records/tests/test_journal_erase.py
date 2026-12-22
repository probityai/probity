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
import hashlib
import json
import multiprocessing
import os
import pickle
import shutil
import tempfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fake_ssh_agent import FakeAgent
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from probity_records import (
    DelegationScope,
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
    delegate,
    seal_value,
    signing,
    verify_journal,
    witness,
)
from probity_records import journal as jr
from probity_records import sealed as sv
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import admitted_loads, unb64
from probity_records.erasure import KEPT, PAYLOAD, Rule, Schema
from probity_records.journal import (
    CHECKED_TYPES,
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


# ---- encoding, whitespace, order, limits ---------------------------------------------------------------------------
def test_an_erase_handle_in_another_spelling_or_type_is_refused_by_writer_and_verify(tmp_path: Path) -> None:
    s = _Setup(tmp_path / "call")
    value, (h,) = s.seal()
    s.note(value)
    first = next(i for i, c in enumerate(h) if c in "abcdef")
    for spelling in (h.upper(), h[:first] + h[first].upper() + h[first + 1:], "0x" + h[2:], h.encode(), _StrSub(h)):
        _refused_erase(s, [spelling], "handles_malformed")
    assert len(s.store.key(h)) == 32 and len(s.predicates()) == 1
    for name, member in (("upper", lambda x: _member(x.upper())), ("int", lambda x: _member(x, store={"backend": 1}))):
        hand = _Setup(tmp_path / name)
        value, (x,) = hand.seal()
        hand.note(value)
        n = _hand_erase(hand, member(x))
        _writer_stops(hand)
        report = hand.verify(checkpoint=False)  # no checkpoint: the writer refuses to sign one past the line
        assert f"line_{n}:erasure_refused:erases_malformed" in report["failures"], (name, report["failures"])
        assert report["verdict"] == "FAIL" and _subjects(report)[x]["status"] == "live"


def test_whitespace_in_an_erase_handle_or_erases_member_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path / "call")
    value, (h,) = s.seal()
    s.note(value)
    other = s.handle()
    shapes = [[h[:31] + " "], [h[:16] + "\n" + h[17:]], [h[:16] + "\t" + h[17:]], [f"{h},{other}"], h]
    for handles in shapes:
        _refused_erase(s, handles, "handles_malformed")
    for n, member in enumerate(({"handles": [h[:31] + " "], "keyStore": FILE_STORE},
                                {"handles": [h[:16] + "\n" + h[17:]], "keyStore": FILE_STORE},
                                {"handles": [f"{h},{other}"], "keyStore": FILE_STORE},
                                {"handles": h, "keyStore": FILE_STORE})):  # fmt: skip
        hand = _Setup(tmp_path / f"hand{n}")
        line = _hand_erase(hand, member)
        _writer_stops(hand)
        assert f"line_{line}:erasure_refused:erases_malformed" in hand.verify(checkpoint=False)["failures"], member


def test_repeated_unsorted_or_second_erases_of_a_handle_are_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path / "call")
    a, b = sorted((s.handle(), s.handle()))
    _refused_erase(s, [a, a], "handles_malformed")
    done = _erase(s.journal, [b, a])
    assert (done.line, done.destroyed, done.incomplete) == (1, [a, b], [])
    assert s.predicates()[0]["erases"] == {"handles": [a, b], "keyStore": FILE_STORE}  # written sorted
    _refused_erase(s, [a], "subject_already_erased")
    _refused_erase(s, [s.handle(), b], "subject_already_erased")
    for n in range(2):
        hand = _Setup(tmp_path / f"hand{n}")
        x, y = sorted((hand.handle(), hand.handle()))
        line = _hand_erase(hand, _member(y, x) if n == 0 else _member(x, x))  # unsorted, then repeated
        _writer_stops(hand)
        assert f"line_{line}:erasure_refused:erases_malformed" in hand.verify(checkpoint=False)["failures"]
    line = _hand_erase(s, _member(a))  # a second erase of a by a key holder who skips the journal
    _writer_stops(s)
    report = s.verify(checkpoint=False)
    assert f"line_{line}:erasure_refused:subject_already_erased" in report["failures"]
    assert _subjects(report)[a]["erasedLine"] == 1 and _subjects(report)[a]["status"] == "erased"


def test_an_erase_at_each_edge_of_its_handles_and_lines(tmp_path: Path) -> None:
    s = _Setup(tmp_path / "edges")
    h = s.handle()
    for handles in ([h[:31]], [h + "0"], []):
        _refused_erase(s, handles, "handles_malformed")
    assert not s.journal.path.exists()
    done = _erase(s.journal, [h])  # one handle, minted with no value yet: the journal's first line
    assert (done.line, done.destroyed, done.incomplete) == (1, [h], [])
    at = s.predicates()[0]["at"]
    report = s.verify()
    assert report["verdict"] == "PASS", report["failures"]
    assert report["sealed"]["subjects"] == [{"handle": h, "status": "erased", "values": 0, "erasedLine": 1,
                                             "erasedAt": at, "keyStore": FILE_STORE}]  # fmt: skip
    many = _Setup(tmp_path / "many", keys=_MemoryKeys())
    handles = [many.store.create() for _ in range(1000)]
    done = _erase(many.journal, handles)
    assert done.destroyed == sorted(handles) and done.incomplete == []
    report = many.verify()
    assert report["verdict"] == "PASS", report["failures"][:5]
    assert {sub["status"] for sub in report["sealed"]["subjects"]} == {"erased"}
    assert len(report["sealed"]["subjects"]) == 1000


# ---- two processes -------------------------------------------------------------------------------------------------
def _racer(root: str, role: str, value: Any, handle: str, pem: bytes, go: Any, out: Any) -> None:
    store = FileSubjectKeys(Path(root) / "keys" / "subject-keys.json")
    journal = Journal(Path(root) / "journal", Signer.from_pem(pem), clock=CLOCK, subject_keys=store)
    go.wait()
    try:
        if role == "erase":
            out.put((role, _erase(journal, [handle]).line))
        else:
            out.put((role, journal.append(TYPE, "note", "0" * 64, {"again": value}) and "appended"))
    except SealedValueRefused as exc:
        out.put((role, exc.reason))
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which fails on it
        out.put((role, repr(exc)))


def test_an_erase_and_a_sealed_append_in_two_processes_take_one_order(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    for n in range(12):
        root = tmp_path / str(n)
        s = _Setup(root)
        value, (handle,) = s.seal()
        s.note(value)
        go, out = ctx.Event(), ctx.Queue()
        procs = [ctx.Process(target=_racer, args=(str(root), role, value, handle, s.signer.private_pem(), go, out))
                 for role in ("erase", "append")]  # fmt: skip
        for proc in procs:
            proc.start()
        go.set()
        answers = dict(out.get(timeout=120) for _ in procs)
        for proc in procs:
            proc.join(timeout=120)
            assert proc.exitcode == 0
        erase_line = answers["erase"]
        assert isinstance(erase_line, int), answers
        assert answers["append"] in ("appended", "subject_erased"), answers
        values = [i for i, p in enumerate(s.predicates(), 1) if "sealedValues" in p]
        assert all(i < erase_line for i in values)  # never a value line after the erase line
        report = s.verify(checkpoint=False)
        assert report["failures"] == []
        assert {v["status"] for v in report["sealed"]["values"]} == {"erased"}


# ---- the second reader ---------------------------------------------------------------------------------------------
@_SETTINGS
@given(st.data())
def test_the_writer_verify_and_open_values_agree_on_every_erased_handle(data: Any) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        s = _Setup(Path(tmp))
        handles = [s.store.create() for _ in range(data.draw(st.integers(2, 4), label="handles"))]
        erased: dict[str, int] = {}
        kept: dict[str, Any] = {}  # a value under each handle, kept to append again once it is erased
        for _ in range(data.draw(st.integers(2, 6), label="steps")):
            live = [h for h in handles if h not in erased]
            if not live:
                break
            if data.draw(st.booleans(), label="erase"):
                group = data.draw(st.lists(st.sampled_from(live), min_size=1, unique=True), label="group")
                done = _erase(s.journal, group)
                erased.update(dict.fromkeys(group, done.line))
            else:
                group = data.draw(st.lists(st.sampled_from(live), min_size=1, max_size=2, unique=True), label="seal")
                value, _ = s.seal(*group)
                s.note(value)
                kept.update(dict.fromkeys(group, value))
        for h in erased:
            assert _erasure_refused(lambda h=h: _erase(s.journal, [h])) == "subject_already_erased"
            if h in kept:
                with pytest.raises(SealedValueRefused) as refused:
                    s.note(kept[h], "again")
                assert refused.value.reason == "subject_erased"
        report = s.verify()
        statements = s.journal.statements()
        for (line, pointer), status in _statuses(report).items():
            doc = statements[line - 1]["predicate"][pointer[1:]]
            named = set(doc["handles"].values())
            model = ("erased" if named <= set(erased) else "partly_erased" if named & set(erased) else "opened")
            assert status == model, (status, model)
            [(_, second, _)] = sv.open_values(statements[line - 1], s.store, erased)
            assert second == model
        for h, sub in _subjects(report).items():
            assert sub["status"] == ("erased" if h in erased else "live")
            assert sub["erasedLine"] == erased.get(h)
        assert report["verdict"] == "PASS", report["failures"]


# ---- a failing key store -------------------------------------------------------------------------------------------
def test_a_key_store_failing_during_erase_or_verify_never_reads_erased(tmp_path: Path) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    value, (h,) = s.seal()
    s.note(value)
    keys.fail_key = True
    _refused_erase(s, [h], "subject_keys_unavailable")
    keys.fail_key, keys.fail_destroy = False, True
    done = _erase(s.journal, [h])  # raises nothing after the commit point
    assert (done.line, done.destroyed, done.incomplete) == (2, [], [(h, "subject_keys_unavailable")])
    report = s.verify()
    assert report["verdict"] == "FAIL" and report["failures"] == [f"erasure_incomplete:{h}"]
    assert _subjects(report)[h]["status"] == "erasure_incomplete"
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"]
    again = s.journal.finish_erasures()
    assert (again.envelope, again.line, again.destroyed, again.incomplete) == (
        None, None, [], [(h, "subject_keys_unavailable")])
    keys.destroy_error = sv.SubjectKeyError(sv.UNKNOWN, h)
    assert s.journal.finish_erasures().incomplete == [(h, "subject_key_unknown")]
    keys.fail_destroy = False
    assert s.journal.finish_erasures().destroyed == [h]
    offline = _MemoryKeys()
    offline.fail_key = True
    report = s.verify(offline)
    assert report["failures"] == [f"subject_keys_unavailable:{h}"]
    assert _subjects(report)[h]["status"] == "keys_unavailable"
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"]


# ---- the census of the shared vectors -------------------------------------------------------------------------------
def _census_predicates() -> tuple[list[dict[str, Any]], dict[str, int]]:
    inputs: list[dict[str, Any]] = []
    counted: dict[str, int] = {}
    for name in ("authority.json", "exceptions.json", "authority_fuzz.json"):
        cases = json.loads((VECTORS / name).read_text(encoding="utf-8"))
        cases = cases if isinstance(cases, list) else next(v for v in cases.values() if isinstance(v, list))
        counted[name] = len(cases)
        for case in cases:
            record = case.get("record") if isinstance(case, dict) else None
            try:
                envelope = admitted_loads(record) if isinstance(record, str) else record
                stated = admitted_loads(unb64(envelope["payload"]))  # type: ignore[index]
            except (ValueError, KeyError, TypeError):
                continue
            if isinstance(stated, dict) and isinstance(stated.get("predicate"), dict):
                inputs.append(stated["predicate"])
    return inputs, counted


def test_census_of_the_shared_vectors_erases_every_second_subject(tmp_path: Path) -> None:
    predicates, counted = _census_predicates()
    print(f"CENSUS_INPUTS {len(predicates)} {counted}")
    assert len(predicates) >= 600
    s = _Setup(tmp_path)
    outside: list[tuple[int, str]] = []
    handles: list[str] = []
    for n, predicate in enumerate(predicates):
        h = s.store.create()
        handles.append(h)
        try:
            s.note(seal_value(WHOLE, {"record": predicate}, {"user": h}, s.store), "record")
        except ValueError as exc:
            outside.append((n, f"append:{exc}"))
    gone = handles[1::2]
    erased: dict[str, int] = {}
    for start in range(0, len(gone), 50):
        group = gone[start:start + 50]
        try:
            done = _erase(s.journal, group)
        except ValueError as exc:
            outside.extend((handles.index(h), f"erase:{exc}") for h in group)
            continue
        erased.update(dict.fromkeys(group, done.line))
        outside.extend((handles.index(h), "erase:incomplete") for h, _ in done.incomplete)
    report = s.verify()
    assert report["verdict"] == "PASS", report["failures"][:5]
    subjects = _subjects(report)
    statements = s.journal.statements()
    by_handle = {st_["predicate"]["record"]["handles"]["user"]: (i, st_) for i, st_ in enumerate(statements, 1)
                 if "sealedValues" in st_["predicate"]}  # fmt: skip
    values = _statuses(report)
    other = Journal(s.journal.directory, s.signer, clock=CLOCK, subject_keys=s.store)
    for n, (h, predicate) in enumerate(zip(handles, predicates, strict=True)):
        if h not in by_handle:
            continue
        line, statement = by_handle[h]
        [(_, status, opened)] = sv.open_values(statement, s.store, erased)
        if h in erased:
            ok = (subjects[h]["status"] == "erased" and subjects[h]["erasedLine"] == erased[h]
                  and values[(line, "/record")] == "erased" and status == "erased")  # fmt: skip
            try:
                other.append(TYPE, "note", "0" * 64, {"again": sv.SealedValue.from_json(statement["predicate"]["record"])})
                ok = False
            except ValueError as exc:
                ok = ok and getattr(exc, "reason", None) == "subject_erased"
        else:
            ok = (values[(line, "/record")] == "opened" and status == "opened" and opened is not None
                  and opened.fields == {"record": predicate})  # fmt: skip
        if not ok:
            outside.append((n, "read"))
    share = len({n for n, _ in outside}) / len(predicates)
    print(f"CENSUS_OUTSIDE {len(outside)} share {share:.4f} {outside[:10]}")
    assert share <= 0.01


# ---- members, and the differential ---------------------------------------------------------------------------------
@_SETTINGS
@given(st.data())
def test_generated_erases_of_live_handles_are_accepted_and_read_erased(data: Any) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        s = _Setup(Path(tmp))
        handles = [s.store.create() for _ in range(data.draw(st.integers(2, 6), label="handles"))]
        for _ in range(data.draw(st.integers(1, 3), label="values")):
            group = data.draw(st.lists(st.sampled_from(handles), min_size=1, max_size=2, unique=True), label="seal")
            s.note(s.seal(*group)[0])
        live = list(handles)
        erased: dict[str, int] = {}
        while live:
            group = data.draw(st.lists(st.sampled_from(live), min_size=1, unique=True), label="erase")
            done = _erase(s.journal, group)
            assert done.destroyed == sorted(group) and done.incomplete == []
            assert s.predicates()[-1]["erases"] == {"handles": sorted(group), "keyStore": FILE_STORE}
            erased.update(dict.fromkeys(group, done.line))
            live = [h for h in live if h not in erased]
            if data.draw(st.booleans(), label="stop"):
                break
        report = s.verify()
        assert report["verdict"] == "PASS", report["failures"]
        for h, line in erased.items():
            assert (_subjects(report)[h]["status"], _subjects(report)[h]["erasedLine"]) == ("erased", line)


_DIFF_SEEN = {"accepted": 0, "refused": 0, "hand": 0, "copies": 0}
#: (label, mutation of a member's handles given the setup): each label is the reason its mutation must meet.
_CALL_MUTATIONS: list[tuple[str, Callable[[list[str], _Setup], Any]]] = [
    ("handles_malformed", lambda g, s: [g[0].upper(), *g[1:]]),
    ("handles_malformed", lambda g, s: [g[0][:31], *g[1:]]),
    ("handles_malformed", lambda g, s: [g[0] + "0", *g[1:]]),
    ("handles_malformed", lambda g, s: [g[0] + " ", *g[1:]]),
    ("handles_malformed", lambda g, s: [g[0].encode(), *g[1:]]),
    ("handles_malformed", lambda g, s: [_StrSub(g[0]), *g[1:]]),
    ("handles_malformed", lambda g, s: [*g, g[0]]),
    ("handles_malformed", lambda g, s: g[0]),
    ("handles_malformed", lambda g, s: set(g)),
    ("handles_malformed", lambda g, s: []),
    ("subject_key_unknown", lambda g, s: [*g, os.urandom(16).hex()]),
]
#: (label, an erases member built from a member's handles): each E4 clause broken once, and a second erase.
_HAND_MUTATIONS: list[tuple[str, Callable[[list[str]], Any]]] = [
    ("erases_malformed", lambda g: _member(*sorted(g, reverse=True)) if len(g) > 1 else _member(g[0], g[0])),
    ("erases_malformed", lambda g: _member(*sorted(g), g[0])),
    ("erases_malformed", lambda g: {**_member(*sorted(g)), "extra": 1}),
    ("erases_malformed", lambda g: {"handles": sorted(g)}),
    ("erases_malformed", lambda g: _member(*sorted(g), store={"backend": ["file"]})),
    ("erases_malformed", lambda g: _member(*sorted(g), store="file")),
]


def _hand_refused(s: _Setup, root: Path, member: Any, label: str, predicate_type: str = ERASE) -> None:
    """On a copy of the journal: the hand-signed line stops the writer and fails verify with ``label``."""
    _DIFF_SEEN["copies"] += 1
    copy_dir = root / f"copy{_DIFF_SEEN['copies']}"
    shutil.copytree(s.journal.directory, copy_dir / "journal")
    hand = copy.copy(s)
    hand.journal = Journal(copy_dir / "journal", s.signer, clock=CLOCK, subject_keys=s.store)
    line = _hand_erase(hand, member, predicate_type)
    before = hand.written()
    _unreadable(lambda: hand.note({"plain": 1}, "after"))
    assert hand.written() == before
    assert f"line_{line}:erasure_refused:{label}" in hand.verify(checkpoint=False)["failures"], (label, member)
    _DIFF_SEEN["hand"] += 1


@_SETTINGS
@given(st.data())
def _differential(data: Any) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        s = _Setup(root / "main")
        handles = [s.handle() for _ in range(data.draw(st.integers(2, 5), label="handles"))]
        s.note(s.seal(handles[0])[0])
        tomb = s.store.create()
        s.store.destroy(tomb)
        bare = Journal(s.journal.directory, s.signer, clock=CLOCK)
        erased: list[str] = []
        kinds = ["member", "call", "checked", "absent", "again", "destroyed", "hand", "hand_again"]
        for step in range(data.draw(st.integers(2, 6), label="steps")):
            live = [h for h in handles if h not in erased]
            kind = "member" if step == 0 else data.draw(st.sampled_from(kinds), label="kind")
            if (not live and kind not in ("again", "hand_again")) or (not erased and kind in ("again", "hand_again")):
                continue
            member = data.draw(st.lists(st.sampled_from(live), min_size=1, unique=True), label="member") if live \
                else []
            if kind == "member":
                _erase(s.journal, member)
                erased.extend(member)
                report = s.verify(checkpoint=False)
                assert all(_subjects(report)[h]["status"] == "erased" for h in member)
                _DIFF_SEEN["accepted"] += 1
                continue
            if kind == "hand":
                label, build = data.draw(st.sampled_from(_HAND_MUTATIONS), label="hand mutation")
                _hand_refused(s, root, build(member), label)
                continue
            if kind == "hand_again":
                _hand_refused(s, root, _member(erased[0]), "subject_already_erased")
                continue
            journal, predicate_type = s.journal, ERASE
            if kind == "call":
                label, mutate = data.draw(st.sampled_from(_CALL_MUTATIONS), label="call mutation")
                handles_arg = mutate(member, s)
            elif kind == "checked":
                label, handles_arg = "checked_type", member
                predicate_type = data.draw(st.sampled_from(CHECKED_TYPES), label="checked")
            elif kind == "absent":
                label, handles_arg, journal = "subject_keys_absent", member, bare
            elif kind == "again":
                label, handles_arg = "subject_already_erased", [*member, erased[-1]]
            else:  # destroyed: the tombstone is the one handle whose key is not present, whatever its sorted place
                label, handles_arg = "subject_key_destroyed", [*member, tomb]
            before, kept = s.written(), s.kept()
            got = _erasure_refused(lambda j=journal, pt=predicate_type, h=handles_arg: j.erase(
                pt, "subject", "0" * 64, {"reason": "drawn"}, h))
            assert got == label, (kind, label, got)
            assert s.written() == before and s.kept() == kept
            _DIFF_SEEN["refused"] += 1


def test_generated_erase_inputs_split_into_accepted_and_refused_by_construction() -> None:
    for side in ("accepted", "refused", "hand"):
        _DIFF_SEEN[side] = 0
    _differential()
    assert _DIFF_SEEN["accepted"] > 0 and _DIFF_SEEN["refused"] > 0 and _DIFF_SEEN["hand"] > 0, _DIFF_SEEN


# ---- rows moved from the parent ------------------------------------------------------------------------------------
def test_an_erase_changes_no_byte_of_any_earlier_line_and_the_witness_root_still_matches(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    s.journal.append(TYPE, "note", "0" * 64, {"text": "plain"})
    before = s.written()
    lines = before.split(b"\n")[:-1]
    root = witness.root([witness.leaf_hash(line) for line in lines])
    done = _erase(s.journal, [handle])
    assert (done.line, done.destroyed, done.incomplete) == (3, [handle], [])
    after = s.written()
    assert hashlib.sha256(after[:len(before)]).digest() == hashlib.sha256(before).digest()
    assert witness.root([witness.leaf_hash(line) for line in after.split(b"\n")[:len(lines)]]) == root
    report = s.verify()
    assert (report["verdict"], report["checkpoint"]) == ("PASS", "matches"), report["failures"]


def test_an_erased_subject_reports_its_erase_line_time_and_key_store(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    done = _erase(s.journal, [handle])
    report = s.verify()
    assert report["verdict"] == "PASS", report["failures"]
    at = s.predicates()[done.line - 1]["at"]
    assert report["sealed"]["subjects"] == [{"handle": handle, "status": "erased", "values": 1, "erasedLine": 2,
                                             "erasedAt": at, "keyStore": FILE_STORE}]  # fmt: skip
    assert report["sealed"]["values"] == [{"line": 1, "pointer": "/note", "status": "erased"}]
    assert report["sealedOpening"] == "checked"
    bare = s.verify(None)
    assert [sub["status"] for sub in bare["sealed"]["subjects"]] == ["erase_declared"]


def _resign(line: bytes) -> bytes:
    """The same line with a signature that does not verify."""
    envelope = json.loads(line)
    envelope["signatures"][0]["sig"] = "A" * 86 + "=="
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()


def test_an_erase_line_with_a_failed_signature_reads_erase_unverified_and_fails(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    done = _erase(s.journal, [handle])
    lines = s.written().split(b"\n")[:-1]
    s.journal.path.write_bytes(b"\n".join([*lines[:-1], _resign(lines[-1])]) + b"\n")
    for keys in ("store", None):
        report = s.verify(keys)
        assert report["verdict"] == "FAIL"
        assert any(f.startswith(f"line_{done.line}:") for f in report["failures"]), report["failures"]
        assert not any(handle in f for f in report["failures"]), report["failures"]  # no subject failure of its own
        assert report["sealed"]["subjects"] == [{"handle": handle, "status": "erase_unverified", "values": 1,
                                                 "erasedLine": done.line, "erasedAt": None, "keyStore": None}]
        assert [v["status"] for v in report["sealed"]["values"]] == ["unopened" if keys else "not_opened"]


def test_the_erase_line_number_names_its_signer_through_the_signers_report(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    private = Ed25519PrivateKey.generate()
    pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    with FakeAgent([private]) as agent:
        s.journal.rotate(signing.SshAgentKey(private.public_key(), socket=agent.path))
        done = _erase(s.journal, [handle])
        checkpoint = s.journal.checkpoint()
    report = verify_journal(s.journal.directory, [s.signer.public_pem(), pem], checkpoint, trust=WAIVED,
                            subject_keys=s.store)  # fmt: skip
    assert report["verdict"] == "PASS", report["failures"]
    erased_line = _subjects(report)[handle]["erasedLine"]
    assert erased_line == done.line == 2
    by_line = {e["line"]: e["signer"]["keyId"] for e in report["signers"]}
    assert by_line[erased_line] != by_line[1]
    alone = verify_journal(s.journal.directory, [pem], None, trust=WAIVED, subject_keys=s.store)
    assert by_line[erased_line] == alone["signers"][erased_line - 1]["signer"]["keyId"]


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


def _crash_after_commit(root: str, handle: str, pem: bytes) -> None:
    store = FileSubjectKeys(Path(root) / "keys" / "subject-keys.json")
    journal = Journal(Path(root) / "journal", Signer.from_pem(pem), clock=CLOCK, subject_keys=store)
    Journal._destroy = lambda self, handles: os._exit(9)  # type: ignore[attr-defined,method-assign,assignment]
    _erase(journal, [handle])


def test_a_crash_after_the_erase_line_leaves_erasure_incomplete_until_finish_erasures(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    proc = multiprocessing.get_context("spawn").Process(target=_crash_after_commit,
                                                        args=(str(tmp_path), handle, s.signer.private_pem()))
    proc.start()
    proc.join(timeout=120)
    assert proc.exitcode == 9
    assert len(s.store.key(handle)) == 32  # the line is durable; the key is not destroyed yet
    assert len(s.predicates()) == 2 and s.predicates()[1]["erases"]["handles"] == [handle]
    report = s.verify()
    assert report["verdict"] == "FAIL" and report["failures"] == [f"erasure_incomplete:{handle}"]
    with pytest.raises(SealedValueRefused) as refused:  # refused from the commit point on
        s.note(value, "again")
    assert refused.value.reason == "subject_erased"
    done = s.journal.finish_erasures()
    assert (done.envelope, done.line, done.destroyed, done.incomplete) == (None, None, [handle], [])
    assert s.journal.finish_erasures().destroyed == []  # idempotent
    assert s.verify()["verdict"] == "PASS"


def test_a_value_under_an_erased_subject_is_refused_at_append_and_fails_in_verify(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value, (handle,) = s.seal()
    s.note(value)
    _erase(s.journal, [handle])
    before = s.written()
    with pytest.raises(SealedValueRefused) as refused:
        s.note(value, "again")
    assert refused.value.reason == "subject_erased" and s.written() == before
    with s.journal._lock():
        state, _ = s.journal._refresh()
    _, line = s.journal._line(TYPE, "note", "0" * 64, {"again": value.to_json(), "sealedValues": ["/again"]}, state)
    with s.journal.path.open("ab") as fh:
        fh.write(line)
    for keys in ("store", None):
        report = s.verify(keys)
        assert report["verdict"] == "FAIL" and "line_3:sealed_value_refused:subject_erased" in report["failures"]
        assert _statuses(report)[(3, "/again")] == "refused"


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


def test_a_value_under_two_subjects_reads_partly_erased_after_one_erase(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    user, agent = s.store.create(), s.store.create()
    value, _ = s.seal(user, agent)
    s.note(value)
    _erase(s.journal, [agent])
    report = s.verify()
    assert report["verdict"] == "PASS", report["failures"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["partly_erased"]
    assert {h: sub["status"] for h, sub in _subjects(report).items()} == {user: "live", agent: "erased"}
    [(_, status, opened)] = sv.open_values(s.journal.statements()[0], s.store, {agent: 2})
    assert status == "partly_erased" and opened is not None
    assert opened.fields == {"kind": "pair", "name": "Example Person One"} and opened.erased == ("note",)


def test_a_line_with_a_malformed_erases_member_stops_the_writer_and_fails_verify(tmp_path: Path) -> None:
    for n, (label, ptype, build) in enumerate((
            ("erases_malformed", ERASE, lambda a, b: _member(b, a)),
            ("erases_malformed", ERASE, lambda a, b: _member(a, a)),
            ("erases_malformed", ERASE, lambda a, b: _member(a[:31], b)),
            ("erases_malformed", ERASE, lambda a, b: {"handles": [a, b]}),
            ("checked_type", GAP_TYPE, lambda a, b: _member(a, b)))):  # fmt: skip
        s = _Setup(tmp_path / str(n))
        a, b = sorted((s.handle(), s.handle()))
        s.note(s.seal(a)[0])
        line = _hand_erase(s, build(a, b), ptype)
        _writer_stops(s)
        assert len(s.store.key(a)) == 32 and len(s.store.key(b)) == 32
        report = s.verify(checkpoint=False)
        assert f"line_{line}:erasure_refused:{label}" in report["failures"], (label, report["failures"])
        assert _subjects(report)[a]["status"] == "live"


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


# ---- the erase line is durable before any destroy, and a back-dated erase line destroys nothing ---------------------
def _fsyncs(monkeypatch: pytest.MonkeyPatch, events: list[str], fail: Path | None = None) -> None:
    """Record the path of every fsync in ``events``; an fsync of ``fail`` raises an I/O error."""
    real = os.fsync

    def fsync(fd: int) -> None:
        where = os.readlink(f"/proc/self/fd/{fd}")
        if fail is not None and where == str(fail.resolve()):
            raise OSError(5, "Input/output error")
        events.append(where)
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)


def test_finish_erasures_syncs_the_journal_and_its_directory_before_any_destroy(tmp_path: Path,
                                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys)
    h = keys.create()
    keys.fail_destroy = True
    _erase(s.journal, [h])
    keys.fail_destroy = False
    events: list[str] = []
    real_destroy = keys.destroy
    monkeypatch.setattr(keys, "destroy", lambda handle: events.append("destroy") or real_destroy(handle))
    with monkeypatch.context() as m:
        _fsyncs(m, events, fail=s.journal.path)
        with pytest.raises(OSError):
            s.journal.finish_erasures()
    assert h in keys.keys and "destroy" not in events  # a line no fsync vouched for destroys nothing
    with monkeypatch.context() as m:
        _fsyncs(m, events)
        assert s.journal.finish_erasures().destroyed == [h]
    journal, directory = str(s.journal.path.resolve()), str(s.journal.directory.resolve())
    assert events.index(journal) < events.index(directory) < events.index("destroy"), events


def test_an_erase_after_a_call_that_created_the_file_and_failed_syncs_the_directory(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    class _Locked:
        def __init__(self) -> None:
            self.inner, self.locked = Signer.generate(), True
            self.public, self.key_id = self.inner.public, self.inner.key_id

        def public_pem(self) -> bytes:
            return self.inner.public_pem()

        def sign(self, data: bytes) -> bytes:
            if self.locked:
                raise RuntimeError("the agent is locked")
            return self.inner.sign(data)

    keys = _MemoryKeys()
    s = _Setup(tmp_path, keys=keys, signer=_Locked())
    h = keys.create()
    with pytest.raises(RuntimeError):
        s.journal.append(TYPE, "note", "0" * 64, {"n": 1})
    s.signer.locked = False
    events: list[str] = []
    real_destroy = keys.destroy
    monkeypatch.setattr(keys, "destroy", lambda handle: events.append("destroy") or real_destroy(handle))
    _fsyncs(monkeypatch, events)
    assert _erase(s.journal, [h]).destroyed == [h]
    directory = str(s.journal.directory.resolve())
    assert directory in events and events.index(directory) < events.index("destroy"), events


def test_an_erase_line_stamped_before_the_line_before_it_destroys_nothing(tmp_path: Path) -> None:
    keys = _MemoryKeys()
    root = Signer.generate()
    old = delegate(root, _SCOPE, now=_START - timedelta(days=3), lifetime=timedelta(hours=1))  # long expired
    early = FixedClock(from_datetime(_START - timedelta(days=3) + timedelta(minutes=5)))
    Journal(tmp_path / "journal", old, clock=early, subject_keys=keys)  # its certificate is in the key file
    s = _Setup(tmp_path, keys=keys, signer=delegate(root, _SCOPE, now=_START))
    value, (h,) = s.seal(keys.create())
    s.note(value)  # a line the live writer stamped now
    own, s.journal.signer = s.journal.signer, old
    try:
        with s.journal._lock():
            state, _ = s.journal._refresh()
        s.journal._stamped = 0  # sign the line inside the expired key's old window
        back = state._replace(last_at=0)
        early_at = FixedClock(from_datetime(_START - timedelta(days=3) + timedelta(minutes=30)))
        s.journal.clock, clock = early_at, s.journal.clock
        _, line = s.journal._line(ERASE, "subject", "0" * 64, {"reason": "r", "erases": _member(
            h, store={"backend": "memory"})}, back)  # fmt: skip
        s.journal.clock = clock
    finally:
        s.journal.signer = own
    with s.journal.path.open("ab") as fh:
        fh.write(line)
    s.journal._stamped = 0
    done = s.journal.finish_erasures()
    assert (done.destroyed, done.refused) == ([], [(2, "erase_unverified")]) and h in keys.keys
    report = verify_journal(s.journal.directory, [root.public_pem()], None, trust=WAIVED, subject_keys=keys)
    assert report["verdict"] == "FAIL" and f"erasure_incomplete:{h}" in report["failures"], report["failures"]
    assert _subjects(report)[h]["status"] == "erasure_incomplete"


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
