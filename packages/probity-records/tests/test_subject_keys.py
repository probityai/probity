"""Subject key stores: the protocol a journal reads keys through, and the file backend.

The file backend is read under a lock with no cache (an instance opened before a destroy never reads the key or writes
it back), writes atomically, leaves no copy of a key in a file a crashed write left behind once it next writes, answers
only for an exact handle, and names only its backend.
"""

from __future__ import annotations

import ast
import base64
import copy
import json
import multiprocessing
import os
import pickle
import resource
import signal
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from probity_records import FileSubjectKeys, Journal, Signer, SubjectKeyError
from probity_records import sealed as sv
from probity_records.clock import FixedClock, from_datetime
from probity_records.erasure import KEPT, PAYLOAD, Rule, Schema

TESTS = Path(__file__).resolve().parent
#: The test files of the sealed-value and erasure item; none of them may skip, xfail or importorskip a test.
ITEM_TESTS = ("test_journal_sealed.py", "test_journal_erase.py", "test_subject_keys.py", "test_erasure_proof.py",
              "test_refusal_registry.py", "test_reader_text.py")  # fmt: skip


def _stale(path: str, ready: Any, go: Any, out: Any, handle: str) -> None:
    store = FileSubjectKeys(path)
    ready.put(len(store.key(handle)))
    go.wait()
    try:
        store.key(handle)
    except SubjectKeyError as exc:
        out.put(("key", exc.reason))
    else:
        out.put(("key", "present"))
    out.put(("created", store.create()))


def test_a_store_instance_opened_before_a_destroy_never_reads_or_rewrites_the_key(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    handle = store.create()
    key_hex = store.key(handle).hex()
    ready, go, out = ctx.Queue(), ctx.Event(), ctx.Queue()
    proc = ctx.Process(target=_stale, args=(str(store.path), ready, go, out, handle))
    proc.start()
    assert ready.get(timeout=60) == 32  # the other process read the key before the destroy
    store.destroy(handle)
    go.set()
    answers = dict(out.get(timeout=60) for _ in range(2))
    proc.join(timeout=60)
    assert proc.exitcode == 0
    assert answers["key"] == sv.DESTROYED
    assert answers["created"] != handle
    data = store.path.read_bytes()
    assert key_hex.encode() not in data and json.loads(data)["destroyed"] == [handle]
    with pytest.raises(SubjectKeyError) as again:
        store.key(handle)
    assert again.value.reason == sv.DESTROYED


def _crash_at(path: str, point: str) -> None:
    store = FileSubjectKeys(path)
    real_replace = os.replace

    def die(*args: Any) -> None:
        os._exit(9)

    if point == "write":
        os.fsync = die  # type: ignore[assignment]  # the temporary file is written, never synced or renamed
    elif point == "before-rename":
        os.replace = die  # type: ignore[assignment]  # the temporary file is written and synced, never renamed
    else:
        def replaced(*args: Any) -> None:
            real_replace(*args)
            os._exit(9)  # renamed, the directory not yet synced
        os.replace = replaced  # type: ignore[assignment]
    store.create()


@pytest.mark.parametrize("point", ["write", "rename"])
def test_a_crash_during_a_store_write_leaves_the_old_or_the_new_file_whole(tmp_path: Path, point: str) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    first = store.create()
    first_hex = store.key(first).hex()
    old = store.path.read_bytes()
    proc = multiprocessing.get_context("spawn").Process(target=_crash_at, args=(str(store.path), point))
    proc.start()
    proc.join(timeout=60)
    assert proc.exitcode == 9
    now = store.path.read_bytes()
    doc = json.loads(now)
    assert now == old if point == "write" else len(doc["keys"]) == 2
    assert len(store.key(first)) == 32  # whole, and still read under the format's every rule
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert len(leftovers) == (1 if point == "write" else 0)  # the dead write's temporary file holds every key
    # the next write sweeps it: once the key is destroyed, no file the store wrote holds it
    store.destroy(first)
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []
    for path in tmp_path.iterdir():
        assert first_hex.encode() not in path.read_bytes(), path.name


def _write_past_limit(path: str, act: str, handle: str, limit: int, out: Any) -> None:
    """``create`` or ``destroy`` in a process whose files cannot grow past ``limit`` bytes: the kernel writes part of the
    document, then refuses the rest (EFBIG, with SIGXFSZ ignored), as a disk that fills during the write does."""
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    store = FileSubjectKeys(path)
    try:
        answer = "destroyed"
        if act == "create":
            answer = store.create()
        else:
            store.destroy(handle)
    except SubjectKeyError as exc:
        out.put(("refused", exc.reason))
    else:
        out.put(("returned", repr(answer)))


@pytest.mark.parametrize("act", ["create", "destroy"])
def test_a_store_write_cut_short_by_the_kernel_raises_and_keeps_the_old_store_whole(tmp_path: Path, act: str) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    first, second = store.create(), store.create()
    old = store.path.read_bytes()
    ctx = multiprocessing.get_context("spawn")
    out = ctx.Queue()  # the answer comes over a pipe, which the file size limit does not cover
    proc = ctx.Process(target=_write_past_limit, args=(str(store.path), act, first, len(old) // 2, out))
    proc.start()
    answer = out.get(timeout=60)
    proc.join(timeout=60)
    assert answer == ("refused", sv.UNAVAILABLE)
    assert store.path.read_bytes() == old  # never the half document, fsynced and renamed over the store
    assert len(store.key(first)) == 32 and len(store.key(second)) == 32
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_a_store_write_that_makes_no_progress_raises_and_keeps_the_old_store_whole(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    first = store.create()
    old = store.path.read_bytes()
    calls: list[int] = []

    def stalled(fd: int, data: bytes) -> int:
        calls.append(len(data))
        return 0  # a write that returns no byte written, again and again

    monkeypatch.setattr(os, "write", stalled)
    with pytest.raises(SubjectKeyError) as stopped:
        store.create()
    monkeypatch.undo()
    assert stopped.value.reason == sv.UNAVAILABLE and len(calls) == 1  # refused at once, never a busy loop
    assert store.path.read_bytes() == old and len(store.key(first)) == 32
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def _spellings(key: bytes) -> dict[str, bytes]:
    """Every form the claim says the destroyed key appears in nowhere: raw, hex of either case, base64 and base64url
    with and without padding."""
    return {"raw": key, "hex": key.hex().encode(), "HEX": key.hex().upper().encode(),
            "base64": base64.b64encode(key), "base64 unpadded": base64.b64encode(key).rstrip(b"="),
            "base64url": base64.urlsafe_b64encode(key),
            "base64url unpadded": base64.urlsafe_b64encode(key).rstrip(b"=")}  # fmt: skip


def test_a_key_in_a_temporary_file_left_by_a_crash_is_gone_after_destroy(tmp_path: Path) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    first, keep = store.create(), store.create()
    first_key, keep_key = store.key(first), store.key(keep)
    planted = {"notes.txt": b"the caller's own file", ".subject-keys.json.0123456789abcde.tmp": b"fifteen hex",
               ".other-keys.json.0123456789abcdef.tmp": b"another store's leftover"}  # fmt: skip
    for name, data in planted.items():
        (tmp_path / name).write_bytes(data)
    # a child creating a third handle dies after its temporary file is written and synced, before the rename
    proc = multiprocessing.get_context("spawn").Process(target=_crash_at, args=(str(store.path), "before-rename"))
    proc.start()
    proc.join(timeout=60)
    assert proc.exitcode == 9
    left = [p for p in tmp_path.iterdir() if p.name.startswith(".subject-keys.json.") and p.name not in planted]
    assert len(left) == 1 and first_key.hex().encode() in left[0].read_bytes()  # the leftover holds the key
    store.destroy(first)
    for path in tmp_path.iterdir():
        data = path.read_bytes()
        for form, spelled in _spellings(first_key).items():
            assert spelled not in data, (path.name, form)
    for name, data in planted.items():
        assert (tmp_path / name).read_bytes() == data, name  # nothing but the store's own leftovers is removed
    assert store.key(keep) == keep_key
    with pytest.raises(SubjectKeyError) as gone:
        store.key(first)
    assert gone.value.reason == sv.DESTROYED


def test_a_sweep_removes_only_the_stores_own_temporary_files(tmp_path: Path) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    keep = [".subject-keys.json.notahexname0000.tmp", ".other.json.0123456789abcdef.tmp", "subject-keys.json.tmp",
            ".subject-keys.json.0123456789abcde.tmp", ".subject-keys.json.0123456789ABCDEF.tmp"]
    for name in keep:
        (tmp_path / name).write_bytes(b"x")
    (tmp_path / ".subject-keys.json.0123456789abcdef.tmp").write_bytes(b"left by a dead write")
    store.create()
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")) == sorted(keep)


def test_provenance_names_the_backend_and_no_path_user_or_host(tmp_path: Path) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    assert dict(store.provenance) == {"backend": "file"}
    text = json.dumps(dict(store.provenance))
    for leak in (str(tmp_path), tmp_path.name, os.uname().nodename):
        assert leak not in text
    assert isinstance(store, sv.SubjectKeys) and isinstance(store, sv.SubjectKeyReader)


class _Spy:
    """A third-party store that records every handle it is asked for."""

    def __init__(self, inner: FileSubjectKeys) -> None:
        self.inner = inner
        self.asked: list[Any] = []

    @property
    def provenance(self) -> dict[str, str]:
        return {"backend": "spy"}

    def key(self, handle: str) -> bytes:
        self.asked.append(handle)
        return self.inner.key(handle)


def _look_alikes(target: str) -> dict[str, Any]:
    class Alias(str):
        """Any text that compares and hashes as the target handle."""

        def __eq__(self, other: object) -> bool:
            return other == target

        def __hash__(self) -> int:
            return hash(target)

    class Same(str):
        pass

    return {"subclass equal to another handle": Alias("f" * 32), "subclass of the exact handle": Same(target),
            "bytes": target.encode(), "upper-case hex": target.upper()}  # fmt: skip


def test_a_key_store_given_a_subclass_or_bytes_handle_reads_and_destroys_nothing(tmp_path: Path) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    target = store.create()
    key = store.key(target)
    (tmp_path / ".subject-keys.json.0123456789abcdef.tmp").write_bytes(b"a leftover a real destroy would sweep")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    for label, handle in _look_alikes(target).items():
        spy = _Spy(store)
        assert sv.read_key(spy, handle) == sv.UNKNOWN, label
        assert spy.asked == [], label  # the third-party store never sees it
        with pytest.raises(SubjectKeyError) as read:
            store.key(handle)
        assert read.value.reason == sv.UNKNOWN, label
        with pytest.raises(SubjectKeyError) as destroyed:
            store.destroy(handle)
        assert destroyed.value.reason == sv.UNKNOWN, label
        assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before, label  # nothing written or swept
        assert store.key(target) == key and sv.read_key(store, target) == key, label
    assert not sv.is_handle(_look_alikes(target)["subclass of the exact handle"]) and sv.is_handle(target)


def _skips(path: Path) -> list[str]:
    """Each skip, skipif, xfail or importorskip a test file calls, marks or imports, read from its syntax tree."""
    banned = {"skip", "skipif", "xfail", "importorskip", "skipIf", "skipUnless", "expectedFailure", "SkipTest"}
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Attribute) and node.attr in banned:
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in {"pytest", "unittest"}:
                found.append(f"{path.name}:{node.lineno}: {node.attr}")
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in {"pytest", "unittest", "_pytest"}:
            found += [f"{path.name}:{node.lineno}: import {a.name}" for a in node.names if a.name in banned]
    return found


def test_the_unreadable_store_case_runs_under_any_uid_and_no_test_of_this_item_skips(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    handle = store.create()
    real_open, refused = os.open, []

    def unreadable(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if Path(path) == store.path:
            refused.append(path)
            raise PermissionError(13, "Permission denied", str(path))  # what any uid meets on a file it cannot read
        return real_open(path, flags, *args, **kwargs)

    for euid in (0, 1000):
        monkeypatch.setattr(os, "geteuid", lambda euid=euid: euid)
        monkeypatch.setattr(os, "open", unreadable)
        assert sv.read_key(store, handle) == sv.UNAVAILABLE, euid
        with pytest.raises(SubjectKeyError) as unavailable:
            store.key(handle)
        assert unavailable.value.reason == sv.UNAVAILABLE, euid
        monkeypatch.setattr(os, "open", real_open)
        assert len(store.key(handle)) == 32, euid  # the store itself was never changed
    assert len(refused) == 4  # the failure was injected, not met by chance
    read = [TESTS / name for name in ITEM_TESTS if (TESTS / name).is_file()]
    assert TESTS / "test_subject_keys.py" in read and TESTS / "test_refusal_registry.py" in read
    assert [s for path in read for s in _skips(path)] == []
    planted = tmp_path / "test_planted.py"
    planted.write_text("import pytest\nfrom pytest import importorskip\n@pytest.mark.skipif(True, reason='x')\n"
                       "def test_a():\n    pytest.skip('x')\n    pytest.xfail('y')\n")  # fmt: skip
    assert len(_skips(planted)) == 4  # the reader finds each kind it looks for


def test_a_refusal_crosses_pickle_and_copy_with_its_reason() -> None:
    error = SubjectKeyError(sv.DESTROYED, "0" * 32)
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        again = pickle.loads(pickle.dumps(error, protocol))
        assert type(again) is type(error) and str(again) == str(error) and again.reason == error.reason
    assert copy.copy(error).reason == error.reason

    class _Remote:
        @property
        def provenance(self) -> dict[str, str]:
            return {"backend": "example"}

        def key(self, handle: str) -> bytes:
            raise pickle.loads(pickle.dumps(error))

    assert sv.read_key(_Remote(), "0" * 32) == sv.DESTROYED  # a destroyed answer from another process stays one


# ---- the key store a journal is given ------------------------------------------------------------------------------
CLOCK = FixedClock(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/note"
SCHEMA = Schema("example-note@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True)))
RECORD = {"kind": "note", "name": "Example Person One"}


class _Store:
    """A third-party store that answers with ``answer`` for every handle once ``broken`` is set."""

    def __init__(self, inner: FileSubjectKeys, answer: Callable[[], Any]) -> None:
        self.inner, self.answer, self.broken = inner, answer, False

    @property
    def provenance(self) -> Mapping[str, str]:
        return {"backend": "example"}

    def key(self, handle: str) -> bytes:
        return self.answer() if self.broken else self.inner.key(handle)  # type: ignore[no-any-return]

    def create(self) -> str:
        return self.inner.create()

    def destroy(self, handle: str) -> None:
        self.inner.destroy(handle)


def _raise() -> Any:
    raise RuntimeError("store offline")


def _break_missing(store: FileSubjectKeys) -> None:
    store.path.unlink()


def _break_malformed(store: FileSubjectKeys) -> None:
    store.path.write_bytes(b'{"format": "probity-subject-keys/v1", "keys": ')


def _break_short_key(store: FileSubjectKeys) -> None:
    doc = json.loads(store.path.read_bytes())
    doc["keys"] = {h: k[:62] for h, k in doc["keys"].items()}
    store.path.write_text(json.dumps(doc))


def _break_loose(store: FileSubjectKeys) -> None:
    store.path.chmod(0o640)


BREAKS: dict[str, Callable[[FileSubjectKeys], None]] = {
    "missing": _break_missing, "malformed": _break_malformed, "short_key": _break_short_key,
    "group_readable": _break_loose}  # fmt: skip


@pytest.mark.parametrize("how", [*BREAKS, "unreadable", "raising_store", "short_key_store"])
def test_an_unreadable_raising_or_loose_key_store_is_unavailable_never_erased(
        tmp_path: Path, how: str, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    from probity_records import SealedValueRefused, seal_value

    inner = FileSubjectKeys(tmp_path / "keys" / "subject-keys.json")
    inner.path.parent.mkdir()
    store: Any = inner
    if how in ("raising_store", "short_key_store"):
        store = _Store(inner, _raise if how == "raising_store" else (lambda: b"\x01" * 31))
    journal = Journal(tmp_path / "journal", Signer.generate(), clock=CLOCK, subject_keys=store)
    handle = store.create()
    value = seal_value(SCHEMA, RECORD, {"user": handle}, store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    if how in BREAKS:
        BREAKS[how](inner)
    elif how == "unreadable":  # injected: a PermissionError is what any uid, root included, meets on such a file
        real = os.open

        def refuse(path: Any, *args: Any, **kwargs: Any) -> int:
            if Path(path) == inner.path:
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, "open", refuse)
    else:
        store.broken = True
    assert sv.read_key(store, handle) == sv.UNAVAILABLE
    before = journal.path.read_bytes()
    with pytest.raises(SealedValueRefused) as refused:
        journal.append(TYPE, "note", "0" * 64, {"again": value})
    assert refused.value.reason == sv.UNAVAILABLE and str(refused.value).startswith("sealed_value_refused: ")
    assert journal.path.read_bytes() == before


def test_a_file_key_store_inside_the_journal_directory_is_refused(tmp_path: Path) -> None:
    for inside in (tmp_path / "subject-keys.json", tmp_path / "nested" / "subject-keys.json",
                   tmp_path / "nested" / ".." / "subject-keys.json"):  # fmt: skip
        with pytest.raises(ValueError, match="^subject_keys_inside_journal: "):
            Journal(tmp_path, Signer.generate(), clock=CLOCK, subject_keys=FileSubjectKeys(inside))
    (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="^subject_keys_inside_journal: "):
        Journal(tmp_path / "journal", Signer.generate(), clock=CLOCK,
                subject_keys=FileSubjectKeys(tmp_path / "link" / "journal" / "k.json"))  # fmt: skip
    Journal(tmp_path / "journal", Signer.generate(), clock=CLOCK,
            subject_keys=FileSubjectKeys(tmp_path / "keys.json"))  # a sibling of the journal directory is outside it
