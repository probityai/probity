"""Subject key stores: the protocol a journal reads keys through, and the file backend.

A store that cannot answer is unavailable, never a store that destroyed a key: a sealed value under it is refused at
append and its subject fails at verify, and nothing reads erased. The file backend lives outside the journal directory,
is read under a lock with no cache (an instance opened before a destroy never reads the key or writes
it back), writes atomically, leaves no copy of a key in a file a crashed write left behind once it next writes, and
names only its backend.
"""

from __future__ import annotations

import copy
import json
import multiprocessing
import os
import pickle
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from probity_records import (
    ErasureRefused,
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
    SubjectKeyError,
    seal_value,
    verify_journal,
)
from probity_records import sealed as sv
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.erasure import KEPT, PAYLOAD, Rule, Schema

CLOCK = FixedClock(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/note"
WAIVED = Trust(waive_revocation=True)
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
        return self.answer() if self.broken else self.inner.key(handle)

    def create(self) -> str:
        return self.inner.create()

    def destroy(self, handle: str) -> None:
        self.inner.destroy(handle)


def _raise() -> Any:
    raise RuntimeError("store offline")


def _break_missing(store: FileSubjectKeys) -> None:
    store.path.unlink()


def _break_unreadable(store: FileSubjectKeys) -> None:
    store.path.chmod(0o000)  # and refused below whatever the uid: root reads a file of mode 000


def _break_malformed(store: FileSubjectKeys) -> None:
    store.path.write_bytes(b'{"format": "probity-subject-keys/v1", "keys": ')


def _break_short_key(store: FileSubjectKeys) -> None:
    doc = json.loads(store.path.read_bytes())
    doc["keys"] = {h: k[:62] for h, k in doc["keys"].items()}
    store.path.write_text(json.dumps(doc))


def _break_loose(store: FileSubjectKeys) -> None:
    store.path.chmod(0o640)


BREAKS: dict[str, Callable[[FileSubjectKeys], None]] = {
    "missing": _break_missing, "unreadable": _break_unreadable, "malformed": _break_malformed,
    "short_key": _break_short_key, "group_readable": _break_loose}


@pytest.mark.parametrize("how", [*BREAKS, "raising_store", "short_key_store"])
def test_an_unreadable_raising_or_loose_key_store_is_unavailable_never_erased(tmp_path: Path, how: str,
                                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    inner = FileSubjectKeys(tmp_path / "keys" / "subject-keys.json")
    inner.path.parent.mkdir()
    store: Any = inner
    if how in ("raising_store", "short_key_store"):
        store = _Store(inner, _raise if how == "raising_store" else (lambda: b"\x01" * 31))
    signer = Signer.generate()
    journal = Journal(tmp_path / "journal", signer, clock=CLOCK, subject_keys=store)
    handle = store.create()
    value = seal_value(SCHEMA, RECORD, {"user": handle}, store)
    journal.append(TYPE, "note", "0" * 64, {"note": value})
    if how in BREAKS:
        BREAKS[how](inner)
        if how == "unreadable":
            real = os.open

            def refuse(path: Any, *args: Any, **kwargs: Any) -> int:
                if Path(path) == inner.path:
                    raise PermissionError(13, "Permission denied", str(path))  # what any uid meets on such a file
                return real(path, *args, **kwargs)

            monkeypatch.setattr(sv.os, "open", refuse)
    else:
        store.broken = True
    assert sv.read_key(store, handle) == sv.UNAVAILABLE
    before = journal.path.read_bytes()
    with pytest.raises(SealedValueRefused) as refused:
        journal.append(TYPE, "note", "0" * 64, {"again": value})
    assert refused.value.reason == sv.UNAVAILABLE and str(refused.value).startswith("sealed_value_refused: ")
    assert journal.path.read_bytes() == before
    report = verify_journal(journal.directory, [signer.public_pem()], journal.checkpoint(), trust=WAIVED,
                            subject_keys=store)
    assert report["verdict"] == "FAIL"
    assert report["failures"] == [f"subject_keys_unavailable:{handle}"]
    assert [s["status"] for s in report["sealed"]["subjects"]] == ["keys_unavailable"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"]


def test_a_file_key_store_inside_the_journal_directory_is_refused(tmp_path: Path) -> None:
    for inside in (tmp_path / "subject-keys.json", tmp_path / "nested" / "subject-keys.json",
                   tmp_path / "nested" / ".." / "subject-keys.json"):
        with pytest.raises(ValueError, match="^subject_keys_inside_journal: "):
            Journal(tmp_path, Signer.generate(), clock=CLOCK, subject_keys=FileSubjectKeys(inside))
    (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="^subject_keys_inside_journal: "):
        Journal(tmp_path / "journal", Signer.generate(), clock=CLOCK,
                subject_keys=FileSubjectKeys(tmp_path / "link" / "journal" / "k.json"))
    Journal(tmp_path / "journal", Signer.generate(), clock=CLOCK,
            subject_keys=FileSubjectKeys(tmp_path / "keys.json"))  # a sibling of the journal directory is outside it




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
    real = {"fsync": os.fsync, "replace": os.replace}

    def die(*args: Any) -> None:
        os._exit(9)

    if point == "write":
        os.fsync = die  # type: ignore[assignment]  # the temporary file is written, never synced or renamed
    else:
        def replaced(*args: Any) -> None:
            real["replace"](*args)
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


def test_a_sweep_removes_only_the_stores_own_temporary_files(tmp_path: Path) -> None:
    store = FileSubjectKeys(tmp_path / "subject-keys.json")
    keep = [".subject-keys.json.notahexname0000.tmp", ".other.json.0123456789abcdef.tmp", "subject-keys.json.tmp",
            ".subject-keys.json.0123456789abcde.tmp"]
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


@pytest.mark.parametrize("error", [SealedValueRefused("handle_malformed", "user"), ErasureRefused("handles_malformed"),
                                   SubjectKeyError(sv.DESTROYED, "0" * 32)])
def test_each_refusal_crosses_pickle_and_copy_with_its_reason(error: Exception) -> None:
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        again = pickle.loads(pickle.dumps(error, protocol))
        assert type(again) is type(error) and str(again) == str(error)
        assert again.reason == error.reason  # type: ignore[attr-defined]
    assert copy.copy(error).reason == error.reason  # type: ignore[attr-defined]
    if isinstance(error, SubjectKeyError):
        class _Remote:
            @property
            def provenance(self) -> dict[str, str]:
                return {"backend": "example"}

            def key(self, handle: str) -> bytes:
                raise pickle.loads(pickle.dumps(error))
        assert sv.read_key(_Remote(), "0" * 32) == sv.DESTROYED  # a destroyed answer from another process stays one
