"""Subject key stores: the protocol a journal reads keys through, and the file backend.

The file backend is read under a lock with no cache (an instance opened before a destroy never reads the key or writes
it back), writes atomically, leaves no copy of a key in a file a crashed write left behind once it next writes, and
names only its backend.
"""

from __future__ import annotations

import copy
import json
import multiprocessing
import os
import pickle
from pathlib import Path
from typing import Any

import pytest
from probity_records import (
    ErasureRefused,
    FileSubjectKeys,
    SealedValueRefused,
    SubjectKeyError,
)
from probity_records import sealed as sv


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
