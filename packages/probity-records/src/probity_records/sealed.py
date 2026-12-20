"""Subject keys for sealed values: the stores a journal reads a person's key through, held outside the journal.

A subject key is the 32-byte key record envelope v2 derives one person's field keys from (docs/erasure.md). A handle
names it: 32 lower-case hex characters a key store minted at random, written in clear wherever the key is used, so a
reader tells a key a store destroyed from one it never held. Erasing a person is one act: the store replaces the key
with its tombstone, and nothing signed changes.

Keys are read through ``SubjectKeyReader`` (``key``) and kept by ``SubjectKeys`` (``create``, ``destroy``).
``FileSubjectKeys`` is the file backend. A store answers only for an exact handle: anything else, a ``str`` subclass
included, is a handle it never minted, so a value that compares or hashes like another handle never reads, matches or
destroys that handle's key.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from . import erasure
from .core import admitted_loads

KEYS_FORMAT: Final = "probity-subject-keys/v1"
HANDLE_BYTES: Final = 16
KEY_BYTES: Final = erasure.KEY_BYTES
_HANDLE = re.compile(r"[0-9a-f]{32}")
_KEY_HEX = re.compile(r"[0-9a-f]{64}")

#: What a key store answers for a handle whose key it cannot give: a tombstone, a handle never minted, any failure.
DESTROYED: Final = "subject_key_destroyed"
UNKNOWN: Final = "subject_key_unknown"
UNAVAILABLE: Final = "subject_keys_unavailable"
_ANSWERS: Final = (DESTROYED, UNKNOWN, UNAVAILABLE)


class SubjectKeyError(Exception):
    """A key store's answer for a handle it gives no key for: ``reason`` is ``subject_key_destroyed`` (the store holds
    its tombstone), ``subject_key_unknown`` (never minted, or not a handle) or ``subject_keys_unavailable`` (any read
    failure)."""

    def __init__(self, reason: str, handle: str = "") -> None:
        super().__init__(f"{reason}: {handle}" if handle else reason)
        # pickle and copy rebuild an exception from its message and then restore these two members, so a destroyed
        # answer from another process keeps its reason and never reads as an unavailable store
        self.reason = reason
        self.handle = handle


@runtime_checkable
class SubjectKeyReader(Protocol):
    """Reads subject keys: ``key(handle)`` is exactly 32 bytes or raises ``SubjectKeyError``. ``provenance`` names the
    backend and never a path, a user or a host."""

    @property
    def provenance(self) -> Mapping[str, str]: ...

    def key(self, handle: str) -> bytes: ...


@runtime_checkable
class SubjectKeys(SubjectKeyReader, Protocol):
    """A key store: ``create`` mints a fresh handle and key, durable before it returns, never a tombstoned handle;
    ``destroy`` replaces a key with its tombstone, durable before it returns, idempotent on a destroyed handle and
    ``SubjectKeyError(subject_key_unknown)`` for a handle never minted."""

    def create(self) -> str: ...

    def destroy(self, handle: str) -> None: ...


def is_handle(value: Any) -> bool:
    """A handle: an exact ``str`` (never a subclass) of 32 lower-case hex characters."""
    return type(value) is str and _HANDLE.fullmatch(value) is not None


def read_key(keys: SubjectKeyReader, handle: Any) -> bytes | str:
    """The key ``keys`` gives for ``handle`` (exactly 32 bytes), else the store's answer: ``subject_key_destroyed``,
    ``subject_key_unknown`` or ``subject_keys_unavailable``. A ``handle`` that is not an exact handle is
    ``subject_key_unknown`` and the store is never called with it. Any other exception, reason or return value is
    ``subject_keys_unavailable``: a store that fails is never read as having destroyed a key."""
    if not is_handle(handle):
        return UNKNOWN
    try:
        key = keys.key(handle)
    except SubjectKeyError as exc:
        return exc.reason if exc.reason in _ANSWERS else UNAVAILABLE
    except Exception:  # noqa: BLE001 - any failure of a store is an unavailable store, never a destroyed key
        return UNAVAILABLE
    return key if type(key) is bytes and len(key) == KEY_BYTES else UNAVAILABLE


def _fsync_directory(path: Path) -> None:
    directory = os.open(path, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class FileSubjectKeys:
    """Subject keys in one JSON file, ``{"format": "probity-subject-keys/v1", "keys": {handle: 64 hex}, "destroyed":
    [sorted handles]}``, mode 0600. Every call reads the file under a shared lock on ``<path>.lock`` with no cache, so
    an instance opened before another process destroyed a key never reads it or writes it back; every write is a
    temporary file, fsync, rename and directory fsync under an exclusive lock. A file that is missing, not a regular
    file, readable or writable by group or others, or not exactly this format is unavailable.

    Its claim: once ``destroy`` returns, the key is in no file of the store's directory that the store wrote, the
    temporary file of a write that died before its rename included. Device block remanence and copies the caller
    makes (backups) are outside it."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._temporary = re.compile(re.escape(f".{self.path.name}.") + r"[0-9a-f]{16}\.tmp")

    @property
    def provenance(self) -> Mapping[str, str]:
        return {"backend": "file"}

    @contextmanager
    def _locked(self, mode: int) -> Iterator[None]:
        try:
            fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        try:
            fcntl.flock(fd, mode)
            yield
        finally:
            os.close(fd)

    def _read(self, *, missing_ok: bool = False) -> tuple[dict[str, str], list[str]]:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError as exc:
            if missing_ok:
                return {}, []
            raise SubjectKeyError(UNAVAILABLE) from exc
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise SubjectKeyError(UNAVAILABLE)
            with os.fdopen(os.dup(fd), "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        finally:
            os.close(fd)
        try:
            doc = admitted_loads(data)
        except ValueError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        if not isinstance(doc, dict) or set(doc) != {"format", "keys", "destroyed"} or doc["format"] != KEYS_FORMAT:
            raise SubjectKeyError(UNAVAILABLE)
        keys, destroyed = doc["keys"], doc["destroyed"]
        if (not isinstance(keys, dict) or not isinstance(destroyed, list)
                or not all(is_handle(h) and isinstance(k, str) and _KEY_HEX.fullmatch(k) for h, k in keys.items())
                or not all(is_handle(h) for h in destroyed) or destroyed != sorted(set(destroyed))
                or set(destroyed) & set(keys)):  # fmt: skip
            raise SubjectKeyError(UNAVAILABLE)
        return keys, destroyed

    def _sweep(self) -> None:
        """Remove the temporary files of writes that died before their rename (each holds every key of its moment),
        then fsync the directory when one was removed, so the removal is durable before the write goes on. Called
        under the exclusive lock, where no write is in flight, so each one found is a leftover; only names of this
        store's own temporary form are removed."""
        try:
            removed = False
            for name in os.listdir(self.path.parent):
                if self._temporary.fullmatch(name):
                    try:
                        os.unlink(self.path.parent / name)
                    except FileNotFoundError:
                        continue
                    removed = True
            if removed:
                _fsync_directory(self.path.parent)
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc

    def _write(self, keys: Mapping[str, str], destroyed: Sequence[str]) -> None:
        doc = {"destroyed": sorted(destroyed), "format": KEYS_FORMAT, "keys": dict(sorted(keys.items()))}
        data = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
        temp = self.path.with_name(f".{self.path.name}.{os.urandom(8).hex()}.tmp")
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                written = 0
                while written < len(data):  # os.write may write fewer bytes (a full disk, a file size limit)
                    count = os.write(fd, data[written:])
                    if count <= 0:  # no progress is a failed write: the old store stays whole
                        raise OSError("short write to the key store's temporary file")
                    written += count
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temp, self.path)
            _fsync_directory(self.path.parent)
        except OSError as exc:
            temp.unlink(missing_ok=True)
            raise SubjectKeyError(UNAVAILABLE) from exc

    def key(self, handle: str) -> bytes:
        if not is_handle(handle):
            raise SubjectKeyError(UNKNOWN)
        with self._locked(fcntl.LOCK_SH):
            keys, destroyed = self._read()
        if handle in destroyed:
            raise SubjectKeyError(DESTROYED, handle)
        if handle not in keys:
            raise SubjectKeyError(UNKNOWN, handle)
        return bytes.fromhex(keys[handle])

    def create(self) -> str:
        with self._locked(fcntl.LOCK_EX):
            self._sweep()
            keys, destroyed = self._read(missing_ok=True)
            handle = os.urandom(HANDLE_BYTES).hex()
            while handle in keys or handle in destroyed:
                handle = os.urandom(HANDLE_BYTES).hex()
            self._write({**keys, handle: os.urandom(KEY_BYTES).hex()}, destroyed)
        return handle

    def destroy(self, handle: str) -> None:
        if not is_handle(handle):
            raise SubjectKeyError(UNKNOWN)  # before the lock: a value that is not a handle writes nothing
        with self._locked(fcntl.LOCK_EX):
            self._sweep()  # before any early return: a destroy leaves no leftover copy of a key behind
            keys, destroyed = self._read()
            if handle in destroyed:
                return
            if handle not in keys:
                raise SubjectKeyError(UNKNOWN, handle)
            self._write({h: k for h, k in keys.items() if h != handle}, [*destroyed, handle])
