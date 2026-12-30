"""One caller at a time per idempotency key, among everything that shares a journal."""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
import time
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from io import FileIO
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

# A signal handler can raise anywhere, even while a claim is being dropped. So nothing below keeps a claim alive
# except the call that made it, and a lock lives in a file object: when the call goes, however it goes, both go.
# `with threading.Lock():` cannot promise that. On Python 3.14 a signal can land just after it is taken, before the
# block that would release it.

#: The claim that holds each operation in this process, by where it is kept.
_HOLDERS: weakref.WeakValueDictionary[object, Claim] = weakref.WeakValueDictionary()
_FILE_CLAIMS: weakref.WeakSet[FileClaim] = weakref.WeakSet()

#: Who holds each key, for :class:`MemoryClaim`.
Owners = dict[str, "weakref.ref[MemoryClaim]"]


class Claim:
    """One caller's try for one key. ``take`` never waits; ``drop`` is safe whether or not it is held."""

    place: object
    holder: tuple[int, object] = (0, None)  # a thread, and its task if it has one

    def take(self) -> bool:
        raise NotImplementedError

    def drop(self) -> None:
        raise NotImplementedError

    @contextmanager
    def held_by_this_caller(self) -> Iterator[None]:
        self.holder = (threading.get_ident(), _task())
        _HOLDERS[self.place] = self
        try:
            yield
        finally:
            _HOLDERS.pop(self.place, None)

    def refuse_waiting_for_itself(self, *, blocking: bool) -> None:
        """Raise when the holder cannot go on until this caller returns."""
        claim = _HOLDERS.get(self.place)
        if claim is None:
            return
        thread, task = claim.holder
        if thread == threading.get_ident() and (blocking or task is _task()):
            raise RuntimeError("this operation is already being performed by the caller that asks for it again, "
                               "or by a task on the event loop this call would block")


class MemoryClaim(Claim):
    """Among the threads and event loops of one process, for a journal held in memory."""

    def __init__(self, owners: Owners, key: str) -> None:
        self._owners = owners
        self._key = key
        self._held = False
        self.place = (id(owners), key)

    def take(self) -> bool:
        # The dict refers to the claim weakly, and one dict operation takes or gives up the place. If the call
        # never comes to drop the claim, the place goes when the claim does.
        mine = weakref.ref(self, partial(self._owners.pop, self._key))
        self._held = self._owners.setdefault(self._key, mine) is mine
        return self._held

    def drop(self) -> None:
        if self._held:
            self._owners.pop(self._key, None)
            self._held = False


@contextmanager
def one_thread_at_a_time(turn: Owners) -> Iterator[None]:
    """A lock for short work in one process. As with an RLock, the thread that has it may take it again."""
    claim = MemoryClaim(turn, "")
    claim.holder = (threading.get_ident(), None)
    try:
        while not claim.take() and not _held_by_this_thread(turn):
            time.sleep(0.0005)
        yield
    finally:
        claim.drop()


def _held_by_this_thread(turn: Owners) -> bool:
    held = turn.get("")
    claim = held() if held is not None else None
    return claim is not None and claim.holder[0] == threading.get_ident()


class FileClaim(Claim):
    """Among every process on one machine that opens the same journal file.

    An advisory lock on a small file beside the journal. The system drops the lock when its holder stops
    for any reason, so a killed process never leaves a key held, and a slow one never loses it.
    """

    def __init__(self, journal: Path, key: str) -> None:
        self.place = f"{journal}.{hashlib.sha256(key.encode('utf-8')).hexdigest()[:32]}.lock"
        self._file: FileIO | None = None
        self._locked = False
        _FILE_CLAIMS.add(self)

    def take(self) -> bool:
        while True:
            self._file = _open_claim(self.place)
            try:
                fcntl.flock(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self._close()
                return False
            # The last holder removes the file, so a lock on a removed file claims nothing: open it anew.
            if self._named():
                self._locked = True
                return True
            self._close()

    def drop(self) -> None:
        if self._file is None:
            return
        try:
            if self._locked and self._named():
                os.unlink(self.place)
        finally:
            self._close()

    def forget(self) -> None:
        """In a forked child: let go of the parent's lock without unlocking it for the parent."""
        file, self._file, self._locked = self._file, None, False
        if file is not None:
            file.close()

    def _close(self) -> None:
        file, self._file, self._locked = self._file, None, False
        if file is not None:
            unlock_and_close(file)

    def _named(self) -> bool:
        try:
            return os.path.samestat(os.stat(self.place), os.fstat(self._file.fileno()))
        except FileNotFoundError:
            return False


def locks_available() -> bool:
    return fcntl is not None


def open_file(path: str | os.PathLike[str], mode: str) -> FileIO:
    """Open a journal or claim without returning its raw descriptor to a Python frame.

    A signal can interrupt a Python opener after os.open succeeds but before FileIO owns the
    result. A native partial preserves the creation permissions without that handoff.
    """
    return FileIO(path, mode, opener=partial(os.open, mode=0o644))


def _open_claim(path: str) -> FileIO:
    """Create a missing claim file without truncating an existing one or requiring write access to it."""
    try:
        return open_file(path, "a")
    except PermissionError:
        return open_file(path, "r")


def lock_file(file: FileIO, *, shared: bool = False) -> None:
    """Wait for this file; :func:`unlock_and_close` lets it go."""
    fcntl.flock(file, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)


def unlock_and_close(file: FileIO) -> None:
    # A process forked meanwhile has a copy, and the lock would live as long as that copy: unlock first.
    try:
        fcntl.flock(file, fcntl.LOCK_UN)
    finally:
        file.close()


def _task() -> object:
    try:
        return asyncio.current_task()
    except RuntimeError:  # no event loop runs in this thread
        return None


def _forget_in_child() -> None:
    _HOLDERS.clear()
    for claim in list(_FILE_CLAIMS):
        claim.forget()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_in_child)
