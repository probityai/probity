"""The journal: the guard's memory, and the uncertain-effect/v1 record it exports."""

from __future__ import annotations

import asyncio
import json
import os
import time
import weakref
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from probity_effects.claims import (
    Claim,
    FileClaim,
    MemoryClaim,
    Owners,
    lock_file,
    locks_available,
    one_thread_at_a_time,
    open_file,
    unlock_and_close,
)
from probity_effects.record import CONTRACT_ID, Clock, parse, stamp

UNKNOWN_REPLIES = ("timeout", "connection_lost")
#: How long a caller sleeps between tries for a key another caller holds, at first and at most.
CLAIM_PAUSE = (0.001, 0.05)


@dataclass(frozen=True)
class Attempt:
    number: int
    key: str
    args_digest: str
    dispatched_at: str
    fencing_token: int | None = None
    reply: str | None = None  # None: dispatched, and no reply was recorded
    position: int = 0  # where the dispatch stands among the key's events

    @property
    def unknown(self) -> bool:
        return self.reply is None or self.reply in UNKNOWN_REPLIES


@dataclass
class History:
    """Everything the journal holds about one idempotency key."""

    key: str
    operation: dict[str, Any] | None = None
    attempts: list[Attempt] = field(default_factory=list)
    reconciliations: list[dict[str, Any]] = field(default_factory=list)
    lookups: int = 0
    outcome: str | None = None
    final_absent: int = -1  # where the last final absent answer stands among the key's events

    @property
    def committed(self) -> bool:
        return (any(item.reply == "confirmed" for item in self.attempts)
                or any(item["result"] == "present" for item in self.reconciliations))

    def unresolved(self) -> Attempt | None:
        """The earliest lost-reply attempt, unless a final absent answer came after the last one."""
        # By position, not by time: while the clock is set back every stamp is the same, and an earlier
        # answer would settle a later attempt.
        unknown = [item for item in self.attempts if item.unknown]
        if not unknown or self.final_absent > max(item.position for item in unknown):
            return None
        return min(unknown, key=lambda item: item.position)

    def settled(self) -> str:
        """The outcome the owner's answers settle, as the record's reader computes it."""
        if self.committed:
            return "committed"
        return "unknown" if self.unresolved() is not None else "not_run"


def _read_all(fd: int, start: int, end: int) -> bytes:
    parts = []
    while start < end and (part := os.pread(fd, end - start, start)):
        parts.append(part)
        start += len(part)
    return b"".join(parts)


def _write_all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data):]


def _cut_torn_tail(fd: int) -> None:
    """Cut a torn last line (no newline) left by a stop mid-write, durably, before the next line is appended:
    written after it, the next event would be glued onto it and the journal could no longer be read."""
    size = os.fstat(fd).st_size
    if size == 0 or os.pread(fd, 1, size - 1) == b"\n":
        return
    end = _read_all(fd, 0, size).rfind(b"\n") + 1
    os.ftruncate(fd, end)
    os.fsync(fd)


_JOURNALS: weakref.WeakSet[Journal] = weakref.WeakSet()


class Journal:
    """Append-only events per idempotency key, in memory or in a JSON-lines file.

    A file journal writes each event before the guard acts on it, so a process that stops mid-call
    leaves the dispatch behind, and the next process that opens the file reconciles it before sending
    again. Pass ``fsync=True`` to force every line to disk.

    Every process on one machine may open the same file: the guard claims a key before it reads what the
    journal holds, and keeps the claim until it reports. Processes on different machines need the owner
    to deduplicate by key. Keep the file on a local disk, and do not delete or rotate it while in use.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None, *, fsync: bool = False) -> None:
        self._path = Path(path) if path is not None else None
        self._fsync = fsync
        self._events: list[dict[str, Any]] = []
        self._turn: Owners = {}  # the thread that reads or writes the events
        self._owners: Owners = {}  # who holds each key, for a journal in memory
        self._file: Path | None = None
        self._identity: tuple[int, int] | None = None  # the file these events came from
        self._read = 0  # bytes of whole lines read so far
        self._lines = 0
        self._last = b""  # the last whole line read
        self.clock = Clock()
        if self._path is not None:
            if not locks_available():
                raise NotImplementedError("a journal file needs file locks this system does not have; "
                                          "use Journal() to keep it in memory")
            self._file = Path(os.path.realpath(self._path))  # one name, however the file was reached
            self.refresh()
        _JOURNALS.add(self)

    @classmethod
    def open(cls, path: str | os.PathLike[str], *, fsync: bool = False) -> Journal:
        return cls(path, fsync=fsync)

    @property
    def path(self) -> Path | None:
        return self._path

    @contextmanager
    def claim(self, key: str) -> Iterator[None]:
        """Hold ``key`` against every other caller that shares this journal, waiting for it if need be."""
        claim, (pause, longest) = self._claim(key), CLAIM_PAUSE
        try:
            while not claim.take():
                claim.refuse_waiting_for_itself(blocking=True)
                time.sleep(pause)
                pause = min(pause * 2, longest)
            with claim.held_by_this_caller():
                self.refresh()
                yield
        finally:
            claim.drop()

    @asynccontextmanager
    async def aclaim(self, key: str) -> AsyncIterator[None]:
        """:meth:`claim` for an event loop, which stays free while it waits."""
        claim, (pause, longest) = self._claim(key), CLAIM_PAUSE
        try:
            while not claim.take():
                claim.refuse_waiting_for_itself(blocking=False)
                await asyncio.sleep(pause)
                pause = min(pause * 2, longest)
            with claim.held_by_this_caller():
                self.refresh()
                yield
        finally:
            claim.drop()

    def _claim(self, key: str) -> Claim:
        return MemoryClaim(self._owners, key) if self._file is None else FileClaim(self._file, key)

    def _after_fork_in_child(self) -> None:
        """Start again from the file: another thread may have been in the middle of anything."""
        self._turn, self._owners = {}, {}
        self.clock = Clock()
        if self._file is not None:
            self._events, self._read, self._lines, self._last, self._identity = [], 0, 0, b"", None

    def refresh(self) -> None:
        """Read what other processes have written since."""
        if self._file is None:
            return
        with one_thread_at_a_time(self._turn):
            try:
                file = open_file(self._file, os.O_RDONLY)
            except FileNotFoundError:
                if self._identity is not None:
                    raise self._changed() from None
                return
            try:
                lock_file(file, shared=True)
                self._catch_up(file.fileno())
            finally:
                unlock_and_close(file)

    def _changed(self) -> ValueError:
        return ValueError(f"{self._file}: the journal was deleted, replaced or cut short while it was in use, "
                          "so it can no longer show what was sent")

    def _catch_up(self, fd: int) -> None:
        # Only whole lines are events: bytes after the last newline are a write a stop cut short, and the guard
        # acts on an event only after its line is written, so nothing acted on them. A whole line that is not an
        # event is a damaged journal and is refused.
        info = os.fstat(fd)
        identity = (info.st_dev, info.st_ino)
        if info.st_size < self._read or self._identity not in (None, identity):
            raise self._changed()
        if _read_all(fd, self._read - len(self._last), self._read) != self._last:  # cut short, then grown again
            raise self._changed()
        data = _read_all(fd, self._read, info.st_size)
        data = data[: data.rfind(b"\n") + 1]
        events = []
        for number, line in enumerate(data.decode("utf-8").split("\n")[:-1], start=self._lines + 1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                raise ValueError(f"{self._file}:{number}: not a journal event") from None
        for event in events:
            self._events.append(event)
            self.clock.advance_to(parse(event["at"]))
        self._identity = identity
        self._read += len(data)
        self._lines += data.count(b"\n")
        self._last = data[data.rfind(b"\n", 0, -1) + 1:] or self._last

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        with one_thread_at_a_time(self._turn):
            if self._file is None:
                entry = {**event, "at": stamp(self.clock.now())}
                self._events.append(entry)
                return entry
            file = open_file(self._file, os.O_RDWR | os.O_APPEND | os.O_CREAT)
            fd = file.fileno()
            try:
                # Held while the tail is read and the line written: another process's half-written line must
                # not be taken for a torn one, and the times in the file must never go backwards.
                lock_file(file)
                self._catch_up(fd)
                _cut_torn_tail(fd)
                entry = {**event, "at": stamp(self.clock.now())}
                line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                _write_all(fd, line)
                self._read += len(line)
                self._lines += 1
                self._last = line
                if self._fsync:
                    os.fsync(fd)
            finally:
                unlock_and_close(file)
            self._events.append(entry)
            return entry

    def events(self, key: str | None = None) -> list[dict[str, Any]]:
        self.refresh()
        with one_thread_at_a_time(self._turn):
            return [dict(item) for item in self._events if key is None or item.get("key") == key]

    def keys(self) -> list[str]:
        self.refresh()
        with one_thread_at_a_time(self._turn):
            return list(dict.fromkeys(item["key"] for item in self._events
                                      if item.get("event") == "operation"))

    def history(self, key: str) -> History:
        history = History(key=key)
        replies: dict[int, str] = {}
        dispatched: list[tuple[int, dict[str, Any]]] = []
        for position, event in enumerate(self.events(key)):
            kind = event.get("event")
            if kind == "operation" and history.operation is None:
                history.operation = event
            elif kind == "dispatch":
                dispatched.append((position, event))
            elif kind == "reply":
                replies[event["attempt"]] = event["reply"]
            elif kind == "lookup":
                history.lookups += 1
                if event.get("answered"):
                    history.reconciliations.append(
                        {"at": event["at"], "final": event["final"], "idempotencyKey": key,
                         "result": event["result"]})
                    if event["result"] == "absent" and event["final"]:
                        history.final_absent = position
            elif kind == "outcome":
                history.outcome = event["outcome"]
        history.attempts = [Attempt(number=item["attempt"], key=key, args_digest=item["argsDigest"],
                                    dispatched_at=item["at"], fencing_token=item.get("fencingToken"),
                                    reply=replies.get(item["attempt"]), position=position)
                            for position, item in dispatched]
        return history

    def trail(self, key: str) -> dict[str, Any]:
        """The runtime's half of the record, without the owner's own effect count.

        A dispatch with no recorded reply is exported as ``connection_lost``: the runtime has no reply.
        An operation whose outcome was never reported is exported as ``unknown``.
        """
        history = self.history(key)
        if history.operation is None:
            raise KeyError(f"the journal holds no operation with key {key!r}")
        operation = history.operation
        attempts = []
        for item in history.attempts:
            attempt: dict[str, Any] = {"argsDigest": item.args_digest, "attempt": item.number,
                                       "dispatchedAt": item.dispatched_at, "idempotencyKey": item.key,
                                       "reply": item.reply or "connection_lost"}
            if item.fencing_token is not None:
                attempt["fencingToken"] = item.fencing_token
            attempts.append(attempt)
        events = self.events(key)
        return {
            "asOf": events[-1]["at"],
            "attempts": attempts,
            "contractId": CONTRACT_ID,
            "effectOwner": operation["owner"],
            "operation": {"action": operation["action"], "argsDigest": operation["argsDigest"],
                          "id": key, "idempotencyKey": key},
            "reconciliations": history.reconciliations,
            "recordId": f"record-{key}",
            "reported": {"outcome": history.outcome or "unknown"},
        }

    def record(self, key: str, *, owner_effects: int) -> dict[str, Any]:
        """The whole uncertain-effect/v1 record: the trail joined with the owner's effect count."""
        if isinstance(owner_effects, bool) or not isinstance(owner_effects, int) or owner_effects < 0:
            raise ValueError("owner_effects is the owner's own count of effects, a whole number")
        return {**self.trail(key), "ownerEffects": owner_effects}


def _forget_in_child() -> None:
    for journal in list(_JOURNALS):
        journal._after_fork_in_child()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_in_child)
