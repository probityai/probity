"""A journal takes ownership of every descriptor before a Python signal can interrupt it."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import FrameType

import pytest

from probity_effects import Journal


class InterruptedOpen(Exception):
    """A signal at the return of the system call, before a Python opener can return."""


def _interrupt(frame: FrameType, event: str, arg: object) -> None:
    if event == "c_return" and arg is os.open:
        raise InterruptedOpen()


def _next_descriptor() -> int:
    """Return the first free descriptor, releasing the probe before the operation under test."""
    with open(os.devnull, "rb") as probe:
        return probe.fileno()


def _use(journal: Journal, action: str) -> None:
    if action == "claim":
        with journal.claim("key"):
            pass
    elif action == "append":
        journal.append({"event": "note", "key": "key"})
    else:
        journal.refresh()


class TestJournalFileOwnership:
    """Exercise descriptor lifetimes for the claim, read and write paths."""

    class TestPassingCases:
        def test_reopen_preserves_history_and_claim_cleanup(self, tmp_path: Path) -> None:
            path = tmp_path / "events.jsonl"
            journal = Journal(path)
            with journal.claim("key"):
                assert len(list(tmp_path.glob("*.lock"))) == 1
                journal.append({"event": "note", "key": "key"})
            assert not list(tmp_path.glob("*.lock"))
            assert not path.stat().st_mode & 0o022
            second = Journal(path)
            second.append({"event": "note", "key": "other"})
            assert [event["key"] for event in journal.events()] == ["key", "other"]

        def test_read_only_claim_left_by_an_earlier_process(self, tmp_path: Path) -> None:
            journal = Journal(tmp_path / "events.jsonl")
            with journal.claim("key"):
                lock, = tmp_path.glob("*.lock")
                assert not lock.stat().st_mode & 0o022
            lock.write_bytes(b"previous worker")
            lock.chmod(0o444)
            with journal.claim("key"):
                assert lock.read_bytes() == b"previous worker"
            assert not lock.exists()

    class TestFailingCases:
        @pytest.mark.parametrize("action", ["claim", "append", "refresh"])
        def test_interrupted_opener_never_loses_a_descriptor(self, tmp_path: Path, action: str) -> None:
            """If a raw descriptor reaches a Python frame, interrupt before it can be handed off."""
            journal = Journal(tmp_path / "events.jsonl")
            journal.append({"event": "note", "key": "key"})
            previous = sys.getprofile()
            before = _next_descriptor()
            try:
                sys.setprofile(_interrupt)
                _use(journal, action)
            except InterruptedOpen:
                pass
            finally:
                sys.setprofile(previous)
            assert _next_descriptor() == before
