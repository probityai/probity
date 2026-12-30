"""Several callers at once: one operation is sent once, whichever process, thread or guard asks."""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import signal
import sys
import threading
import time
import warnings
from pathlib import Path

import pytest
from probity_effects import EffectGuard, EffectOwner, Journal, Lookup, NoEffect

ARGS = {"to": "ada@example.com", "subject": "Invoice 7"}
SPAWN = multiprocessing.get_context("spawn")
WAIT = 60


class Service:
    """The service that owns the effect, shared by every process: one line in a file for each effect."""

    def __init__(self, folder, *, seconds=0.05, lose_reply=False):
        self.ledger = str(folder / "service.txt")
        self.seconds = seconds
        self.lose_reply = lose_reply

    def send(self, call):
        time.sleep(self.seconds)  # the request is under way; the service holds nothing yet
        with open(self.ledger, "a", encoding="utf-8") as ledger:
            ledger.write(call.key + "\n")
        if self.lose_reply:
            raise TimeoutError("reply lost")
        return "sent"

    def lookup(self, key):
        return Lookup(present=key in self.effects())

    def effects(self):
        path = Path(self.ledger)
        return path.read_text(encoding="utf-8").split() if path.exists() else []

    def port(self):
        return EffectOwner("mail", lookup=self.lookup, lookup_interval=0)


def ask(service, journal, start, results, args, asynchronous=False):
    guard = EffectGuard(service.port(), Journal.open(journal))
    start.wait(WAIT)
    if asynchronous:
        async def send(call):
            return service.send(call)

        outcome = asyncio.run(guard.aperform("send_email", args, send=send))
    else:
        outcome = guard.perform("send_email", args, send=service.send)
    results.put((outcome.outcome, outcome.sent))


def at_once(service, journal, asks):
    start, results = SPAWN.Barrier(len(asks)), SPAWN.Queue()
    workers = [SPAWN.Process(target=ask, args=(service, journal, start, results, args, asynchronous))
               for args, asynchronous in asks]
    for worker in workers:
        worker.start()
    answers = [results.get(timeout=WAIT) for _ in workers]
    for worker in workers:
        worker.join(WAIT)
    return answers


@pytest.mark.parametrize("lose_reply", [False, True])
@pytest.mark.parametrize("asynchronous", [(False, False), (True, True), (False, True), (False,) * 6])
def test_processes_sharing_a_journal_send_once(tmp_path, asynchronous, lose_reply):
    service = Service(tmp_path, lose_reply=lose_reply)
    answers = at_once(service, tmp_path / "journal.jsonl", [(ARGS, item) for item in asynchronous])
    assert len(service.effects()) == 1
    assert [outcome for outcome, _ in answers] == ["committed"] * len(asynchronous)
    assert sum(sent for _, sent in answers) == 1


def test_processes_writing_different_operations_keep_every_event(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    answers = at_once(service, path, [({**ARGS, "n": number}, False) for number in range(6)])
    assert answers == [("committed", 1)] * 6
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 24 and len(Journal.open(path).keys()) == 6
    assert [item["at"] for item in events] == sorted(item["at"] for item in events)


def in_threads(*calls):
    outcomes, start = [], threading.Barrier(len(calls))

    def run(call):
        start.wait(WAIT)
        outcomes.append(call())

    threads = [threading.Thread(target=run, args=(call,), daemon=True) for call in calls]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
    assert len(outcomes) == len(calls), "a caller never came back"
    return outcomes


@pytest.mark.parametrize("on_disk", [False, True])
def test_two_guards_sharing_one_journal_object_send_once(tmp_path, on_disk):
    service = Service(tmp_path)
    journal = Journal(tmp_path / "journal.jsonl" if on_disk else None)
    guards = [EffectGuard(service.port(), journal) for _ in range(2)]
    outcomes = in_threads(*[lambda guard=guard: guard.perform("send_email", ARGS, send=service.send)
                            for guard in guards])
    assert len(service.effects()) == 1 and sorted(item.sent for item in outcomes) == [0, 1]


def test_two_journal_objects_on_one_file_send_once(tmp_path):
    service, path = Service(tmp_path), tmp_path / "journal.jsonl"
    (tmp_path / "link.jsonl").symlink_to(path)
    guards = [EffectGuard(service.port(), Journal.open(item)) for item in (path, tmp_path / "link.jsonl")]
    in_threads(*[lambda guard=guard: guard.perform("send_email", ARGS, send=service.send) for guard in guards])
    assert len(service.effects()) == 1


@pytest.mark.parametrize("on_disk", [False, True])
def test_a_blocking_and_an_async_call_of_one_guard_send_once(tmp_path, on_disk):
    service = Service(tmp_path)
    guard = EffectGuard(service.port(), Journal(tmp_path / "journal.jsonl" if on_disk else None))

    async def send(call):
        return service.send(call)

    in_threads(lambda: guard.perform("send_email", ARGS, send=service.send),
               lambda: asyncio.run(guard.aperform("send_email", ARGS, send=send)))
    assert len(service.effects()) == 1


def test_async_calls_in_one_loop_send_once_and_do_not_block_it(tmp_path):
    service = Service(tmp_path)
    guards = [EffectGuard(service.port(), Journal.open(tmp_path / "journal.jsonl")) for _ in range(3)]

    async def send(call):
        await asyncio.sleep(0.05)
        return service.send(call)

    async def main():
        return await asyncio.gather(*[guard.aperform("send_email", ARGS, send=send) for guard in guards])

    outcomes = asyncio.run(asyncio.wait_for(main(), WAIT))
    assert len(service.effects()) == 1 and sum(item.sent for item in outcomes) == 1


def test_a_journal_opened_earlier_sees_what_another_wrote_since(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    early, late = (EffectGuard(service.port(), Journal.open(path)) for _ in range(2))
    assert late.perform("send_email", ARGS, send=service.send).sent == 1
    assert early.perform("send_email", ARGS, send=service.send).sent == 0
    assert len(service.effects()) == 1


def test_a_held_operation_does_not_hold_up_another(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    entered, leave = threading.Event(), threading.Event()

    def slow(call):
        entered.set()
        assert leave.wait(WAIT)
        return service.send(call)

    first, second = (EffectGuard(service.port(), Journal.open(path)) for _ in range(2))
    held = threading.Thread(target=first.perform, args=("send_email", ARGS), kwargs={"send": slow}, daemon=True)
    held.start()
    assert entered.wait(WAIT)
    assert second.perform("send_email", {**ARGS, "n": 2}, send=service.send).sent == 1
    leave.set()
    held.join(WAIT)
    assert len(service.effects()) == 2


def ask_then_hang(service, journal, reached):
    def send(call):
        service.send(call)
        reached.set()
        time.sleep(WAIT)

    EffectGuard(service.port(), Journal.open(journal)).perform("send_email", ARGS, send=send)


def test_a_waiting_caller_takes_over_from_a_killed_one_and_asks_first(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    reached = SPAWN.Event()
    worker = SPAWN.Process(target=ask_then_hang, args=(service, path, reached))
    worker.start()
    assert reached.wait(WAIT)
    outcomes = []
    guard = EffectGuard(service.port(), Journal.open(path))
    waiting = threading.Thread(target=lambda: outcomes.append(guard.perform("send_email", ARGS, send=service.send)),
                               daemon=True)
    waiting.start()
    waiting.join(0.3)
    assert waiting.is_alive() and outcomes == []
    os.kill(worker.pid, signal.SIGKILL)
    waiting.join(WAIT)
    worker.join(WAIT)
    assert [(item.outcome, item.sent) for item in outcomes] == [("committed", 0)]
    assert len(service.effects()) == 1


def test_a_call_from_inside_its_own_send_is_refused_instead_of_waiting_for_itself(tmp_path):
    service = Service(tmp_path, seconds=0)
    guard = EffectGuard(service.port())

    def send(call):
        with pytest.raises(RuntimeError, match="already"):
            guard.perform("send_email", ARGS, send=service.send)
        return service.send(call)

    assert guard.perform("send_email", ARGS, send=send).sent == 1
    assert len(service.effects()) == 1


def test_no_lock_file_is_left_behind(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    guard = EffectGuard(service.port(), Journal.open(path))

    def refuse(call):
        raise NoEffect("mailbox full")

    guard.perform("send_email", ARGS, send=refuse)
    guard.perform("send_email", ARGS, send=service.send)
    assert sorted(item.name for item in tmp_path.iterdir()) == ["journal.jsonl", "service.txt"]


def test_a_lock_file_left_by_a_killed_process_stops_nobody(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    guard = EffectGuard(service.port(), Journal.open(path))
    seen = []

    def send(call):
        seen.extend(item for item in tmp_path.iterdir() if item.suffix == ".lock")
        return service.send(call)

    guard.perform("send_email", ARGS, send=send)
    seen[0].touch()
    path.unlink()
    again = EffectGuard(EffectOwner("mail", lookup=service.lookup), Journal.open(path))
    assert again.perform("send_email", ARGS, send=service.send).outcome == "committed"


@pytest.mark.parametrize("change", ["cut short", "deleted", "replaced"])
def test_a_journal_changed_underneath_stops_the_call_before_it_sends(tmp_path, change):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    guard = EffectGuard(service.port(), Journal.open(path))
    guard.perform("send_email", ARGS, send=service.send)
    if change == "cut short":
        path.write_bytes(b"")
    elif change == "deleted":
        path.unlink()
    else:
        other = tmp_path / "other"
        other.write_bytes(path.read_bytes() * 2)
        other.replace(path)
    with pytest.raises(ValueError, match="while it was in use"):
        guard.perform("send_email", {**ARGS, "n": 2}, send=service.send)
    assert len(service.effects()) == 1


@pytest.mark.parametrize("deduplicates", [False, True])
def test_a_lookup_that_answers_none_is_an_error_and_nothing_is_sent_again(tmp_path, deduplicates):
    service = Service(tmp_path, seconds=0, lose_reply=True)
    owner = EffectOwner("mail", lookup=lambda key: Lookup(present=None), lookup_interval=0,  # type: ignore[arg-type]
                        deduplicates_by_key=deduplicates)
    guard = EffectGuard(owner)
    for _ in range(2):
        with pytest.raises(TypeError, match="return None"):
            guard.perform("send_email", ARGS, send=service.send)
    assert len(service.effects()) == 1


def test_an_async_lookup_that_answers_none_is_an_error_too(tmp_path):
    service = Service(tmp_path, seconds=0, lose_reply=True)

    async def lookup(key):
        return Lookup(present=None)  # type: ignore[arg-type]

    guard = EffectGuard(EffectOwner("mail", lookup=lookup, lookup_interval=0))
    with pytest.raises(TypeError, match="return None"):
        asyncio.run(guard.aperform("send_email", ARGS, send=service.send))
    assert len(service.effects()) == 1


def in_child(call):
    """Run ``call`` in a forked child and return its exit status, or None when it is still running."""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        status = 1
        try:
            call()
            status = 0
        finally:
            os._exit(status)
    return pid


def test_idle_children_forked_while_another_thread_writes_hold_nothing(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    guard, stop = EffectGuard(service.port(), Journal.open(path)), threading.Event()

    def work():
        number = 0
        while not stop.is_set():
            number += 1
            guard.perform("send_email", {**ARGS, "n": number}, send=lambda call: "sent")

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    children = [in_child(lambda: time.sleep(WAIT)) for _ in range(40)]
    try:
        stop.set()
        worker.join(10)
        assert not worker.is_alive()
        other = EffectGuard(service.port(), Journal.open(path))
        assert in_threads(lambda: other.perform("send_email", ARGS, send=service.send))[0].sent == 1
    finally:
        for pid in children:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def hold_with_a_child(service, journal, reached, child):
    def send(call):
        service.send(call)
        child.put(in_child(lambda: time.sleep(WAIT)))
        reached.set()
        time.sleep(WAIT)

    EffectGuard(service.port(), Journal.open(journal)).perform("send_email", ARGS, send=send)


def test_a_child_of_a_killed_holder_does_not_keep_its_place(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    reached, child = SPAWN.Event(), SPAWN.Queue()
    worker = SPAWN.Process(target=hold_with_a_child, args=(service, path, reached, child))
    worker.start()
    assert reached.wait(WAIT)
    pid = child.get(timeout=WAIT)
    try:
        os.kill(worker.pid, signal.SIGKILL)
        os.waitpid(worker.pid, 0)  # not join: the child holds the pipe that join listens to
        guard = EffectGuard(service.port(), Journal.open(path))
        assert in_threads(lambda: guard.perform("send_email", ARGS, send=service.send))[0].sent == 0
    finally:
        os.kill(pid, signal.SIGKILL)


@pytest.mark.parametrize("on_disk", [False, True])
def test_a_forked_child_can_use_the_guard_it_inherited(tmp_path, on_disk):
    service = Service(tmp_path, seconds=0)
    guard = EffectGuard(service.port(), Journal(tmp_path / "journal.jsonl" if on_disk else None))
    statuses = []

    def send(call):  # another thread holds its key while the fork happens
        pid = in_child(lambda: guard.perform("send_email", {**ARGS, "n": 2}, send=service.send))
        statuses.append(os.waitpid(pid, 0)[1])
        return service.send(call)

    in_threads(lambda: guard.perform("send_email", ARGS, send=send))
    assert statuses == [0] and len(service.effects()) == 2


def test_a_journal_cut_short_and_grown_again_is_noticed(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    first = EffectGuard(service.port(), Journal.open(path))
    first.perform("send_email", ARGS, send=service.send)
    path.write_bytes(b"")  # the same file, as a log rotator that copies and truncates leaves it
    later = EffectGuard(service.port(), Journal.open(path))
    for number in range(3):
        later.perform("send_email", {**ARGS, "n": number}, send=service.send)
    with pytest.raises(ValueError, match="while it was in use"):
        first.perform("send_email", {**ARGS, "n": 0}, send=service.send)
    assert len(service.effects()) == 4


def test_a_clock_set_back_does_not_let_an_old_answer_settle_a_new_attempt(tmp_path):
    service, sends, answers = Service(tmp_path, seconds=0), [], [Lookup(False), None, None, None]
    journal = Journal()
    owner = EffectOwner("mail", lookup=lambda key: answers.pop(0) if answers else None, lookup_interval=0, lookups=1)

    def lose(call):
        sends.append(call.attempt)
        raise TimeoutError("reply lost")

    guard = EffectGuard(owner, journal)
    ahead = journal.clock.now().replace(year=2200)
    journal.clock.advance_to(ahead)  # every stamp from here on is the same moment
    assert guard.perform("send_email", ARGS, send=lose).outcome == "unknown"
    assert sends == [1, 2]
    assert guard.perform("send_email", ARGS, send=lose).sent == 0
    assert sends == [1, 2] and service.effects() == []


@pytest.mark.parametrize("same_journal", [True, False])
def test_a_blocking_call_on_the_loop_that_holds_its_operation_is_refused(tmp_path, same_journal):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    first = Journal.open(path)
    second = first if same_journal else Journal.open(path)

    async def main():
        started = asyncio.Event()

        async def send(call):
            started.set()
            await asyncio.sleep(0.05)
            return service.send(call)

        held = asyncio.create_task(EffectGuard(service.port(), first).aperform("send_email", ARGS, send=send))
        await started.wait()
        with pytest.raises(RuntimeError, match="already"):
            EffectGuard(service.port(), second).perform("send_email", ARGS, send=service.send)
        return await held

    assert in_threads(lambda: asyncio.run(main()))[0].sent == 1
    assert len(service.effects()) == 1


def test_an_async_call_from_inside_its_own_send_is_refused(tmp_path):
    service = Service(tmp_path, seconds=0)
    guard = EffectGuard(service.port())

    async def send(call):
        with pytest.raises(RuntimeError, match="already"):
            await guard.aperform("send_email", ARGS, send=send)
        return service.send(call)

    assert in_threads(lambda: asyncio.run(guard.aperform("send_email", ARGS, send=send)))[0].sent == 1


class Stop(Exception):
    pass


def interrupted_after(steps, call):
    """Run ``call`` and raise in it where a signal handler could, after so many such places. True: it was reached."""
    left = steps

    def step(frame, event, arg):
        nonlocal left
        if event in ("call", "c_return"):  # where the interpreter runs signal handlers, loops apart
            left -= 1
            if left == 0:
                raise Stop()

    try:
        sys.setprofile(step)
        try:
            call()
        finally:
            sys.setprofile(None)
    except Stop:
        return True
    return False


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")  # raised inside a destructor
@pytest.mark.parametrize("on_disk", [False, True])
@pytest.mark.parametrize("action", ["claim", "append", "refresh"])
def test_a_call_interrupted_anywhere_never_keeps_its_place(tmp_path, on_disk, action):
    path = tmp_path / "journal.jsonl" if on_disk else None
    event = {"event": "note", "key": "key"}
    Journal(path).append(event)

    def use(journal):
        if action == "claim":
            with journal.claim("key"):
                pass
        elif action == "append":
            journal.append(event)
        else:
            journal.refresh()

    steps = 0
    while True:
        steps += 1
        journal = Journal(path)
        reached = interrupted_after(steps, lambda journal=journal: use(journal))
        for again in (journal, Journal(path)):  # the same object, and another as a second process would have
            assert in_threads(lambda again=again: use(again) or True) == [True], steps
        if not reached:
            break
    assert steps > (10 if on_disk or action == "claim" else 1)


@pytest.mark.parametrize("on_disk", [False, True])
def test_an_interrupted_call_never_keeps_its_place(tmp_path, on_disk, monkeypatch):
    # A deliberate signal can land inside a destructor. Only the injected exception is expected.
    previous = sys.unraisablehook

    def check_unraisable(event):
        if event.exc_type is not Stop:
            previous(event)

    journal = Journal(tmp_path / "journal.jsonl" if on_disk else None)
    with monkeypatch.context() as patch, warnings.catch_warnings(record=True) as cleanup:
        patch.setattr(sys, "unraisablehook", check_unraisable)
        warnings.simplefilter("always", ResourceWarning)
        _interrupt_claims(journal)

    # If the signal cut short explicit cleanup, FileIO must still have released that file.
    for notice in cleanup:
        assert notice.category is ResourceWarning
        assert notice.source.closed
        assert Path(notice.source.name).parent == tmp_path

    def take():
        with journal.claim("key"):
            return True

    assert in_threads(take) == [True]


def _interrupt_claims(journal):
    def stop(number, frame):
        raise Stop()

    before = signal.signal(signal.SIGALRM, stop)
    try:
        for turn in range(400):
            try:
                signal.setitimer(signal.ITIMER_REAL, 1e-6 * (20 + turn))
                with journal.claim("key"):
                    pass
                signal.setitimer(signal.ITIMER_REAL, 0)
            except Stop:
                pass
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    except Stop:
        pass
    finally:
        signal.signal(signal.SIGALRM, before)


def test_reading_a_journal_shows_what_another_wrote(tmp_path):
    service, path = Service(tmp_path, seconds=0), tmp_path / "journal.jsonl"
    reader = Journal.open(path)
    outcome = EffectGuard(service.port(), Journal.open(path)).perform("send_email", ARGS, send=service.send)
    assert reader.keys() == [outcome.key]
    assert reader.history(outcome.key).committed and len(reader.events()) == 4
    assert reader.trail(outcome.key)["reported"] == {"outcome": "committed"}
