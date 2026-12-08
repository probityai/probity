"""The client deadline belongs to the hang case alone; a slow server never reads as a timeout."""

import pytest
import a2a_demo
from a2a_demo import run
from evaluation_contract import decode

SLOW_RESPONSE_S = 2.0
RETURNING = ("pass", "rubric-fail", "error", "task-failed")


@pytest.fixture(scope="module")
def slow_run(tmp_path_factory):
    path = tmp_path_factory.mktemp("slow") / "run"
    mp = pytest.MonkeyPatch()
    # Every non-hanging attempt answers 2 s after it starts, four times the hang bound.
    mp.setenv("A2A_DEMO_RESPONSE_DELAY_S", str(SLOW_RESPONSE_S))
    try:
        report = run(path)
    finally:
        mp.undo()
    return path, report


def test_slow_server_answers_still_score_two_complete(slow_run):
    _, report = slow_run
    assert report["complete"] == report["scored"] == 2
    assert report["task_passed"] == report["task_failed"] == 1
    assert report["incomplete"] == 1


def test_slow_returning_attempts_still_write_their_response(slow_run):
    path, _ = slow_run
    for name in RETURNING:
        assert (path / f"a2a-{name}" / "response.json").is_file(), name


def test_hang_case_ends_inside_its_own_bound(slow_run):
    path, _ = slow_run
    ledger = decode((path / "launch-ledger.json").read_bytes())
    finished = {e["attempt_id"]: e for e in ledger if e["event"] == "client-finished"}
    hang = finished["a2a-incomplete"]
    assert hang["outcome"] == "timeout"
    # The hang case waits for its own 0.5 s bound, not for the return deadline.
    assert hang["elapsed_ns"] < 5 * 10**9
    assert not (path / "a2a-incomplete" / "response.json").exists()
    for name in RETURNING:
        finish = finished[f"a2a-{name}"]
        assert finish["outcome"] in {"returned", "client-error"}, name
        assert finish["elapsed_ns"] >= int(SLOW_RESPONSE_S * 10**9 * 0.9), name


def test_deadlines_are_split_by_case():
    assert a2a_demo.HANG_DEADLINE_S == 0.5
    # Far above any runner stall, so no expected-return attempt races the hang bound.
    assert a2a_demo.RETURN_DEADLINE_S >= 60
