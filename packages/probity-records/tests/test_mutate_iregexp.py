"""The I-Regexp mutation harness (scripts/mutate_iregexp.py): what counts as a kill, that its baseline runs every suite a
mutant runs, and that every mutant still names one place in its source."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

PKG = Path(__file__).resolve().parents[1]


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mutate_iregexp_under_test", PKG / "scripts" / "mutate_iregexp.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HARNESS = load()


@pytest.mark.parametrize("twin", ["py", "child"])
def test_a_pytest_run_is_a_kill_only_when_it_names_a_failed_test(twin: str) -> None:
    assert HARNESS.classify(twin, 0, "3 passed") == "green"
    assert HARNESS.classify(twin, 1, "FAILED tests/test_iregexp.py::test_the_cache - assert 1 == 2\n1 failed") == "killed"
    # a mutant that does not compile or collect, a crash and a timeout judged nothing
    assert HARNESS.classify(twin, 2, "ERROR tests/test_iregexp.py - SyntaxError: invalid syntax\n") == "broken"
    assert HARNESS.classify(twin, 1, "Traceback (most recent call last):\nSyntaxError") == "broken"
    assert HARNESS.classify(twin, 137, "") == "broken"
    assert HARNESS.classify(twin, None, "") == "broken"


def test_a_node_run_is_a_kill_only_when_a_named_test_failed() -> None:
    named = "TAP version 13\nok 3 - x\nnot ok 4 - the cache is bounded and a miss changes nothing\n  ---\n"
    nested = "# Subtest: x\n    not ok 2 - inner\n"
    assert HARNESS.classify("ts", 1, named) == "killed"
    assert HARNESS.classify("ts", 1, nested) == "killed"
    assert HARNESS.classify("ts", 0, "ok 1 - x\n") == "green"
    # a test file that did not load is reported at the top level under its path
    assert HARNESS.classify("ts", 1, "not ok 1 - /work/node/probity-records-verify/test/iregexp.test.ts\n") == "broken"
    assert HARNESS.classify("ts", None, "") == "broken"


def test_the_baseline_runs_every_suite_a_mutant_runs(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    ran: list[str] = []

    def fake(twin: str, only: str | None = None) -> tuple[int | None, str]:
        ran.append(twin)
        return (0, "") if twin != "child" else (1, "FAILED x::y")

    monkeypatch.setattr(HARNESS, "run", fake)
    assert HARNESS.main([]) == 2  # the child suite is red, so no mutant is judged against it
    assert ran == ["py", "ts", "child"]
    assert "baseline red: child" in capsys.readouterr().out


def test_a_mutant_that_broke_the_run_is_reported_and_fails_the_harness(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    source = tmp_path / "src.py"
    source.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(HARNESS, "PY", source)
    monkeypatch.setattr(HARNESS, "MUTANTS", [("py", "m", "x = 1", "x = (")])
    calls = iter([(0, ""), (0, ""), (0, ""), (2, "ERROR collecting: SyntaxError")])  # baseline py, ts, child, then the mutant
    monkeypatch.setattr(HARNESS, "run", lambda twin, only=None: next(calls))
    assert HARNESS.main([]) == 3
    assert source.read_text(encoding="utf-8") == "x = 1\n"  # the original is always restored


def test_a_mutant_that_survives_fails_the_harness_first(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    source = tmp_path / "src.py"
    source.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(HARNESS, "PY", source)
    monkeypatch.setattr(HARNESS, "MUTANTS", [("py", "m", "x = 1", "x = 2")])
    monkeypatch.setattr(HARNESS, "run", lambda twin, only=None: (0, ""))
    assert HARNESS.main([]) == 1


def test_every_mutant_names_exactly_one_place_in_its_source() -> None:
    paths = {"py": HARNESS.PY, "ts": HARNESS.TS, "child": HARNESS.CHILD}
    for twin, name, text, mutated in HARNESS.MUTANTS:
        assert text != mutated, (twin, name)
        assert (PKG / paths[twin]).read_text(encoding="utf-8").count(text) == 1, (twin, name)
