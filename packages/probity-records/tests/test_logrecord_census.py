"""The stamp rule against suites nobody wrote for it: every clock read ``logging`` made while they ran.

``scripts/record_logrecord_census.py`` made ``data/clock-logrecord-census.jsonl`` by running real suites under the
tripwire. The rule judges a read by the identity of code objects; here each recorded verdict is compared with the
frames' names, which the rule never looks at.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

_CENSUS = Path(__file__).parent / "data" / "clock-logrecord-census.jsonl"
_RECORDER = Path(__file__).parents[1] / "scripts" / "record_logrecord_census.py"
_CENSUS_MIN = 20
_OUTSIDE_MAX_SHARE = 0.02
_STD_CHAIN = [["logging", "LogRecord.__init__", "__init__.py"], ["logging", "Logger.makeRecord", "__init__.py"],
              ["logging", "Logger._log", "__init__.py"]]
_STAMP = "time.time_ns" if sys.version_info >= (3, 13) else "time.time"


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(text) for text in path.read_text(encoding="utf-8").splitlines()]


def _by_name(line: dict[str, Any]) -> bool:
    return line["function"] in ("time.time", "time.time_ns") and line["chain"][:3] == _STD_CHAIN


def test_census_every_recorded_logging_read_is_judged_as_its_chain_says() -> None:
    lines = _lines(_CENSUS)
    assert len(lines) >= _CENSUS_MIN, len(lines)
    mismatched = [line for line in lines if line["stamp_rule"] is not _by_name(line)]
    assert not mismatched, mismatched[:5]
    outside = [line for line in lines if not line["stamp_rule"]]
    assert all(line["test"] for line in outside), outside[:5]
    share = sum(line["reads"] for line in outside) / sum(line["reads"] for line in lines)
    assert share <= _OUTSIDE_MAX_SHARE, [line["test"] for line in outside]


def test_census_holds_the_stamp_function_of_each_python_version() -> None:
    stamps = {(line["python"], line["function"]) for line in _lines(_CENSUS) if line["stamp_rule"]}
    assert stamps == {("3.12", "time.time"), ("3.13", "time.time_ns")}


_SUITE = """
    import logging
    import time

    import pytest

    def test_logs_twice():
        logging.getLogger("a").warning("one")
        logging.getLogger("a").warning("two")

    @pytest.mark.parametrize("n", [1, 2])
    def test_builds_a_record(n):
        logging.LogRecord("n", 20, "p", 1, "m", (), None)

    def test_reads_the_clock_itself():
        assert time.time_ns() and time.monotonic()
"""


def _record(root: Path, suite: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PROBITY_CLOCK_EXEMPT", "PYTEST_ADDOPTS")}
    return subprocess.run([sys.executable, str(_RECORDER), "--suite", suite, "--out", str(root / "out" / "c.jsonl"), "--",
                           "-q", "-p", "no:cacheprovider", "--rootdir", str(root), str(root / "test_small.py"), *args],
                          capture_output=True, text=True, timeout=120, cwd=root, env=env, check=False)


def test_the_recorder_writes_what_logging_read_and_stops_nothing(tmp_path: Path) -> None:
    (tmp_path / "test_small.py").write_text(textwrap.dedent(_SUITE))
    done = _record(tmp_path, "small")
    assert done.returncode == 0, done.stdout + done.stderr
    lines = _lines(tmp_path / "out" / "c.jsonl")
    # two calls in one test share a chain by name, and so do the two cases of the parametrized test
    got = {(line["stamp_rule"], line["reads"], line["tests"], line["test"].rpartition("::")[2]) for line in lines}
    assert got == {(True, 2, 1, "test_logs_twice"), (False, 2, 2, "test_builds_a_record[1]")}, lines
    assert all(line["stamp_rule"] is _by_name(line) and line["function"] == _STAMP for line in lines), lines
    assert str(tmp_path) not in (tmp_path / "out" / "c.jsonl").read_text()


def test_a_second_run_replaces_its_own_lines_and_a_failing_run_writes_nothing(tmp_path: Path) -> None:
    (tmp_path / "test_small.py").write_text(textwrap.dedent(_SUITE))
    out = tmp_path / "out" / "c.jsonl"
    assert _record(tmp_path, "small").returncode == 0
    first = out.read_bytes()
    assert _record(tmp_path, "other").returncode == 0
    assert {line["suite"] for line in _lines(out)} == {"small", "other"}
    assert _record(tmp_path, "other", "-k", "itself").returncode == 0  # no read by logging: its lines go
    assert out.read_bytes() == first
    (tmp_path / "test_small.py").write_text("def test_red():\n    assert False\n")
    done = _record(tmp_path, "small")
    assert done.returncode == int(pytest.ExitCode.TESTS_FAILED) and "nothing written" in done.stderr
    assert out.read_bytes() == first
