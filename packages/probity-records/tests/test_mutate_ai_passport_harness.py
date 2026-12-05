"""The mutation harness of the AI Passport roles (scripts/mutate_ai_passport.py), tested on a tiny package.

The harness decides what counts as a kill, so its own verdicts are held here: a kill is pytest reporting failed tests and
nothing else (a collection error, a crash or a SIGKILL is an ERROR, which is not a kill); a mutant that allocates without
bound stops at its own memory cap, as a labelled kill, and touches no other worker; every mutant gets exactly one whole
verdict line the moment it ends; the checkout is never written; and any failure to get a verdict leaves no summary line.
Each test builds a few-line package under ``tmp_path`` and points the harness at it.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "mutate_ai_passport.py"
LINE = re.compile(r"^MUTANT (\d{3}) (killed_memory|killed|SURVIVED|timeout|ERROR rc=-?\d+): .+$")
SUMMARY = re.compile(
    r"^MUTANTS total=(\d+) not_killed=(\d+) survived=(\d+) error=(\d+) timeout=(\d+) killed_memory=(\d+)$"
)
CAP = 256 << 20

GATE = "def gate(x):\n    if x > 3:\n        return 'big'\n    return 'small'\n\n\ndef spare(x):\n    return x + 0\n"
WALK = (
    "def walk(links, start):\n"
    "    chain = [start]\n"
    "    while (nxt := links.get(chain[-1])) is not None:\n"
    "        if nxt in chain:\n"
    "            break\n"
    "        chain.append(nxt)\n"
    "    return chain\n"
)
TESTS = {
    "tests/test_a.py": "from tinypkg.a import gate\n\n\ndef test_gate():\n    assert gate(4) == 'big'\n    assert gate(1) == 'small'\n",
    "tests/test_b.py": "from tinypkg.b import walk\n\n\ndef test_walk():\n    assert walk({'a': 'b', 'b': 'a'}, 'a') == ['a', 'b']\n",
}
# (module, text, replacement, the verdict the harness must print)
MUTANTS = [
    ("a", "if x > 3:", "if x > 4:", "killed"),
    ("a", "return x + 0", "return x - 0", "SURVIVED"),  # spare() is not tested: a survivor
    ("a", "def gate(x):", "def gate(x:", "ERROR rc=102"),  # a syntax error is a collection error, not a kill
    ("b", "        if nxt in chain:\n            break\n", "", "killed_memory"),  # the walk never ends on a cycle
    ("b", "chain = [start]", "chain = [start]\n    import time\n    time.sleep(120)", "timeout"),
    ("a", "return 'small'", "return 'big'", "killed"),
]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mutate_ai_passport_under_test", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _project(root: Path, tests: dict[str, str]) -> Path:
    _write(root, {"pytest.ini": "[pytest]\npythonpath = src\n", "src/tinypkg/__init__.py": "",
                  "src/tinypkg/a.py": GATE, "src/tinypkg/b.py": WALK, **tests})
    return root


def _tree(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*.py")) if "__pycache__" not in p.parts}


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, Path]:
    """A fresh copy of the harness module pointed at the tiny package, run from inside it."""
    module = _load()
    project = _project(tmp_path / "proj", TESTS)
    paths = {"a": Path("src/tinypkg/a.py"), "b": Path("src/tinypkg/b.py")}
    monkeypatch.setattr(module, "V", paths["a"])
    monkeypatch.setattr(module, "R", paths["b"])
    monkeypatch.setattr(module, "TESTS", tuple(TESTS))
    monkeypatch.setattr(module, "MUTANTS", [(paths[m], old, new) for m, old, new, _ in MUTANTS])
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    monkeypatch.setattr(module, "TIMEOUT_S", 6)
    monkeypatch.chdir(project)
    return module, project


@pytest.mark.parametrize(("status", "output", "expected"), [
    (100, "", "SURVIVED"),
    (101, "1 failed in 0.1s", "killed"),
    (101, "E   MemoryError", "killed_memory"),
    (102, "Interrupted: 1 error during collection", "ERROR rc=102"),
    (103, "INTERNALERROR", "ERROR rc=103"),
    (104, "usage: pytest", "ERROR rc=104"),
    (105, "no tests ran", "ERROR rc=105"),
    (0, "", "ERROR rc=0"),  # the process ended 0 without pytest finishing: not a survivor
    (1, "Traceback (most recent call last):", "ERROR rc=1"),  # a crash is not a kill
    (-9, "", "ERROR rc=-9"),  # SIGKILL, for one the kernel's OOM killer
    (137, "", "ERROR rc=137"),
    (124, "", "ERROR rc=124"),
])
def test_the_verdict_comes_from_the_launcher_status_alone(
        harness: tuple[ModuleType, Path], status: int, output: str, expected: str) -> None:
    module, _ = harness
    assert module.verdict(status, output) == expected


@pytest.mark.parametrize(("body", "expected"), [
    ("def test_x():\n    assert True\n", "SURVIVED"),
    ("def test_x():\n    assert False\n", "killed"),
    ("def test_x(:\n    pass\n", "ERROR rc=102"),  # collection error
    ("x = 1\n", "ERROR rc=105"),  # no test collected
    ("import os\n\n\ndef test_x():\n    os._exit(0)\n", "ERROR rc=0"),  # the process leaves without a pytest status
    ("def test_x():\n    raise SystemExit(0)\n", "killed"),  # pytest reports it as a failed test
])
def test_each_pytest_ending_through_the_real_launcher(
        harness: tuple[ModuleType, Path], tmp_path: Path, body: str, expected: str) -> None:
    module, _ = harness
    root = tmp_path / "one"
    _write(root, {"test_one.py": body})
    done = module.run_tests(root, timeout=60, tests=("test_one.py",))
    assert module.verdict(done.returncode, done.stdout + done.stderr) == expected


@pytest.mark.parametrize("broken", ["test_a.py", "test_b.py"])
def test_a_collection_error_beside_a_good_test_file_is_never_a_kill(
        harness: tuple[ModuleType, Path], tmp_path: Path, broken: str) -> None:
    """``-x`` makes pytest end 1, the status of a failed test, once a second file is met after a collection error."""
    module, _ = harness
    root = tmp_path / "two"
    good = "def test_x():\n    assert True\n"
    _write(root, {"test_a.py": good, "test_b.py": good, broken: "def test_x(:\n    pass\n"})
    done = module.run_tests(root, timeout=60, tests=("test_a.py", "test_b.py"))
    assert module.verdict(done.returncode, done.stdout + done.stderr) == "ERROR rc=102"


def test_a_mutant_that_allocates_without_bound_stops_at_its_own_cap(
        harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
    module, _ = harness
    root = tmp_path / "runaway"
    _write(root, {"test_run.py": "def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n"})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode, done.stdout + done.stderr) == "killed_memory"


def test_a_cap_too_tight_for_the_real_tests_turns_the_control_red(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, project = harness
    assert module.green(project)
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", 8 << 20)
    assert not module.green(project)
    assert module.main(["--jobs", "2"]) == 2
    assert "CONTROL red" in capsys.readouterr().out


def test_output_that_is_not_utf8_never_raises(harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
    module, _ = harness
    root = tmp_path / "bytes"
    _write(root, {"conftest.py": "import os\n\n\ndef pytest_unconfigure(config):\n    os.write(1, b'\\xff\\xfe\\x80\\n')\n",
                  "test_ok.py": "def test_x():\n    assert True\n"})
    done = module.run_tests(root, timeout=60, tests=("test_ok.py",))
    assert module.verdict(done.returncode, done.stdout + done.stderr) == "SURVIVED"


@pytest.mark.parametrize("jobs", [1, 3, 8])
def test_every_mutant_gets_one_whole_line_and_the_summary_counts_the_lines(
        harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str], jobs: int) -> None:
    module, project = harness
    before = _tree(project)
    assert module.main(["--jobs", str(jobs)]) == 1
    lines = capsys.readouterr().out.splitlines()
    verdicts: dict[int, str] = {}
    for line in lines:
        if line.startswith("MUTANT "):
            found = LINE.match(line)
            assert found, f"a line that is not one whole verdict: {line!r}"
            number = int(found.group(1))
            assert number not in verdicts, f"mutant {number} printed twice"
            verdicts[number] = found.group(2)
    assert verdicts == {n: expected for n, (_, _, _, expected) in enumerate(MUTANTS, 1)}
    summary = SUMMARY.match(lines[-1])
    assert summary, lines[-1]
    total, not_killed, survived, error, timed_out, memory = map(int, summary.groups())
    assert total == len(MUTANTS) == len(verdicts)
    assert (survived, error, timed_out, memory) == (1, 1, 1, 1)
    assert not_killed == survived + error == 2
    assert sum(1 for line in lines if line.startswith("MUTANTS ")) == 1
    assert _tree(project) == before, "the checkout was written"


def test_report_mode_exits_zero_when_every_mutant_has_a_verdict(
        harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness
    assert module.main(["--jobs", "3", "--report"]) == 0
    assert "not_killed=2" in capsys.readouterr().out


def test_a_run_with_no_survivor_and_no_error_exits_zero(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness
    monkeypatch.setattr(module, "MUTANTS", [module.MUTANTS[0], module.MUTANTS[5]])
    assert module.main(["--jobs", "2"]) == 0
    assert "MUTANTS total=2 not_killed=0 survived=0 error=0 timeout=0 killed_memory=0" in capsys.readouterr().out


def test_the_clock_kills_and_the_file_is_put_back(harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
    module, project = harness
    copy = tmp_path / "copy"
    shutil.copytree(project, copy)
    before = _tree(copy)
    assert module.killed_in(copy, str(copy / "src"), 5) == "timeout"
    assert _tree(copy) == before
    assert module.killed_in(copy, str(copy / "src"), 4) == "killed_memory"
    assert _tree(copy) == before


def test_a_worker_that_fails_leaves_no_summary_line(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness

    def broken(root: Path, src: str, number: int) -> str:
        raise RuntimeError(f"disk full on mutant {number}")

    monkeypatch.setattr(module, "killed_in", broken)
    with pytest.raises(RuntimeError, match="disk full"):
        module.main(["--jobs", "2"])
    assert "MUTANTS total" not in capsys.readouterr().out


def test_a_verdict_that_is_none_of_the_known_five_is_a_failure_and_leaves_no_summary_line(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness
    real = module.killed_in

    def silent(root: Path, src: str, number: int) -> str:
        return "" if number == 2 else str(real(root, src, number))

    monkeypatch.setattr(module, "killed_in", silent)
    with pytest.raises(RuntimeError, match="mutant 2"):
        module.main(["--jobs", "2"])
    assert "MUTANTS total" not in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["--jobs", "0"], ["--jobs", "-2"], ["--jobs"], ["--jobs", "two"], ["--job", "4"],
                                  ["--bogus"], ["extra"], ["anchors", "more"]])
def test_a_malformed_command_line_is_a_usage_error(
        harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    module, _ = harness
    with pytest.raises(SystemExit) as stop:
        module.main(argv)
    assert stop.value.code == 2
    assert "MUTANT" not in capsys.readouterr().out


def test_the_anchors_mode_runs_no_test_and_names_a_bad_anchor(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness
    assert module.main(["anchors"]) == 0
    assert f"ANCHORS total={len(MUTANTS)} bad=0" in capsys.readouterr().out
    monkeypatch.setattr(module, "MUTANTS", [*module.MUTANTS, (Path("src/tinypkg/a.py"), "not in the module", "x")])
    assert module.main(["anchors"]) == 1
    out = capsys.readouterr().out
    assert "BAD_ANCHOR 007" in out
    assert "bad=1" in out
    assert "MUTANT " not in out
    assert module.main(["--jobs", "2"]) == 1
    assert "MUTANTS total=7 bad_anchor=1" in capsys.readouterr().out
