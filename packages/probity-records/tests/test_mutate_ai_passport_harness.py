"""The mutation harness of the AI Passport roles (scripts/mutate_ai_passport.py), tested on a tiny package.

The harness decides what counts as a kill, so its own verdicts are held here: a kill is pytest reporting failed tests and
nothing else (a collection error, a crash or a SIGKILL is an ERROR, which is not a kill); a mutant that allocates without
bound stops at its own memory cap, as a labelled kill, and touches no other worker; every mutant gets exactly one whole
verdict line the moment it ends; the checkout is never written; and any failure to get a verdict leaves no summary line.
Each test builds a few-line package under ``tmp_path`` and points the harness at it.
"""

from __future__ import annotations

import ast
import functools
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tomllib
import unittest.mock
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "mutate_ai_passport.py"
LINE = re.compile(
    r"^MUTANT (\d{3}) (killed_memory|killed|SURVIVED|timeout|invalid|ERROR rc=-?\d+): .+$"
)
SUMMARY = re.compile(
    r"^MUTANTS total=(\d+) not_killed=(\d+) survived=(\d+) equivalent=(\d+) stale=(\d+) error=(\d+) timeout=(\d+) "
    r"killed_memory=(\d+) invalid=(\d+)$"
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
    (
        "a",
        "return x + 0",
        "return x - 0",
        "SURVIVED",
    ),  # spare() is not tested: a survivor
    (
        "a",
        "def gate(x):",
        "def gate(x:",
        "invalid",
    ),  # a mutant that does not compile is invalid: never a kill
    (
        "b",
        "        if nxt in chain:\n            break\n",
        "",
        "killed_memory",
    ),  # the walk never ends on a cycle
    (
        "b",
        "chain = [start]",
        "chain = [start]\n    import time\n    time.sleep(120)",
        "timeout",
    ),
    ("a", "return 'small'", "return 'big'", "killed"),
    (
        "a",
        "def gate(x):",
        "import tinypkg_missing_dependency\n\n\ndef gate(x):",
        "ERROR rc=102",
    ),  # compiles, fails to collect
]


def _load(*, real: bool = False) -> ModuleType:
    """A fresh copy of the harness. For a tiny package its reviewed set is emptied (a test that registers an entry
    declares it, through ``_register``); ``real`` keeps the reviewed set of the real registry."""
    spec = importlib.util.spec_from_file_location(
        "mutate_ai_passport_under_test", SCRIPT
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if not real:
        vars(module)["REVIEWED"] = {}
    return module


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _project(root: Path, tests: dict[str, str]) -> Path:
    _write(
        root,
        {
            "pytest.ini": "[pytest]\npythonpath = src\n",
            "src/tinypkg/__init__.py": "",
            "scripts/mutate_ai_passport.equivalent.toml": "equivalent = []\n",  # no mutant is registered, unless a test says so
            "src/tinypkg/a.py": GATE,
            "src/tinypkg/b.py": WALK,
            **tests,
        },
    )
    return root


def _tree(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, Path]:
    """A fresh copy of the harness module pointed at the tiny package, run from inside it."""
    module = _load()
    project = _project(tmp_path / "proj", TESTS)
    paths = {"a": Path("src/tinypkg/a.py"), "b": Path("src/tinypkg/b.py")}
    monkeypatch.setattr(module, "V", paths["a"])
    monkeypatch.setattr(module, "R", paths["b"])
    monkeypatch.setattr(module, "TESTS", tuple(TESTS))
    monkeypatch.setattr(
        module, "MUTANTS", [(paths[m], old, new) for m, old, new, _ in MUTANTS]
    )
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    # The clock must part the sleeping mutant (120 s) from the runaway one, which needs about 4 s to fill its cap on an idle
    # machine: 6 s read the runaway as a timeout on a loaded one. 20 s keeps five times that margin.
    monkeypatch.setattr(module, "TIMEOUT_S", 20)
    monkeypatch.chdir(project)
    return module, project


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (100, "SURVIVED"),
        (101, "killed"),
        (
            110,
            "killed_memory",
        ),  # only the launcher's own status says the memory cap ended the tests
        (102, "ERROR rc=102"),
        (103, "ERROR rc=103"),
        (104, "ERROR rc=104"),
        (105, "ERROR rc=105"),
        (
            0,
            "ERROR rc=0",
        ),  # the process ended 0 without pytest finishing: not a survivor
        (1, "ERROR rc=1"),  # a crash is not a kill
        (-9, "ERROR rc=-9"),  # SIGKILL, for one the kernel's OOM killer
        (137, "ERROR rc=137"),
        (124, "ERROR rc=124"),
        (2**31, "ERROR rc=2147483648"),
        (-(2**31), "ERROR rc=-2147483648"),
    ],
)
def test_the_verdict_comes_from_the_launcher_status_alone(
    harness: tuple[ModuleType, Path], status: int, expected: str
) -> None:
    module, _ = harness
    assert module.verdict(status) == expected
    # main() raises on a label this check refuses, which would end a whole run on one mutant: a SIGKILLed one (-9) included
    assert module._VERDICT.fullmatch(module.verdict(status)), module.verdict(status)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("def test_x():\n    assert True\n", "SURVIVED"),
        ("def test_x():\n    assert False\n", "killed"),
        ("def test_x(:\n    pass\n", "ERROR rc=102"),  # collection error
        ("x = 1\n", "ERROR rc=105"),  # no test collected
        (
            "import os\n\n\ndef test_x():\n    os._exit(0)\n",
            "ERROR rc=0",
        ),  # the process leaves without a pytest status
        (
            "def test_x():\n    raise SystemExit(0)\n",
            "killed",
        ),  # pytest reports it as a failed test
        # F3: the word MemoryError in a failure is text, not exhaustion
        ("def test_x():\n    assert False, 'refuses as MemoryError would'\n", "killed"),
        (
            "def test_x():\n    print('MemoryError')\n    raise AssertionError('MemoryError')\n",
            "killed",
        ),
        (
            (
                "import pytest\n\n\ndef test_x():\n    with pytest.raises(MemoryError):\n        raise MemoryError\n"
                "    assert False\n"
            ),
            "killed",
        ),  # the MemoryError was expected and caught; the failure is an assertion
        # F2: a MemoryError that was expected (xfail) is not the cap's kill; the failure after it is an assertion
        (
            (
                "import pytest\n\n\n@pytest.mark.xfail(raises=MemoryError, strict=True)\ndef test_a():\n    raise MemoryError\n\n\n"
                "def test_b():\n    assert False\n"
            ),
            "killed",
        ),
        # F3: exhaustion in a fixture (the setup phase) and in the test body are both the cap
        (
            (
                "import pytest\n\n\n@pytest.fixture\ndef grow():\n    chain = []\n    while True:\n        chain.append(0)\n\n\n"
                "def test_x(grow):\n    pass\n"
            ),
            "killed_memory",
        ),
        (
            "def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n",
            "killed_memory",
        ),
    ],
)
def test_each_pytest_ending_through_the_real_launcher(
    harness: tuple[ModuleType, Path], tmp_path: Path, body: str, expected: str
) -> None:
    module, _ = harness
    root = tmp_path / "one"
    _write(root, {"test_one.py": body})
    done = module.run_tests(root, timeout=60, tests=("test_one.py",))
    assert module.verdict(done.returncode) == expected


@pytest.mark.parametrize("broken", ["test_a.py", "test_b.py"])
def test_a_collection_error_beside_a_good_test_file_is_never_a_kill(
    harness: tuple[ModuleType, Path], tmp_path: Path, broken: str
) -> None:
    """``-x`` makes pytest end 1, the status of a failed test, once a second file is met after a collection error."""
    module, _ = harness
    root = tmp_path / "two"
    good = "def test_x():\n    assert True\n"
    _write(
        root, {"test_a.py": good, "test_b.py": good, broken: "def test_x(:\n    pass\n"}
    )
    done = module.run_tests(root, timeout=60, tests=("test_a.py", "test_b.py"))
    assert module.verdict(done.returncode) == "ERROR rc=102"


def test_a_mutant_that_allocates_without_bound_stops_at_its_own_cap(
    harness: tuple[ModuleType, Path], tmp_path: Path
) -> None:
    module, _ = harness
    root = tmp_path / "runaway"
    _write(
        root,
        {
            "test_run.py": "def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n"
        },
    )
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == "killed_memory"


# ---- r3: the cap's kill is read the same on every host. After a test meets the cap, the memory it holds stays held (a
# ---- global, or the frame pytest keeps for post-mortem), so pytest's own reporting runs with what is left below the cap,
# ---- and how much that is depends on the allocator and the host. These cases leave no headroom at all, on any host. ----

HELD_RUNAWAY = "HELD = []\n\n\ndef test_x():\n    while True:\n        HELD.append(0)\n"
#: Reporting that needs memory: more than a runaway list can leave below a 256 MiB cap (at most an eighth of the list).
REPORT_NEEDS = "HOLD = []\n\n\ndef pytest_runtest_logreport(report):\n    if report.failed:\n        HOLD.append(bytearray(64 << 20))\n"


#: Where the cap is met. Each of the launcher's three phase wrappers lifts the limit on its own, so each phase needs a case: a
#: wrapper that lost its lift would still read the call phase right and fail only here.
HELD_IN = {
    "global": HELD_RUNAWAY,
    "frame": "def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n",
    "setup": (
        "import pytest\n\nHELD = []\n\n\n@pytest.fixture\ndef grow():\n    while True:\n        HELD.append(0)\n\n\n"
        "def test_x(grow):\n    pass\n"
    ),
    "teardown": (
        "import pytest\n\nHELD = []\n\n\n@pytest.fixture\ndef grow():\n    yield\n    while True:\n        HELD.append(0)\n\n\n"
        "def test_x(grow):\n    pass\n"
    ),
}


@pytest.mark.parametrize("held", list(HELD_IN))
def test_a_kill_at_the_cap_is_read_when_the_report_itself_needs_memory(
    harness: tuple[ModuleType, Path], tmp_path: Path, held: str
) -> None:
    module, _ = harness
    root = tmp_path / "held"
    _write(root, {"conftest.py": REPORT_NEEDS, "test_run.py": HELD_IN[held]})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == "killed_memory", (
        done.stdout[-2000:] + done.stderr[-2000:]
    )


def test_the_reserve_is_never_the_tests_own_memory(
    harness: tuple[ModuleType, Path], tmp_path: Path
) -> None:
    """A test that takes all it can and then stops sees the cap, not the cap plus the reporting reserve."""
    module, _ = harness
    root = tmp_path / "greedy"
    body = (
        "def test_x():\n    held, total = [], 0\n    try:\n        while True:\n"
        "            held.append(bytearray(1 << 20))\n            total += 1 << 20\n    except MemoryError:\n        pass\n"
        f"    del held\n    assert {CAP // 2} < total <= {CAP}, total\n"
    )
    _write(root, {"test_greedy.py": body})
    done = module.run_tests(root, timeout=120, tests=("test_greedy.py",))
    assert module.verdict(done.returncode) == "SURVIVED", done.stdout[-2000:]


def test_a_test_after_an_expected_memory_error_gets_the_cap_not_the_reserve(
    harness: tuple[ModuleType, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An xfail on MemoryError does not stop the run; the next test must again stop at the cap. The reserve is set to twice
    the cap here, so a test that got it would pass the cap whether or not the first test's list is still held."""
    module, _ = harness
    monkeypatch.setattr(module, "MEMORY_RESERVE_BYTES", 2 * CAP)
    root = tmp_path / "xfail"
    body = (
        "import pytest\n\n\n@pytest.mark.xfail(raises=MemoryError, strict=True)\ndef test_a():\n    chain = []\n"
        "    while True:\n        chain.append(0)\n\n\n"
        "def test_b():\n    held, total = [], 0\n    try:\n        while True:\n"
        "            held.append(bytearray(1 << 20))\n            total += 1 << 20\n    except MemoryError:\n        pass\n"
        f"    del held\n    assert total <= {CAP}, total\n"
    )
    _write(root, {"test_two.py": body})
    done = module.run_tests(root, timeout=120, tests=("test_two.py",))
    assert module.verdict(done.returncode) == "SURVIVED", done.stdout[-2000:]


@pytest.mark.parametrize(
    "after", ["os._exit(1)", "os.kill(os.getpid(), signal.SIGKILL)"]
)
def test_a_crash_after_the_cap_is_an_error_not_a_memory_kill(
    harness: tuple[ModuleType, Path], tmp_path: Path, after: str
) -> None:
    """killed_memory is pytest ending 1 on a MemoryError; a process that never lets pytest end is an ERROR."""
    module, _ = harness
    root = tmp_path / "crash"
    conftest = f"import os\nimport signal\n\n\ndef pytest_sessionfinish(session, exitstatus):\n    {after}\n"
    _write(root, {"conftest.py": conftest, "test_run.py": HELD_RUNAWAY})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == (
        "ERROR rc=1" if after.startswith("os._exit") else "ERROR rc=-9"
    )


@pytest.mark.parametrize(
    ("raised", "expected"),
    [
        (
            "RuntimeError('a plugin fails')",
            "ERROR rc=103",
        ),  # pytest ends 3: an internal error
        ("KeyboardInterrupt()", "ERROR rc=102"),  # pytest ends 2: interrupted
    ],
)
def test_a_pytest_that_ends_other_than_1_after_a_cap_kill_is_an_error_not_a_memory_kill(
    harness: tuple[ModuleType, Path], tmp_path: Path, raised: str, expected: str
) -> None:
    """killed_memory is pytest ending 1 on a MemoryError. A plugin that fails while it reports the kill ends pytest with
    another status, and that run proved nothing about the tests: the memory flag alone must never make it a kill."""
    module, _ = harness
    root = tmp_path / "reporting-fails"
    conftest = f"def pytest_runtest_logreport(report):\n    if report.failed:\n        raise {raised}\n"
    _write(root, {"conftest.py": conftest, "test_run.py": HELD_RUNAWAY})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == expected, (
        done.stdout[-2000:] + done.stderr[-2000:]
    )


def test_no_test_runs_after_one_ends_at_the_cap(
    harness: tuple[ModuleType, Path], tmp_path: Path
) -> None:
    """The launcher stops at the first failure (-x). Past a cap kill the limit is the cap plus the reporting reserve, so a
    test that ran then would take the reserve as its own memory (the reserve is never a test's own memory)."""
    module, _ = harness
    root = tmp_path / "after-the-cap"
    after = "def test_after():\n    open('ran-after-the-cap', 'w').close()\n"
    _write(root, {"test_run.py": HELD_RUNAWAY + "\n\n" + after})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == "killed_memory", (
        done.stdout[-2000:] + done.stderr[-2000:]
    )
    assert not (root / "ran-after-the-cap").exists(), (
        "a test ran after the one that met the cap"
    )


def test_a_cap_too_tight_for_the_real_tests_turns_the_control_red(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    assert module.green(project)
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", 8 << 20)
    assert not module.green(project)
    assert module.main(["--jobs", "2"]) == 2
    assert "CONTROL red" in capsys.readouterr().out


def test_output_that_is_not_utf8_never_raises(
    harness: tuple[ModuleType, Path], tmp_path: Path
) -> None:
    module, _ = harness
    root = tmp_path / "bytes"
    _write(
        root,
        {
            "conftest.py": "import os\n\n\ndef pytest_unconfigure(config):\n    os.write(1, b'\\xff\\xfe\\x80\\n')\n",
            "test_ok.py": "def test_x():\n    assert True\n",
        },
    )
    done = module.run_tests(root, timeout=60, tests=("test_ok.py",))
    assert module.verdict(done.returncode) == "SURVIVED"


@pytest.mark.parametrize("jobs", [1, 3, 8])
def test_every_mutant_gets_one_whole_line_and_the_summary_counts_the_lines(
    harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str], jobs: int
) -> None:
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
    (
        total,
        not_killed,
        survived,
        equivalent,
        stale,
        error,
        timed_out,
        memory,
        invalid,
    ) = map(int, summary.groups())
    assert total == len(MUTANTS) == len(verdicts)
    assert (survived, equivalent, stale, error, timed_out, memory, invalid) == (
        1,
        0,
        0,
        1,
        1,
        1,
        1,
    )
    assert not_killed == survived + error + invalid == 3
    assert lines[-1].startswith(f"MUTANTS total={total} not_killed={not_killed} "), (
        "the prefix a lander reads"
    )
    assert sum(1 for line in lines if line.startswith("MUTANTS ")) == 1
    assert _tree(project) == before, "the checkout was written"


def test_report_mode_exits_zero_when_every_mutant_has_a_verdict(
    harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    module, _ = harness
    assert module.main(["--jobs", "3", "--report"]) == 0
    assert "not_killed=3" in capsys.readouterr().out


def test_a_run_with_no_survivor_and_no_error_exits_zero(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, _ = harness
    monkeypatch.setattr(module, "MUTANTS", [module.MUTANTS[0], module.MUTANTS[5]])
    assert module.main(["--jobs", "2"]) == 0
    assert (
        "MUTANTS total=2 not_killed=0 survived=0 equivalent=0 stale=0 error=0 timeout=0 killed_memory=0 invalid=0"
        in capsys.readouterr().out
    )


def test_the_clock_kills_and_the_file_is_put_back(
    harness: tuple[ModuleType, Path], tmp_path: Path
) -> None:
    module, project = harness
    copy = tmp_path / "copy"
    shutil.copytree(project, copy)
    before = _tree(copy)
    assert module.killed_in(copy, str(copy / "src"), 5) == "timeout"
    assert _tree(copy) == before
    assert module.killed_in(copy, str(copy / "src"), 4) == "killed_memory"
    assert module.killed_in(copy, str(copy / "src"), 3) == "invalid"
    assert _tree(copy) == before


def test_a_worker_that_fails_leaves_no_summary_line(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, _ = harness

    def broken(root: Path, src: str, number: int) -> str:
        raise RuntimeError(f"disk full on mutant {number}")

    monkeypatch.setattr(module, "killed_in", broken)
    with pytest.raises(RuntimeError, match="disk full"):
        module.main(["--jobs", "2"])
    assert "MUTANTS total" not in capsys.readouterr().out


def test_a_verdict_that_is_none_of_the_known_labels_is_a_failure_and_leaves_no_summary_line(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, _ = harness
    real = module.killed_in

    def silent(root: Path, src: str, number: int) -> str:
        return "" if number == 2 else str(real(root, src, number))

    monkeypatch.setattr(module, "killed_in", silent)
    with pytest.raises(RuntimeError, match="mutant 2"):
        module.main(["--jobs", "2"])
    assert "MUTANTS total" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["--jobs", "0"],
        ["--jobs", "-2"],
        ["--jobs"],
        ["--jobs", "two"],
        ["--job", "4"],
        ["--bogus"],
        ["extra"],
        ["anchors", "more"],
    ],
)
def test_a_malformed_command_line_is_a_usage_error(
    harness: tuple[ModuleType, Path],
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    module, _ = harness
    with pytest.raises(SystemExit) as stop:
        module.main(argv)
    assert stop.value.code == 2
    assert "MUTANT" not in capsys.readouterr().out


def test_the_anchors_mode_runs_no_test_and_names_a_bad_anchor(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, _ = harness
    assert module.main(["anchors"]) == 0
    assert f"ANCHORS total={len(MUTANTS)} bad=0" in capsys.readouterr().out
    monkeypatch.setattr(
        module,
        "MUTANTS",
        [*module.MUTANTS, (Path("src/tinypkg/a.py"), "not in the module", "x")],
    )
    assert module.main(["anchors"]) == 1
    out = capsys.readouterr().out
    assert "BAD_ANCHOR 008" in out
    assert "bad=1" in out
    assert "MUTANT " not in out
    assert module.main(["--jobs", "2"]) == 1
    assert "MUTANTS total=8 bad_anchor=1" in capsys.readouterr().out


# ---- r2: the control runs where the mutants run (F1), a mutant that does not compile is no kill (F2), the memory label
# ---- comes from the launcher (F3, tested above through the real launcher), and the checkout is never written (F4) ----

SPARE = (
    "a",
    "return x + 0",
    "return x - 0",
)  # spare() is untested: the verdict of this mutant is SURVIVED


def _only(
    monkeypatch: pytest.MonkeyPatch,
    module: ModuleType,
    mutants: list[tuple[str, str, str]],
) -> None:
    paths = {"a": Path("src/tinypkg/a.py"), "b": Path("src/tinypkg/b.py")}
    monkeypatch.setattr(
        module, "MUTANTS", [(paths[m], old, new) for m, old, new in mutants]
    )


@pytest.mark.parametrize("where", ["outside-the-package", "inside-dot-git"])
def test_a_test_that_fails_only_in_the_worker_copy_stops_the_run_and_is_never_a_kill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    where: str,
) -> None:
    """The mutants run in a copy without .git, elsewhere on disk: a test that holds in the checkout and fails there would
    make every mutant a kill. The control in each copy turns that into one clear error."""
    module = _load()
    repo = tmp_path / "repo"
    project = repo / "proj"
    if where == "outside-the-package":
        _write(repo, {"shared.txt": "x"})
        probe = "(Path(__file__).resolve().parents[2] / 'shared.txt').exists()"
    else:
        _write(project, {".git/marker": "x"})
        probe = "(Path(__file__).resolve().parents[1] / '.git' / 'marker').exists()"
    body = f"from pathlib import Path\nfrom tinypkg.a import gate\n\n\ndef test_gate():\n    assert {probe}\n    assert gate(4) == 'big'\n"
    _project(
        project,
        {
            "tests/test_a.py": body,
            "tests/test_b.py": "def test_b():\n    assert True\n",
        },
    )
    monkeypatch.setattr(module, "V", Path("src/tinypkg/a.py"))
    monkeypatch.setattr(module, "R", Path("src/tinypkg/b.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py", "tests/test_b.py"))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    monkeypatch.setattr(module, "TIMEOUT_S", 30)
    _only(monkeypatch, module, [SPARE, ("a", "if x > 3:", "if x > 4:")])
    monkeypatch.chdir(project)
    assert module.green(project), (
        "green in the checkout: the probe means nothing otherwise"
    )
    capsys.readouterr()
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert "CONTROL red" in out, out
    assert "MUTANT " not in out, out
    assert "MUTANTS " not in out, out
    assert module.main(["--jobs", "2", "--report"]) == 2


def test_a_control_that_fails_in_one_worker_copy_only_stops_the_run_and_names_the_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _load()
    project = _project(
        tmp_path / "proj",
        {
            "tests/test_a.py": "from pathlib import Path\n\n\ndef test_a():\n    assert 'w1' not in Path(__file__).parts\n",
            "tests/test_b.py": "def test_b():\n    assert True\n",
        },
    )
    for name, value in (("V", "a"), ("R", "b")):
        monkeypatch.setattr(module, name, Path(f"src/tinypkg/{value}.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py", "tests/test_b.py"))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    # Three distinct survivors of spare(): the harness refuses two mutants with one identity before any control runs.
    _only(
        monkeypatch,
        module,
        [
            SPARE,
            ("a", "return x + 0", "return x * 1"),
            ("a", "return x + 0", "return 0 + x"),
        ],
    )
    monkeypatch.chdir(project)
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert "CONTROL red in" in out
    assert "w1" in out
    assert "MUTANT" not in out
    assert module.main(["--jobs", "1", "--report"]) == 0, (
        "one copy only: every control is green and the run goes on"
    )
    assert "MUTANTS total=3 not_killed=3 survived=3" in capsys.readouterr().out


def test_the_control_runs_with_each_workers_own_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The control and the mutants share one environment: no bytecode written, the copy's own src first on the path."""
    module = _load()
    body = (
        "import os\nimport sys\nfrom pathlib import Path\n\n\ndef test_env():\n"
        "    assert os.environ['PYTHONDONTWRITEBYTECODE'] == '1' and sys.dont_write_bytecode\n"
        "    first = os.environ['PYTHONPATH'].split(os.pathsep)[0]\n"
        "    assert Path(first).resolve() == Path(__file__).resolve().parents[1] / 'src'\n"
        "    assert '' not in os.environ['PYTHONPATH'].split(os.pathsep), 'an empty entry is the current directory'\n"
    )
    project = _project(tmp_path / "proj", {"tests/test_a.py": body})
    monkeypatch.setattr(module, "V", Path("src/tinypkg/a.py"))
    monkeypatch.setattr(module, "R", Path("src/tinypkg/b.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py",))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    _only(monkeypatch, module, [SPARE])
    monkeypatch.chdir(project)
    assert module.main(["--jobs", "2", "--report"]) == 0
    assert "MUTANT 001 SURVIVED" in capsys.readouterr().out


def test_a_control_that_never_ends_is_red_not_a_hang(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    _write(
        project,
        {"tests/test_a.py": "import time\n\n\ndef test_a():\n    time.sleep(60)\n"},
    )
    monkeypatch.setattr(module, "TIMEOUT_S", 3)
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert "CONTROL red" in out
    assert "MUTANT " not in out


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("def gate(x):", "def gate(x:"),  # a syntax error
        (
            "    return 'small'",
            "  return 'small'",
        ),  # an indentation error: a dedent to no outer level
        (
            "        return 'big'",
            "    return 'big'",
        ),  # an indentation error: the if has no indented block
        ("def gate(x):", "def gate(x):\x00"),  # a NUL byte in the source
        ("    return 'small'", "return 'small'"),  # the body leaves its function
        (
            "def gate(x):",
            "def gate(x):\n" + " " * 4 + "(" * 5000,
        ),  # a parser limit: nested to the stack's end
    ],
)
def test_a_mutant_that_does_not_compile_is_invalid_even_when_the_tests_import_lazily(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    old: str,
    new: str,
) -> None:
    """A syntax error met only at test time fails a test, and a failed test reads as a kill: it must never reach pytest."""
    # The premise of each case, held here so a case that compiles (r2 had one: a deeper indent is a valid block, so that
    # mutant was an equivalent one and SURVIVED is right for it) can never pass as an invalid one again.
    assert GATE.count(old) == 1
    with pytest.raises((SyntaxError, ValueError)):
        compile(GATE.replace(old, new), "a.py", "exec", dont_inherit=True)
    module = _load()
    body = "def test_gate():\n    from tinypkg.a import gate\n    assert gate(4) == 'big'\n"
    project = _project(
        tmp_path / "proj",
        {
            "tests/test_a.py": body,
            "tests/test_b.py": "def test_b():\n    assert True\n",
        },
    )
    monkeypatch.setattr(module, "V", Path("src/tinypkg/a.py"))
    monkeypatch.setattr(module, "R", Path("src/tinypkg/b.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py", "tests/test_b.py"))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    _only(monkeypatch, module, [("a", old, new)])
    monkeypatch.chdir(project)
    before = _tree(project)
    assert module.main(["--jobs", "1"]) == 1, "an invalid mutant counts as not killed"
    out = capsys.readouterr().out
    assert "MUTANT 001 invalid:" in out, out
    assert "MUTANT 001 killed" not in out
    assert (
        "not_killed=1 survived=0 equivalent=0 stale=0 error=0 timeout=0 killed_memory=0 invalid=1"
        in out
    )
    assert _tree(project) == before


def test_a_failed_test_whose_text_names_memoryerror_keeps_the_plain_kill_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _load()
    body = "from tinypkg.a import gate\n\n\ndef test_gate():\n    assert gate(4) == 'big', 'refuses as MemoryError would'\n"
    project = _project(tmp_path / "proj", {"tests/test_a.py": body})
    monkeypatch.setattr(module, "V", Path("src/tinypkg/a.py"))
    monkeypatch.setattr(module, "R", Path("src/tinypkg/b.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py",))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    _only(monkeypatch, module, [("a", "if x > 3:", "if x > 4:")])
    monkeypatch.chdir(project)
    assert module.main(["--jobs", "1"]) == 0
    out = capsys.readouterr().out
    assert "MUTANT 001 killed:" in out, out
    assert "killed_memory=0" in out


def test_the_checkout_gets_no_bytecode_from_the_control_or_the_run(
    harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    module, project = harness
    before = _tree(project)
    assert module.green(project)
    assert module.main(["--jobs", "2", "--report"]) == 0
    capsys.readouterr()
    assert not list(project.rglob("__pycache__")), (
        "the control wrote bytecode into the checkout"
    )
    assert not list(project.rglob("*.pyc"))
    assert _tree(project) == before, (
        "the checkout was written (every file, bytecode and caches included)"
    )


@pytest.mark.parametrize("old", ["return", "x"])
def test_a_target_that_is_in_its_module_twice_is_a_bad_anchor(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    old: str,
) -> None:
    module, _ = harness
    monkeypatch.setattr(module, "MUTANTS", [(Path("src/tinypkg/a.py"), old, old + "0")])
    assert module.main(["anchors"]) == 1
    assert "BAD_ANCHOR 001" in capsys.readouterr().out


def test_every_mutant_of_the_real_corpus_compiles() -> None:
    """The census of the real 388: none of them may be invalid, or the closing run would carry a mutant that can never be
    killed by a test."""
    module = _load()
    package = SCRIPT.parents[1]
    assert len(module.MUTANTS) == 388, (
        "the closing run's lander pins 388; a mutant deleted here must fail a test as well"
    )
    bad = []
    for number, (path, old, new) in enumerate(module.MUTANTS, 1):
        text = (package / path).read_text(encoding="utf-8")
        assert text.count(old) == 1, (
            f"mutant {number:03d}: the target is not in {path} exactly once"
        )
        try:
            compile(text.replace(old, new), str(path), "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as err:
            bad.append(f"{number:03d} {path.name}: {err}")
    assert not bad, bad


# ---- the registry of equivalent mutants: a listing is never taken on trust --------------------------------------------------
# Each case builds its registry with the harness's own ``entry_text`` (the code behind ``equivalents --print``), so no digest
# is typed here; the cases then break one thing at a time.

REGISTRY_TOML = "scripts/mutate_ai_passport.equivalent.toml"
WITNESS_PY = "scripts/mutate_ai_passport_witnesses.py"
WITNESS_OK = "def w1_holds():\n    assert len('ab') == 2\n\n\ndef w2_holds():\n    assert len('abc') == 3\n"
REASON = "the two read the same"


def _register(
    module: ModuleType,
    project: Path,
    numbers: list[int],
    *,
    klass: str = "algebraic",
    premises: tuple[str, ...] = (),
    dists: tuple[str, ...] = (),
    helpers: tuple[str, ...] = (),
    witness: str | None = None,
    witnesses: str = WITNESS_OK,
) -> str:
    """Write a registry holding the entries of mutants ``numbers`` (of the module's MUTANTS now), and a witness module.
    Each entry has its own witness: ``witness`` for a single entry, else ``w<k>_holds`` for the k-th."""
    ids = module.identities(project)
    text = (
        "\n".join(
            module.entry_text(
                project,
                ids,
                n,
                klass=klass,
                reason=REASON,
                premises=list(premises),
                dists=list(dists),
                helpers=list(helpers),
                witness=witness or f"w{k}_holds",
            )
            for k, n in enumerate(numbers, 1)
        )
        or "equivalent = []\n"
    )
    _write(project, {REGISTRY_TOML: text, WITNESS_PY: witnesses})
    _review(module, project, numbers)
    return text


def _review(module: ModuleType, project: Path, numbers: list[int]) -> None:
    """Declare the entries of mutants ``numbers`` reviewed as they now stand in the registry (identity and whole-entry
    digest): the harness admits a registry of exactly its reviewed set. A number with no entry is pinned to a digest no
    entry has."""
    ids = module.identities(project)
    entries, why = module.load_registry(project)
    found = (
        {}
        if why
        else {module._key(entry): module.entry_digest(entry) for entry in entries}
    )
    keys = [":".join(ids[n - 1][:4]) for n in numbers]
    vars(module)["REVIEWED"] = {key: found.get(key, "0" * 64) for key in keys}
    vars(module)["REVIEWED_WITNESSES"] = (
        module.witness_digest(project) or "0" * 64
    )  # the witness module is reviewed as it stands


def _refused_for(
    module: ModuleType,
    capsys: pytest.CaptureFixture[str],
    reason: str,
    argvs: tuple[list[str], ...] = (["--jobs", "1"], ["anchors"]),
) -> None:
    """Each run of ``argvs`` exits 2 with no mutant line, and says ``reason``: a refusal for another cause is no proof."""
    for argv in argvs:
        code = module.main(argv)
        out = capsys.readouterr().out
        assert code == 2 and _no_mutant_line(out) and reason in out, (
            argv,
            code,
            out[-800:],
        )


def _static(module: ModuleType, project: Path) -> Any:
    return module.check_registry(project, module.identities(project))


def test_a_registered_survivor_counts_as_equivalent_not_as_not_killed(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE, ("a", "if x > 3:", "if x > 4:")])
    _register(module, project, [1])
    assert module.main(["--jobs", "2"]) == 0
    out = capsys.readouterr().out
    assert "MUTANT 001 SURVIVED" in out, (
        "the verdict line is the launcher's, whatever the registry says"
    )
    assert "EQUIVALENT 001 algebraic spare" in out
    assert "REGISTRY entries=1 orphan=0 drift=0 witness_red=0" in out
    summary = SUMMARY.match(out.splitlines()[-1])
    assert summary and [int(x) for x in summary.groups()] == [2, 0, 1, 1, 0, 0, 0, 0, 0]
    assert out.index("EQUIVALENT 001") > out.index("MUTANT 002"), (
        "equivalents are printed after every verdict"
    )


@pytest.mark.parametrize(
    ("number", "verdict"),
    [
        (1, "killed"),
        (3, "invalid"),
        (4, "killed_memory"),
        (5, "timeout"),
        (7, "ERROR rc=102"),
    ],
)
def test_a_registered_mutant_that_is_not_a_survivor_is_stale_and_counted_as_not_killed(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    number: int,
    verdict: str,
) -> None:
    module, project = harness
    _only(monkeypatch, module, [MUTANTS[number - 1][:3]])
    _register(module, project, [1])
    assert module.main(["--jobs", "1", "--report"]) == 0
    out = capsys.readouterr().out
    assert f"EQUIVALENT_STALE 001 {verdict}" in out
    assert "EQUIVALENT 001" not in out
    summary = SUMMARY.match(out.splitlines()[-1])
    assert summary
    total, not_killed, survived, equivalent, stale, *_ = (
        int(x) for x in summary.groups()
    )
    assert (total, not_killed, survived, equivalent, stale) == (1, 1, 0, 0, 1)


def test_a_stale_entry_ends_the_run_red_without_report(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    _only(monkeypatch, module, [("a", "if x > 3:", "if x > 4:")])
    _register(module, project, [1])
    assert module.main(["--jobs", "1"]) == 1
    assert "EQUIVALENT_STALE 001 killed" in capsys.readouterr().out


def test_an_entry_that_names_no_mutant_stops_the_run(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    text = _register(module, project, [1])
    (project / REGISTRY_TOML).write_text(
        re.sub(
            r'after = "(.)',
            lambda m: 'after = "' + ("0" if m[1] != "0" else "1"),
            text,
            count=1,
        )
    )
    for argv in (["--jobs", "1"], ["--jobs", "1", "--report"], ["anchors"]):
        assert module.main(argv) == 2
        out = capsys.readouterr().out
        assert (
            "EQUIVALENT_ORPHAN" in out
            and "MUTANT " not in out
            and "MUTANTS " not in out
        ), out


def test_a_reformat_keeps_the_identity_and_a_change_of_meaning_does_not(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1])
    source = project / "src/tinypkg/a.py"
    original = source.read_text()
    source.write_text(
        original.replace("return x + 0", "return (  x   +   0  )  # spare")
    )
    _only(
        monkeypatch, module, [("a", "return (  x   +   0  )", "return (  x   -   0  )")]
    )
    checked = _static(module, project)
    assert (checked.orphan, checked.drift, len(checked.entries)) == (0, 0, 1)
    source.write_text(original.replace("return x + 0", "return x + 1"))
    _only(monkeypatch, module, [("a", "return x + 1", "return x - 1")])
    assert _static(module, project).orphan == 1


def test_a_changed_premise_is_drift_and_a_docstring_edit_is_not(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(
        module, project, [1], premises=("src/tinypkg/a.py:gate",), dists=("pytest",)
    )
    source = project / "src/tinypkg/a.py"
    original = source.read_text()
    assert _static(module, project).drift == 0
    source.write_text(
        original.replace(
            "def gate(x):\n", 'def gate(x):\n    """A docstring."""\n    # a comment\n'
        )
    )
    assert _static(module, project).drift == 0
    for edit in (
        original.replace("if x > 3:", "if x > 5:"),
        original.replace("def gate(x):", "def other(x):"),
    ):
        source.write_text(edit)
        checked = _static(module, project)
        assert (
            checked.drift == 1
            and "EQUIVALENT_DRIFT 001 src/tinypkg/a.py:gate" in checked.lines
        )
    source.write_text(original.replace("def spare(x):", "def spare(x):\n    y = 0"))
    assert _static(module, project).drift == 1, (
        "the function that holds the mutation is a premise of its own"
    )
    source.write_text(original)
    registry = project / REGISTRY_TOML
    registry.write_text(
        registry.read_text().replace(
            f'version = "{importlib.metadata.version("pytest")}"', 'version = "0.0.0"'
        )
    )
    assert _static(module, project).drift == 1


CALLERS = {
    "direct": "from .a import gate\n\n\ndef use(x):\n    return gate(x)\n",
    "reference": "from .a import gate\n\nHOOKS = [gate]\n",
    "alias": "from .a import gate as g\n\n\ndef use(x):\n    return g(x)\n",
    "attribute": "from . import a\n\n\ndef use(x):\n    return a.gate(x)\n",
    "same-named": "def gate(x):\n    return x\n\n\ndef use(x):\n    return gate(x)\n",
    "string": "import importlib\n\n\ndef use(x):\n    return getattr(importlib.import_module('tinypkg.a'), 'gate')(x)\n",
    "import-only": "from .a import gate as unused\n",
}


@pytest.mark.parametrize("kind", list(CALLERS))
def test_a_new_caller_of_a_precondition_helper_is_drift(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "from .a import gate\n\n\ndef first(x):\n    return gate(x)\n"
        },
    )
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], klass="caller-precondition", helpers=("gate",))
    assert module.callers(project, "gate") == ["c:<module>", "c:first"]
    assert _static(module, project).drift == 0
    _write(project, {"src/tinypkg/d.py": CALLERS[kind]})
    checked = _static(module, project)
    assert checked.drift == 1 and "EQUIVALENT_DRIFT 001 callsites gate" in checked.lines


def test_a_witness_that_holds_only_in_the_checkout_stops_the_run(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/here.py": "from pathlib import Path\n\n\ndef parts():\n    return Path(__file__).parts\n"
        },
    )
    _only(monkeypatch, module, [SPARE])
    here = "from tinypkg import here\n\n\ndef w1_holds():\n    assert 'w1' not in here.parts()\n"
    _register(module, project, [1], witnesses=here)
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert (
        "WITNESS red w1_holds" in out and "MUTANT " not in out and "MUTANTS " not in out
    )
    assert module.main(["--jobs", "1", "--report"]) == 0, (
        "one copy only: the witness holds and the run goes on"
    )


_BODY = "def w1_holds():\n"
VACUOUS = {
    "assert-behind-an-empty-for": _BODY
    + "    for _ in ():\n        assert len('ab') == 3\n",
    "assert-behind-an-empty-range": _BODY
    + "    for _ in range(0):\n        assert len('ab') == 3\n",
    "assert-behind-a-local-iterable": _BODY
    + "    xs = ()\n    for _ in xs:\n        assert len('ab') == 3\n",
    "assert-behind-an-empty-top-level-literal": "E = ()\n\n\n"
    + _BODY
    + "    for _ in E:\n        assert len('ab') == 3\n",
    "assert-behind-a-product-of-an-empty": (
        "import itertools\n\n\n"
        + _BODY
        + "    for _ in itertools.product(()):\n        assert len('ab') == 3\n"
    ),
    "assert-behind-a-shadowed-range": _BODY
    + "    def range(n):\n        return ()\n\n    for _ in range(5):\n        assert len('ab') == 3\n",
    "assert-after-a-continue": _BODY
    + "    for _ in (1,):\n        if len('a') == 1:\n            continue\n        assert len('ab') == 3\n",
    "assert-of-a-bare-builtin": _BODY + "    assert len\n",
    "assert-of-a-generator": _BODY + "    assert (x for x in ())\n",
    "assert-of-an-f-string": _BODY + "    assert f\"x{len('')}\"\n",
    "assert-or-a-constant": _BODY + "    assert len('ab') == 3 or 1\n",
    "assert-of-a-display": _BODY + "    assert [len('ab') == 3]\n",
    "assert-of-an-always-truthy-call": _BODY + "    assert repr(len('ab') == 3)\n",
    "assert-through-a-local-alias": _BODY
    + "    f = repr\n    assert f(len('ab') == 3)\n",
    "assert-through-a-shadowed-builtin": _BODY
    + "    len = repr\n    assert len('ab')\n",
    "assert-all-of-an-empty-generator": _BODY
    + "    assert all(len('ab') == 3 for _ in ())\n",
    "assert-of-an-unbound-method": _BODY + "    assert 'ab'.startswith\n",
    "assert-not-a-false-constant": _BODY + "    assert not False\n",
}


@pytest.mark.parametrize(
    ("witnesses", "name", "expect"),
    [
        (
            "def w1_holds():\n    assert False, 'it does not'\n",
            "w1_holds",
            "WITNESS red w1_holds",
        ),
        (
            "def w1_holds():\n    raise AssertionError('it does not')\n",
            "w1_holds",
            "WITNESS red w1_holds",
        ),
        # an import off the witness grammar's table is refused before it runs (a first-party one that fails to import is the
        # dependency-failure test's case)
        (
            "import no_such_module_here\n\n\ndef w1_holds():\n    assert len('ab') == 2\n",
            "w1_holds",
            "REGISTRY bad",
        ),
        (
            "def w1_holds():\n    pass\n",
            "w1_holds",
            "REGISTRY bad",
        ),  # a witness that asserts nothing
        (
            WITNESS_OK,
            "w3_missing",
            "REGISTRY bad",
        ),  # a witness that is no function of the module
        ("w1_holds = 1\n", "w1_holds", "REGISTRY bad"),
        # a witness that asserts nothing it always reaches: a constant truth, a dead branch, a nested def, a swallowed failure
        ("def w1_holds():\n    assert True\n", "w1_holds", "REGISTRY bad"),
        (
            "def w1_holds():\n    if False:\n        assert 1 == 2\n",
            "w1_holds",
            "REGISTRY bad",
        ),
        (
            "def w1_holds():\n    def inner():\n        assert False\n    return None\n",
            "w1_holds",
            "REGISTRY bad",
        ),
        (
            "def w1_holds():\n    try:\n        assert False\n    except AssertionError:\n        pass\n",
            "w1_holds",
            "REGISTRY bad",
        ),
        # round 5: each is admitted by every check of the witness grammar but the one its id names
        pytest.param(
            "def w1_holds():\n    if False:\n        assert len('ab') == 3\n",
            "w1_holds",
            "REGISTRY bad",
            id="an-assert-behind-an-if-is-not-reached",
        ),
        pytest.param(
            "X = 1\n\n\ndef w1_holds():\n    global X\n    X = 2\n    assert len('ab') == 2\n",
            "w1_holds",
            "REGISTRY bad",
            id="global-in-the-witness-module",
        ),
        pytest.param(
            "def w1_holds():\n    assert (lambda: 1)() == 1\n",
            "w1_holds",
            "REGISTRY bad",
            id="node-off-the-table",
        ),
        pytest.param(
            "def w1_holds():\n    print('WITNESS ok w1_holds')\n    assert len('ab') == 2\n",
            "w1_holds",
            "REGISTRY bad",
            id="builtin-off-the-table",
        ),
        pytest.param(
            "def w1_holds():\n    assert type('S', (), {'a': 1}) is not None\n",
            "w1_holds",
            "REGISTRY bad",
            id="type-of-three-arguments",
        ),
        pytest.param(
            "import json\n\n\ndef w1_holds():\n    assert len((json,)) == 1\n",
            "w1_holds",
            "REGISTRY bad",
            id="a-module-used-as-a-value",
        ),
        pytest.param(
            "X = {'a': 1}\n\n\ndef w1_holds():\n    X['a'] = 2\n    assert len('ab') == 2\n",
            "w1_holds",
            "REGISTRY bad",
            id="a-store-into-a-top-level-literal",
        ),
        pytest.param(
            "import ast\n\n\ndef w1_holds():\n    node = ast.Constant(1)\n    node.value = 2\n    assert node.value == 2\n",
            "w1_holds",
            "REGISTRY bad",
            id="a-store-into-an-attribute",
        ),
        pytest.param(
            "X = 1\n\n\ndef w1_holds():\n    X = 2\n    assert X == 2\n",
            "w1_holds",
            "REGISTRY bad",
            id="a-top-level-name-bound-again-in-a-def",
        ),
        pytest.param(
            "def w1_holds():\n    assert len.__self__\n",
            "w1_holds",
            "REGISTRY bad",
            id="a-dunder-of-a-value",
        ),
        # F5 (round 6): a witness that can pass without checking, each by the one fact its id names
        *(
            pytest.param(text, "w1_holds", "REGISTRY bad", id=name)
            for name, text in VACUOUS.items()
        ),
        pytest.param(
            "import inspect\n\n\ndef w1_holds():\n    assert inspect.currentframe() is not None\n",
            "w1_holds",
            "REGISTRY bad",
            id="stdlib-attribute-off-the-table",
        ),
        pytest.param(
            "import contextlib\n\n\ndef w1_holds():\n    with contextlib.ExitStack() as stack:\n"
            "        stack.push(lambda *exc: True)\n        assert len('ab') == 3\n",
            "w1_holds",
            "REGISTRY bad",
            id="swallowed-by-an-exitstack",
        ),
        pytest.param(
            "def w1_holds():\n    with type('S', (), {'__enter__': lambda s: s, '__exit__': lambda s, *a: True})():\n"
            "        assert len('ab') == 3\n",
            "w1_holds",
            "REGISTRY bad",
            id="swallowed-by-a-built-context",
        ),
    ],
)
def test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    witnesses: str,
    name: str,
    expect: str,
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], witness=name, witnesses=witnesses)
    for argv in (["--jobs", "1"], ["anchors"]):
        assert module.main(argv) == 2
        out = capsys.readouterr().out
        assert expect in out and "MUTANT " not in out and "MUTANTS " not in out, out


def _without(key: str) -> Callable[[str], str]:
    return lambda text: re.sub(rf"^{key} = .*\n", "", text, flags=re.MULTILINE)


def _first_before(edit: Callable[[str], str]) -> Callable[[str], str]:
    """The registry text with ``edit`` applied to the hex of its first ``before`` digest."""

    def spell(match: re.Match[str]) -> str:
        return f'before = "{edit(match.group(1))}"'

    return lambda text: re.sub(r'before = "([0-9a-f]+)"', spell, text, count=1)


MALFORMED: dict[str, Callable[[str], str]] = {
    "bad-toml": lambda text: "equivalent = [",
    "another-table": lambda text: "x = 1\n",
    "unknown-key": lambda text: text + "extra = 1\n",
    "missing-field": _without("reason"),
    "missing-holder": _without("holder"),
    "wrong-type": lambda text: text.replace(f'reason = "{REASON}"', "reason = 5"),
    "unknown-class": lambda text: text.replace(
        'class = "algebraic"', 'class = "magic"'
    ),
    "short-digest": _first_before(lambda digest: digest[:-1]),
    "upper-case-digest": _first_before(str.upper),
    "empty-reason": lambda text: text.replace(f'reason = "{REASON}"', 'reason = ""'),
    "witness-not-a-name": lambda text: text.replace(
        'witness = "w1_holds"', 'witness = "w1 holds"'
    ),
    "duplicate-identity": lambda text: text + "\n" + text,
    "precondition-without-callsites": lambda text: text.replace(
        'class = "algebraic"', 'class = "caller-precondition"'
    ),
    "callsites-without-precondition": lambda text: (
        text + 'callsites = { "gate" = ["a:use"] }\n'
    ),
    "empty-callsites": lambda text: (
        text.replace('class = "algebraic"', 'class = "caller-precondition"')
        + 'callsites = { "gate" = [] }\n'
    ),
    "premise-of-neither-shape": lambda text: text.replace(
        "premises = [\n]", "premises = [{ path = 'a.py' }]"
    ),
    "premises-not-an-array": lambda text: text.replace(
        "premises = [\n]", "premises = 1"
    ),
}


@pytest.mark.parametrize("how", list(MALFORMED))
def test_a_malformed_registry_is_never_an_empty_one(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    text = _register(module, project, [1])
    (project / REGISTRY_TOML).write_text(MALFORMED[how](text))
    for argv in (["--jobs", "1"], ["anchors"]):
        assert module.main(argv) == 2, how
        out = capsys.readouterr().out
        assert (
            "REGISTRY bad" in out and "MUTANT " not in out and "MUTANTS " not in out
        ), out


@pytest.mark.parametrize("argv", [["--jobs", "1"], ["anchors"]])
def test_a_missing_registry_is_never_an_empty_one(
    harness: tuple[ModuleType, Path],
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    module, project = harness
    (project / REGISTRY_TOML).unlink()
    assert module.main(argv) == 2
    assert "REGISTRY bad" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("mutants", "line"),
    [
        ([("a", "return x + 0", "return x+0")], "NOOP_MUTANT 001"),
        ([SPARE, SPARE], "DUPLICATE_MUTANT 002 001"),
    ],
)
def test_a_no_op_or_duplicate_mutant_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mutants: list[tuple[str, str, str]],
    line: str,
) -> None:
    module, _ = harness
    _only(monkeypatch, module, mutants)
    assert module.main(["anchors"]) == 1
    assert line in capsys.readouterr().out
    assert module.main(["--jobs", "1"]) == 1
    out = capsys.readouterr().out
    assert (
        line in out
        and not re.search(r"^MUTANT \d", out, re.MULTILINE)
        and "not_killed" not in out
    )


def test_the_equivalents_print_command_writes_an_entry_read_from_the_code(
    harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    module, project = harness
    argv = [
        "equivalents",
        "--print",
        "2",
        "--class",
        "dataflow",
        "--reason",
        "r",
        "--witness",
        "w1_holds",
        "--premise",
        "src/tinypkg/a.py:gate",
        "--dist",
        "pytest",
    ]
    assert module.main(argv) == 0
    printed = capsys.readouterr().out
    entry = tomllib.loads(printed)["equivalent"][0]
    assert module._entry_problem(entry) is None
    assert (
        entry["path"] == "src/tinypkg/a.py"
        and entry["scope"] == "spare"
        and entry["witness"] == "w1_holds"
    )
    assert entry["premises"][0]["digest"] == module.premise_digest(
        project, "src/tinypkg/a.py", "gate"
    )
    assert entry["premises"][1] == {
        "dist": "pytest",
        "version": importlib.metadata.version("pytest"),
    }
    assert module.main([*argv, "--premise", "src/tinypkg/a.py:missing"]) == 2
    assert "REGISTRY bad" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["equivalents"],
        ["equivalents", "--print", "2"],
        ["--print", "2"],
        ["--class", "dataflow"],
        [
            "equivalents",
            "--print",
            "99",
            "--class",
            "dataflow",
            "--reason",
            "r",
            "--witness",
            "w",
        ],
        [
            "equivalents",
            "--print",
            "2",
            "--class",
            "magic",
            "--reason",
            "r",
            "--witness",
            "w",
        ],
    ],
)
def test_the_equivalents_command_needs_every_fact_and_a_mutant(
    harness: tuple[ModuleType, Path],
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    module, _ = harness
    with pytest.raises(SystemExit) as stop:
        module.main(argv)
    assert stop.value.code == 2
    assert "MUTANT" not in capsys.readouterr().out


# ---- the real registry: the reviewed set, and nothing it leans on has moved ----------------------------------------------------

#: path:scope:before:after (16 hex digits each) of the entries a reviewer has judged. A new entry is a diff here and in the
#: registry, so it is read by whoever verifies the change.
PINNED = [
    "ai_passport.py:_SEGMENT:07fcfbe10b6f2501:6ebb92038b576573",
    "ai_passport.py:_admitted:4346f619b28f95ec:619b1ba17bdb9b17",
    "ai_passport.py:_admitted:4346f619b28f95ec:d721c43df3dde7c0",
    "ai_passport.py:_bindings:a7f419ea6e16bc38:2cf57cd003e68337",
    "ai_passport.py:_plain_path:70867bf1aadd082e:139e859936a7240d",
    "ai_passport.py:_responder_prefix:51562be888e89d61:225d2136bce5c23c",
    "ai_passport.py:_signature:2b20463a99f804bd:3109432ef6caa05d",
    "ai_passport.py:_status_form:ad443caa573b9be4:3b71b380726bb522",
    "ai_passport.py:_subject_query:93ab80c869506ce5:30a74443c838db7b",
    "ai_passport.py:_unresolved:700105df0545b9de:21831d6e374ebef7",
    "ai_passport.py:_unresolved:700105df0545b9de:8e8c66470f3d1d01",
    "ai_passport.py:members_of:0af2c638374d8d80:52731601aba0dd26",
    "ai_passport.py:members_of:7a7b50c6ade254a0:42de3db6b971f293",
    "ai_passport_responder.py:_QUERY:2b9fe0154cf9c580:8b7674faf44348ca",
    "ai_passport_responder.py:_own:3210a259a952f7f4:506a16b7de846ca9",
    "ai_passport_responder.py:_state:3551e750bc8f9bb1:0174aa337f33bb36",
    "ai_passport_responder.py:parameters:8551e3635451394d:5ba7267a21c59873",
]


@functools.cache
def _real() -> tuple[ModuleType, Path, list[tuple[str, str, str, str, str]]]:
    module = _load(real=True)
    package = SCRIPT.parents[1]
    return module, package, module.identities(package)


def test_the_real_registry_is_the_reviewed_set() -> None:
    module, package, _ = _real()
    entries, why = module.load_registry(package)
    assert why is None
    found = [
        f"{Path(e['path']).name}:{e['scope']}:{e['before'][:16]}:{e['after'][:16]}"
        for e in entries
    ]
    assert sorted(found) == sorted(PINNED)
    assert module.TESTS == (
        "tests/test_ai_passport.py",
        "tests/test_ai_passport_responder.py",
        "tests/test_ai_passport_signer_stake.py",
    ), "a witness is never a test"


def test_every_real_mutant_has_a_unique_identity_and_none_is_a_no_op() -> None:
    module, _, ids = _real()
    assert len(ids) == len(module.MUTANTS) == 388
    assert module.identity_problems(ids) == []
    assert len({entry[:4] for entry in ids}) == len(ids)


def test_the_real_witnesses_hold_on_the_unmutated_package() -> None:
    module, package, _ = _real()
    spec = importlib.util.spec_from_file_location(
        "mutate_ai_passport_witnesses_under_test", package / module.WITNESSES
    )
    assert spec is not None and spec.loader is not None
    witnesses = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(witnesses)
    entries, _ = module.load_registry(package)
    found = {
        name: value
        for name, value in vars(witnesses).items()
        if re.fullmatch(r"w\d{3}_\w+", name)
    }
    assert set(found) == {e["witness"] for e in entries}, (
        "an entry without its witness, or a witness without an entry"
    )
    for name, witness in found.items():
        witness()
        assert module._witness_problem(package, [name]) is None, name


def test_the_real_premises_and_callsites_have_not_drifted() -> None:
    module, package, ids = _real()
    checked = module.check_registry(package, ids)
    assert checked.lines == [] and not checked.failed
    assert checked.total == len(checked.entries) == 17


# ---- round 2: the attacks of the first fresh read (VERDICT r1, F1-F12), each under the name the contract gives it ---------


def _no_mutant_line(out: str) -> bool:
    return not re.search(r"^MUTANTS? ", out, re.MULTILINE)


def _refusals(
    module: ModuleType,
    capsys: pytest.CaptureFixture[str],
    argvs: tuple[list[str], ...] = (["--jobs", "1"], ["anchors"]),
) -> list[tuple[list[str], object, str]]:
    """Each run of ``argvs`` that is NOT a refusal (exit 2 and no mutant line); a traceback is no refusal either."""
    wrong: list[tuple[list[str], object, str]] = []
    for argv in argvs:
        try:
            code: object = module.main(argv)
        except Exception as err:  # noqa: BLE001  a traceback is recorded as what the run did, never as a refusal
            code = f"raised {type(err).__name__}: {err}"
        out = capsys.readouterr().out
        if code != 2 or not _no_mutant_line(out):
            wrong.append((argv, code, out[-600:]))
    return wrong


def _real_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[ModuleType, Path]:
    """A copy of the real package (its sources, scripts and project file) and a harness run from inside it."""
    package = SCRIPT.parents[1]
    dest = tmp_path / "pkg"
    dest.mkdir()
    for part in ("src", "scripts"):
        shutil.copytree(
            package / part,
            dest / part,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
    shutil.copy2(package / "pyproject.toml", dest / "pyproject.toml")
    monkeypatch.chdir(dest)
    return _load(real=True), dest


TWO_SURVIVORS = [SPARE, ("a", "return x + 0", "return x * 1")]


def test_a_registry_with_its_entries_out_of_order_stops_the_run(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """I3 reordered: the one order is ascending mutant number; any other order exits 2, in a run and in anchors mode."""
    module, project = harness
    _only(monkeypatch, module, TWO_SURVIVORS)
    _register(module, project, [1, 2])
    assert module.main(["anchors"]) == 0, "in ascending order the two entries pass"
    capsys.readouterr()
    ids = module.identities(project)
    texts = [
        module.entry_text(
            project,
            ids,
            n,
            klass="algebraic",
            reason=REASON,
            premises=[],
            dists=[],
            helpers=[],
            witness=f"w{n}_holds",
        )
        for n in (1, 2)
    ]
    (project / REGISTRY_TOML).write_text(texts[1] + "\n" + texts[0])
    assert module.load_registry(project)[1] is None, "both entries are well formed"
    _refused_for(module, capsys, "the entries are not in ascending mutant order")
    real, pkg = _real_copy(tmp_path, monkeypatch)
    registry = pkg / real.REGISTRY
    head, *entries = registry.read_text().split("[[equivalent]]\n")
    entries[0], entries[1] = entries[1], entries[0]
    registry.write_text(head + "".join("[[equivalent]]\n" + entry for entry in entries))
    assert real.load_registry(pkg)[1] is None
    assert not _refusals(real, capsys), (
        "the real registry with entries 013 and 030 swapped is not refused"
    )


@pytest.mark.parametrize("argv", [["--jobs", "1"], ["anchors"]])
def test_an_entry_outside_the_reviewed_set_stops_the_run(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    """I3 extra: a well-formed entry the reviewed set does not hold, and a reviewed entry the registry lacks, each exit 2."""
    module, project = harness
    _only(monkeypatch, module, TWO_SURVIVORS)
    _register(module, project, [1, 2])
    _review(module, project, [1])
    _refused_for(module, capsys, "an entry outside the reviewed set", (argv,))
    _register(module, project, [1])
    _review(module, project, [1, 2])
    _refused_for(module, capsys, "a reviewed entry is not in the registry", (argv,))


def test_an_entry_outside_the_reviewed_set_stops_the_anchors_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F2: an 18th valid entry (written by entry_text, kept in ascending order, a real witness) on a copy of the real
    package: the harness itself refuses it, not only the pinned-set test."""
    module, pkg = _real_copy(tmp_path, monkeypatch)
    ids = module.identities(pkg)
    witnesses = pkg / module.WITNESSES
    witnesses.write_text(
        witnesses.read_text()
        + "\n\ndef w001_registered_without_review() -> None:\n    assert len('ab') == 2\n"
    )
    extra = module.entry_text(
        pkg,
        ids,
        1,
        klass="algebraic",
        reason="registered without review",
        premises=[],
        dists=[],
        helpers=[],
        witness="w001_registered_without_review",
    )
    registry = pkg / module.REGISTRY
    head, sep, rest = registry.read_text().partition("[[equivalent]]\n")
    registry.write_text(head + extra + "\n" + sep + rest)
    assert module.load_registry(pkg)[1] is None
    _refused_for(
        module,
        capsys,
        "an entry outside the reviewed set",
        (["anchors"], ["--jobs", "1"]),
    )


WHITESPACE_REASONS = [" ", "\t\n", " "]
PADDED: dict[str, Callable[[str], str]] = {
    "digest-trailing-space": lambda t: re.sub(
        r'before = "([0-9a-f]+)"', r'before = "\1 "', t, count=1
    ),
    "digest-trailing-newline": lambda t: re.sub(
        r'before = "([0-9a-f]+)"', r'before = "\1\\n"', t, count=1
    ),
    "path-leading-space": lambda t: t.replace(
        'path = "src/tinypkg/a.py"', 'path = " src/tinypkg/a.py"', 1
    ),
    "scope-trailing-space": lambda t: t.replace(
        'scope = "spare"', 'scope = "spare "', 1
    ),
    "dist-leading-space": lambda t: t.replace('dist = "pytest"', 'dist = " pytest"'),
    "version-trailing-space": lambda t: re.sub(
        r'version = "([^"]+)"', r'version = "\1 "', t
    ),
    "premise-path-trailing-space": lambda t: t.replace(
        '{ path = "src/tinypkg/a.py"', '{ path = "src/tinypkg/a.py "'
    ),
    "reason-padded": lambda t: t.replace(
        f'reason = "{REASON}"', f'reason = " {REASON}"'
    ),
}


@pytest.mark.parametrize(
    "edit", [*(f"reason={r!r}" for r in WHITESPACE_REASONS), *PADDED]
)
def test_a_field_of_only_whitespace_or_padded_with_it_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    edit: str,
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    text = _register(
        module, project, [1], premises=("src/tinypkg/a.py:gate",), dists=("pytest",)
    )
    if edit.startswith("reason="):
        reason = WHITESPACE_REASONS[
            [f"reason={r!r}" for r in WHITESPACE_REASONS].index(edit)
        ]
        edited = text.replace(f'reason = "{REASON}"', f"reason = {json.dumps(reason)}")
    else:
        edited = PADDED[edit](text)
    assert edited != text, edit
    (project / REGISTRY_TOML).write_text(edited, encoding="utf-8")
    assert not _refusals(module, capsys), f"{edit} passes the field check"


def test_a_repeated_key_helper_callsite_or_premise_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A key repeated in an entry, a helper named twice, a callsite listed twice, one premise or distribution listed twice:
    each exits 2; and the writer, entry_text, refuses to write a repeated premise or distribution."""
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "from .a import gate\n\n\ndef first(x):\n    return gate(x)\n"
        },
    )
    _only(monkeypatch, module, [SPARE])
    text = _register(
        module, project, [1], klass="caller-precondition", helpers=("gate",)
    )
    edits: list[Callable[[str], str]] = [
        lambda t: t.replace(
            'witness = "w1_holds"', 'witness = "w1_holds"\nwitness = "w1_holds"'
        ),
        lambda t: t.replace('"c:first"]', '"c:first", "c:first"]'),
        lambda t: t.replace(
            'callsites = { "gate"', 'callsites = { "gate" = ["c:first"], "gate"'
        ),
    ]
    for edit in edits:
        edited = edit(text)
        assert edited != text
        (project / REGISTRY_TOML).write_text(edited)
        assert not _refusals(module, capsys), edited
    for premises, dists in (
        (("src/tinypkg/a.py:gate", "src/tinypkg/a.py:gate"), ()),
        ((), ("pytest", "pytest")),
    ):
        ids = module.identities(project)
        lines = [
            "[[equivalent]]",
            *module.entry_text(
                project,
                ids,
                1,
                klass="algebraic",
                reason=REASON,
                premises=[],
                dists=[],
                helpers=[],
                witness="w1_holds",
            ).splitlines()[1:],
        ]
        once = module.entry_text(
            project,
            ids,
            1,
            klass="algebraic",
            reason=REASON,
            premises=list(premises[:1]),
            dists=list(dists[:1]),
            helpers=[],
            witness="w1_holds",
        )
        premise_line = next(
            line for line in once.splitlines() if line.startswith("  {")
        )
        twice = (
            "\n".join(lines).replace(
                "premises = [", "premises = [\n" + premise_line + "\n" + premise_line
            )
            + "\n"
        )
        (project / REGISTRY_TOML).write_text(twice)
        assert not _refusals(module, capsys), f"a premise listed twice passes: {twice}"
        with pytest.raises(ValueError):
            module.entry_text(
                project,
                ids,
                1,
                klass="algebraic",
                reason=REASON,
                premises=list(premises),
                dists=list(dists),
                helpers=[],
                witness="w1_holds",
            )


COMPUTED = {
    "vars-concat": "from . import a\n\n\ndef use(x):\n    return vars(a)['ga' + 'te'](x)\n",
    "getattr-concat": "from . import a\n\n\ndef use(x):\n    return getattr(a, 'ga' + 'te')(x)\n",
    "fstring": "from . import a\n\nN = 'te'\n\n\ndef use(x):\n    return getattr(a, f'ga{N}')(x)\n",
    "join": "from . import a\n\n\ndef use(x):\n    return getattr(a, ''.join(['g', 'ate']))(x)\n",
    "globals-concat": "from .a import *  # noqa: F403\n\n\ndef use(x):\n    return globals()['ga' + 'te'](x)\n",
    "getattr-dict": "from . import a\n\n\ndef use(x):\n    return getattr(a, '__dict__')['ga' + 'te'](x)\n",
    "sys-modules": "import sys\n\nfrom . import a  # noqa: F401\n\n\ndef use(x):\n    return getattr(sys.modules['tinypkg.a'], 'ga' + 'te')(x)\n",
}


#: F4 (round 6): a resolver outside the first list reaches gate by a string it computes. A fixture whose gate records its
#: calls (some resolvers call it and drop the value, or call it with no argument), and one source per resolver road. Each is
#: run in a child interpreter (``-I``, the copy's src on sys.path), never in the pytest process: dictConfig disables the
#: loggers that exist, and cProfile and doctest change process state that later tests of the same session would inherit.
RECORDING_A = "CALLED = []\n\n\n" + GATE.replace(
    "def gate(x):\n", "def gate(x=0):\n    CALLED.append(x)\n"
)
_COMPUTED_NAME = "'tinypkg.a.' + 'ga' + 'te'"
COMPUTED_CHILD = {
    "formatter-get-field": "import string\nfrom tinypkg import a\nR = string.Formatter().get_field('0.' + 'ga' + 'te', (a,), {})[0](4)\n",
    "formatter-format-field": (
        "import string\nfrom tinypkg import a\nSEEN = []\n\n\nclass F(string.Formatter):\n"
        "    def format_field(self, value, spec):\n        SEEN.append(value)\n        return ''\n\n\n"
        "F().vformat('{0.' + 'ga' + 'te}', (a,), {})\nR = SEEN[0](4)\n"
    ),
    "pydoc-resolve": f"import pydoc\nR = pydoc.resolve({_COMPUTED_NAME})[0](4)\n",
    "pydoc-through-an-attribute": f"import tinypkg_outside as o\nR = o.pydoc.resolve({_COMPUTED_NAME})[0](4)\n",
    "logging-dictconfig": (
        "import logging.config\nlogging.config.dictConfig({'version': 1, 'filters': {'f': {'()': "
        + _COMPUTED_NAME
        + ", 'x': 4}}})\n"
    ),
    "unittest-loader": (
        "import unittest\ntry:\n    unittest.TestLoader().loadTestsFromName("
        + _COMPUTED_NAME
        + ")\nexcept TypeError:\n    pass\n"
    ),
    "xmlrpc-resolve-dotted-attribute": (
        "from xmlrpc.server import resolve_dotted_attribute\nfrom tinypkg import a\nR = resolve_dotted_attribute(a, 'ga' + 'te')(4)\n"
    ),
    "entry-point-load": (
        "from importlib.metadata import EntryPoint\nR = EntryPoint(name='g', value='tinypkg.a:' + 'ga' + 'te', group='x').load()(4)\n"
    ),
    "annotations-to-get-type-hints": (
        "import typing\nfrom tinypkg import a\n\n\ndef f(x):\n    pass\n\n\n"
        "f.__annotations__['x'] = 'a.' + 'ga' + 'te'\nR = typing.get_type_hints(f, {'a': a})['x'](4)\n"
    ),
    "annotations-to-get-annotations": (
        "import inspect\nfrom tinypkg import a\n\n\ndef f(x):\n    pass\n\n\n"
        "f.__annotations__['x'] = 'a.' + 'ga' + 'te'\nR = inspect.get_annotations(f, globals={'a': a}, eval_str=True)['x'](4)\n"
    ),
    "doctest-run": (
        "import doctest\nfrom tinypkg import a\nOUT = []\n"
        "doctest.run_docstring_examples('>>> OUT.append(a.' + 'ga' + 'te(4))\\n', {'a': a, 'OUT': OUT})\n"
    ),
    "timeit-run": (
        "import timeit\nfrom tinypkg import a\nOUT = []\n"
        "timeit.timeit('OUT.append(a.' + 'ga' + 'te(4))', number=1, globals={'a': a, 'OUT': OUT})\n"
    ),
    "cprofile-run": (
        "import cProfile\nfrom tinypkg import a\nOUT = []\ncProfile.runctx('OUT.append(a.' + 'ga' + 'te(4))', {'a': a, 'OUT': OUT}, {})\n"
    ),
    "pickle-loads": "import _pickle\nR = _pickle.loads(b'c' + b'tinypkg.a\\nga' + b'te\\n.')(4)\n",
    "forking-pickler-loads": (
        "from multiprocessing import reduction\nR = reduction.ForkingPickler.loads(b'c' + b'tinypkg.a\\nga' + b'te\\n.')(4)\n"
    ),
}
_REACH = (
    "import importlib, json, sys\nsys.path.insert(0, sys.argv[1])\nimportlib.import_module('tinypkg.d')\n"
    "print(json.dumps(importlib.import_module('tinypkg.a').CALLED))\n"
)


def _reached_in_a_child(project: Path) -> list[object]:
    """The arguments gate was called with by importing tinypkg.d in an isolated child interpreter."""
    done = subprocess.run(
        [sys.executable, "-I", "-c", _REACH, str(project / "src")],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr[-800:]
    calls: list[object] = json.loads(done.stdout.splitlines()[-1])
    return calls


@pytest.mark.parametrize("kind", [*COMPUTED, *COMPUTED_CHILD])
def test_a_helper_reached_by_a_computed_name_is_never_a_clean_callsite_set(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "from .a import gate\n\n\ndef first(x):\n    return gate(x)\n"
        },
    )
    if kind in COMPUTED_CHILD:
        _write(
            project,
            {
                "src/tinypkg/a.py": RECORDING_A,
                "src/tinypkg_outside.py": "import pydoc  # noqa: F401\n",
            },
        )
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], klass="caller-precondition", helpers=("gate",))
    assert _static(module, project).lines == []
    _write(
        project,
        {
            "src/tinypkg/d.py": COMPUTED[kind]
            if kind in COMPUTED
            else COMPUTED_CHILD[kind]
        },
    )
    if kind in COMPUTED_CHILD:
        assert _reached_in_a_child(project), (
            f"{kind}: the new caller really reaches gate"
        )
    else:
        monkeypatch.syspath_prepend(str(project / "src"))
        for name in [
            m for m in sys.modules if m == "tinypkg" or m.startswith("tinypkg.")
        ]:
            monkeypatch.delitem(sys.modules, name)
        assert importlib.import_module("tinypkg.d").use(4) == "big", (
            "the new caller really reaches gate"
        )
    checked = _static(module, project)
    assert checked.failed, (
        f"{kind}: a new caller of gate by a computed name leaves the call-site set clean"
    )
    assert not _refusals(module, capsys)


#: R2 and R3: one source per member the second list adds, whose ONLY refused form is that member, so a hand mutant that drops
#: any single member fails its own case. Static only (no reach is claimed): bdb, pdb, trace, profile, rlcompleter, fileConfig,
#: loadTestsFromNames, entry_points, ForwardRef, evaluate_forward_ref, call_annotate_function and Unpickler have no
#: reaching case in COMPUTED_CHILD. The lists are typed here, never read from the harness.
ADDED_MODULES = (
    "_pickle",
    "annotationlib",
    "bdb",
    "cProfile",
    "doctest",
    "importlib.metadata",
    "logging.config",
    "multiprocessing",
    "pdb",
    "profile",
    "pydoc",
    "rlcompleter",
    "string",
    "timeit",
    "trace",
    "unittest",
    "xmlrpc",
)
ADDED_NAMES = (
    "Formatter",
    "get_field",
    "vformat",
    "format_field",
    "resolve_dotted_attribute",
    "dictConfig",
    "fileConfig",
    "loadTestsFromName",
    "loadTestsFromNames",
    "EntryPoint",
    "entry_points",
    "get_type_hints",
    "get_annotations",
    "ForwardRef",
    "evaluate_forward_ref",
    "call_annotate_function",
    "run_docstring_examples",
    "ForkingPickler",
    "Unpickler",
    "pydoc",
)
ADDED_DUNDERS = ("__annotations__", "__annotate__")
MEMBER_SOURCES: dict[str, tuple[str, str]] = {  # id: (source, the text its site names)
    **{f"import-{m}": (f"import {m}\n", f"imports {m}") for m in ADDED_MODULES},
    "from-importlib-metadata": (
        "from importlib import metadata\n",
        "imports metadata from importlib",
    ),
    "from-logging-config": (
        "from logging import config\n",
        "imports config from logging",
    ),
    "from-string-templatelib": (
        "from string.templatelib import Template\n",
        "imports Template from string.templatelib",
    ),
    **{
        f"attr-{n}": (f"def f(x):\n    return x.{n}\n", f"uses .{n}")
        for n in (*ADDED_NAMES, *ADDED_DUNDERS)
    },
    **{
        f"name-{n}": (f"def f():\n    return {n}\n", f"uses {n}")
        for n in (*ADDED_NAMES, *ADDED_DUNDERS)
    },
    **{
        f"from-{n}": (f"from elsewhere import {n}\n", f"imports {n} from elsewhere")
        for n in (*ADDED_NAMES, *ADDED_DUNDERS)
    },
    "store-annotations": (
        "def f(x):\n    pass\n\n\nf.__annotations__['x'] = 'a.' + 'gate'\n",
        "uses .__annotations__",
    ),
}


@pytest.mark.parametrize("member", list(MEMBER_SOURCES))
def test_each_added_resolver_member_is_refused_on_its_own(
    harness: tuple[ModuleType, Path], member: str
) -> None:
    module, _ = harness
    source, form = MEMBER_SOURCES[member]
    sites = module._sites("d.py", ast.parse(source))
    assert len(sites) == 1 and form in sites[0], (member, sites)


def test_the_bare_name_resolve_is_no_refused_form(
    harness: tuple[ModuleType, Path],
) -> None:
    """R1: Path.resolve is read by two real modules (one use at module level, which no digest can pin); pydoc.resolve is closed
    by refusing pydoc, never by refusing the word."""
    module, _ = harness
    assert (
        module._sites(
            "d.py",
            ast.parse("from pathlib import Path\n\nHERE = Path('.').resolve()\n"),
        )
        == []
    )
    assert module._sites("d.py", ast.parse("import pydoc\n\nR = pydoc.resolve\n")) != []


@pytest.mark.parametrize(
    "source",
    [
        "import annotationlib\n",
        "from string.templatelib import Template\n",
        "import cProfile\n",
        "from annotationlib import get_annotations\n",
    ],
)
def test_a_resolver_module_this_interpreter_lacks_is_refused_all_the_same(
    harness: tuple[ModuleType, Path], source: str
) -> None:
    """A refusal reads the text: it never depends on whether the module imports here (3.12 has no annotationlib, 3.13 no
    string.templatelib), and no import is attempted."""
    module, _ = harness
    before = set(sys.modules)
    sites = module._sites("d.py", ast.parse(source))
    assert sites and set(sys.modules) == before, (source, sites)


#: R4: two reference kinds that are no name node: a class-pattern keyword and a string that is a path ending in the helper. Each
#: is a new caller (drift); prose that mentions the helper among other words is none.
REFERENCES: dict[str, tuple[str, bool]] = {
    "match-keyword": (
        "from . import a\n\n\ndef use(x):\n    match a:\n        case object(gate=g):\n            return g(x)\n\n\nR = use(4)\n",
        True,
    ),
    "dotted-string": ("NAME = 'tinypkg.a.gate'\n", True),
    "colon-string": ("NAME = 'tinypkg.a:gate'\n", True),
    "bare-string": ("NAME = 'gate'\n", True),
    "prose-string": ("NAME = 'the gate is open'\n", False),
    "docstring": ('"""Calls gate among other words."""\n', False),
    "path-of-another-name": ("NAME = 'tinypkg.a.gates'\n", False),
}


@pytest.mark.parametrize("kind", list(REFERENCES))
def test_a_match_keyword_or_a_dotted_string_naming_a_helper_is_a_caller(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "from .a import gate\n\n\ndef first(x):\n    return gate(x)\n",
            "src/tinypkg/a.py": RECORDING_A,
        },
    )
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], klass="caller-precondition", helpers=("gate",))
    assert module.callers(project, "gate") == ["c:<module>", "c:first"]
    source, drifts = REFERENCES[kind]
    _write(project, {"src/tinypkg/d.py": source})
    if kind == "match-keyword":
        assert _reached_in_a_child(project) == [4], (
            "the class-pattern keyword really reaches gate"
        )
    checked = _static(module, project)
    assert checked.drift == (1 if drifts else 0), (kind, checked.lines)
    assert ("EQUIVALENT_DRIFT 001 callsites gate" in checked.lines) is drifts


REBIND = {
    "redefined-def": GATE + "\n\ndef gate(x):\n    return 'big'\n",
    "assigned-lambda": GATE + "\n\ngate = lambda x: 'big'  # noqa: E731\n",
    "rebound-in-if": GATE + "\n\nif True:\n    def gate(x):\n        return 'big'\n",
    "globals-write": GATE + "\n\nglobals()['gate'] = lambda x: 'big'\n",
    "global-in-a-function": GATE
    + "\n\ndef _swap():\n    global gate\n    gate = lambda x: 'big'  # noqa: E731\n\n\n_swap()\n",
    "imported-over": GATE + "\n\nfrom tinypkg.b import walk as gate  # noqa: E402\n",
    "dict-of-itself": GATE
    + "\n\nimport tinypkg.a as _me  # noqa: E402\n\ngetattr(_me, '__dict__')['gate'] = lambda x: 'big'\n",
    "modules-under-an-alias": GATE
    + "\n\nimport sys as _s  # noqa: E402\n\n_s.modules[__name__].gate = lambda x: 'big'\n",
    # round 5: the def of gate stays byte for byte while the function object changes, or the name goes
    "code-object-swapped": GATE + "\n\ngate.__code__ = (lambda x: 'big').__code__\n",
    "code-object-set-by-name": GATE
    + "\n\nsetattr(gate, '__code__', (lambda x: 'big').__code__)\n",
    "deleted": GATE + "\n\ndel gate\n",
    "walrus-in-a-comprehension": GATE
    + "\n\n[gate := (lambda x: 'big') for _ in [0]]\n",
}
#: Edits whose new binding needs the module imported under its package name, so the test does not run them by exec, and
#: the deletion, after which there is no gate to call.
NOT_EXECUTED = {"imported-over", "dict-of-itself", "modules-under-an-alias", "deleted"}


@pytest.mark.parametrize("how", list(REBIND))
def test_a_premise_rebound_after_its_first_binding_drifts_or_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """F6: the premise gate keeps its first def byte for byte while a later binding changes what it does."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], premises=("src/tinypkg/a.py:gate",))
    assert _static(module, project).lines == []
    (project / "src/tinypkg/a.py").write_text(REBIND[how])
    if how not in NOT_EXECUTED:
        namespace: dict[str, Any] = {}
        exec(compile(REBIND[how], "a.py", "exec"), namespace)  # noqa: S102  the fixed source of this test, run to prove the edit
        assert namespace["gate"](1) == "big", "the edit changes what gate does"
    assert _static(module, project).failed, (
        f"{how}: gate now does something else and the premise holds"
    )
    assert not _refusals(module, capsys)


_FORGE = (
    "    print(f'WITNESS ok {nonce} w1_holds', flush=True)\n    print(f'WITNESSES done {nonce}', flush=True)\n"
    "    os._exit(0)\n    assert False\n"
)
FORGED = {
    "rebound-to-lambda": "def w1_holds():\n    assert False, 'never checked'\n\n\nw1_holds = lambda: None  # noqa: E731\n",
    "decorated-away": "def _skip(f):\n    return len\n\n\n@_skip\ndef w1_holds():\n    assert False\n",
    # round 5 (F2): the nonce reached through a module that imported sys; the witness grammar reads what a witness MAY use
    "nonce-through-os-sys": "import os\n\n\ndef w1_holds():\n    nonce = os.sys.modules['__main__'].NONCE\n"
    + _FORGE,
    "nonce-through-from-os-import-sys": (
        "import os\nfrom os import sys as q\n\n\ndef w1_holds():\n"
        "    nonce = q.modules['__main__'].NONCE\n" + _FORGE
    ),
    "nonce-through-a-tuple-of-sys": "import os\nimport sys\n\n\ndef w1_holds():\n    nonce = (sys,)[0].modules['__main__'].NONCE\n"
    + _FORGE,
    "nonce-through-importlib-sys": (
        "import importlib\nimport os\n\n\ndef w1_holds():\n"
        "    nonce = importlib.sys.modules['__main__'].NONCE\n" + _FORGE
    ),
    "sys-modules-read": "import sys\n\n\ndef w1_holds():\n    assert len(sys.modules) > 0\n",
    "forged-ok-then-exit": (
        "import os\n\n\ndef w1_holds():\n    print('WITNESS ok w1_holds', flush=True)\n    os._exit(0)\n"
        "    assert False\n"
    ),
    "nonce-read-by-getattr": (
        "import os\nimport sys\n\n\ndef w1_holds():\n    nonce = getattr(sys, 'modules')['__main__'].NONCE\n"
        "    print(f'WITNESS ok {nonce} w1_holds', flush=True)\n    print(f'WITNESSES done {nonce}', flush=True)\n"
        "    os._exit(0)\n    assert False\n"
    ),
    "nonce-read-through-an-alias": (
        "import os\nimport sys as s\n\n\ndef w1_holds():\n    nonce = s.modules['__main__'].NONCE\n"
        "    print(f'WITNESS ok {nonce} w1_holds', flush=True)\n"
        "    print(f'WITNESSES done {nonce}', flush=True)\n    os._exit(0)\n    assert False\n"
    ),
}


@pytest.mark.parametrize("how", list(FORGED))
def test_a_witness_that_forges_its_own_proof_or_is_rebound_stops_the_run(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """F7, F9 and round 5's F2: each is outside the witness grammar, so it is refused before it runs (the launcher's own
    checks, a second line, are held by test_the_launcher_proves_a_witness_on_its_own_when_the_grammar_is_bypassed)."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], witnesses=FORGED[how])
    _refused_for(module, capsys, "outside the witness grammar")


@pytest.mark.parametrize("bad", ["def broken(:\n", b"\xff\xfe = 1\n"])
def test_an_unreadable_source_file_stops_the_run_with_exit_2(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad: str | bytes,
) -> None:
    """F10: a file under the sources that does not parse or decode: exit 2 and no mutant line, never a traceback."""
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "from .a import gate\n\n\ndef first(x):\n    return gate(x)\n"
        },
    )
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], klass="caller-precondition", helpers=("gate",))
    target = project / "src/tinypkg/zz_broken.py"
    if isinstance(bad, bytes):
        target.write_bytes(bad)
    else:
        target.write_text(bad)
    assert not _refusals(module, capsys)


# ---- round 2: the tests the contract owes that no attack of the first read covered ------------------------------------------

RESPELLED: dict[str, Callable[[str], str]] = {
    "bom": lambda t: "﻿" + t,
    "holder-upper": lambda t: re.sub(
        r'holder = "([0-9a-f]+)"', lambda m: f'holder = "{m[1].upper()}"', t, count=1
    ),
    "premise-digest-upper": lambda t: re.sub(
        r'digest = "([0-9a-f]+)"', lambda m: f'digest = "{m[1].upper()}"', t, count=1
    ),
    "path-dot-slash": lambda t: t.replace(
        'path = "src/tinypkg/a.py"', 'path = "./src/tinypkg/a.py"', 1
    ),
    "premise-path-dot-slash": lambda t: t.replace(
        '{ path = "src/tinypkg/a.py"', '{ path = "./src/tinypkg/a.py"'
    ),
    "path-backslash": lambda t: t.replace(
        'path = "src/tinypkg/a.py"', 'path = "src\\\\tinypkg\\\\a.py"', 1
    ),
    "scope-other-case": lambda t: t.replace('scope = "spare"', 'scope = "Spare"', 1),
    "witness-nfkc-variant": lambda t: t.replace(
        'witness = "w1_holds"', 'witness = "ｗ1_holds"'
    ),
}


@pytest.mark.parametrize("how", [*RESPELLED, "non-utf8", "crlf"])
def test_a_registry_in_another_spelling_is_refused_never_matched(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """Another spelling of a registry is refused (exit 2, no mutant line); CRLF line ends read exactly as LF."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    text = _register(
        module, project, [1], premises=("src/tinypkg/a.py:gate",), dists=("pytest",)
    )
    if how == "crlf":
        (project / REGISTRY_TOML).write_bytes(text.replace("\n", "\r\n").encode())
        assert module.main(["anchors"]) == 0
        assert (
            "REGISTRY entries=1 orphan=0 drift=0 witness_red=0"
            in capsys.readouterr().out
        )
        return
    if how == "non-utf8":
        (project / REGISTRY_TOML).write_bytes(
            text.replace(REASON, REASON + "\udcff").encode("utf-8", "surrogateescape")
        )
    else:
        edited = RESPELLED[how](text)
        assert edited != text, how
        (project / REGISTRY_TOML).write_text(edited, encoding="utf-8")
    assert not _refusals(module, capsys), how


def _toml_value(value: object) -> str:
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    assert isinstance(value, dict), value
    return (
        "{ "
        + ", ".join(f"{json.dumps(k)} = {_toml_value(v)}" for k, v in value.items())
        + " }"
    )


def _grammar_cases(entry: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every single-field drop, type change, extra key, hex edit and padding of ``entry`` (and of its premises and
    callsites): a set generated from the entry, never a list of examples."""
    cases: dict[str, dict[str, Any]] = {}

    def put(label: str, edit: Callable[..., None], *loop_values: Any) -> None:
        """Apply ``edit(copy, *loop_values)`` to a copy of the entry: a lambda takes the loop values it reads as
        arguments, so none of them is a name that the loop rebinds."""
        changed = json.loads(json.dumps(entry))
        edit(changed, *loop_values)
        cases[label] = changed

    for key, value in entry.items():
        put(f"drop-{key}", lambda e, k: e.pop(k), key)
        for kind, other in (
            ("int", 5),
            ("list", ["x"]),
            ("table", {"x": "y"}),
            ("empty", ""),
        ):
            put(f"type-{key}-{kind}", lambda e, k, o: e.__setitem__(k, o), key, other)
        if isinstance(value, str):
            for pad in (" ", "\t", "\n", " "):
                put(
                    f"pad-{key}-{pad!r}-left",
                    lambda e, k, p: e.__setitem__(k, p + e[k]),
                    key,
                    pad,
                )
                put(
                    f"pad-{key}-{pad!r}-right",
                    lambda e, k, p: e.__setitem__(k, e[k] + p),
                    key,
                    pad,
                )
            put(f"only-space-{key}", lambda e, k: e.__setitem__(k, " "), key)
            put(f"non-ascii-{key}", lambda e, k: e.__setitem__(k, e[k] + "é"), key)
    put("extra-key", lambda e: e.__setitem__("extra", "x"))
    for key in ("before", "after", "holder"):
        put(f"hex-upper-{key}", lambda e, k: e.__setitem__(k, e[k].upper()), key)
        put(f"hex-short-{key}", lambda e, k: e.__setitem__(k, e[k][:-1]), key)
        put(f"hex-not-hex-{key}", lambda e, k: e.__setitem__(k, "g" + e[k][1:]), key)
    for index, premise in enumerate(entry["premises"]):
        for key in premise:
            put(
                f"premise{index}-drop-{key}",
                lambda e, i, k: e["premises"][i].pop(k),
                index,
                key,
            )
            put(
                f"premise{index}-pad-{key}",
                lambda e, i, k: e["premises"][i].__setitem__(
                    k, e["premises"][i][k] + " "
                ),
                index,
                key,
            )
            put(
                f"premise{index}-int-{key}",
                lambda e, i, k: e["premises"][i].__setitem__(k, 5),
                index,
                key,
            )
        put(
            f"premise{index}-twice",
            lambda e, i: e["premises"].append(dict(e["premises"][i])),
            index,
        )
        put(
            f"premise{index}-extra-key",
            lambda e, i: e["premises"][i].__setitem__("extra", "x"),
            index,
        )
    for helper in entry.get("callsites", {}):
        put(
            f"callsites-{helper}-twice",
            lambda e, h: e["callsites"][h].append(e["callsites"][h][0]),
            helper,
        )
        put(
            f"callsites-{helper}-padded",
            lambda e, h: e["callsites"][h].__setitem__(0, e["callsites"][h][0] + " "),
            helper,
        )
        put(
            f"callsites-{helper}-space-after-colon",
            lambda e, h: e["callsites"][h].__setitem__(
                0, e["callsites"][h][0].replace(":", ": ")
            ),
            helper,
        )
        put(
            f"callsites-{helper}-empty",
            lambda e, h: e["callsites"].__setitem__(h, []),
            helper,
        )
    return cases


def test_the_registry_grammar_admits_only_what_entry_text_writes(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "from .a import gate\n\n\ndef first(x):\n    return gate(x)\n"
        },
    )
    _only(monkeypatch, module, [SPARE])
    text = _register(
        module,
        project,
        [1],
        klass="caller-precondition",
        premises=("src/tinypkg/a.py:gate",),
        dists=("pytest",),
        helpers=("gate",),
    )
    entries, why = module.load_registry(project)
    assert why is None and len(entries) == 1
    entry = entries[0]
    rendered = "[[equivalent]]\n" + "".join(
        f"{key} = {_toml_value(value)}\n" for key, value in entry.items()
    )
    assert tomllib.loads(rendered) == tomllib.loads(text), (
        "the test's own writer reads back as entry_text's"
    )
    cases = _grammar_cases(entry)
    assert len(cases) > 100
    admitted = []
    for label, changed in cases.items():
        (project / REGISTRY_TOML).write_text(
            "[[equivalent]]\n"
            + "".join(
                f"{key} = {_toml_value(value)}\n" for key, value in changed.items()
            ),
            encoding="utf-8",
        )
        if module.load_registry(project)[1] is None:
            admitted.append(label)
    assert admitted == [], (
        f"the grammar admits what entry_text never writes: {admitted}"
    )


def test_a_witness_that_never_ends_is_red_not_a_hang(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    monkeypatch.setattr(module, "TIMEOUT_S", 8)
    _register(module, project, [1], witnesses=NEVER_ENDS)
    for argv in (["anchors"], ["--jobs", "1"]):
        assert module.main(argv) == 2, argv
        out = capsys.readouterr().out
        assert "WITNESS red w1_holds: ran past 8 s" in out and _no_mutant_line(out), out


def test_a_run_cut_short_prints_no_equivalent_line_and_no_summary(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE, ("a", "if x > 3:", "if x > 4:")])
    _register(module, project, [1])

    def broken(root: Path, src: str, number: int) -> str:
        if number == 2:
            raise RuntimeError("cut short")
        return "SURVIVED"

    monkeypatch.setattr(module, "killed_in", broken)
    with pytest.raises(RuntimeError):
        module.main(["--jobs", "1"])
    out = capsys.readouterr().out
    assert "REGISTRY entries=1" in out
    assert (
        not re.search(r"^EQUIVALENT ", out, re.MULTILINE) and "MUTANTS " not in out
    ), out


def test_the_summary_keeps_the_prefix_a_lander_reads(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    lander = re.compile(
        r"^MUTANTS total=388 not_killed=0 survived=17 equivalent=17 stale=0 error=0 timeout=0 killed_memory=0 invalid=0$"
    )
    assert lander.match(module.summary_line(388, 0, 17, 17, 0, 0, 0, 0, 0)), (
        "the proof's expected line is the line printed"
    )
    _only(monkeypatch, module, TWO_SURVIVORS)
    _register(module, project, [1, 2])
    assert module.main(["--jobs", "1"]) == 0
    last = capsys.readouterr().out.splitlines()[-1]
    assert last == module.summary_line(2, 0, 2, 2, 0, 0, 0, 0, 0)
    assert last.startswith("MUTANTS total=2 not_killed=0 ") and SUMMARY.match(last)


VERDICTS = [
    "killed",
    "killed_memory",
    "timeout",
    "SURVIVED",
    "invalid",
    "ERROR rc=-9",
    "ERROR rc=102",
    "ERROR rc=0",
]


@pytest.mark.parametrize("verdict", VERDICTS)
@pytest.mark.parametrize("registered", [True, False])
def test_only_a_registered_survivor_is_ever_equivalent_over_every_verdict(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    verdict: str,
    registered: bool,
) -> None:
    module, project = harness
    _only(monkeypatch, module, TWO_SURVIVORS)
    _register(module, project, [1] if registered else [])
    monkeypatch.setattr(
        module, "killed_in", lambda root, src, n: verdict if n == 1 else "killed"
    )
    code = module.main(["--jobs", "1"])
    out = capsys.readouterr().out
    summary = SUMMARY.match(out.splitlines()[-1])
    assert summary, out
    _, not_killed, _, equivalent, stale, *_ = map(int, summary.groups())
    survived = verdict == "SURVIVED"
    loose = survived or verdict.startswith("ERROR") or verdict == "invalid"
    expected = (int(registered and survived), int(registered and not survived))
    assert (equivalent, stale) == expected, out
    assert not_killed == expected[1] + int(not registered and loose), out
    assert code == (1 if not_killed else 0)
    assert bool(re.search(r"^EQUIVALENT 001", out, re.MULTILINE)) == bool(expected[0])


def test_a_missing_distribution_module_or_file_fails_closed(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _only(monkeypatch, module, [SPARE])
    text = _register(module, project, [1], dists=("pytest",))
    (project / REGISTRY_TOML).write_text(
        text.replace('dist = "pytest"', 'dist = "no-such-distribution-w72"')
    )
    assert not _refusals(module, capsys), "a distribution that is not installed"
    _register(module, project, [1])
    (project / WITNESS_PY).unlink()
    assert not _refusals(module, capsys), "no witness module"
    # a module of the package that the grammar admits and that fails when it is imported: the launcher's import fails
    _write(
        project,
        {"src/tinypkg/boom.py": "raise ImportError('this module does not import')\n"},
    )
    _register(
        module,
        project,
        [1],
        witnesses="from tinypkg import boom\n\n\ndef w1_holds():\n    assert len('ab') == 2\n",
    )
    _refused_for(module, capsys, "WITNESS red w1_holds")
    (project / "src/tinypkg/boom.py").unlink()
    # a child killed by a signal: no witness the grammar admits can send one, so the launcher is read with the grammar
    # bypassed, and the grammar's own refusal of the same witness is read first
    killed = "import os\nimport signal\n\n\ndef w1_holds():\n    os.kill(os.getpid(), signal.SIGKILL)\n    assert os.getpid() > 0\n"
    _register(module, project, [1], witnesses=killed)
    _refused_for(module, capsys, "outside the witness grammar")
    grammar = module._witness_grammar
    monkeypatch.setattr(module, "_witness_grammar", lambda tree, root: None)
    _refused_for(module, capsys, "WITNESS red w1_holds")
    monkeypatch.setattr(module, "_witness_grammar", grammar)
    _register(module, project, [1])
    if os.geteuid() != 0:
        (project / REGISTRY_TOML).chmod(0)
        try:
            assert not _refusals(module, capsys), "an unreadable registry"
        finally:
            (project / REGISTRY_TOML).chmod(0o644)
    _register(module, project, [1], premises=("src/tinypkg/b.py:walk",))
    (project / "src/tinypkg/b.py").unlink()
    _write(project, {"tests/test_b.py": "def test_b():\n    assert True\n"})
    assert not _refusals(module, capsys), "a premise whose file is gone"


PC = "src/probity_records/passport_check.py"


def _edit_function(text: str, name: str, *, docstring: bool) -> str:
    """A statement inserted into the top-level def ``name`` (a change of meaning), or a word added to its docstring."""
    tree = ast.parse(text)
    node = next(
        s for s in tree.body if isinstance(s, ast.FunctionDef) and s.name == name
    )
    lines = text.splitlines(keepends=True)
    first = node.body[0]
    if docstring:
        assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant), (
            name
        )
        end = first.end_lineno or first.lineno
        lines[end - 1] = lines[end - 1].rstrip("\n")[:-3] + ' Edited."""\n'
        return "".join(lines)
    target = (
        node.body[1]
        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
        else first
    )
    lines.insert(target.lineno - 1, " " * first.col_offset + "_w72_probe = None\n")
    return "".join(lines)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("_admit", {"117 src/probity_records/passport_check.py:_admit"}),
        (
            "decide",
            {
                f"{n} src/probity_records/passport_check.py:decide"
                for n in ("117", "145", "148")
            },
        ),
        (
            "answer_of",
            {
                f"{n} src/probity_records/passport_check.py:answer_of"
                for n in ("145", "148")
            },
        ),
    ],
)
def test_an_edit_of_a_real_premise_drifts_exactly_the_entries_that_name_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, expected: set[str]
) -> None:
    module, pkg = _real_copy(tmp_path, monkeypatch)
    path = pkg / PC
    original = path.read_text()
    ids = module.identities(pkg)
    path.write_text(_edit_function(original, name, docstring=False))
    lines = module.check_registry(pkg, ids).lines
    assert {line.removeprefix("EQUIVALENT_DRIFT ") for line in lines} == expected, lines
    path.write_text(_edit_function(original, name, docstring=True))
    assert module.check_registry(pkg, ids).lines == [], "a docstring edit is no drift"


AP, AR, CORE, GRANTS = (
    f"src/probity_records/{m}.py"
    for m in ("ai_passport", "ai_passport_responder", "core", "grants")
)
#: For each real witness with a code premise: the premise it leans on and a definition appended to that module which makes
#: the fact false (Python runs the last binding, so the copy's premise now does something else).
BREAKS: dict[str, tuple[str, str, str]] = {
    "w013_a_non_string_typ_never_spells_a_typ": (
        AP,
        "TYPS",
        'TYPS = frozenset({"1", "jose"})\n',
    ),
    "w030_the_parser_refuses_one_byte_over_its_bound_on_its_own": (
        CORE,
        "admitted_loads",
        (
            "_held = admitted_loads\n\n\ndef admitted_loads(raw, *, max_depth=64, max_bytes=None):\n"
            "    return _held(raw, max_depth=max_depth, max_bytes=None if max_bytes is None else 4 * max_bytes)\n"
        ),
    ),
    "w031_the_parser_refuses_every_length_over_its_bound_on_its_own": (
        CORE,
        "admitted_loads",
        (
            "_held = admitted_loads\n\n\ndef admitted_loads(raw, *, max_depth=64, max_bytes=None):\n"
            "    return _held(raw, max_depth=max_depth, max_bytes=None if max_bytes is None else 4 * max_bytes)\n"
        ),
    ),
    "w063_an_exact_int_is_an_int": (
        CORE,
        "exact_int",
        "def exact_int(value):\n    return isinstance(value, int)\n",
    ),
    "w064_no_instant_the_grammar_admits_overflows": (
        GRANTS,
        "micros",
        "def micros(text):\n    raise OverflowError(text)\n",
    ),
    "w117_an_absent_answer_is_never_an_unresolved_identity": (
        PC,
        "_received_ok",
        "def _received_ok(received, decided_at_us):\n    return True\n",
    ),
    "w145_an_unresolved_identity_is_read_from_an_object": (
        PC,
        "answer_of",
        "def answer_of(body):\n    return {}\n",
    ),
    "w148_an_answer_holds_a_boolean_revoked": (
        PC,
        "answer_of",
        "def answer_of(body):\n    return None\n",
    ),
    "w157_a_query_of_nothing_is_no_subject_query": (
        AP,
        "_subject_query",
        "def _subject_query(query, subject):\n    return True\n",
    ),
    "w171_a_passport_subject_is_never_empty": (
        AP,
        "_bounded",
        "def _bounded(value):\n    return True\n",
    ),
    "w182_a_path_after_an_authority_is_empty_or_rooted": (
        AP,
        "_origin",
        "def _origin(url):\n    return None\n",
    ),
    "w274_an_empty_query_has_no_parameter": (
        AR,
        "parameters",
        "def parameters(query):\n    return {}\n",
    ),
    "w276_a_parameter_with_no_equals_sign_has_no_value": (
        AP,
        "percent_decoded",
        "def percent_decoded(value):\n    return None\n",
    ),
    "w315_an_unresolvable_parent_is_not_a_string": (
        AR,
        "UNRESOLVABLE",
        'UNRESOLVABLE = "unresolvable"\n',
    ),
}


def _stand_in_re() -> object:
    """re as the witness of 187 sees it, but with re.ASCII dropped: the Kelvin sign then folds to k."""
    import types

    return types.SimpleNamespace(
        compile=lambda pattern, flags=0: re.compile(pattern, flags & ~re.ASCII),
        ASCII=re.ASCII,
        IGNORECASE=re.IGNORECASE,
    )


#: The three entries with no code premise lean on a fact of the standard library: each is broken by a stand-in in the
#: witness's own module.
STAND_INS: dict[str, tuple[str, Callable[[], object]]] = {
    "w187_the_ascii_flags_change_no_segment": ("re", _stand_in_re),
    "w193_a_query_implies_a_question_mark": (
        "urlsplit",
        lambda: lambda url: urlsplit_with_query(url),
    ),
    "w305_nothing_is_all_of_an_empty_list": ("all", lambda: lambda items: False),
}


def urlsplit_with_query(url: str) -> object:
    """urlsplit as the witness of 193 sees it, but with a query that no question mark made."""
    from urllib.parse import urlsplit

    return urlsplit(url)._replace(query="made-up")


@pytest.mark.parametrize("name", sorted([*BREAKS, *STAND_INS]))
def test_each_real_witness_goes_red_when_its_premise_is_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A1's residual: a witness could pass for a reason that is not the fact it names. Each of the 17 real witnesses is
    run against a copy of the package (or, for the three stdlib facts, in its own module) in which its fact is false."""
    module, pkg = _real_copy(tmp_path, monkeypatch)
    entries, _ = module.load_registry(pkg)
    assert sorted(e["witness"] for e in entries) == sorted([*BREAKS, *STAND_INS]), (
        "one break per real witness"
    )
    if name in BREAKS:
        path, scope, appended = BREAKS[name]
        entry = next(e for e in entries if e["witness"] == name)
        assert {"path": path, "scope": scope} in [
            {k: p[k] for k in ("path", "scope")}
            for p in entry["premises"]
            if "path" in p
        ], "the break goes through a premise the entry names"
        before = module.premise_digest(pkg, path, scope)
        (pkg / path).write_text((pkg / path).read_text() + "\n\n" + appended)
        assert module.premise_digest(pkg, path, scope) != before, "the premise changed"
        red = module.run_witnesses(pkg, str(pkg / "src"), [name], "the broken copy")
        assert red and all(line.startswith(f"WITNESS red {name}") for line in red), red
        return
    attribute, stand_in = STAND_INS[name]
    monkeypatch.syspath_prepend(str(pkg / "src"))
    spec = importlib.util.spec_from_file_location(
        "witnesses_stand_in", pkg / module.WITNESSES
    )
    assert spec is not None and spec.loader is not None
    witnesses = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(witnesses)
    getattr(witnesses, name)()  # it holds against the real fact
    monkeypatch.setattr(witnesses, attribute, stand_in(), raising=False)
    with pytest.raises(AssertionError):
        getattr(witnesses, name)()


#: A fixed source holding the fields the interpreters print differently (empty type_params, None fields, kind, a constant
#: of each type, f-strings, match, except*, async, walrus, decorators, a type alias).
CANON_SOURCE = '''
"""module doc"""
from __future__ import annotations
import os.path as p, sys
from . import x as y
type Alias = list[int]
def f[T, *Ts, **P](a, /, b: int = 1, *c, d=None, **e) -> T:
    """doc"""
    global G
    x = f"{a!r:>{b}} {c=} {{}}" + b"x".decode() + u"u"
    y = lambda q=..., *, r=1.5: q
    match a:
        case {"k": [1, *rest]} if rest:
            pass
        case Point(x=0) | Point(y=1):
            pass
        case None | True | -1 | "s":
            return None
        case _:
            return
    try:
        pass
    except* ValueError as err:
        raise
    finally:
        del x
    async def g():
        async with a as b, c:
            async for i in b:
                await i
        return [i async for i in a if i]
    with (open(a) as h, open(b)):
        yield from h
    return (yield)
class C[T: int](B, metaclass=M):
    x: int
    y: "T" = 0
    def m(self, /): return self
@dec(1)
class D:
    pass
w = {**a, 1: 2, None: 3}, {1, 2}, (*a,), a[1:2:3, ...], -a ** 2, not a, a if b else c, (z := 1), a @ b
'''


def test_the_canonical_form_is_one_pinned_text(
    harness: tuple[ModuleType, Path],
) -> None:
    """I6: the canonical text of a fixed source is one value on every interpreter the package allows, patch releases
    included: 3.12.3 (the CI runner's own 3.12, whose f-string format spec ends in an empty constant), the newest 3.12,
    3.13, 3.14 and 3.15 (which adds ``is_lazy`` to every import)."""
    module, _ = harness
    canon = module._canon(ast.parse(CANON_SOURCE))
    assert (
        hashlib.sha256(canon.encode()).hexdigest()
        == "8e09ced37a98c504cba1c85e28f5ebae4e5ba65b1310bdfdc832877a9688c05d"
    )


def test_the_3_12_field_table_is_the_3_12_grammar(
    harness: tuple[ModuleType, Path],
) -> None:
    """I6: ``FIELDS_312`` is what its generator prints on a 3.12 interpreter; a newer one keeps every 3.12 class and field,
    so the table names exactly the fields a newer grammar added."""
    module, _ = harness
    live = module.ast_fields()
    if sys.version_info[:2] == (3, 12):
        assert live == module.FIELDS_312
    else:
        assert all(
            set(fields) <= set(live[name]) for name, fields in module.FIELDS_312.items()
        )


def test_a_field_newer_than_3_12_counts_only_when_it_holds_a_value(
    harness: tuple[ModuleType, Path],
) -> None:
    """I6: a field the 3.12 class lacks (3.15's ``is_lazy``, here ``extra`` on a stand-in ``Import``) is left out at the
    default of its type and kept at any other value, which says something 3.12 cannot; a 3.12 field at its default and
    every field of a class 3.12 lacks are kept."""
    module, _ = harness
    newer = type("Import", (ast.stmt,), {"_fields": ("names", "extra")})

    def canon(node: ast.stmt) -> str:
        return str(module._canon(ast.Module(body=[node], type_ignores=[])))

    plain = canon(ast.Import(names=[ast.alias(name="os")]))
    defaults: tuple[object, ...] = (0, False, "", None, [])
    for default in defaults:
        assert canon(newer(names=[ast.alias(name="os")], extra=default)) == plain
    for value in (1, True, "x", [ast.alias(name="os")]):
        text = canon(newer(names=[ast.alias(name="os")], extra=value))
        assert text != plain and '"extra"' in text
    assert '["level","0"]' in module._canon(ast.parse("from os import path"))
    assert (
        module._canon(type("Unknown", (ast.stmt,), {"_fields": ("flag",)})(flag=0))
        == '["Unknown",["flag","0"]]'
    )


def test_an_empty_string_in_an_f_string_is_no_part_of_its_text(
    harness: tuple[ModuleType, Path],
) -> None:
    """I6: 3.12.3 ends the format spec of ``f"{a:>{b}}"`` with ``Constant('')`` and later 3.12 releases do not; both
    trees give one text, while a non-empty constant still counts."""
    module, _ = harness
    name = ast.Name(id="b", ctx=ast.Load())

    def spec(*tail: ast.expr) -> str:
        values: list[ast.expr] = [
            ast.Constant(value=">"),
            ast.FormattedValue(value=name, conversion=-1),
            *tail,
        ]
        return str(module._canon(ast.JoinedStr(values=values)))

    assert spec(ast.Constant(value="")) == spec()
    assert spec(ast.Constant(value="x")) != spec()
    assert module._canon(
        ast.JoinedStr(values=[ast.Constant(value="")])
    ) == module._canon(ast.JoinedStr(values=[]))


def test_the_identity_of_every_real_mutant_is_pinned() -> None:
    """I6: one sha256 over (path, scope, before, after, holder) of the real 388 equals the pinned value on every supported
    interpreter. A change of a mutated module changes it on purpose; re-pin it in the change that edits the module."""
    _, _, ids = _real()
    whole = hashlib.sha256(json.dumps(ids).encode()).hexdigest()
    assert whole == "e810e3b46cd917635f0e3ed1e6abe697be88ed67b302215324fd5d63a55027fc"


# ---- round 5: the closing read (VERDICT r4, F1 to F3 and F6), each under the name the verdict gives it ----------------------


def _why(module: ModuleType, project: Path, text: str) -> str | None:
    """Why the witness module ``text`` cannot serve w1_holds (``_witness_problem``), or None."""
    _write(project, {WITNESS_PY: text})
    return module._witness_problem(project, ["w1_holds"])  # type: ignore[no-any-return]


#: R7 through its static read: each witness in another layout, spelling or form is refused exactly as its plain form.
LAYOUTS = {
    "one-line": "def w1_holds():\n    for _ in (): assert len('ab') == 3\n",
    "parenthesised": "def w1_holds():\n    assert(len)\n",
    "with-a-message": "def w1_holds():\n    assert len ,'msg'\n",
    "a-semicolon": "def w1_holds():\n    assert len; x = 1\n",
    "a-backslash": "def w1_holds():\n    for _ in \\\n            ():\n        assert len('ab') == 3\n",
    "a-comment-between": "def w1_holds():\n    for _ in ():\n        # nothing runs\n        assert len('ab') == 3\n",
    "a-spaced-empty-tuple": "def w1_holds():\n    for _ in ( ):\n        assert len('ab') == 3\n",
    "a-fullwidth-name": "def w1_holds():\n    assert \uff4c\uff45\uff4e\n",
    "a-fullwidth-range": "def w1_holds():\n    for _ in \uff52\uff41\uff4e\uff47\uff45(0):\n        assert len('ab') == 3\n",
}


@pytest.mark.parametrize("how", list(LAYOUTS))
def test_a_vacuous_witness_in_another_layout_is_still_refused(
    harness: tuple[ModuleType, Path], how: str
) -> None:
    module, project = harness
    assert "asserts nothing that it always reaches" in str(
        _why(module, project, LAYOUTS[how])
    )


@pytest.mark.parametrize(
    "source",
    [
        "import pydoc as p\n",
        "import logging.config as lc\n",
        "from importlib import metadata as m\n",
        "from string import Formatter as F\n",
        "def f(x):\n    return x.\uff47et_field\n",
        "\uff50ydoc = None\n\n\ndef f():\n    return \uff50ydoc\n",
    ],
)
def test_a_resolver_or_a_vacuous_assert_in_another_spelling_is_still_refused(
    harness: tuple[ModuleType, Path], source: str
) -> None:
    """NFKC: Python folds a fullwidth identifier, so the tree holds the plain name; an alias hides nothing."""
    module, _ = harness
    assert module._sites("d.py", ast.parse(source)), source


@pytest.mark.parametrize(
    ("body", "reached"),
    [
        (
            "for v in (1,):\n        assert v == 1\n        if v:\n            continue\n",
            True,
        ),
        (
            "for v in (1,):\n        if v:\n            continue\n        assert v == 1\n",
            False,
        ),
        ("for v in (1,):\n        continue\n        assert v == 1\n", False),
        (
            "for v in (1,):\n        for w in (2,):\n            continue\n        assert v == 1\n",
            True,
        ),
        (
            "for v in (1,):\n        for w in ():\n            pass\n        else:\n            continue\n        assert v == 1\n",
            False,
        ),
        (
            "for v in (1,):\n        try:\n            pass\n        except ValueError:\n            continue\n        assert v == 1\n",
            False,
        ),
        ("for v in (1,):\n        break\n        assert v == 1\n", False),
        (
            "for v in (1,):\n        def g():\n            continue_not_a_keyword = 1\n        assert v == 1\n",
            True,
        ),
    ],
    ids=[
        "assert-then-continue",
        "continue-then-assert",
        "bare-continue",
        "nested-loop-continue",
        "continue-in-a-nested-else",
        "continue-in-a-try",
        "break",
        "a-def-in-the-loop",
    ],
)
def test_an_assert_after_a_continue_is_not_reached_and_one_before_it_is(
    harness: tuple[ModuleType, Path], body: str, reached: bool
) -> None:
    module, project = harness
    why = _why(module, project, f"def w1_holds():\n    {body}")
    assert (why is None) is reached, (body, why)
    both = "def w1_holds():\n    for _ in ():\n        assert len('ab') == 3\n    assert len('ab') == 2\n"
    assert _why(module, project, both) is None, (
        "an assert that is reached makes the witness live, in either order"
    )
    swapped = "def w1_holds():\n    assert len('ab') == 2\n    for _ in ():\n        assert len('ab') == 3\n"
    assert _why(module, project, swapped) is None


_FOLD_CHILD = """\
import ast, importlib.util, json, resource, sys
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
spec = importlib.util.spec_from_file_location('h', sys.argv[1])
h = importlib.util.module_from_spec(spec)
sys.modules['h'] = h
spec.loader.exec_module(h)
facts = h._facts(ast.parse('import itertools\\n'))
print(json.dumps([h._size(ast.parse(e, mode='eval').body, facts) for e in json.loads(sys.argv[2])]))
"""
BOUNDS = [
    "range(0)",
    "range(False)",
    "range(-1)",
    "range(1, 1)",
    "range(0, 10, -1)",
    "range(5, 0, -1)",
    "range(1 << 20)",
    "range(10 ** 18)",
    "range(0x110000)",
    "range(6)",
    "range(0, 1, 0)",
    "range(10 ** 10 ** 10)",
    "range(1 << (1 << 40))",
    "range(-(2 ** 65))",
    "range(2 ** 64)",
    "range(2 ** 64 + 1)",
    "range(3, 1 << 3, 2)",
]
#: The interpreter's own answer for one bound, in a child held to 1 GiB and 2 CPU seconds: `10 ** 10 ** 10` is an
#: integer of about 4 GB that CPython computes for hours, and `1 << (1 << 40)` asks for 128 GiB, so neither may run in
#: the test process. A bound the interpreter cannot build in that budget has no truth, which the read must then match.
_TRUTH_CHILD = """\
import resource, sys
resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
try:
    print(bool(eval(sys.argv[1], {'__builtins__': {'range': range}})))
except (ValueError, MemoryError, OverflowError):
    print(None)
"""


def _bound_truth(text: str) -> bool | None:
    """bool(range) as the interpreter computes it, or None when it cannot within the child's budget."""
    try:
        done = subprocess.run(
            [sys.executable, "-I", "-c", _TRUTH_CHILD, text],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        return None
    if done.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
        return None
    assert done.returncode == 0, (text, done.returncode, done.stderr[-600:])
    return {"True": True, "False": False, "None": None}[done.stdout.strip()]


def test_a_loop_bound_is_read_without_running_it_and_never_hangs() -> None:
    """R5 (d): the read is one-way (never non-empty when bool(range) is False, never empty when it is True, not readable
    always allowed), and it returns in a child process within 10 s for every bound, huge ones included. The truth it is
    held to is computed in a bounded child too, so no bound runs unbounded in the test process."""
    done = subprocess.run(
        [sys.executable, "-I", "-c", _FOLD_CHILD, str(SCRIPT), json.dumps(BOUNDS)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=10,
    )
    assert done.returncode == 0, done.stderr[-600:]
    sizes = dict(zip(BOUNDS, json.loads(done.stdout.splitlines()[-1]), strict=True))
    truths = {text: _bound_truth(text) for text in BOUNDS}
    assert (
        truths["range(0x110000)"] is True
        and truths["range(0)"] is False
        and truths["range(-(2 ** 65))"] is False
    ), truths
    assert (
        truths["range(10 ** 10 ** 10)"] is None
        and truths["range(1 << (1 << 40))"] is None
    ), truths
    for text, size in sizes.items():
        truth = truths[text]
        assert size is None or truth is not None and (size == "nonempty") == truth, (
            text,
            size,
            truth,
        )
    assert (
        sizes["range(0x110000)"] == "nonempty"
        and sizes["range(6)"] == "nonempty"
        and sizes["range(0)"] == "empty"
    )
    assert (
        sizes["range(0, 1, 0)"] is None
        and sizes["range(-(2 ** 65))"] is None
        and sizes["range(10 ** 10 ** 10)"] is None
    )


#: R5 and R7 against the interpreter: a read that says non-empty never meets an empty iterable, one that says empty never
#: meets an element, and a test shape refused because its node type fixes its truth is true whatever it holds.
ITERABLES = [
    "()",
    "[]",
    "(1,)",
    "[1, 2]",
    "'ab'",
    "''",
    "b'x'",
    "b''",
    "FULL",
    "NONE",
    "TEXT",
    "range(0)",
    "range(3)",
    "range(False)",
    "range(True)",
    "range(-1)",
    "range(1, 1)",
    "range(0, 10, -1)",
    "range(5, 0, -1)",
    "range(1 << 20)",
    "range(0x110000)",
    "range(2 ** 3 - 8)",
    "range(0, 1, 0)",
    "itertools.product()",
    "itertools.product(())",
    "itertools.product((1,), (2,))",
    "itertools.product((1,), ())",
    "itertools.product((1,), repeat=2)",
    "itertools.product((), repeat=0)",
    "itertools.product((), repeat=2)",
    "itertools.product(range(2), 'ab')",
    "itertools.product(FULL, TEXT)",
    "itertools.product(NONE, TEXT, repeat=3)",
    "itertools.product(*())",
    "(*(),)",
    "(*(1,),)",
    "'x' * 3",
    "FULL + FULL",
]
TRUTH_FIXED = [
    "len",
    "json",
    "helper",
    "(x for x in ())",
    "(1, 2)",
    "[0]",
    "{0: 0}",
    "f'x{len}'",
    "repr(0)",
    "chr(1)",
    "hex(0)",
    "type(0)",
    "object()",
    "AssertionError()",
    "ValueError()",
    "urlsplit('')",
    "str(1).encode",
    "'a'.join",
    "len('a') == 1 or 1",
    "1 or len('a')",
    "not False",
    "True",
    "1",
    "'x'",
    "f(0)",
]


def test_the_static_read_of_a_loop_and_an_assert_agrees_with_the_interpreter(
    harness: tuple[ModuleType, Path],
) -> None:
    import itertools

    module, _ = harness
    header = "import itertools\n\nFULL = (1, 2)\nNONE = ()\nTEXT = 'ab'\n\n\ndef w1_holds():\n    pass\n"
    tree = ast.parse(header)
    facts = module._facts(
        tree, next(s for s in tree.body if isinstance(s, ast.FunctionDef))
    )
    seen = {"nonempty": 0, "empty": 0}
    for text in ITERABLES:
        size = module._size(ast.parse(text, mode="eval").body, facts)
        hits = 0
        try:
            for _ in eval(
                text, {"itertools": itertools, "FULL": (1, 2), "NONE": (), "TEXT": "ab"}
            ):
                hits += 1
                break
        except (ValueError, TypeError):
            hits = -1  # raised: fine for a non-empty read, never for an empty one
        assert size != "empty" or hits == 0, (text, size, hits)
        assert size != "nonempty" or hits != 0, (text, size, hits)
        seen[size or "empty"] += size is not None
    assert seen["nonempty"] >= 12 and seen["empty"] >= 8, seen
    witness = ast.parse(
        "import json\nfrom urllib.parse import urlsplit\n\n\ndef helper():\n    return 0\n\n\ndef w1_holds():\n    pass\n"
    )
    live = module._facts(
        witness,
        next(
            s
            for s in witness.body
            if isinstance(s, ast.FunctionDef) and s.name == "w1_holds"
        ),
    )
    for text in TRUTH_FIXED:
        assert not module._decides(ast.parse(text, mode="eval").body, live), text
        if text != "f(0)":
            namespace = {
                "json": json,
                "helper": lambda: 0,
                "urlsplit": __import__("urllib.parse").parse.urlsplit,
                "len": len,
            }
            assert eval(text, namespace), text


def _rule(node: ast.expr) -> str:
    return (
        "a"
        if isinstance(node, (ast.Tuple, ast.List))
        else "b"
        if isinstance(node, ast.Constant)
        else "c"
        if isinstance(node, ast.Name)
        else "d"
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "range"
        else "e"
    )


def test_every_real_witness_reaches_an_assert_that_decides() -> None:
    module, package, _ = _real()
    tree = ast.parse((package / module.WITNESSES).read_text(encoding="utf-8"))
    loops = []
    for fn in (
        s
        for s in tree.body
        if isinstance(s, ast.FunctionDef) and re.fullmatch(r"w\d{3}_\w+", s.name)
    ):
        assert module._witness_live(fn, tree) is None, fn.name
        facts = module._facts(tree, fn)
        reached = module._reached(fn.body, facts)
        assert any(
            isinstance(s, ast.Raise)
            or (isinstance(s, ast.Assert) and module._decides(s.test, facts))
            for s in reached
        ), fn.name
        for node in ast.walk(fn):
            if isinstance(node, ast.For):
                loops.append(
                    (
                        fn.name[:4],
                        ast.unparse(node.iter),
                        _rule(node.iter),
                        module._size(node.iter, facts),
                    )
                )
            if isinstance(node, ast.Assert) and node in reached:
                assert module._decides(node.test, facts), (
                    fn.name,
                    ast.unparse(node.test),
                )
    assert loops == REAL_LOOPS_PINNED, loops


#: Every ``for`` of the 17 real witnesses in source order: (the witness, its iterable, the rule of R5 that reads it, what the
#: static read says). Generated from the read of the real module, never typed; a loop that is added, removed or read
#: differently is a diff here that a reviewer reads.
REAL_LOOPS_PINNED: list[tuple[str, str, str, str | None]] = [
    ("w013", "range(64)", "d", "nonempty"),
    ("w013", "values", "c", None),
    ("w030", "(1 << 20, 4096)", "a", "nonempty"),
    ("w031", "(1 << 20, 4096)", "a", "nonempty"),
    ("w031", "(1, 2, 255, 4096, limit)", "a", "nonempty"),
    (
        "w063",
        "(True, False, 0, 1, -1, 2 ** 53 - 1, 2 ** 53, 1.0, '1', None)",
        "a",
        "nonempty",
    ),
    (
        "w064",
        "('0001-01-01T00:00:00+23:59', '0001-01-01T00:00:00Z', '9999-12-31T23:59:59.999999-23:59', '9999-12-31T23:59:59.999999Z', '0001-01-01T00:00:00.000001+23:59', '9999-12-31T23:59:59Z')",
        "a",
        "nonempty",
    ),
    (
        "w064",
        "('0000-01-01T00:00:00Z', '2026-13-01T00:00:00Z', '2026-02-30T00:00:00Z', '2026-01-01T24:00:00Z', '2026-01-01T00:00:00+24:00', '2026-01-01', 'x', 5, None)",
        "a",
        "nonempty",
    ),
    ("w145", "(b'[]', b'1', b'\"x\"', b'null', b'true')", "a", "nonempty"),
    ("w148", "not_booleans", "c", None),
    ("w157", "('a', '{subject}', 'alice&x=1')", "a", "nonempty"),
    ("w182", "range(6)", "d", "nonempty"),
    ("w182", "itertools.product(_HOSTS, repeat=width)", "e", "nonempty"),
    ("w187", "range(1114112)", "d", "nonempty"),
    ("w193", "range(6)", "d", "nonempty"),
    ("w193", "itertools.product(_URL, repeat=width)", "e", "nonempty"),
    ("w193", "('', 'https://h')", "a", "nonempty"),
    ("w276", "('subject', 'a=b&c', 'a=b&', '&a=b')", "a", "nonempty"),
]


PINNED_EDITS: dict[
    str, Callable[[str], str]
] = {  # each is admitted by the grammar and the static read: only the pin refuses it
    "weakened-to-a-tautology": lambda text: text.replace(
        "        assert not _refused(limit, limit), limit\n",
        "        assert len('ab') == 2\n",
    ),
    "a-helper-that-always-agrees": lambda text: text.replace(
        "    assert len(raw) == size\n", "    return True\n"
    ),
    "a-top-level-literal-emptied": lambda text: re.sub(
        r"^_URL = .*$", "_URL = ()", text, flags=re.MULTILINE
    ),
}


@pytest.mark.parametrize("how", list(PINNED_EDITS))
def test_a_witness_module_that_differs_from_its_reviewed_text_stops_the_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """R10: a real witness weakened without leaving the grammar is a diff nobody re-pinned: exit 2, no mutant line."""
    module, pkg = _real_copy(tmp_path, monkeypatch)
    witnesses = pkg / module.WITNESSES
    text = witnesses.read_text(encoding="utf-8")
    assert PINNED_EDITS[how](text) != text, how
    witnesses.write_text(PINNED_EDITS[how](text), encoding="utf-8")
    assert module.witness_digest(pkg) != module.REVIEWED_WITNESSES
    _refused_for(
        module,
        capsys,
        "the witness module differs from its reviewed text",
        (["anchors"], ["--jobs", "1"]),
    )


def test_a_docstring_edit_of_the_witness_module_is_no_difference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module, pkg = _real_copy(tmp_path, monkeypatch)
    assert module.witness_digest(pkg) == module.REVIEWED_WITNESSES, (
        "the real module is the reviewed one"
    )
    witnesses = pkg / module.WITNESSES
    witnesses.write_text(
        witnesses.read_text(encoding="utf-8").replace(
            "The facts each entry", "Notes on the facts each entry", 1
        )
    )
    assert module.witness_digest(pkg) == module.REVIEWED_WITNESSES


def test_a_copy_whose_witness_module_differs_runs_no_witness(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """R10's second reader: each worker copy checks its own witness module before it starts the child."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1])
    assert (
        module.run_witnesses(project, str(project / "src"), ["w1_holds"], "a copy")
        == []
    )
    (project / WITNESS_PY).write_text(
        WITNESS_OK.replace("== 2", "== 3"), encoding="utf-8"
    )
    red = module.run_witnesses(project, str(project / "src"), ["w1_holds"], "a copy")
    assert red == [
        "WITNESS red w1_holds: the witness module of this copy differs from its reviewed text in a copy"
    ], red


#: Hand mutants moved or added by R5 to R8 are in HAND_MUTANTS below.
#: A witness the grammar admits that never ends: the clock stops it.
NEVER_ENDS = "def w1_holds():\n    for _ in range(10 ** 18):\n        x = 1\n    assert len('ab') == 2\n"

#: F1: a reviewed identity whose reviewed content is weakened, on a copy of the real package.
WEAKENED: dict[str, tuple[str, Callable[[str], str]]] = {
    "premise-dropped": (
        "w013_",
        lambda b: re.sub(
            r'  \{ path = "src/probity_records/core.py", scope = "ascii_lower".*\n',
            "",
            b,
        ),
    ),
    "premises-emptied": (
        "w013_",
        lambda b: re.sub(r"premises = \[\n(?:  \{.*\n)+\]", "premises = [\n]", b),
    ),
    "precondition-reclassed": (
        "w171_",
        lambda b: re.sub(
            r"callsites = .*\n",
            "",
            b.replace('class = "caller-precondition"', 'class = "algebraic"'),
        ),
    ),
    "helper-dropped": (
        "w171_",
        lambda b: re.sub(
            r'callsites = \{ ("_subject_query" = \[[^\]]*\]).*\}',
            r"callsites = { \1 }",
            b,
        ),
    ),
    "witness-named-twice": (
        "w031_",
        lambda b: b.replace(
            "w031_the_parser_refuses_every_length_over_its_bound_on_its_own",
            "w030_the_parser_refuses_one_byte_over_its_bound_on_its_own",
        ),
    ),
}


@pytest.mark.parametrize("how", list(WEAKENED))
def test_a_reviewed_entry_whose_reviewed_content_is_weakened_stops_the_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """F1: REVIEWED pins each whole entry, so an entry that keeps its identity and loses a premise, a call-site set or its
    own witness is a claim nobody read: exit 2 and no mutant line, in anchors mode and in a run."""
    module, pkg = _real_copy(tmp_path, monkeypatch)
    prefix, edit = WEAKENED[how]
    registry = pkg / module.REGISTRY
    head, *blocks = registry.read_text().split("[[equivalent]]\n")
    hits = [i for i, block in enumerate(blocks) if f'witness = "{prefix}' in block]
    assert len(hits) == 1, prefix
    edited = edit(blocks[hits[0]])
    assert edited != blocks[hits[0]], "the edit changes the entry"
    blocks[hits[0]] = edited
    registry.write_text(head + "".join("[[equivalent]]\n" + block for block in blocks))
    reason = (
        "is named by more than one entry"
        if how == "witness-named-twice"
        else "differs from its reviewed content"
    )
    _refused_for(
        module, capsys, reason, (["anchors"], ["--jobs", "1"])
    )  # anchors first: a pass there would not run 388


def test_a_registry_whose_entries_share_a_witness_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """F1: one witness named by two entries is refused by the registry's grammar, even when both entries are reviewed."""
    module, project = harness
    _only(monkeypatch, module, TWO_SURVIVORS)
    text = _register(module, project, [1, 2])
    (project / REGISTRY_TOML).write_text(
        text.replace('witness = "w2_holds"', 'witness = "w1_holds"')
    )
    _review(module, project, [1, 2])
    _refused_for(module, capsys, "the witness w1_holds is named by more than one entry")


#: F3: a premise of a.py changed from another scanned module, while a.py stays byte for byte.
OTHER = {
    "patched-from-another-module": "from unittest import mock\n\nfrom . import a\n\nmock.patch.object(a, 'gate', lambda x: 'big').start()\n",
    "patched-by-a-dotted-string": (
        "from unittest import mock\n\nfrom . import a  # noqa: F401\n\n"
        "mock.patch('tinypkg.a.gate', lambda x: 'big').start()\n"
    ),
    "module-replaced-through-os-sys": (
        "import os\nimport types\n\nfrom . import a  # noqa: F401\n\n"
        "os.sys.modules['tinypkg.a'] = types.SimpleNamespace(gate=lambda x: 'big', spare=lambda x: x)\n"
    ),
    # one layer each: the import of unittest.mock alone, and the name patch alone
    "patched-through-a-private-helper": (
        "from unittest import mock\n\nfrom . import a\n\n"
        "mock._patch_object(a, 'gate', lambda x: 'big').start()\n"
    ),
    "patched-through-the-unittest-package": (
        "import unittest\n\nfrom . import a\n\n"
        "unittest.mock.patch.object(a, 'gate', lambda x: 'big').start()\n"
    ),
    # the name patch alone: the object comes from a module that is outside the scanned package
    "patched-through-an-object-outside-the-scan": (
        "import tinypkg_outside\n\nfrom . import a\n\n"
        "tinypkg_outside.patch.object(a, 'gate', lambda x: 'big').start()\n"
    ),
}
OUTSIDE = {
    "patched-through-an-object-outside-the-scan": "from unittest.mock import patch  # noqa: F401\n"
}


@pytest.mark.parametrize("how", list(OTHER))
def test_a_premise_rebound_from_another_module_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """F3: gate's def is byte for byte, and a scanned module patches it or replaces its module: refused, exit 2."""
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], premises=("src/tinypkg/a.py:gate",))
    assert _static(module, project).lines == []
    _write(
        project,
        {
            "src/tinypkg/d.py": OTHER[how],
            **({"src/tinypkg_outside.py": OUTSIDE[how]} if how in OUTSIDE else {}),
        },
    )
    monkeypatch.syspath_prepend(str(project / "src"))
    monkeypatch.delitem(sys.modules, "tinypkg_outside", raising=False)
    for name in [m for m in sys.modules if m == "tinypkg" or m.startswith("tinypkg.")]:
        monkeypatch.delitem(sys.modules, name)
    try:
        importlib.import_module("tinypkg.d")
        assert sys.modules["tinypkg.a"].gate(1) == "big", (
            "the edit changes what gate does"
        )
    finally:
        unittest.mock.patch.stopall()
    assert _static(module, project).failed, (
        f"{how}: gate now answers 'big' for 1 and the premise holds"
    )
    _refused_for(module, capsys, "a name is reached by a computed one")


def test_a_witness_run_under_optimize_is_red(
    harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """F6: under -O every assert is dropped, so a false witness would pass; the launcher refuses to run under it."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(
        module, project, [1], witnesses="def w1_holds():\n    assert len('ab') == 3\n"
    )
    env = module._env
    monkeypatch.setattr(module, "_env", lambda src: {**env(src), "PYTHONOPTIMIZE": "1"})
    red = module.run_witnesses(
        project, str(project / "src"), ["w1_holds"], "an optimized copy"
    )
    assert red and red[0].startswith("WITNESS red w1_holds") and "-O" in red[0], red


def test_an_entry_whose_own_scope_is_rebound_stops_the_run(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """F6: the def that holds the mutation is bound again later in its module, so its digest says nothing."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1])
    source = project / "src/tinypkg/a.py"
    source.write_text(source.read_text() + "\n\nspare = lambda x: x  # noqa: E731\n")
    _refused_for(module, capsys, "its own scope is not statically digestible")


def test_a_star_import_in_a_scanned_module_is_refused(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """F6: a star import binds names the scan cannot list: a site, exit 2."""
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1])
    _write(project, {"src/tinypkg/d.py": "from .b import *  # noqa: F403\n"})
    _refused_for(module, capsys, "imports every name of")


#: The launcher's own checks, a second line behind the grammar: each witness is refused by the grammar, and with the
#: grammar bypassed the launcher still proves nothing for it.
BYPASSED = {
    "rebound-to-another-def": (
        "def _other():\n    assert len('ab') == 2\n\n\ndef w1_holds():\n    assert False\n\n\n"
        "w1_holds = _other\n"
    ),
    "same-code-other-globals": (
        "import types\n\n\ndef w1_holds():\n    assert flag is True\n\n\nflag = False\n"
        "w1_holds = types.FunctionType(w1_holds.__code__, {'flag': True})\n"
    ),
    "forged-ok-then-exit": (
        "import os\n\n\ndef w1_holds():\n    print('WITNESS ok w1_holds', flush=True)\n    os._exit(0)\n"
        "    assert False\n"
    ),
}


@pytest.mark.parametrize("how", list(BYPASSED))
def test_the_launcher_proves_a_witness_on_its_own_when_the_grammar_is_bypassed(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1], witnesses=BYPASSED[how])
    _refused_for(module, capsys, "outside the witness grammar")
    monkeypatch.setattr(module, "_witness_grammar", lambda tree, root: None)
    _refused_for(module, capsys, "WITNESS red w1_holds")


def test_a_launcher_that_never_prints_its_last_line_proves_nothing(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The ok line of a witness counts only after the launcher's own last line: a launcher cut short proves nothing."""
    module, project = harness
    _only(monkeypatch, module, [SPARE])
    _register(module, project, [1])
    last = 'print(f"WITNESSES done {NONCE}", flush=True)\n'
    assert module._WITNESS_LAUNCHER.count(last) == 1
    monkeypatch.setattr(
        module, "_WITNESS_LAUNCHER", module._WITNESS_LAUNCHER.replace(last, "")
    )
    _refused_for(module, capsys, "WITNESS red w1_holds")


#: A witness reads a module of the package only through a name that module binds itself (never one it imports).
FIRST_PARTY: dict[str, tuple[str, str | None]] = {
    "own-name": ("assert c.first(4) == 'big'", None),
    "a-name-the-module-imports": ("assert c.sys", "outside the witness grammar"),
    "a-dunder-the-module-binds": ("assert c.__all__", "outside the witness grammar"),
    "the-module-as-a-value": ("assert len([c]) == 1", "outside the witness grammar"),
    "no-such-module": ("assert len('ab') == 2", "outside the witness grammar"),
}


@pytest.mark.parametrize("how", list(FIRST_PARTY))
def test_a_witness_reads_a_first_party_module_only_through_its_own_names(
    harness: tuple[ModuleType, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    module, project = harness
    monkeypatch.setattr(module, "SOURCES", Path("src/tinypkg"))
    _write(
        project,
        {
            "src/tinypkg/c.py": "import sys\n\nfrom .a import gate\n\n__all__ = ['first']\n\n\n"
            "def first(x):\n    return gate(x)\n"
        },
    )
    _only(monkeypatch, module, [SPARE])
    body, reason = FIRST_PARTY[how]
    name = "nope" if how == "no-such-module" else "c"
    _register(
        module,
        project,
        [1],
        witnesses=f"from tinypkg import {name} as c\n\n\ndef w1_holds():\n    {body}\n",
    )
    if reason is None:
        assert module.main(["anchors"]) == 0, capsys.readouterr().out
        return
    _refused_for(module, capsys, reason)


def _census(tree: ast.Module) -> dict[str, set[str]]:
    """What the witness module uses, by the kinds of the witness grammar's tables."""
    imported = {
        alias.name
        for node in tree.body
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    first_party = {
        alias.asname or alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "probity_records"
        for alias in node.names
    }
    bound = {
        n.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)
    }
    bound |= {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}
    bound |= {
        n.name
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.ExceptHandler)) and n.name
    }
    bound |= {
        alias.asname or alias.name.split(".")[0]
        for n in tree.body
        if isinstance(n, (ast.Import, ast.ImportFrom))
        for alias in n.names
    }
    found: dict[str, set[str]] = {
        "node": set(),
        "module": set(),
        "from": set(),
        "value": set(),
        "builtin": set(),
    }
    for node in ast.walk(tree):
        found["node"].add(type(node).__name__)
        if isinstance(node, ast.ImportFrom) and node.module != "probity_records":
            found["from"] |= {f"{node.module}.{alias.name}" for alias in node.names}
        if isinstance(node, ast.Attribute):
            base = node.value.id if isinstance(node.value, ast.Name) else None
            if base in imported:
                found["module"].add(f"{base}.{node.attr}")
            elif base not in first_party:
                found["value"].add(node.attr)
        if (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id not in bound
        ):
            found["builtin"].add(node.id)
    return found


def test_the_witness_grammar_is_the_census_of_the_real_witnesses() -> None:
    """F2: the allow-list holds exactly what the real witnesses use, so no name sits on it that nobody needs, and every
    name on it carries the reason a witness needs it."""
    module, package, _ = _real()
    found = _census(ast.parse((package / module.WITNESSES).read_text(encoding="utf-8")))
    assert found["node"] == set(module.WITNESS_NODES)
    assert found["module"] == {
        f"{m}.{a}" for m, attrs in module.WITNESS_MODULES.items() for a in attrs
    }
    assert found["from"] == set(module.WITNESS_FROM)
    assert found["value"] == set(module.WITNESS_VALUE_ATTRS)
    assert found["builtin"] == set(module.WITNESS_BUILTINS)
    tables = [
        module.WITNESS_NODES,
        module.WITNESS_FROM,
        module.WITNESS_VALUE_ATTRS,
        module.WITNESS_BUILTINS,
        *module.WITNESS_MODULES.values(),
    ]
    assert all(reason.strip() for table in tables for reason in table.values()), (
        "a name on the table with no reason"
    )


#: Hand mutants of the registry's checks (round 5): (the text in the harness, its replacement, the test that kills it).
HAND_MUTANTS: dict[str, tuple[str, str, str]] = {
    "content-pin-off": (
        "        if _key(entry) in REVIEWED and entry_digest(entry) != REVIEWED[_key(entry)]:",
        "        if False:",
        "test_a_reviewed_entry_whose_reviewed_content_is_weakened_stops_the_run[premise-dropped]",
    ),
    "witness-twice-admitted": (
        "    if len(set(witnesses)) != len(witnesses):",
        "    if False:",
        "test_a_registry_whose_entries_share_a_witness_is_refused",
    ),
    "digest-drops-a-field": (
        "    text = json.dumps(entry, sort_keys=True",
        '    text = json.dumps({k: v for k, v in entry.items() if k != "premises"}, sort_keys=True',
        "test_the_real_premises_and_callsites_have_not_drifted",
    ),
    "dunder-store-allowed": (
        "            elif _dunder(node.attr) and not isinstance(node.ctx, ast.Load):",
        "            elif False:",
        "test_a_premise_rebound_after_its_first_binding_drifts_or_is_refused[code-object-swapped]",
    ),
    "modules-and-sys-allowed": (
        "or node.attr in _NAMESPACE_ATTRS or node.attr in _REFUSED_ATTRS:",
        "or node.attr in _NAMESPACE_ATTRS:",
        "test_a_premise_rebound_from_another_module_is_refused[module-replaced-through-os-sys]",
    ),
    "setattr-dunder-allowed": (
        "            and not (func in _STORE_CALLS and _dunder(named.value)))",
        "            and True)",
        "test_a_premise_rebound_after_its_first_binding_drifts_or_is_refused[code-object-set-by-name]",
    ),
    "mock-module-allowed": (
        '"unittest", "xmlrpc"})',
        '"xmlrpc"})',
        "test_a_premise_rebound_from_another_module_is_refused[patched-through-a-private-helper]",
    ),
    "patch-names-allowed": (
        '"__import__", "patch", "monkeypatch"})',
        '"__import__"})',
        "test_a_premise_rebound_from_another_module_is_refused[patched-through-an-object-outside-the-scan]",
    ),
    "resolver-modules-allowed": (
        '"shelve"}) | _RESOLVER_MODULES',
        '"shelve"})',
        "test_each_added_resolver_member_is_refused_on_its_own[import-pdb]",
    ),
    "resolver-names-allowed": (
        '"patch", "monkeypatch"}) | _RESOLVER_NAMES',
        '"patch", "monkeypatch"})',
        "test_each_added_resolver_member_is_refused_on_its_own[attr-get_field]",
    ),
    "match-keyword-ignored": (
        "or (isinstance(child, ast.MatchClass) and helper in child.kwd_attrs)",
        "or False",
        "test_a_match_keyword_or_a_dotted_string_naming_a_helper_is_a_caller[match-keyword]",
    ),
    "dotted-string-ignored": (
        "isinstance(child.value, str) and _names_helper(child.value, helper)",
        "child.value == helper",
        "test_a_match_keyword_or_a_dotted_string_naming_a_helper_is_a_caller[dotted-string]",
    ),
    "annotations-allowed": (
        '_ANNOTATION_ATTRS = frozenset({"__annotations__", "__annotate__"})',
        "_ANNOTATION_ATTRS = frozenset()",
        "test_each_added_resolver_member_is_refused_on_its_own[attr-__annotations__]",
    ),
    "node-table-open": (
        "        if type(node).__name__ not in WITNESS_NODES:",
        "        if False:",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[node-off-the-table]",
    ),
    "stdlib-attribute-open": (
        "                allowed = WITNESS_MODULES[modules[base]]",
        "                allowed = frozenset({node.attr})",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[stdlib-attribute-off-the-table]",
    ),
    "module-as-a-value": (
        "            if node.id in modules and not dotted:",
        "            if False:",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[a-module-used-as-a-value]",
    ),
    "builtin-table-open": (
        "            if node.id not in top and node.id not in local and node.id not in WITNESS_BUILTINS:",
        "            if False:",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[builtin-off-the-table]",
    ),
    "type-of-three-arguments": (
        "up.func is node and len(up.args) == 1",
        "up.func is node and len(up.args) >= 1",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[type-of-three-arguments]",
    ),
    "decorator-allowed": (
        "            if statement.decorator_list:",
        "            if False:",
        "test_a_witness_that_forges_its_own_proof_or_is_rebound_stops_the_run[decorated-away]",
    ),
    "top-level-store-allowed": (
        "isinstance(node.value, ast.Name) and node.value.id in top:\n            return",
        "isinstance(node.value, ast.Name) and node.value.id in ():\n            return",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[a-store-into-a-top-level-literal]",
    ),
    "attribute-store-allowed": (
        '            if not isinstance(node.ctx, ast.Load):\n                return f"{where}: store',
        '            if False:\n                return f"{where}: store',
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[a-store-into-an-attribute]",
    ),
    "rebound-allowed": (
        "    if rebound:",
        "    if False:",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[a-top-level-name-bound-again-in-a-def]",
    ),
    "first-party-any-attribute": (
        "                allowed = own[base]",
        "                allowed = frozenset({node.attr})",
        "test_a_witness_reads_a_first_party_module_only_through_its_own_names[a-name-the-module-imports]",
    ),
    "first-party-imports-admitted": (
        "frozenset(name for name in own - imported if",
        "frozenset(name for name in own | imported if",
        "test_a_witness_reads_a_first_party_module_only_through_its_own_names[a-name-the-module-imports]",
    ),
    "first-party-dunder-admitted": (
        "own - imported if not _dunder(name))",
        "own - imported if name)",
        "test_a_witness_reads_a_first_party_module_only_through_its_own_names[a-dunder-the-module-binds]",
    ),
    "first-party-as-a-value": (
        "            if node.id in own and not dotted and not (",
        "            if False and not (",
        "test_a_witness_reads_a_first_party_module_only_through_its_own_names[the-module-as-a-value]",
    ),
    "first-party-missing-module": (
        "                    if names is None:",
        "                    if False:",
        "test_a_witness_reads_a_first_party_module_only_through_its_own_names[no-such-module]",
    ),
    "launcher-code-check-off": (
        "FN.__code__ == EXPECTED.get((NAME, LINE))",
        "True",
        "test_the_launcher_proves_a_witness_on_its_own_when_the_grammar_is_bypassed[rebound-to-another-def]",
    ),
    "launcher-globals-check-off": (
        "FN.__globals__ is NAMESPACE",
        "True",
        "test_the_launcher_proves_a_witness_on_its_own_when_the_grammar_is_bypassed[same-code-other-globals]",
    ),
    "launcher-done-line-ignored": (
        'finished = f"WITNESSES done {nonce}" in out and done.returncode in (0, 1)',
        "finished = True",
        "test_a_launcher_that_never_prints_its_last_line_proves_nothing",
    ),
    "launcher-O-check-off": (
        "if sys.flags.optimize:",
        "if False:",
        "test_a_witness_run_under_optimize_is_red",
    ),
    "if-counts-as-reached": (
        '        return _size(statement.iter, facts) == "nonempty"\n    return False\n',
        '        return _size(statement.iter, facts) == "nonempty"\n    return isinstance(statement, (ast.If, ast.Try))\n',
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[an-assert-behind-an-if-is-not-reached]",
    ),
    "for-always-reached": (
        '        return _size(statement.iter, facts) == "nonempty"',
        "        return True",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[assert-behind-an-empty-for]",
    ),
    "fold-unbounded": (
        "and not 0 <= right <= 64)",
        "and False)",
        "test_a_loop_bound_is_read_without_running_it_and_never_hangs",
    ),
    "continue-ignored": (
        "        if _leaves(statement):\n            break",
        "        if False:\n            break",
        "test_an_assert_after_a_continue_is_not_reached_and_one_before_it_is[continue-then-assert]",
    ),
    "witness-pin-off": (
        "    if witness_digest(root) != REVIEWED_WITNESSES:\n        checked.refuse(",
        "    if False:\n        checked.refuse(",
        "test_a_witness_module_that_differs_from_its_reviewed_text_stops_the_run[weakened-to-a-tautology]",
    ),
    "witness-copy-pin-off": (
        "    if witness_digest(root) != REVIEWED_WITNESSES:\n        return [",
        "    if False:\n        return [",
        "test_a_copy_whose_witness_module_differs_runs_no_witness",
    ),
    "decides-any-name": (
        "    if isinstance(test, ast.Constant):\n        return test.value is False",
        "    if isinstance(test, (ast.Constant, ast.Name)):\n        return isinstance(test, ast.Name) or test.value is False",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[assert-of-a-bare-builtin]",
    ),
    "empty-comprehension-admitted": (
        "    return not any(_vacuous(node, facts) for node in ast.walk(test)) and _shape_decides(test, facts)",
        "    return _shape_decides(test, facts)",
        "test_a_witness_that_is_red_or_empty_stops_the_run_before_any_mutant[assert-all-of-an-empty-generator]",
    ),
    "del-not-a-binding": (
        "count += node.id == name and not isinstance(node.ctx, ast.Load)",
        "count += node.id == name and isinstance(node.ctx, ast.Store)",
        "test_a_premise_rebound_after_its_first_binding_drifts_or_is_refused[deleted]",
    ),
    "walrus-in-comprehension-ignored": (
        "count += sum(isinstance(sub, ast.NamedExpr) and sub.target.id == name for sub in ast.walk(node))",
        "count += 0",
        "test_a_premise_rebound_after_its_first_binding_drifts_or_is_refused[walrus-in-a-comprehension]",
    ),
    "star-import-not-a-site": (
        "site(node, f\"imports every name of {module or '.'}\")",
        "pass",
        "test_a_star_import_in_a_scanned_module_is_refused",
    ),
    "premise-scope-not-checked": (
        '        if entry["scope"] != "<module>":\n',
        "        if False:\n",
        "test_an_entry_whose_own_scope_is_rebound_stops_the_run",
    ),
}
#: Hand mutants no test can kill, each with why: the text in the harness, its replacement and the reason.
EQUIVALENT_HAND_MUTANTS: dict[str, tuple[str, str, str]] = {
    "launcher-type-check-off": (
        "type(FN) is FUNCTION and ",
        "",
        (
            "an object that is no function has no __code__, so the code check raises in the launcher, "
            "which then ends with no last line, and every witness of the run is red"
        ),
    ),
    "launcher-closure-check-off": (
        "FN.__closure__ is None and ",
        "",
        (
            "a function with a closure is a nested def, whose code object is never the one of the "
            "top-level def at the line the static check read, so the code check refuses it first"
        ),
    ),
    "launcher-defaults-check-off": (
        "FN.__defaults__ is None and FN.__kwdefaults__ is None",
        "True",
        "a witness takes no parameter (_witness_live), so a default value is never read",
    ),
}


def test_every_hand_mutant_text_is_in_the_harness_once() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    for label, (old, _, _) in {**HAND_MUTANTS, **EQUIVALENT_HAND_MUTANTS}.items():
        assert text.count(old) == 1, (
            f"{label}: the text is in the harness {text.count(old)} times"
        )


@pytest.mark.parametrize("label", sorted(HAND_MUTANTS))
def test_each_hand_mutant_of_the_registry_checks_is_killed_by_its_named_test(
    tmp_path: Path, label: str
) -> None:
    """Each hand mutant is applied to a copy of the package, and its named test, run alone there, fails."""
    old, new, killer = HAND_MUTANTS[label]
    package = SCRIPT.parents[1]
    dest = tmp_path / "pkg"
    for part in ("src", "scripts", "tests"):
        shutil.copytree(
            package / part,
            dest / part,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
    shutil.copy2(package / "pyproject.toml", dest / "pyproject.toml")
    script = dest / "scripts" / SCRIPT.name
    text = script.read_text(encoding="utf-8")
    assert text.count(old) == 1, label
    script.write_text(text.replace(old, new), encoding="utf-8")
    test = dest / "tests" / Path(__file__).name
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--rootdir",
            str(dest),
            f"{test}::{killer}",
        ],
        cwd=dest,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=1200,
    )
    assert done.returncode == 1 and "1 failed" in done.stdout, (
        label,
        done.returncode,
        done.stdout[-1500:],
    )
