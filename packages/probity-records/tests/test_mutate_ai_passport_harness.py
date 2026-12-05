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
LINE = re.compile(r"^MUTANT (\d{3}) (killed_memory|killed|SURVIVED|timeout|invalid|ERROR rc=-?\d+): .+$")
SUMMARY = re.compile(
    r"^MUTANTS total=(\d+) not_killed=(\d+) survived=(\d+) error=(\d+) timeout=(\d+) killed_memory=(\d+) invalid=(\d+)$"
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
    ("a", "def gate(x):", "def gate(x:", "invalid"),  # a mutant that does not compile is invalid: never a kill
    ("b", "        if nxt in chain:\n            break\n", "", "killed_memory"),  # the walk never ends on a cycle
    ("b", "chain = [start]", "chain = [start]\n    import time\n    time.sleep(120)", "timeout"),
    ("a", "return 'small'", "return 'big'", "killed"),
    ("a", "def gate(x):", "import tinypkg_missing_dependency\n\n\ndef gate(x):", "ERROR rc=102"),  # compiles, fails to collect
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
            for p in sorted(root.rglob("*")) if p.is_file()}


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
    # The clock must part the sleeping mutant (120 s) from the runaway one, which needs about 4 s to fill its cap on an idle
    # machine: 6 s read the runaway as a timeout on a loaded one. 20 s keeps five times that margin.
    monkeypatch.setattr(module, "TIMEOUT_S", 20)
    monkeypatch.chdir(project)
    return module, project


@pytest.mark.parametrize(("status", "expected"), [
    (100, "SURVIVED"),
    (101, "killed"),
    (110, "killed_memory"),  # only the launcher's own status says the memory cap ended the tests
    (102, "ERROR rc=102"),
    (103, "ERROR rc=103"),
    (104, "ERROR rc=104"),
    (105, "ERROR rc=105"),
    (0, "ERROR rc=0"),  # the process ended 0 without pytest finishing: not a survivor
    (1, "ERROR rc=1"),  # a crash is not a kill
    (-9, "ERROR rc=-9"),  # SIGKILL, for one the kernel's OOM killer
    (137, "ERROR rc=137"),
    (124, "ERROR rc=124"),
    (2**31, "ERROR rc=2147483648"),
    (-(2**31), "ERROR rc=-2147483648"),
])
def test_the_verdict_comes_from_the_launcher_status_alone(
        harness: tuple[ModuleType, Path], status: int, expected: str) -> None:
    module, _ = harness
    assert module.verdict(status) == expected
    # main() raises on a label this check refuses, which would end a whole run on one mutant: a SIGKILLed one (-9) included
    assert module._VERDICT.fullmatch(module.verdict(status)), module.verdict(status)


@pytest.mark.parametrize(("body", "expected"), [
    ("def test_x():\n    assert True\n", "SURVIVED"),
    ("def test_x():\n    assert False\n", "killed"),
    ("def test_x(:\n    pass\n", "ERROR rc=102"),  # collection error
    ("x = 1\n", "ERROR rc=105"),  # no test collected
    ("import os\n\n\ndef test_x():\n    os._exit(0)\n", "ERROR rc=0"),  # the process leaves without a pytest status
    ("def test_x():\n    raise SystemExit(0)\n", "killed"),  # pytest reports it as a failed test
    # F3: the word MemoryError in a failure is text, not exhaustion
    ("def test_x():\n    assert False, 'refuses as MemoryError would'\n", "killed"),
    ("def test_x():\n    print('MemoryError')\n    raise AssertionError('MemoryError')\n", "killed"),
    (("import pytest\n\n\ndef test_x():\n    with pytest.raises(MemoryError):\n        raise MemoryError\n"
      "    assert False\n"), "killed"),  # the MemoryError was expected and caught; the failure is an assertion
    # F2: a MemoryError that was expected (xfail) is not the cap's kill; the failure after it is an assertion
    (("import pytest\n\n\n@pytest.mark.xfail(raises=MemoryError, strict=True)\ndef test_a():\n    raise MemoryError\n\n\n"
      "def test_b():\n    assert False\n"), "killed"),
    # F3: exhaustion in a fixture (the setup phase) and in the test body are both the cap
    (("import pytest\n\n\n@pytest.fixture\ndef grow():\n    chain = []\n    while True:\n        chain.append(0)\n\n\n"
      "def test_x(grow):\n    pass\n"), "killed_memory"),
    ("def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n", "killed_memory"),
])
def test_each_pytest_ending_through_the_real_launcher(
        harness: tuple[ModuleType, Path], tmp_path: Path, body: str, expected: str) -> None:
    module, _ = harness
    root = tmp_path / "one"
    _write(root, {"test_one.py": body})
    done = module.run_tests(root, timeout=60, tests=("test_one.py",))
    assert module.verdict(done.returncode) == expected


@pytest.mark.parametrize("broken", ["test_a.py", "test_b.py"])
def test_a_collection_error_beside_a_good_test_file_is_never_a_kill(
        harness: tuple[ModuleType, Path], tmp_path: Path, broken: str) -> None:
    """``-x`` makes pytest end 1, the status of a failed test, once a second file is met after a collection error."""
    module, _ = harness
    root = tmp_path / "two"
    good = "def test_x():\n    assert True\n"
    _write(root, {"test_a.py": good, "test_b.py": good, broken: "def test_x(:\n    pass\n"})
    done = module.run_tests(root, timeout=60, tests=("test_a.py", "test_b.py"))
    assert module.verdict(done.returncode) == "ERROR rc=102"


def test_a_mutant_that_allocates_without_bound_stops_at_its_own_cap(
        harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
    module, _ = harness
    root = tmp_path / "runaway"
    _write(root, {"test_run.py": "def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n"})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == "killed_memory"


# ---- r3: the cap's kill is read the same on every host. After a test meets the cap, the memory it holds stays held (a
# ---- global, or the frame pytest keeps for post-mortem), so pytest's own reporting runs with what is left below the cap,
# ---- and how much that is depends on the allocator and the host. These cases leave no headroom at all, on any host. ----

HELD_RUNAWAY = "HELD = []\n\n\ndef test_x():\n    while True:\n        HELD.append(0)\n"
#: Reporting that needs memory: more than a runaway list can leave below a 256 MiB cap (at most an eighth of the list).
REPORT_NEEDS = (
    "HOLD = []\n\n\ndef pytest_runtest_logreport(report):\n    if report.failed:\n        HOLD.append(bytearray(64 << 20))\n"
)


#: Where the cap is met. Each of the launcher's three phase wrappers lifts the limit on its own, so each phase needs a case: a
#: wrapper that lost its lift would still read the call phase right and fail only here.
HELD_IN = {
    "global": HELD_RUNAWAY,
    "frame": "def test_x():\n    chain = []\n    while True:\n        chain.append(0)\n",
    "setup": ("import pytest\n\nHELD = []\n\n\n@pytest.fixture\ndef grow():\n    while True:\n        HELD.append(0)\n\n\n"
              "def test_x(grow):\n    pass\n"),
    "teardown": ("import pytest\n\nHELD = []\n\n\n@pytest.fixture\ndef grow():\n    yield\n    while True:\n        HELD.append(0)\n\n\n"
                 "def test_x(grow):\n    pass\n"),
}


@pytest.mark.parametrize("held", list(HELD_IN))
def test_a_kill_at_the_cap_is_read_when_the_report_itself_needs_memory(
        harness: tuple[ModuleType, Path], tmp_path: Path, held: str) -> None:
    module, _ = harness
    root = tmp_path / "held"
    _write(root, {"conftest.py": REPORT_NEEDS, "test_run.py": HELD_IN[held]})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == "killed_memory", done.stdout[-2000:] + done.stderr[-2000:]


def test_the_reserve_is_never_the_tests_own_memory(harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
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
        harness: tuple[ModuleType, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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


@pytest.mark.parametrize("after", ["os._exit(1)", "os.kill(os.getpid(), signal.SIGKILL)"])
def test_a_crash_after_the_cap_is_an_error_not_a_memory_kill(
        harness: tuple[ModuleType, Path], tmp_path: Path, after: str) -> None:
    """killed_memory is pytest ending 1 on a MemoryError; a process that never lets pytest end is an ERROR."""
    module, _ = harness
    root = tmp_path / "crash"
    conftest = f"import os\nimport signal\n\n\ndef pytest_sessionfinish(session, exitstatus):\n    {after}\n"
    _write(root, {"conftest.py": conftest, "test_run.py": HELD_RUNAWAY})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == ("ERROR rc=1" if after.startswith("os._exit") else "ERROR rc=-9")


@pytest.mark.parametrize(("raised", "expected"), [
    ("RuntimeError('a plugin fails')", "ERROR rc=103"),  # pytest ends 3: an internal error
    ("KeyboardInterrupt()", "ERROR rc=102"),  # pytest ends 2: interrupted
])
def test_a_pytest_that_ends_other_than_1_after_a_cap_kill_is_an_error_not_a_memory_kill(
        harness: tuple[ModuleType, Path], tmp_path: Path, raised: str, expected: str) -> None:
    """killed_memory is pytest ending 1 on a MemoryError. A plugin that fails while it reports the kill ends pytest with
    another status, and that run proved nothing about the tests: the memory flag alone must never make it a kill."""
    module, _ = harness
    root = tmp_path / "reporting-fails"
    conftest = f"def pytest_runtest_logreport(report):\n    if report.failed:\n        raise {raised}\n"
    _write(root, {"conftest.py": conftest, "test_run.py": HELD_RUNAWAY})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == expected, done.stdout[-2000:] + done.stderr[-2000:]


def test_no_test_runs_after_one_ends_at_the_cap(harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
    """The launcher stops at the first failure (-x). Past a cap kill the limit is the cap plus the reporting reserve, so a
    test that ran then would take the reserve as its own memory (the reserve is never a test's own memory)."""
    module, _ = harness
    root = tmp_path / "after-the-cap"
    after = "def test_after():\n    open('ran-after-the-cap', 'w').close()\n"
    _write(root, {"test_run.py": HELD_RUNAWAY + "\n\n" + after})
    done = module.run_tests(root, timeout=120, tests=("test_run.py",))
    assert module.verdict(done.returncode) == "killed_memory", done.stdout[-2000:] + done.stderr[-2000:]
    assert not (root / "ran-after-the-cap").exists(), "a test ran after the one that met the cap"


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
    assert module.verdict(done.returncode) == "SURVIVED"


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
    total, not_killed, survived, error, timed_out, memory, invalid = map(int, summary.groups())
    assert total == len(MUTANTS) == len(verdicts)
    assert (survived, error, timed_out, memory, invalid) == (1, 1, 1, 1, 1)
    assert not_killed == survived + error + invalid == 3
    assert lines[-1].startswith(f"MUTANTS total={total} not_killed={not_killed} "), "the prefix a lander reads"
    assert sum(1 for line in lines if line.startswith("MUTANTS ")) == 1
    assert _tree(project) == before, "the checkout was written"


def test_report_mode_exits_zero_when_every_mutant_has_a_verdict(
        harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness
    assert module.main(["--jobs", "3", "--report"]) == 0
    assert "not_killed=3" in capsys.readouterr().out


def test_a_run_with_no_survivor_and_no_error_exits_zero(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness
    monkeypatch.setattr(module, "MUTANTS", [module.MUTANTS[0], module.MUTANTS[5]])
    assert module.main(["--jobs", "2"]) == 0
    assert "MUTANTS total=2 not_killed=0 survived=0 error=0 timeout=0 killed_memory=0 invalid=0" in capsys.readouterr().out


def test_the_clock_kills_and_the_file_is_put_back(harness: tuple[ModuleType, Path], tmp_path: Path) -> None:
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
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, _ = harness

    def broken(root: Path, src: str, number: int) -> str:
        raise RuntimeError(f"disk full on mutant {number}")

    monkeypatch.setattr(module, "killed_in", broken)
    with pytest.raises(RuntimeError, match="disk full"):
        module.main(["--jobs", "2"])
    assert "MUTANTS total" not in capsys.readouterr().out


def test_a_verdict_that_is_none_of_the_known_labels_is_a_failure_and_leaves_no_summary_line(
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
    assert "BAD_ANCHOR 008" in out
    assert "bad=1" in out
    assert "MUTANT " not in out
    assert module.main(["--jobs", "2"]) == 1
    assert "MUTANTS total=8 bad_anchor=1" in capsys.readouterr().out


# ---- r2: the control runs where the mutants run (F1), a mutant that does not compile is no kill (F2), the memory label
# ---- comes from the launcher (F3, tested above through the real launcher), and the checkout is never written (F4) ----

SPARE = ("a", "return x + 0", "return x - 0")  # spare() is untested: the verdict of this mutant is SURVIVED


def _only(monkeypatch: pytest.MonkeyPatch, module: ModuleType, mutants: list[tuple[str, str, str]]) -> None:
    paths = {"a": Path("src/tinypkg/a.py"), "b": Path("src/tinypkg/b.py")}
    monkeypatch.setattr(module, "MUTANTS", [(paths[m], old, new) for m, old, new in mutants])


@pytest.mark.parametrize("where", ["outside-the-package", "inside-dot-git"])
def test_a_test_that_fails_only_in_the_worker_copy_stops_the_run_and_is_never_a_kill(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], where: str) -> None:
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
    _project(project, {"tests/test_a.py": body, "tests/test_b.py": "def test_b():\n    assert True\n"})
    monkeypatch.setattr(module, "V", Path("src/tinypkg/a.py"))
    monkeypatch.setattr(module, "R", Path("src/tinypkg/b.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py", "tests/test_b.py"))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    monkeypatch.setattr(module, "TIMEOUT_S", 30)
    _only(monkeypatch, module, [SPARE, ("a", "if x > 3:", "if x > 4:")])
    monkeypatch.chdir(project)
    assert module.green(project), "green in the checkout: the probe means nothing otherwise"
    capsys.readouterr()
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert "CONTROL red" in out, out
    assert "MUTANT " not in out, out
    assert "MUTANTS " not in out, out
    assert module.main(["--jobs", "2", "--report"]) == 2


def test_a_control_that_fails_in_one_worker_copy_only_stops_the_run_and_names_the_copy(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module = _load()
    project = _project(tmp_path / "proj", {
        "tests/test_a.py": "from pathlib import Path\n\n\ndef test_a():\n    assert 'w1' not in Path(__file__).parts\n",
        "tests/test_b.py": "def test_b():\n    assert True\n"})
    for name, value in (("V", "a"), ("R", "b")):
        monkeypatch.setattr(module, name, Path(f"src/tinypkg/{value}.py"))
    monkeypatch.setattr(module, "TESTS", ("tests/test_a.py", "tests/test_b.py"))
    monkeypatch.setattr(module, "MEMORY_CAP_BYTES", CAP)
    _only(monkeypatch, module, [SPARE, SPARE, SPARE])
    monkeypatch.chdir(project)
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert "CONTROL red in" in out
    assert "w1" in out
    assert "MUTANT" not in out
    assert module.main(["--jobs", "1", "--report"]) == 0, "one copy only: every control is green and the run goes on"
    assert "MUTANTS total=3 not_killed=3 survived=3" in capsys.readouterr().out


def test_the_control_runs_with_each_workers_own_environment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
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
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module, project = harness
    _write(project, {"tests/test_a.py": "import time\n\n\ndef test_a():\n    time.sleep(60)\n"})
    monkeypatch.setattr(module, "TIMEOUT_S", 3)
    assert module.main(["--jobs", "2"]) == 2
    out = capsys.readouterr().out
    assert "CONTROL red" in out
    assert "MUTANT " not in out


@pytest.mark.parametrize(("old", "new"), [
    ("def gate(x):", "def gate(x:"),  # a syntax error
    ("    return 'small'", "  return 'small'"),  # an indentation error: a dedent to no outer level
    ("        return 'big'", "    return 'big'"),  # an indentation error: the if has no indented block
    ("def gate(x):", "def gate(x):\x00"),  # a NUL byte in the source
    ("    return 'small'", "return 'small'"),  # the body leaves its function
    ("def gate(x):", "def gate(x):\n" + " " * 4 + "(" * 5000),  # a parser limit: nested to the stack's end
])
def test_a_mutant_that_does_not_compile_is_invalid_even_when_the_tests_import_lazily(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], old: str, new: str) -> None:
    """A syntax error met only at test time fails a test, and a failed test reads as a kill: it must never reach pytest."""
    # The premise of each case, held here so a case that compiles (r2 had one: a deeper indent is a valid block, so that
    # mutant was an equivalent one and SURVIVED is right for it) can never pass as an invalid one again.
    assert GATE.count(old) == 1
    with pytest.raises((SyntaxError, ValueError)):
        compile(GATE.replace(old, new), "a.py", "exec", dont_inherit=True)
    module = _load()
    body = "def test_gate():\n    from tinypkg.a import gate\n    assert gate(4) == 'big'\n"
    project = _project(tmp_path / "proj", {"tests/test_a.py": body, "tests/test_b.py": "def test_b():\n    assert True\n"})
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
    assert "not_killed=1 survived=0 error=0 timeout=0 killed_memory=0 invalid=1" in out
    assert _tree(project) == before


def test_a_failed_test_whose_text_names_memoryerror_keeps_the_plain_kill_label(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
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
        harness: tuple[ModuleType, Path], capsys: pytest.CaptureFixture[str]) -> None:
    module, project = harness
    before = _tree(project)
    assert module.green(project)
    assert module.main(["--jobs", "2", "--report"]) == 0
    capsys.readouterr()
    assert not list(project.rglob("__pycache__")), "the control wrote bytecode into the checkout"
    assert not list(project.rglob("*.pyc"))
    assert _tree(project) == before, "the checkout was written (every file, bytecode and caches included)"


@pytest.mark.parametrize("old", ["return", "x"])
def test_a_target_that_is_in_its_module_twice_is_a_bad_anchor(
        harness: tuple[ModuleType, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], old: str) -> None:
    module, _ = harness
    monkeypatch.setattr(module, "MUTANTS", [(Path("src/tinypkg/a.py"), old, old + "0")])
    assert module.main(["anchors"]) == 1
    assert "BAD_ANCHOR 001" in capsys.readouterr().out


def test_every_mutant_of_the_real_corpus_compiles() -> None:
    """The census of the real 338: none of them may be invalid, or the closing run would carry a mutant that can never be
    killed by a test."""
    module = _load()
    package = SCRIPT.parents[1]
    assert len(module.MUTANTS) == 338, "the closing run's lander pins 338; a mutant deleted here must fail a test as well"
    bad = []
    for number, (path, old, new) in enumerate(module.MUTANTS, 1):
        text = (package / path).read_text(encoding="utf-8")
        assert text.count(old) == 1, f"mutant {number:03d}: the target is not in {path} exactly once"
        try:
            compile(text.replace(old, new), str(path), "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as err:
            bad.append(f"{number:03d} {path.name}: {err}")
    assert not bad, bad
