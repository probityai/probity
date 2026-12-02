"""The red-on-main record: the plugin's log lines and the verdict it prints on each test a change adds."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("red_on_main_under_test", SCRIPTS / "red_on_main.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rom = _load()
API = "TypeError: request() got an unexpected keyword argument 'epoch'"
POSITIONAL_KW = "TypeError: f() takes 1 positional argument but 2 positional arguments (and 1 keyword-only argument) were given"


@pytest.mark.parametrize(("status", "why", "guard", "expected"), [
    ("failed", "AssertionError: assert 'a' == 'b'", None, "proves"),
    ("failed", "probity_records.renewal.RenewalError: renewal_shape", None, "proves"),
    ("setup-error", "E   ValueError: a fixture broke", None, "REFUSED"),
    ("setup-error", "E   ValueError: a fixture broke", "an old rule", "guard"),
    ("error", "a status the record never writes", None, "REFUSED"),
    ("failed", API, None, "proves-api"),
    ("failed", "AttributeError: module 'probity_records.renewal' has no attribute 'LogFacts'", None, "proves-api"),
    ("failed", "TypeError: f() missing 1 required positional argument: 'x'", None, "proves-api"),
    ("failed", "ImportError: cannot import name 'X' from 'y'", None, "proves-api"),
    ("uncollectable", "E   AttributeError: module 'probity_records.renewal' has no attribute 'DEAD_CODES'", None,
     "REFUSED"),
    ("failed", "NameError: name 'LogFacts' is not defined", None, "proves-api"),
    ("failed", "ModuleNotFoundError: No module named 'probity_records.refusal'", None, "proves-api"),
    ("failed", "AttributeError: 'Request' object has no attribute 'epoch'", None, "proves-api"),
    ("failed", "AttributeError: type object 'Request' has no attribute 'of'", None, "proves-api"),
    ("failed", "TypeError: f() takes 1 positional argument but 2 were given", None, "proves-api"),
    ("failed", "TypeError: f() takes 0 positional arguments but 1 was given", None, "proves-api"),
    ("failed", "TypeError: f() takes from 1 to 2 positional arguments but 3 were given", None, "proves-api"),
    ("failed", POSITIONAL_KW, None, "proves-api"),
    ("failed", "AttributeError: 'NoneType' object has no attribute 'body'", None, "proves"),
    ("failed", "TypeError: unsupported operand type(s)", None, "proves"),
    ("passed", "", None, "REFUSED"),
    ("skipped", "Skipped: no", None, "REFUSED"),
    ("absent", "", None, "REFUSED"),
    ("passed", "", "an old rule", "guard"),
    ("failed", API, "an old rule", "guard"),
    ("uncollectable", "E   ImportError: cannot import name 'X'", "an old rule", "guard"),
    ("failed", "AssertionError: assert 1 == 2", "an old rule", "REFUSED"),
    ("skipped", "", "an old rule", "REFUSED"),
    ("absent", "", "an old rule", "REFUSED"),
    ("passed", "", "", "REFUSED"),
    ("passed", "", "   ", "REFUSED"),
])  # fmt: skip
def test_each_base_status_has_one_verdict(status: str, why: str, guard: str | None, expected: str) -> None:
    found, text = rom.verdict(status, why, guard)
    assert found == expected
    assert text, "every verdict prints its reason"
    if found == "guard":
        assert text.startswith(f"guard: {guard}")


def test_a_guard_red_by_its_assertion_names_the_base_failure() -> None:
    found, text = rom.verdict("failed", "AssertionError: assert 1 == 2", "old")
    assert found == "REFUSED" and "AssertionError: assert 1 == 2" in text and "proves the change" in text


def _write(path: Path, records: list[dict[str, Any]]) -> str:
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return str(path)


def _collected(ident: str, guard: str | None = None) -> dict[str, Any]:
    return {"kind": "collected", "id": ident, "guard": guard}


def _outcome(ident: str, detail: str, reason: str = "", when: str = "call") -> dict[str, Any]:
    return {"kind": "outcome", "id": ident, "when": when, "detail": detail, "reason": reason}


def _logs(tmp_path: Path, head: list[dict[str, Any]], main: list[dict[str, Any]],
          pristine: list[dict[str, Any]]) -> list[str]:  # fmt: skip
    return [_write(tmp_path / "head.jsonl", head), _write(tmp_path / "main.jsonl", main),
            _write(tmp_path / "pristine.jsonl", pristine)]  # fmt: skip


def _head(*ids: str, guards: dict[str, str] | None = None) -> list[dict[str, Any]]:
    guards = guards or {}
    return [_collected(i, guards.get(i)) for i in ids] + [_outcome(i, "passed") for i in ids]


def test_every_added_test_is_judged_and_old_tests_are_not(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ids = ["t.py::old", "t.py::new", "t.py::api", "t.py::guarded", "n.py::a"]
    main = [_outcome("t.py::old", "passed"), _outcome("t.py::new", "failed", "AssertionError: assert 1 == 2"),
            _outcome("t.py::api", "failed", API), _outcome("t.py::guarded", "passed"),
            {"kind": "collect_error", "id": "n.py", "detail": "E   ImportError: cannot import name 'X'"}]  # fmt: skip
    argv = _logs(tmp_path, _head(*ids, guards={"t.py::guarded": "moved here"}), main, [_collected("t.py::old")])
    assert rom.main(argv) == 1
    out = capsys.readouterr().out.splitlines()
    assert not any("t.py::old" in line for line in out)
    assert out[:3] == [
        "RED-RECORD proves     failed        t.py::new  [AssertionError: assert 1 == 2]",
        f"RED-RECORD proves-api failed        t.py::api  [{API}]",
        "RED-RECORD guard      passed        t.py::guarded  [guard: moved here]",
    ]
    assert out[3].startswith("RED-RECORD REFUSED    uncollectable n.py::a  [uncollectable on the base: its body never ran")
    assert out[3].endswith("never at module or fixture scope (E   ImportError: cannot import name 'X')]")
    assert out[4] == ("RED-RECORD added=4 proves=1 proves-api=1 guard=1 REFUSED=1 "
                      "(on the base: failed=2 passed=1 uncollectable=1)")  # fmt: skip


def test_an_undeclared_test_green_on_the_base_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = _logs(tmp_path, _head("t.py::a", "t.py::b"), [_outcome("t.py::a", "passed")], [])
    assert rom.main(argv) == 1
    out = capsys.readouterr().out
    assert "RED-RECORD REFUSED    passed        t.py::a" in out
    assert "RED-RECORD REFUSED    absent        t.py::b" in out
    assert "REFUSED=2" in out


def test_the_call_decides_on_the_base_never_the_teardown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A body that passed on the base is green there even when its teardown then errors; a body that never ran (its
    setup failed) shows nothing of its assertion."""
    main = [_outcome("t.py::a", "passed"), _outcome("t.py::a", "failed", "E   ValueError: gone", "teardown"),
            _outcome("t.py::b", "failed", "E   ValueError: no fixture", "setup"),
            _outcome("t.py::c", "skipped", "Skipped: later", "setup")]  # fmt: skip
    argv = _logs(tmp_path, _head("t.py::a", "t.py::b", "t.py::c"), main, [])
    assert rom.main(argv) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("RED-RECORD REFUSED    passed        t.py::a  [green on the base")
    assert out[1].startswith("RED-RECORD REFUSED    setup-error   t.py::b  [setup-error on the base: its body never ran")
    assert out[2].startswith("RED-RECORD REFUSED    skipped       t.py::c  [skipped on the base")
    assert out[3] == ("RED-RECORD added=3 proves=0 proves-api=0 guard=0 REFUSED=3 "
                      "(on the base: passed=1 setup-error=1 skipped=1)")  # fmt: skip


@pytest.mark.parametrize("head", [
    [],
    [_collected("t.py::a")],
    [_collected("t.py::a"), _outcome("t.py::a", "failed", "AssertionError")],
    [_collected("t.py::a"), _outcome("t.py::a", "passed"), _outcome("t.py::a", "failed", "E   x", "teardown")],
    [_collected("t.py::a"), _outcome("t.py::a", "failed", "E   x", "setup")],
    [_collected("t.py::a"), _outcome("t.py::a", "skipped", "Skipped", "setup")],
])  # fmt: skip
def test_a_head_not_all_green_is_no_record(tmp_path: Path, head: list[dict[str, Any]],
                                           capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    assert rom.main(_logs(tmp_path, head, [], [])) == 2
    assert "the head's own tests are not all green" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["{not json\n", "[1]\n", '{"kind": "collected"}\n', '{"kind": 1, "id": "x"}\n',
                                  '{"kind": "outcome", "id": "x", "detail": "failed"}\n',
                                  '{"kind": "outcome", "id": "x", "when": "later", "detail": "failed"}\n'])
def test_a_log_that_cannot_be_read_is_no_record(tmp_path: Path, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    argv = _logs(tmp_path, _head("t.py::a"), [], [])
    Path(argv[1]).write_text(text, encoding="utf-8")
    assert rom.main(argv) == 2
    assert "a log cannot be read" in capsys.readouterr().out


def test_a_missing_log_or_a_wrong_argument_count_is_no_record(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    argv = _logs(tmp_path, _head("t.py::a"), [], [])
    assert rom.main([argv[0], argv[1], str(tmp_path / "missing.jsonl")]) == 2
    assert rom.main(argv[:2]) == 2
    out = capsys.readouterr().out
    assert "a log cannot be read" in out and "usage" in out


# --- the plugin's hooks, with stand-ins for pytest's objects ---------------------------------------------------------


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_plugin_registers_the_marker() -> None:
    lines: list[tuple[str, str]] = []
    rom.pytest_configure(SimpleNamespace(addinivalue_line=lambda name, line: lines.append((name, line))))
    assert lines == [("markers", rom._MARKER_LINE)] and rom._MARKER_LINE.startswith("regression_guard(reason)")


def test_the_plugin_records_each_collected_test_with_its_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "log.jsonl"
    monkeypatch.setenv("RED_LOG", str(log))

    def item(nodeid: str, marker: Any) -> Any:
        return SimpleNamespace(nodeid=nodeid, get_closest_marker=lambda name: marker if name == rom.MARKER else None)

    rom.pytest_collection_modifyitems([
        item("a", None), item("b", SimpleNamespace(args=("why",), kwargs={})),
        item("c", SimpleNamespace(args=(), kwargs={"reason": "kw"})), item("d", SimpleNamespace(args=(), kwargs={}))])
    assert _records(log) == [_collected("a"), _collected("b", "why"), _collected("c", "kw"), _collected("d", "")]


def test_the_plugin_writes_nothing_without_a_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("RED_LOG", raising=False)
    monkeypatch.chdir(tmp_path)
    rom.pytest_collectreport(SimpleNamespace(failed=True, nodeid="x.py", longrepr="E   boom"))
    assert list(tmp_path.iterdir()) == []


def _report(when: str, outcome: str, longrepr: Any = None) -> Any:
    return SimpleNamespace(nodeid="t.py::a", when=when, outcome=outcome, longrepr=longrepr)


def test_the_plugin_records_outcomes_and_first_failure_lines(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "log.jsonl"
    monkeypatch.setenv("RED_LOG", str(log))
    crash = SimpleNamespace(reprcrash=SimpleNamespace(message=f"{API}\nmore"))
    rom.pytest_runtest_logreport(_report("setup", "passed"))
    rom.pytest_runtest_logreport(_report("call", "passed"))
    rom.pytest_runtest_logreport(_report("call", "failed", crash))
    rom.pytest_runtest_logreport(_report("setup", "failed", "trace\nE   ValueError: x\n\n"))
    rom.pytest_runtest_logreport(_report("setup", "skipped", ("f.py", 3, "Skipped: later")))
    rom.pytest_runtest_logreport(_report("teardown", "passed"))
    rom.pytest_runtest_logreport(_report("call", "failed", ""))
    rom.pytest_collectreport(SimpleNamespace(failed=False, nodeid="ok.py", longrepr=None))
    rom.pytest_collectreport(SimpleNamespace(failed=True, nodeid="bad.py", longrepr="trace\nE   ImportError: no"))
    assert _records(log) == [
        _outcome("t.py::a", "passed"), _outcome("t.py::a", "failed", API),
        _outcome("t.py::a", "failed", "E   ValueError: x", "setup"),
        _outcome("t.py::a", "skipped", "('f.py', 3, 'Skipped: later')", "setup"), _outcome("t.py::a", "failed", ""),
        {"kind": "collect_error", "id": "bad.py", "detail": "E   ImportError: no"}]  # fmt: skip


# --- one real run: the plugin under --strict-markers on a base whose conftest does not know the marker ---------------


_TESTS = '''import impl
import pytest


def test_old():
    assert impl.f() >= 1


def test_new():
    assert impl.f() == 2


def test_api():
    assert impl.g() == 3


@pytest.mark.regression_guard("its rule predates the change")
def test_guarded():
    assert impl.h() == 0
'''


def _pytest(where: Path, log: Path, *args: str) -> None:
    env = {**os.environ, "RED_LOG": str(log), "PYTHONPATH": os.pathsep.join([str(SCRIPTS), str(where)])}
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "red_on_main",
                    "--strict-markers", "--rootdir", str(where), *args, "test_x.py"],
                   cwd=where, env=env, capture_output=True, text=True, check=False, timeout=120)  # fmt: skip


def test_a_real_run_on_head_and_base_gives_each_verdict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    head, base = tmp_path / "head", tmp_path / "base"
    for where, impl in ((head, "def f(): return 2\ndef g(): return 3\ndef h(): return 0\n"),
                        (base, "def f(): return 1\ndef h(): return 0\n")):  # fmt: skip
        where.mkdir()
        (where / "impl.py").write_text(impl, encoding="utf-8")
    (head / "test_x.py").write_text(_TESTS, encoding="utf-8")
    (base / "test_x.py").write_text("import impl\n\n\ndef test_old():\n    assert impl.f() >= 1\n", encoding="utf-8")
    logs = tmp_path / "logs"
    logs.mkdir()
    _pytest(head, logs / "head.jsonl")
    _pytest(base, logs / "pristine.jsonl", "--collect-only")
    (base / "test_x.py").write_text(_TESTS, encoding="utf-8")
    _pytest(base, logs / "main.jsonl")
    assert rom.main([str(logs / "head.jsonl"), str(logs / "main.jsonl"), str(logs / "pristine.jsonl")]) == 0
    out = capsys.readouterr().out.splitlines()
    assert [line.split()[1:4] for line in out[:-1]] == [
        ["proves", "failed", "test_x.py::test_new"],
        ["proves-api", "failed", "test_x.py::test_api"],
        ["guard", "passed", "test_x.py::test_guarded"],
    ]
    assert "AttributeError: module 'impl' has no attribute 'g'" in out[1]
    assert "[guard: its rule predates the change]" in out[2]
    assert out[-1].startswith("RED-RECORD added=3 proves=1 proves-api=1 guard=1 REFUSED=0")


def test_a_new_name_at_module_scope_hides_no_test_green_on_the_base(tmp_path: Path,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    """One new name at module scope stops the whole file on the base, so a test there that the base passes would read
    as unjudged proof. It is refused: the new name belongs inside the body of the test that needs it."""
    head, base = tmp_path / "head", tmp_path / "base"
    for where, impl in ((head, "def f(): return 2\ndef g(): return 3\n"), (base, "def f(): return 2\n")):
        where.mkdir()
        (where / "impl.py").write_text(impl, encoding="utf-8")
    hidden = "import impl\n\nNEW = impl.g\n\n\ndef test_old_rule():\n    assert impl.f() == 2\n"
    (head / "test_x.py").write_text(hidden, encoding="utf-8")
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "pristine.jsonl").touch()  # the base holds no test_x.py: its pristine collection records nothing
    _pytest(head, logs / "head.jsonl")
    (base / "test_x.py").write_text(hidden, encoding="utf-8")
    _pytest(base, logs / "main.jsonl")
    assert rom.main([str(logs / "head.jsonl"), str(logs / "main.jsonl"), str(logs / "pristine.jsonl")]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("RED-RECORD REFUSED    uncollectable test_x.py::test_old_rule  [uncollectable on the base")
    assert out[-1].startswith("RED-RECORD added=1 proves=0 proves-api=0 guard=0 REFUSED=1")


# --- the record command: the three runs from one command -------------------------------------------------------------


def _commit(repo: Path, message: str) -> str:
    """A commit with no identity, signing or hook of this machine's: a temporary repository, never a real address."""
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c",
           "core.hooksPath=/dev/null"]  # fmt: skip
    subprocess.run([*git, "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run([*git, "commit", "-q", "-m", message], cwd=repo, check=True, capture_output=True)
    done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True)
    return done.stdout.strip()


_RECORD_TESTS = '''import json
from pathlib import Path

import probity_records
import pytest


def test_old():
    assert probity_records.f() >= 1


def test_new():
    assert probity_records.f() == 2


def test_api():
    assert probity_records.g() == 3


@pytest.mark.regression_guard("its rule predates the change")
def test_guarded():
    assert probity_records.h() == 0


@pytest.mark.regression_guard("it reads a file of tests/data, which the base run lays over its own tests")
def test_data():
    assert json.loads((Path(__file__).parent / "data" / "d.json").read_text("utf-8")) == {"n": 2}
'''


def _package_repo(tmp_path: Path) -> tuple[Path, str]:
    """A repository whose package directory ``pkg`` holds a base commit and, on top of it, a head that adds a test file,
    a data file and a name. Returns the package directory and the base commit."""
    repo = tmp_path / "repo"
    pkg = repo / "pkg"
    (pkg / "src" / "probity_records").mkdir(parents=True)
    (pkg / "tests").mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (pkg / "src" / "probity_records" / "__init__.py").write_text("def f(): return 1\ndef h(): return 0\n", "utf-8")
    (pkg / "tests" / "test_x.py").write_text(_RECORD_TESTS.split("def test_new")[0], encoding="utf-8")
    base = _commit(repo, "base")
    (pkg / "src" / "probity_records" / "__init__.py").write_text(
        "def f(): return 2\ndef g(): return 3\ndef h(): return 0\n", "utf-8")
    (pkg / "tests" / "test_x.py").write_text(_RECORD_TESTS, encoding="utf-8")
    (pkg / "tests" / "test_y.py").write_text("import probity_records\n\n\ndef test_y():\n    assert probity_records.g() == 3\n",
                                              encoding="utf-8")  # fmt: skip
    (pkg / "tests" / "data").mkdir()
    (pkg / "tests" / "data" / "d.json").write_text('{"n": 2}', encoding="utf-8")
    _commit(repo, "head")
    return pkg, base


def test_record_makes_the_three_runs_and_judges_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    """One command: the head run, the base's own files collected (the base has no ``test_y.py``), and the base run on a
    ``git archive`` of the base with the head's test files and ``tests/data`` laid over it."""
    pkg, base = _package_repo(tmp_path)
    monkeypatch.chdir(pkg)
    assert rom.record(["--base", base, "tests/test_x.py", "tests/test_y.py"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith(f"RED-RECORD base {base} source ") and "red-on-main-" in out[0]
    assert [line.split()[1:4] for line in out[1:-1]] == [
        ["proves", "failed", "tests/test_x.py::test_new"],
        ["proves-api", "failed", "tests/test_x.py::test_api"],
        ["guard", "passed", "tests/test_x.py::test_guarded"],
        ["guard", "passed", "tests/test_x.py::test_data"],
        ["proves-api", "failed", "tests/test_y.py::test_y"],
    ]
    assert out[-1].startswith("RED-RECORD added=5 proves=1 proves-api=2 guard=2 REFUSED=0")


@pytest.mark.parametrize("argv", [[], ["--base", "HEAD"], ["tests/test_x.py"], ["--base"]])
def test_record_needs_a_base_and_test_files(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert rom.record(argv) == 2
    assert "usage" in capsys.readouterr().out


@pytest.mark.parametrize("base", ["-p", "0" * 40, "no-such-ref"])
def test_record_refuses_a_base_that_is_no_commit(base: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    pkg, _ = _package_repo(tmp_path)
    monkeypatch.chdir(pkg)
    assert rom.record(["--base", base, "tests/test_x.py"]) == 2
    assert "is no commit of the repository" in capsys.readouterr().out


def test_record_is_no_record_when_the_head_run_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    pkg, base = _package_repo(tmp_path)
    (pkg / "tests" / "test_x.py").write_text("def test_red():\n    assert False\n", encoding="utf-8")
    monkeypatch.chdir(pkg)
    assert rom.record(["--base", base, "tests/test_x.py"]) == 2
    assert "the head run of the named files failed" in capsys.readouterr().out


def test_record_refuses_a_base_run_that_would_import_the_head(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              capsys: pytest.CaptureFixture[str]) -> None:
    """A base whose tree holds no package source is not the base: the run would find the package elsewhere, so it
    is refused rather than judged against the installed package."""
    pkg, _ = _package_repo(tmp_path)
    repo = pkg.parent
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "rm", "-rq", "pkg/src"], cwd=repo, check=True, capture_output=True)
    gutted = _commit(repo, "no source")
    subprocess.run(["git", "checkout", head, "--", "pkg/src"], cwd=repo, check=True, capture_output=True)
    monkeypatch.chdir(pkg)
    assert rom.record(["--base", gutted, "tests/test_y.py"]) == 2
    assert "the base run would not import the base source" in capsys.readouterr().out
