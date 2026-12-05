"""A per-test record of what each test a change adds proves on the base source, read test by test.

Two uses, in one file:

* As a pytest plugin (``-p red_on_main`` with ``scripts`` on ``PYTHONPATH`` and ``RED_LOG`` naming a file) it appends one
  JSON line for each collected test (with its ``regression_guard`` reason, if it declares one), each collection error,
  each call outcome and each setup or teardown that did not pass (with the phase and the first line of its failure).
  It registers the ``regression_guard`` marker itself, so a test file copied onto a base whose ``conftest.py`` does not
  know the marker still collects under ``--strict-markers``.
* As a command, ``python scripts/red_on_main.py HEAD_LOG MAIN_LOG PRISTINE_LOG``, it reads three such logs and prints one
  verdict for every test the head adds. HEAD_LOG is the head's own tests run on the head, MAIN_LOG is the same test files
  run on the base commit's source (collection errors continued past), and PRISTINE_LOG is the base commit's own test
  files collected, so a test that already existed is not counted as added.
* As a command, ``python scripts/red_on_main.py record --base BASE TEST_FILE...``, run from the package directory, it
  makes the three logs itself and then prints the same verdicts: the head run of the named test files, the base's own
  copies of them collected (only those that exist at BASE), and the base run, on a ``git archive`` of BASE with the named
  test files and ``tests/data`` of the head laid over it, and ``--continue-on-collection-errors``. The base run first
  proves that it imports the base source, so a record never judges the head against itself.

On the base, a test's status is its call: ``passed``, ``failed`` or ``skipped``. A test whose setup failed never ran its
body (``setup-error``), one whose file did not collect is ``uncollectable``, and one with no record is ``absent``. A
teardown never decides it: a body that passed is green, whatever its teardown did. On the head every phase must pass.

An added test either proves the change or is a declared regression guard:

* ``proves``: its call is red on the base by its own assertion (the behaviour it checks is new).
* ``proves-api``: red on the base only because the base lacks a name the test's own call reaches (a missing keyword
  argument, a positional parameter, module attribute, class attribute, global or importable name). It cannot pass
  there, but the record does not show what its assertion would say; the base reason is printed so a reader can judge,
  and a reader should check each one whose subject predates the change.
* ``guard``: declared with ``@pytest.mark.regression_guard("<reason>")``: its subject predates the change (a case
  moved from another suite, a new input to an old rule), so it is green on the base, or its body cannot run there. The
  reason is printed.
* ``REFUSED``: green on the base without a declaration (it proves nothing about the change), a declared guard that is
  red on the base by its own assertion (it proves the change, so the declaration is false), a declaration with no
  reason, a test skipped or never run on the base, or an undeclared test whose body never ran there (an uncollectable
  file, a failed setup). One new name at module or fixture scope stops every test of the file or fixture, so a test
  green on the base would hide behind it; a new name belongs inside the test body, where only that test reaches it.

Exit 0 when no added test is refused, 1 when one is, 2 when a log cannot be read, the head's own tests are not all
green, or a run of ``record`` cannot be made as described.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from io import BytesIO
from pathlib import Path
from typing import Any

MARKER = "regression_guard"
_MARKER_LINE = f"{MARKER}(reason): a test whose subject predates the change, so it may pass on the base source"
#: A failure that says the base lacks a name the test calls, not that the base behaves otherwise.
_MISSING_NAME = re.compile(
    r"^(?:E\s+)?(?:TypeError: .*(?:unexpected keyword argument|missing \d+ required"
    r"|takes (?:from \d+ to \d+|\d+) positional arguments? but \d+ )"
    r"|AttributeError: (?:module '[\w.]+'|type object '\w+'|'(?!NoneType')\w+' object) has no attribute"
    r"|NameError: name '\w+' is not defined"
    r"|ModuleNotFoundError: No module named"
    r"|ImportError: cannot import name)"
)
_PHASES = ("setup", "call", "teardown")
#: Base statuses whose test body never ran there.
_NOT_RUN = {"setup-error", "uncollectable"}


def _emit(record: dict[str, Any]) -> None:
    path = os.environ.get("RED_LOG")
    if path:
        with Path(path).open("a", encoding="utf-8") as out:
            out.write(json.dumps(record) + "\n")


def _first_line(text: str, last: bool = False) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    if not lines:
        return ""
    return lines[-1] if last else lines[0]


def _reason(report: Any) -> str:
    crash = getattr(report.longrepr, "reprcrash", None)
    if crash is not None:
        return _first_line(str(crash.message))
    return _first_line(str(report.longrepr), last=True)


def pytest_configure(config: Any) -> None:
    config.addinivalue_line("markers", _MARKER_LINE)


def pytest_collection_modifyitems(items: list[Any]) -> None:
    for item in items:
        marker = item.get_closest_marker(MARKER)
        guard = None
        if marker is not None:
            guard = str(marker.args[0] if marker.args else marker.kwargs.get("reason", ""))
        _emit({"kind": "collected", "id": item.nodeid, "guard": guard})


def pytest_collectreport(report: Any) -> None:
    if report.failed:
        _emit({"kind": "collect_error", "id": report.nodeid, "detail": _reason(report)})


def pytest_runtest_logreport(report: Any) -> None:
    if report.when != "call" and report.outcome == "passed":
        return
    _emit({"kind": "outcome", "id": report.nodeid, "when": report.when, "detail": report.outcome,
           "reason": "" if report.outcome == "passed" else _reason(report)})  # fmt: skip


def _read(path: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line]
    for record in records:
        shaped = isinstance(record, dict) and isinstance(record.get("kind"), str) and isinstance(record.get("id"), str)
        if not shaped or (record["kind"] == "outcome" and record.get("when") not in _PHASES):
            raise ValueError(f"not a red_on_main record: {record!r}")
    return records


def _phases(log: list[dict[str, Any]]) -> dict[str, dict[str, tuple[str, str]]]:
    """Each test's recorded phases: the call always, a setup or teardown only when it did not pass."""
    out: dict[str, dict[str, tuple[str, str]]] = {}
    for r in log:
        if r["kind"] == "outcome":
            out.setdefault(r["id"], {})[r["when"]] = (str(r.get("detail", "")), str(r.get("reason", "")))
    return out


def _green(phases: dict[str, tuple[str, str]]) -> bool:
    return "call" in phases and all(detail == "passed" for detail, _ in phases.values())


def _base_status(phases: dict[str, tuple[str, str]]) -> tuple[str, str] | None:
    if "call" in phases:
        return phases["call"]
    if "setup" in phases:
        detail, why = phases["setup"]
        return ("setup-error" if detail == "failed" else detail), why
    return None


def _file(nodeid: str) -> str:
    return nodeid.split("::", 1)[0]


def verdict(status: str, why: str, guard: str | None) -> tuple[str, str]:
    """The verdict on one added test, and the text printed beside it.

    ``status`` is its status on the base (``passed``, ``failed``, ``skipped``, ``setup-error``, ``uncollectable`` or
    ``absent``), ``why`` the base's first failure line, ``guard`` its ``regression_guard`` reason (None when it declares
    none)."""
    red = status == "failed"
    missing_name = status in _NOT_RUN or (red and bool(_MISSING_NAME.match(why)))
    unjudged = f"{status} on the base: it was never judged there"
    if guard is None:
        if status in _NOT_RUN:
            return "REFUSED", (f"{status} on the base: its body never ran there, so nothing shows what it proves; reach a"
                               f" new name inside the test body, never at module or fixture scope ({why})")
        if missing_name:
            return "proves-api", why
        if red:
            return "proves", why
        if status == "passed":
            return "REFUSED", "green on the base and not a declared regression_guard: it proves nothing of the change"
        return "REFUSED", unjudged
    if not guard.strip():
        return "REFUSED", "a regression_guard needs its reason"
    if status == "passed" or missing_name:
        return "guard", f"guard: {guard}" + (f" (base: {why})" if why else "")
    if red:
        return "REFUSED", f"a declared regression_guard red on the base by its own assertion ({why}): it proves the change"
    return "REFUSED", f"a declared regression_guard {unjudged}"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("RED-RECORD usage: red_on_main.py HEAD_LOG MAIN_LOG PRISTINE_LOG")
        return 2
    try:
        head_log, main_log, pristine_log = (_read(p) for p in argv)
    except (OSError, ValueError) as exc:
        print(f"RED-RECORD a log cannot be read: {exc}")
        return 2
    head = [r["id"] for r in head_log if r["kind"] == "collected"]
    guards = {r["id"]: r.get("guard") for r in head_log if r["kind"] == "collected"}
    head_phases = _phases(head_log)
    if not head or not all(_green(head_phases.get(i, {})) for i in head):
        print("RED-RECORD the head's own tests are not all green")
        return 2
    pristine = {r["id"] for r in pristine_log if r["kind"] == "collected"}
    base_phases = _phases(main_log)
    broken = {r["id"]: str(r.get("detail", "")) for r in main_log if r["kind"] == "collect_error"}
    added = [i for i in head if i not in pristine]
    verdicts: dict[str, int] = {}
    statuses: dict[str, int] = {}
    for ident in added:
        found_status = _base_status(base_phases.get(ident, {}))
        if found_status is not None:
            status, why = found_status
        elif _file(ident) in broken:
            status, why = "uncollectable", broken[_file(ident)]
        else:
            status, why = "absent", ""
        found, text = verdict(status, why, guards.get(ident))
        verdicts[found] = verdicts.get(found, 0) + 1
        statuses[status] = statuses.get(status, 0) + 1
        print(f"RED-RECORD {found:10} {status:13} {ident}" + (f"  [{text}]" if text else ""))
    counts = " ".join(f"{k}={verdicts.get(k, 0)}" for k in ("proves", "proves-api", "guard", "REFUSED"))
    base = " ".join(f"{k}={v}" for k, v in sorted(statuses.items()))
    print(f"RED-RECORD added={len(added)} {counts} (on the base: {base})")
    return 1 if verdicts.get("REFUSED") else 0


#: The package the record judges, and where its source sits under the package directory.
_PACKAGE, _SOURCE = "probity_records", "src"
_RUN_BOUND_S = 1800


def _run(cmd: list[str], *, cwd: Path, source: Path, log: Path | None = None) -> subprocess.CompletedProcess[str]:
    """``cmd`` in ``cwd`` with this tool's directory and ``source`` first on the module path, so the plugin loads and
    ``source`` is the package a test imports; ``log`` is where the plugin writes."""
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(Path(__file__).resolve().parent), str(source)])}
    if log is not None:
        env["RED_LOG"] = str(log)
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=_RUN_BOUND_S)


def _pytest_cmd(where: Path, files: list[str], *extra: str) -> list[str]:
    return [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "red_on_main", "--rootdir", str(where),
            *extra, *files]  # fmt: skip


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=False)


def record(argv: list[str]) -> int:
    """The verdict on each test the named files add to ``BASE``, from the three runs this makes itself. Run from the
    package directory, inside the repository that holds ``BASE``."""
    if len(argv) < 3 or argv[0] != "--base":
        print("RED-RECORD usage: red_on_main.py record --base BASE TEST_FILE...")
        return 2
    base, files = argv[1], argv[2:]
    package = Path.cwd().resolve()
    top = _git(["rev-parse", "--show-toplevel"], package)
    prefix = _git(["rev-parse", "--show-prefix"], package)
    named = None if base.startswith("-") else _git(["cat-file", "-e", f"{base}^{{commit}}"], package)
    if top.returncode or prefix.returncode or named is None or named.returncode != 0:
        print(f"RED-RECORD {base!r} is no commit of the repository that holds {package}")
        return 2
    rel = prefix.stdout.decode().strip()
    archive = _git(["archive", "--format=tar", base, "--", rel or "."], Path(top.stdout.decode().strip()))
    if archive.returncode:
        print(f"RED-RECORD git archive of {base} failed: {archive.stderr.decode().strip()}")
        return 2
    with tempfile.TemporaryDirectory(prefix="red-on-main-") as tmp:
        work = Path(tmp)
        with tarfile.open(fileobj=BytesIO(archive.stdout)) as tar:
            tar.extractall(work / "base", filter="data")
        base_pkg = work / "base" / rel
        logs = {name: work / f"{name}.jsonl" for name in ("head", "main", "pristine")}
        head = _run(_pytest_cmd(package, files), cwd=package, source=package / _SOURCE, log=logs["head"])
        if head.returncode:
            print(f"RED-RECORD the head run of the named files failed (exit {head.returncode}):\n{head.stdout[-2000:]}")
            return 2
        # the base's own copies of the named files, collected before anything of the head is laid over them
        kept = [f for f in files if (base_pkg / f).is_file()]
        logs["pristine"].touch()
        if kept:
            _run(_pytest_cmd(base_pkg, kept, "--collect-only", "--continue-on-collection-errors"), cwd=base_pkg,
                 source=base_pkg / _SOURCE, log=logs["pristine"])  # fmt: skip
        for f in files:
            (base_pkg / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(package / f, base_pkg / f)
        if (package / "tests" / "data").is_dir():
            shutil.copytree(package / "tests" / "data", base_pkg / "tests" / "data", dirs_exist_ok=True)
        where = _run([sys.executable, "-c", f"import {_PACKAGE}; print({_PACKAGE}.__file__)"], cwd=base_pkg,
                     source=base_pkg / _SOURCE)  # fmt: skip
        imported = where.stdout.strip()
        if where.returncode or not Path(imported).resolve().is_relative_to((base_pkg / _SOURCE).resolve()):
            print(f"RED-RECORD the base run would not import the base source: {imported or where.stderr.strip()}")
            return 2
        print(f"RED-RECORD base {base} source {imported}")
        _run(_pytest_cmd(base_pkg, files, "--continue-on-collection-errors"), cwd=base_pkg,
             source=base_pkg / _SOURCE, log=logs["main"])  # fmt: skip
        return main([str(logs["head"]), str(logs["main"]), str(logs["pristine"])])


if __name__ == "__main__":
    sys.exit(record(sys.argv[2:]) if sys.argv[1:2] == ["record"] else main(sys.argv[1:]))
