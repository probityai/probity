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

Exit 0 when no added test is refused, 1 when one is, 2 when a log cannot be read or the head's own tests are not all
green.
"""

from __future__ import annotations

import json
import os
import re
import sys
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


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
