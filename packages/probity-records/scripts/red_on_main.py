"""A per-test record of which tests a change turns from red to green, read test by test.

Two uses, in one file:

* As a pytest plugin (``-p red_on_main`` with ``scripts`` on ``PYTHONPATH`` and ``RED_LOG`` naming a file) it appends one
  JSON line for each collected test, each collection error and each test outcome.
* As a command, ``python scripts/red_on_main.py HEAD_LOG MAIN_LOG PRISTINE_LOG``, it reads three such logs and prints one
  line for every test the head adds. HEAD_LOG is the head's own tests run on the head, MAIN_LOG is the same test files run
  on the base commit's source (collection errors continued past), and PRISTINE_LOG is the base commit's own test files
  collected, so a test that already existed is not counted as added.

A test the base cannot collect (its module imports a name the base lacks) is ``uncollectable`` and so red: it cannot pass
there. Exit 0 when every added test is red on the base, 1 when an added test passes or is skipped there (it proves
nothing about the change), 2 when the logs do not show the head green.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

_RED = {"failed", "error", "uncollectable"}


def _emit(kind: str, nodeid: str, detail: str = "") -> None:
    path = os.environ.get("RED_LOG")
    if path:
        with Path(path).open("a", encoding="utf-8") as out:
            out.write(json.dumps({"kind": kind, "id": nodeid, "detail": detail}) + "\n")


def pytest_collection_modifyitems(items: list[Any]) -> None:
    for item in items:
        _emit("collected", item.nodeid)


def pytest_collectreport(report: Any) -> None:
    if report.failed:
        _emit("collect_error", report.nodeid, str(report.longrepr).strip().splitlines()[-1])


def pytest_runtest_logreport(report: Any) -> None:
    if report.when == "call":
        _emit("outcome", report.nodeid, report.outcome)
    elif report.outcome != "passed":
        _emit("outcome", report.nodeid, "error" if report.outcome == "failed" else report.outcome)


def _read(path: str) -> list[dict[str, str]]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line]


def _file(nodeid: str) -> str:
    return nodeid.split("::", 1)[0]


def main(argv: list[str]) -> int:
    head_log, main_log, pristine_log = (_read(p) for p in argv)
    head = [r["id"] for r in head_log if r["kind"] == "collected"]
    head_out = {r["id"]: r["detail"] for r in head_log if r["kind"] == "outcome"}
    if not head or any(head_out.get(i) != "passed" for i in head):
        print("RED-RECORD the head's own tests are not all green")
        return 2
    pristine = {r["id"] for r in pristine_log if r["kind"] == "collected"}
    outcome = {r["id"]: r["detail"] for r in main_log if r["kind"] == "outcome"}
    broken = {r["id"]: r["detail"] for r in main_log if r["kind"] == "collect_error"}
    added = [i for i in head if i not in pristine]
    counts: dict[str, int] = {}
    bad = []
    for ident in added:
        if ident in outcome:
            status, why = outcome[ident], ""
        elif _file(ident) in broken:
            status, why = "uncollectable", broken[_file(ident)]
        else:
            status, why = "absent", ""
        counts[status] = counts.get(status, 0) + 1
        if status not in _RED:
            bad.append(ident)
        print(f"RED-RECORD {status:13} {ident}" + (f"  [{why}]" if why else ""))
    summary = " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"RED-RECORD added={len(added)} {summary} on_the_base_green={len(bad)} of {len(added)} added tests")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
