"""Record every clock read ``logging`` makes while a real test suite runs, for the census of the stamp rule.

The clock tripwire passes one read without an exemption: the stamp ``logging`` puts on a record, recognised by the
identity of three code objects (``_StampChain`` in ``probity_records.clock_tripwire``). The tests build the shapes that
must and must not match; this script records what a suite nobody wrote for the rule does. It runs pytest in this
process with a tripwire that judges every read and stops none, and for each read whose reader is ``logging`` it writes
the function read, the frames above it by name, and the rule's own verdict. ``tests/test_logrecord_census.py`` then
compares each verdict with the names, which the rule never looks at.

One JSON object a line, one line for each distinct function, chain and verdict of a suite, sorted:

    suite, python   the suite's name, as given, and the minor version it ran on
    function        time.time_ns, or time.time on Python 3.12
    chain           the reader's frame and its callers, nearest first, at most five: [module, qualname, file name]
    stamp_rule      what the rule said
    reads, tests    how many reads those were, and how many tests made one
    test            the first of those tests by node id, or "" when every one was outside a test

Run it from the suite's own directory. A suite's lines replace the ones the file holds for that suite and Python
version and leave the rest, so each version is one run:

    python scripts/record_logrecord_census.py --suite NAME [--out FILE] -- [pytest arguments]

The exit code is pytest's, and nothing is written unless it is 0: a census of a failing run says nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from types import FrameType
from typing import Any

import pytest
from probity_records import clock_tripwire
from probity_records.clock_tripwire import Exemption, Read, Tripwire

OUT = Path(__file__).resolve().parents[1] / "tests" / "data" / "clock-logrecord-census.jsonl"
DEPTH = 5
_EVERY_READ = Exemption(reason="the census judges every read and stops none", reader="*")

_Key = tuple[str, str, tuple[tuple[str, str, str], ...], bool]


def _named(frame: FrameType) -> tuple[str, str, str]:
    """A frame by name alone. The file's base name, never its directory, which says where the machine keeps things."""
    code = frame.f_code
    return str(frame.f_globals.get("__name__", "?")), code.co_qualname, Path(code.co_filename).name


def _chain(frame: FrameType | None) -> tuple[tuple[str, str, str], ...]:
    out: list[tuple[str, str, str]] = []
    while frame is not None and len(out) < DEPTH:
        out.append(_named(frame))
        frame = frame.f_back
    return tuple(out)


class CensusTripwire(Tripwire):
    """A tripwire that raises on nothing and counts the reads made from a frame of the module ``logging``."""

    def __init__(self) -> None:
        super().__init__((_EVERY_READ,))
        self.test = ""
        self.seen: Counter[_Key] = Counter()

    def _attribute(self, function: str, frame: FrameType | None) -> Read | None:
        reader = frame
        while reader is not None and reader.f_globals.get("__name__") == clock_tripwire.__name__:
            reader = reader.f_back
        if reader is not None and reader.f_globals.get("__name__") == "logging":
            stamp = self._stamp
            rule = stamp is not None and stamp.holds(function, reader)
            with self._lock:
                self.seen[self.test, function, _chain(reader), rule] += 1
        return super()._attribute(function, frame)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_protocol(self, item: pytest.Item) -> Any:
        self.test = item.nodeid
        try:
            return (yield)
        finally:
            self.test = ""


def lines(wire: CensusTripwire, suite: str) -> list[dict[str, Any]]:
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    alike: dict[tuple[str, tuple[tuple[str, str, str], ...], bool], Counter[str]] = {}
    for (test, function, chain, rule), reads in wire.seen.items():
        alike.setdefault((function, chain, rule), Counter())[test] += reads
    out = []
    for (function, chain, rule), by_test in alike.items():
        tests = sorted(test for test in by_test if test)
        out.append({"suite": suite, "python": python, "function": function, "chain": [list(f) for f in chain],
                    "stamp_rule": rule, "reads": by_test.total(), "tests": len(tests), "test": tests[0] if tests else ""})
    return out


def write(out: Path, new: list[dict[str, Any]], suite: str) -> None:
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    old = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] if out.exists() else []
    kept = [line for line in old if (line["suite"], line["python"]) != (suite, python)]
    text = sorted(json.dumps(line, ensure_ascii=True, separators=(",", ":")) for line in kept + new)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(line + "\n" for line in text), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Record the clock reads logging makes while a suite runs.")
    parser.add_argument("--suite", required=True, help="the name the lines carry, such as the package under test")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("pytest_args", nargs="*", help="after --: what pytest is given")
    args = parser.parse_args(argv)
    wire = CensusTripwire()
    wire.install()
    try:
        code = int(pytest.main(args.pytest_args, plugins=[wire]))
    finally:
        wire.uninstall()
    found = lines(wire, args.suite)
    outside = sum(not line["stamp_rule"] for line in found)
    print(f"{sum(line['reads'] for line in found)} reads by logging, {len(found)} distinct, {outside} of those not a stamp")
    if code:
        print(f"pytest exited {code}: nothing written", file=sys.stderr)
        return code
    write(args.out, found, args.suite)
    return 0


if __name__ == "__main__":
    sys.exit(main())
