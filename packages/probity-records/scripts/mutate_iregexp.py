"""Mutation check of the I-Regexp state limit, work budget and class lookup, in both twins.

Each mutant breaks one rule in ``iregexp.py`` or ``iregexp.ts``; the twin's tests must turn red every time. Run from
packages/probity-records with node on PATH and the Node package installed: ``uv run python scripts/mutate_iregexp.py``.
Exit 0 when every mutant is killed, 1 when one survives (the tests do not hold that rule), 2 when the unmutated tests
are not green.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PY = Path("src/probity_records/iregexp.py")
TS = Path("../../node/probity-records-verify/src/iregexp.ts")
PY_TEST = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests/test_iregexp.py"]
TS_TEST = ["node", "--test", "test/iregexp.test.ts"]
TS_DIR = "../../node/probity-records-verify"
TIMEOUT = 600

# (twin, name, text, mutated text): one rule each.
MUTANTS = [
    ("py", "alt-adds-k-1", "states += s + (1 if branches else 0)", "states += s"),
    ("py", "bounded-repeat", "lo * s + (hi - lo) * (s + 1)", "lo * s + (hi - lo) * s"),
    ("py", "open-repeat", "max(lo, 1) * s + 1", "lo * s + 1"),
    ("py", "star-plus-question", "pos, states = p + 1, s + 1", "pos, states = p + 1, s"),
    ("py", "state-limit", "if positions > MAX_POSITIONS or states > MAX_STATES:", "if positions > MAX_POSITIONS:"),
    ("py", "position-limit", "if positions > MAX_POSITIONS or states > MAX_STATES:", "if states > MAX_STATES:"),
    ("py", "emit-backstop", "if len(self.kinds) > MAX_STATES:", "if False:"),
    ("py", "budget-on-states", "if compiled.states * len(value) > WORK_BUDGET:", "if len(value) > WORK_BUDGET:"),
    ("py", "flip-complement", "return _ALL ^ mask if flip else mask", "return mask"),
    ("py", "merge-wider-end", "his[-1] = max(his[-1], hi)", "his[-1] = hi"),
    ("py", "class-negation", "        return found != neg\n", "        return found\n"),
    ("ts", "alt-adds-k-1", "states += s + (branches.length ? 1 : 0);", "states += s;"),
    ("ts", "bounded-repeat", "states = lo * s + (hi - lo) * (s + 1);", "states = lo * s + (hi - lo) * s;"),
    ("ts", "open-repeat", "states = Math.max(lo, 1) * s + 1;", "states = lo * s + 1;"),
    ("ts", "star-plus-question", "pos = p + 1; states = s + 1;", "pos = p + 1; states = s;"),
    ("ts", "state-limit", "if (positions > MAX_POSITIONS || states > MAX_STATES)", "if (positions > MAX_POSITIONS)"),
    ("ts", "position-limit", "if (positions > MAX_POSITIONS || states > MAX_STATES)", "if (states > MAX_STATES)"),
    ("ts", "emit-backstop", "if (this.kinds.length > MAX_STATES) throw new Refused();", ""),
    ("ts", "budget-on-states", "if (compiled.states * cps.length > WORK_BUDGET)", "if (cps.length > WORK_BUDGET)"),
    ("ts", "flip-complement", "return flip ? ALL ^ m : m;", "return m;"),
    ("ts", "merge-wider-end", "his[his.length - 1] = Math.max(his[his.length - 1], hi);", "his[his.length - 1] = hi;"),
    ("ts", "class-negation", "|| ((m >>> BITS[last(STARTS, c)]) & 1) === 1) !== neg;", "|| ((m >>> BITS[last(STARTS, c)]) & 1) === 1);"),
]


def run(twin: str) -> bool:
    """Whether the twin's tests pass; a timeout counts as red."""
    cmd, cwd = (PY_TEST, ".") if twin == "py" else (TS_TEST, TS_DIR)
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=TIMEOUT, check=False).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def main() -> int:
    if not (run("py") and run("ts")):
        print("MUTATE baseline red")
        return 2
    survived = []
    for twin, name, text, mutated in MUTANTS:
        path = PY if twin == "py" else TS
        original = path.read_text(encoding="utf-8")
        assert original.count(text) == 1, (twin, name)
        path.write_text(original.replace(text, mutated), encoding="utf-8")
        try:
            green = run(twin)
        finally:
            path.write_text(original, encoding="utf-8")
        print(f"MUTANT {twin} {name} {'SURVIVED' if green else 'killed'}")
        if green:
            survived.append(f"{twin}:{name}")
    print(f"MUTATE total={len(MUTANTS)} survived={len(survived)} {' '.join(survived)}")
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
