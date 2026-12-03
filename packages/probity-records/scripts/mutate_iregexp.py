"""Mutation check of the I-Regexp state limit, work budget and class lookup, in both twins.

Each mutant breaks one rule in ``iregexp.py`` or ``iregexp.ts`` (or, for ``child``, the Node side of the signed-bundle
fuzz slice); the twin's tests must turn red every time. Run from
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
CHILD = Path("../../node/probity-records-verify/test/grant-fuzz-child.ts")
CHILD_TEST = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
              "tests/test_iregexp_fuzz.py::test_signed_grant_calls_agree_on_drawn_regexes"]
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
    ("py", "zero-state-rewrite", "if s == 0 or hi == 0:", "if False:"),
    ("py", "zero-item-drop", "            if s:  # a 0-state", "            if True:  # a 0-state"),
    ("py", "one-branch-alt", "(branches[0] if len(branches) == 1 else", "(\"alt\", branches) if True else ("),
    ("py", "one-is-operand", "if lo == hi == 1:  # x{1} is x", "if False:  # x{1} is x"),
    ("py", "visit-backstop", "if self.calls > 4 * MAX_STATES + 1:", "if False:"),
    ("py", "cache-states", "while len(_CACHE) > CACHE_SIZE or _HELD[0] > CACHE_STATES:", "while len(_CACHE) > CACHE_SIZE:"),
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
    ("ts", "zero-state-rewrite", "if (s === 0 || hi === 0) return", "if (false) return"),
    ("ts", "zero-item-drop", "if (s) items.push(node);", "items.push(node);"),
    ("ts", "one-branch-alt", "branches.length === 1 ? branches[0] :", "false ? branches[0] :"),
    ("ts", "one-is-operand", "if (lo === 1 && hi === 1) return", "if (false) return"),
    ("ts", "visit-backstop", "if (++this.calls > 4 * MAX_STATES + 1)", "if (++this.calls < 0)"),
    ("ts", "cache-states", "while (CACHE.size > CACHE_SIZE || held > CACHE_STATES)", "while (CACHE.size > CACHE_SIZE)"),
    ("child", "argument-admission", "callArgsOf({ argsB64: c.argsB64 })[1]",
     "JSON.parse(Buffer.from(c.argsB64, \"base64\").toString(\"utf8\"))"),
    ("ts", "class-negation", "|| ((m >>> BITS[last(STARTS, c)]) & 1) === 1) !== neg;", "|| ((m >>> BITS[last(STARTS, c)]) & 1) === 1);"),
]


def run(twin: str) -> bool:
    """Whether the twin's tests pass; a timeout counts as red."""
    cmd, cwd = {"py": (PY_TEST, "."), "ts": (TS_TEST, TS_DIR), "child": (CHILD_TEST, ".")}[twin]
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
        path = {"py": PY, "ts": TS, "child": CHILD}[twin]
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
