"""Mutation check of the I-Regexp state limit, work budget and class lookup, in both twins.

Each mutant breaks one rule in ``iregexp.py`` or ``iregexp.ts`` (or, for ``child``, the Node side of the signed-bundle
fuzz slice); the twin's tests must turn red every time. Run from
packages/probity-records with node on PATH and the Node package installed: ``uv run python scripts/mutate_iregexp.py``.
Exit 0 when every mutant is killed, 1 when one survives (the tests do not hold that rule), 2 when the unmutated tests
are not green, 3 when a mutant broke the run without failing a test (a syntax error, a crash or a timeout is no kill).
Run one mutant or a few by name with ``--only py:cache-lock ts:cache-size``. A result is a kill only when the output names
a failed test: the exit status alone says nothing about which test, or whether one ran.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

PY = Path("src/probity_records/iregexp.py")
TS = Path("../../node/probity-records-verify/src/iregexp.ts")
PY_TEST = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests/test_iregexp.py"]
TS_TEST = ["node", "--test", "--test-reporter=tap", "test/iregexp.test.ts"]
TS_DIR = "../../node/probity-records-verify"
CHILD = Path("../../node/probity-records-verify/test/grant-fuzz-child.ts")
CHILD_TEST = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
              "tests/test_iregexp_fuzz.py::test_signed_grant_calls_agree_on_drawn_regexes"]
TIMEOUT = 600
# A mutant judged by one test alone: a whole-suite run fails on a vector first (or hangs the Node parent with no deadline).
ONLY_TEST = {
    ("py", "backtracking-engine"): "tests/test_iregexp.py::test_adversarial_patterns_finish_in_linear_time",
    ("ts", "backtracking-engine"): "adversarial patterns finish in linear time",
}
# What a failed test looks like in each runner's output: pytest -q prints "FAILED path::test - message"; the Node TAP reporter
# prints "not ok N - name" for a test, and the same line with the file's path as its name for a file that did not load.
FAILED_TEST = {
    "py": re.compile(r"^FAILED \S+::", re.MULTILINE),
    "child": re.compile(r"^FAILED \S+::", re.MULTILINE),
    "ts": re.compile(r"^[ \t]*not ok \d+ - (?!\S+\.ts$)", re.MULTILINE),
}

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
    ("py", "anchors-refused", "if c in _NOT_NORMAL or c in _ANCHORS:", "if c in _NOT_NORMAL:"),
    ("py", "merge-gap", "if his and lo <= his[-1] + 1:", "if his and lo <= his[-1] + 2:"),
    ("py", "reversed-range", "if got is None or got < lo:", "if got is None or got < lo - 1:"),
    ("py", "open-repeat-positions", "pos, states = p * (lo + 1), max(lo, 1) * s + 1", "pos, states = p * lo, max(lo, 1) * s + 1"),
    ("py", "zero-state-rewrite", "if s == 0 or hi == 0:", "if False:"),
    ("py", "zero-item-drop", "            if s:  # a 0-state", "            if True:  # a 0-state"),
    ("py", "one-branch-alt", "(branches[0] if len(branches) == 1 else", "(\"alt\", branches) if True else ("),
    ("py", "one-is-operand", "if lo == hi == 1:  # x{1} is x", "if False:  # x{1} is x"),
    ("py", "visit-backstop", "if self.calls > 4 * MAX_STATES + 1:", "if False:"),
    ("py", "cache-states", "while len(_CACHE) > CACHE_SIZE or _HELD[0] > CACHE_STATES:", "while len(_CACHE) > CACHE_SIZE:"),
    ("py", "cache-size", "while len(_CACHE) > CACHE_SIZE or _HELD[0] > CACHE_STATES:", "while _HELD[0] > CACHE_STATES:"),
    ("py", "cache-lock", "_LOCK = threading.Lock()", "_LOCK = __import__(\"contextlib\").nullcontext()"),
    ("py", "cache-recheck", "if known is not None:", "if False:"),
    ("py", "pattern-length-first", "if len(pattern) > MAX_PATTERN:", "if False:"),
    ("py", "value-budget-first", "if compiled.states * len(value) > WORK_BUDGET:", "if False:"),
    ("py", "value-whole-encode", "value[i:i + _SCAN].encode(\"utf-8\")", "value.encode(\"utf-8\")"),
    ("py", "backtracking-engine", "return compiled.run(value)", "return __import__(\"re\").fullmatch(pattern, value) is not None"),
    ("ts", "cache-size", "while (CACHE.size > CACHE_SIZE || held > CACHE_STATES)", "while (held > CACHE_STATES)"),
    ("ts", "pattern-cap-in-loop", "if (cps.length > MAX_PATTERN) throw new Refused();", ""),
    ("ts", "value-budget-first", "if (compiled.states * Math.ceil(value.length / 2) > WORK_BUDGET) return null;", ""),
    ("ts", "backtracking-engine", "return compiled.run(cps);", "return new RegExp(`^(?:${pattern})$`, \"u\").test(value);"),
    ("ts", "empty-pattern-shortcut", "if (compiled.states === 0) return value.length === 0;", ""),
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
    ("ts", "anchors-refused", "if (NOT_NORMAL.has(c) || ANCHORS.has(c))", "if (NOT_NORMAL.has(c))"),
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


def run(twin: str, only: str | None = None) -> tuple[int | None, str]:
    """The twin's test command's exit status (None on a timeout) and its whole output; ``only`` narrows it to one test
    (a pytest node id, or a Node test name pattern)."""
    cmd, cwd = {"py": (PY_TEST, "."), "ts": (TS_TEST, TS_DIR), "child": (CHILD_TEST, ".")}[twin]
    if only is not None:
        cmd = [*cmd[:-1], only] if twin != "ts" else [*cmd[:-1], "--test-name-pattern", only, cmd[-1]]
    try:
        done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return None, ""
    return done.returncode, done.stdout + done.stderr


def classify(twin: str, code: int | None, output: str) -> str:
    """``green`` (every test passed: a mutant that gets this survives), ``killed`` (the output names a failed test) or
    ``broken`` (a timeout, a crash, a syntax or collection error: the tests did not judge the mutant)."""
    if code == 0:
        return "green"
    return "killed" if code is not None and FAILED_TEST[twin].search(output) else "broken"


def main(argv: list[str]) -> int:
    only = set(argv[argv.index("--only") + 1:]) if "--only" in argv else None
    mutants = [m for m in MUTANTS if only is None or f"{m[0]}:{m[1]}" in only]
    if only is not None and len(mutants) != len(only):
        print(f"MUTATE unknown --only name: {sorted(only - {f'{m[0]}:{m[1]}' for m in mutants})}")
        return 2
    for twin in ("py", "ts", "child"):  # the baseline is each suite a mutant runs, unmutated
        code, output = run(twin)
        if classify(twin, code, output) != "green":
            print(f"MUTATE baseline red: {twin} exit={code}")
            print(output[-2000:])
            return 2
    survived: list[str] = []
    broken: list[str] = []
    for twin, name, text, mutated in mutants:
        path = {"py": PY, "ts": TS, "child": CHILD}[twin]
        original = path.read_text(encoding="utf-8")
        assert original.count(text) == 1, (twin, name)
        path.write_text(original.replace(text, mutated), encoding="utf-8")
        try:
            code, output = run(twin, ONLY_TEST.get((twin, name)))
        finally:
            path.write_text(original, encoding="utf-8")
        verdict = classify(twin, code, output)
        failed = FAILED_TEST[twin].search(output)
        named = output[failed.start():].split("\n", 1)[0][:160] if failed else ""
        print(f"MUTANT {twin} {name} {verdict if verdict == 'killed' else verdict.upper()} exit={code} {named}")
        if verdict == "green":
            survived.append(f"{twin}:{name}")
        elif verdict == "broken":
            broken.append(f"{twin}:{name}")
            print(output[-1500:])
    print(f"MUTATE total={len(mutants)} survived={len(survived)} {' '.join(survived)} broken={len(broken)} {' '.join(broken)}")
    return 1 if survived else 3 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
