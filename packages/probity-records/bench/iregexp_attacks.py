"""Time every group R state attack and every empty-group nest in both twins: each must answer in milliseconds.

The refused patterns are the regex.json group R rows whose note names states (empty branches under wide quantifiers),
a 31-deep nest, and ``REFUSED``: empty-group nests whose outer quantifier is past ``MAX_QUANT``, which the parser
refuses at the number before it counts a state. The admitted ones are nests of exact and open repeats over empty
groups, which hung both twins before an empty-operand repeat became the empty sequence; each must be admitted with
``problem`` null. Python runs ``iregexp.problem`` here; Node runs the TypeScript twin's ``problem`` on the same JSON.
Run from packages/probity-records with node on PATH: ``uv run python bench/iregexp_attacks.py``. Every pattern runs
and every wrong answer is printed before the exit code is decided. Exit 0 when each pattern gets its expected answer
in both twins and the slowest answer is under ``LIMIT_MS``; 1 otherwise.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from probity_records import iregexp
from probity_records.regex_vectors import EMPTY_DROP_AT_QUANT, OVER_QUANT_EMPTY

ROOT = Path(__file__).resolve().parents[1]
TS = ROOT.parents[1] / "node" / "probity-records-verify" / "src" / "iregexp.ts"
LIMIT_MS = 50.0
NODE = """
import { readFileSync } from "node:fs";
const { problem } = await import(process.argv[1]);
const out = JSON.parse(readFileSync(0, "utf8")).map((p) => {
  const t = performance.now(); const r = problem(p); return [r, performance.now() - t];
});
process.stdout.write(JSON.stringify(out));
"""


def attacks() -> list[str]:
    cases = json.loads((ROOT / "vectors" / "shared" / "regex.json").read_text(encoding="utf-8"))["cases"]
    out = []
    for c in cases:
        if c["op"] == "problem" and "state" in c.get("note", ""):
            out.append("".join(u * n for u, n in c["regex_rep"]) if "regex_rep" in c else c["regex"])
    return [*out, "(" * 30 + "(|){0,1000}" + "){0,1000}" * 30]


# Every quantifier here is within MAX_QUANT, so only the empty-operand rewrite and the state rule decide them.
ADMITTED = ["(((){1000}){1000}){1000}", "((((){1000}){1000}){1000}){1000}", "((){1000,}){1000}",
            "(" * 31 + "(){1000}" + "){1000}" * 31, EMPTY_DROP_AT_QUANT]
# The same shapes with an outer quantifier past MAX_QUANT: refused at the number, whatever their state count.
REFUSED = OVER_QUANT_EMPTY


def main() -> int:
    patterns = attacks() + REFUSED + ADMITTED
    done = subprocess.run(["node", "--input-type=module", "-e", NODE, TS.as_uri()], input=json.dumps(patterns),
                          capture_output=True, text=True, check=True, timeout=300)
    theirs = json.loads(done.stdout)
    worst = 0.0
    wrong = 0
    for pattern, (ts_code, ts_ms) in zip(patterns, theirs, strict=True):
        started = time.perf_counter()
        code = iregexp.problem(pattern)
        py_ms = (time.perf_counter() - started) * 1000
        worst = max(worst, py_ms, ts_ms)
        print(f"ATTACK pattern={pattern[:40]!r} len={len(pattern)} py={code} py_ms={py_ms:.3f} ts={ts_code} ts_ms={ts_ms:.3f}")
        want = None if pattern in ADMITTED else iregexp.INVALID
        if code != want or ts_code != want:
            wrong += 1
            print(f"ATTACK wrong answer pattern={pattern[:40]!r} want={want} py={code} ts={ts_code}")
    ok = wrong == 0 and worst < LIMIT_MS
    print(f"ATTACK count={len(patterns)} wrong={wrong} worst_ms={worst:.3f} limit_ms={LIMIT_MS} {'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
