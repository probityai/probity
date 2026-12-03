"""Time the refusal of every group R state attack in both twins: each must refuse in milliseconds.

The patterns are the regex.json group R rows whose note names states (empty groups and empty branches under wide
quantifiers), plus a 31-deep nest. Python runs ``iregexp.problem`` here; Node runs the TypeScript twin's ``problem``
on the same JSON. Run from packages/probity-records with node on PATH: ``uv run python bench/iregexp_attacks.py``.
Exit 0 when every pattern is refused under ``LIMIT_MS`` in both twins.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from probity_records import iregexp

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
    return [*out, "(" * 30 + "(){0,1000}" + "){0,1000}" * 30]


def main() -> int:
    patterns = attacks()
    done = subprocess.run(["node", "--input-type=module", "-e", NODE, TS.as_uri()], input=json.dumps(patterns),
                          capture_output=True, text=True, check=True, timeout=300)
    theirs = json.loads(done.stdout)
    worst = 0.0
    for pattern, (ts_code, ts_ms) in zip(patterns, theirs, strict=True):
        started = time.perf_counter()
        code = iregexp.problem(pattern)
        py_ms = (time.perf_counter() - started) * 1000
        worst = max(worst, py_ms, ts_ms)
        print(f"ATTACK pattern={pattern[:40]!r} len={len(pattern)} py={code} py_ms={py_ms:.3f} ts={ts_code} ts_ms={ts_ms:.3f}")
        if code != iregexp.INVALID or ts_code != iregexp.INVALID:
            print("ATTACK admitted")
            return 1
    print(f"ATTACK count={len(patterns)} worst_ms={worst:.3f} limit_ms={LIMIT_MS} {'OK' if worst < LIMIT_MS else 'OVER'}")
    return 0 if worst < LIMIT_MS else 1


if __name__ == "__main__":
    raise SystemExit(main())
