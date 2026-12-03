"""Time ``iregexp.matches`` on adversarial active-state patterns, each with the longest value the work budget admits.

The design target is under one second per check. If a row misses it, lower ``WORK_BUDGET`` in ``iregexp.py`` and
``iregexp.ts`` (and in ``regex_vectors.py``); never add a DFA cache. Run: ``uv run python bench/iregexp_bench.py``.
"""

from __future__ import annotations

import time

from probity_records import iregexp

CASES = [
    "(a|aa)*", r"([\p{L}a]|a)*", "(a?){64}a{64}", "(a?){1000}a{1000}", "(a|aa|aaa|aaaa){100}", r"(\p{L}|[a-z]|a){300}",
    "a*", r"[\p{L}\p{N}\P{Lu}a-z]*", "((a|b)*c?)*", "a" * iregexp.MAX_PATTERN,
]
LIMIT_SECONDS = 1.0


def main() -> int:
    worst = 0.0
    for pattern in CASES:
        positions = iregexp._compile(pattern).positions
        length = iregexp.WORK_BUDGET // positions
        value = "a" * length
        started = time.perf_counter()
        result = iregexp.matches(pattern, value)
        took = time.perf_counter() - started
        worst = max(worst, took)
        print(f"BENCH pattern={pattern[:32]!r} positions={positions} value_len={length} result={result} seconds={took:.3f}")
    print(f"BENCH worst={worst:.3f} limit={LIMIT_SECONDS} {'OK' if worst < LIMIT_SECONDS else 'OVER'}")
    return 0 if worst < LIMIT_SECONDS else 1


if __name__ == "__main__":
    raise SystemExit(main())
