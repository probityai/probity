"""Time ``iregexp.matches`` on adversarial active-state patterns, each with the longest value the work budget admits.

The rows include the widest classes the pattern limit allows under an ambiguous repeat (195 property members, 900
literal ranges), where a member-by-member test cost about 130 s per check, and a pattern of exactly ``MAX_STATES``
states with no position, which the position count never budgeted.

The design target is under one second per check. If a row misses it, lower ``WORK_BUDGET`` in ``iregexp.py`` and
``iregexp.ts`` (and in ``regex_vectors.py``); never add a DFA cache. Run: ``uv run python bench/iregexp_bench.py``.
"""

from __future__ import annotations

import time

from probity_records import iregexp

CASES = [
    "(a|aa)*", r"([\p{L}a]|a)*", "(a?){64}a{64}", "(a?){1000}a{1000}", "(a|aa|aaa|aaaa){100}", r"(\p{L}|[a-z]|a){300}",
    "a*", r"[\p{L}\p{N}\P{Lu}a-z]*", "((a|b)*c?)*", "a" * iregexp.MAX_PATTERN,
    "([^" + r"\p{L}" * 195 + "]?){1000}", "([^" + "".join(chr(0x4E00 + 2 * i) for i in range(900)) + "]?){1000}",
    "(){0,1000}" * 8 + "(){0,192}", "(a|aa|a?)*",
]
VALUE = {"([^": "1"}
LIMIT_SECONDS = 1.0


def main() -> int:
    worst = 0.0
    for pattern in CASES:
        states = iregexp._compile(pattern).states
        length = iregexp.WORK_BUDGET // states
        value = VALUE.get(pattern[:3], "a") * length
        started = time.perf_counter()
        result = iregexp.matches(pattern, value)
        took = time.perf_counter() - started
        worst = max(worst, took)
        print(f"BENCH pattern={pattern[:32]!r} states={states} value_len={length} result={result} seconds={took:.3f}")
    print(f"BENCH worst={worst:.3f} limit={LIMIT_SECONDS} {'OK' if worst < LIMIT_SECONDS else 'OVER'}")
    return 0 if worst < LIMIT_SECONDS else 1


if __name__ == "__main__":
    raise SystemExit(main())
