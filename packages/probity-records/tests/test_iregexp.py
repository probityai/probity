"""The ``regex`` constraint is I-Regexp (RFC 9485) with Unicode tables pinned to UCD 18.0.0: shared vectors, the table
pin, the limits and the generated files. The TypeScript twin reads the same ``vectors/shared/regex.json``."""

from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from probity_records import constraints, iregexp

ROOT = Path(__file__).resolve().parents[1]
FILE = json.loads((ROOT / "vectors" / "shared" / "regex.json").read_text(encoding="utf-8"))
HEADER, CASES = FILE["header"], FILE["cases"]
TABLE = json.loads((ROOT / "src" / "probity_records" / "iregexp_categories.json").read_text(encoding="utf-8"))
UCD = ROOT / "vectors" / "ucd" / "DerivedGeneralCategory-18.0.0.txt"


def text(case: dict[str, Any], key: str) -> Any:
    return "".join(unit * n for unit, n in case[f"{key}_rep"]) if f"{key}_rep" in case else case.get(key)


def seen(result: bool | None) -> bool | str:
    return "undecided" if result is None else result


@pytest.mark.parametrize("case", [c for c in CASES if c["op"] == "problem"], ids=lambda c: c["id"])
def test_problem_vectors(case: dict[str, Any]) -> None:
    assert iregexp.problem(text(case, "regex")) == case["expect"]
    constraint = {"type": "regex", "regex": text(case, "regex")}
    assert constraints.problem(constraint) == case["expect"]


@pytest.mark.parametrize("case", [c for c in CASES if c["op"] == "check"], ids=lambda c: c["id"])
def test_check_vectors(case: dict[str, Any]) -> None:
    assert seen(iregexp.matches(case["regex"], text(case, "value"))) == case["expect"]
    judged = constraints._judge({"type": "regex", "regex": case["regex"]}, text(case, "value"))
    assert seen(judged) == case["expect"]


@pytest.mark.parametrize("case", [c for c in CASES if c["op"] == "judge"], ids=lambda c: c["id"])
def test_composite_vectors_stay_fail_closed(case: dict[str, Any]) -> None:
    assert constraints.check(case["constraint"], text(case, "value")) is case["expect"]


def test_vector_ids_are_unique_and_every_op_is_known() -> None:
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    assert {c["op"] for c in CASES} == {"problem", "check", "judge"}


def test_every_checked_regex_has_a_problem_null_case() -> None:
    clean = {text(c, "regex") for c in CASES if c["op"] == "problem" and c["expect"] is None}
    assert {c["regex"] for c in CASES if c["op"] == "check"} <= clean


def test_header_repeats_the_definition() -> None:
    assert HEADER["unicode"] == TABLE["unicode"] == "18.0.0"
    assert HEADER["table_sha256"] == TABLE["table_sha256"]
    assert (HEADER["max_pattern"], HEADER["max_depth"], HEADER["max_quant_digits"], HEADER["max_quant"]) == (
        iregexp.MAX_PATTERN, iregexp.MAX_DEPTH, iregexp.MAX_QUANT_DIGITS, iregexp.MAX_QUANT)
    assert (HEADER["max_positions"], HEADER["max_states"], HEADER["work_budget"]) == (
        iregexp.MAX_POSITIONS, iregexp.MAX_STATES, iregexp.WORK_BUDGET)
    assert HEADER["names"] == iregexp.CHAR_PROPS


def test_there_are_36_property_names_and_the_vectors_cover_each() -> None:
    assert len(iregexp.CHAR_PROPS) == 36
    covered = {text(c, "regex") for c in CASES if c["op"] == "check"}
    for name in iregexp.CHAR_PROPS:
        assert rf"\p{{{name}}}" in covered
        assert rf"\P{{{name}}}" in covered


def test_the_table_is_the_pinned_source_and_matches_its_recorded_hash() -> None:
    assert hashlib.sha256(UCD.read_bytes()).hexdigest() == TABLE["source_sha256"]
    canonical = json.dumps(TABLE["categories"], sort_keys=True, separators=(",", ":")).encode("ascii")
    assert hashlib.sha256(canonical).hexdigest() == TABLE["table_sha256"]
    assert len(TABLE["categories"]) == 30


def test_the_table_covers_every_code_point_once() -> None:
    spans = sorted(r for ranges in TABLE["categories"].values() for r in ranges)
    assert spans[0][0] == 0 and spans[-1][1] == 0x10FFFF
    assert all(a[1] + 1 == b[0] for a, b in itertools.pairwise(spans))


def test_the_generator_reproduces_both_generated_files(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("gen_iregexp_tables", ROOT / "scripts" / "gen_iregexp_tables.py")
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.main(tmp_path)
    assert (tmp_path / "iregexp_categories.json").read_bytes() == gen.PY_OUT.read_bytes()
    assert (tmp_path / "iregexp-categories.ts").read_bytes() == gen.TS_OUT.read_bytes()


def test_the_regex_constraint_uses_no_host_engine_syntax() -> None:
    for pattern in (r"\d", r"(?P<n>a)", r"(?=a)", r"\w+", r"\p{Cs}"):
        assert constraints.problem({"type": "regex", "regex": pattern}) == "constraint_regex_invalid"
    assert constraints.problem({"type": "regex", "regex": r"\p{Lu}\p{Nd}*"}) is None


def test_an_over_budget_check_is_undecided_not_false() -> None:
    over = "a" * (iregexp.WORK_BUDGET // 2 + 1)
    assert iregexp.matches("a*", over) is None
    assert iregexp.matches("a*", over[:-1]) is True


def test_the_cache_is_bounded_and_a_miss_changes_nothing() -> None:
    for i in range(iregexp.CACHE_SIZE + 40):
        assert iregexp.matches(f"x{i}", f"x{i}") is True
    assert len(iregexp._CACHE) <= iregexp.CACHE_SIZE
    assert iregexp.matches("x0", "x0") is True  # evicted: recompiled, same verdict


@pytest.mark.parametrize("pattern", ["(a|aa)*", r"([\p{L}a]|a)*", "(a?){64}a{64}", "(a*)*b"])
def test_adversarial_patterns_finish_in_linear_time(pattern: str) -> None:
    """Each runs on the longest value the budget admits, ending in a ! that no pattern accepts, so every way of matching
    fails (a backtracker tries them all). A child with a deadline turns a hang into a failure, not into a stuck run."""
    length = iregexp.WORK_BUDGET // iregexp._compile(pattern).states - 1
    code = "import sys; from probity_records import iregexp; print(iregexp.matches(sys.argv[1], 'a' * int(sys.argv[2]) + '!'))"
    done = subprocess.run([sys.executable, "-c", code, pattern, str(length)], capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip() == "False"


# Patterns that are short, under MAX_POSITIONS and far over MAX_STATES: each must be refused before any state is built.
STATE_ATTACKS = [
    "((|){0,1000}){0,1000}", "(" + "|" * 500 + "){0,1000}", "(a|||||||||){1000}", "(((|){1000}){1000}){1000}",
    "(" * 30 + "(|){0,1000}" + "){0,1000}" * 30, "((a|){1000}){1000}",
]
# Built only from empty groups: the empty sequence, admitted with 0 states and answered without work.
EMPTY_ONLY = [
    "((){0,1000}){0,1000}", "(((){0,1000}){0,1000}){0,1000}", "(((){0,1000})*){0,1000}", "((){0,1000}){1000}",
    "((){0,1000}){9,}", "((()*){0,1000}){5}", "((){1000}){1000}", "(((){1000}){100}){100}", "(((){1000}){1000}){1000}",
    "((((){1000}){1000}){1000}){1000}", "((((a){0}){1000}){1000}){1000}", "((((){1}){1000}){1000}){1000}",
    "((){1000,}){1000}", "(" * 31 + "(){1000}" + "){1000}" * 31,
]


def admitted_patterns() -> list[str]:
    return sorted({text(c, "regex") for c in CASES if c["op"] == "problem" and c["expect"] is None})


def test_the_state_rule_counts_exactly_the_states_the_compiler_builds() -> None:
    """atom 1; k branches add k - 1; x{n,m} is n*s + (m-n)*(s+1); x{n,} is max(n,1)*s + 1; x*, x+ and x? are s + 1."""
    for pattern in admitted_patterns():
        compiled = iregexp._compile(pattern)
        assert compiled.states == len(compiled.kinds) - 1 <= iregexp.MAX_STATES, pattern
        assert compiled.calls <= 4 * compiled.states + 1, pattern  # every visit emits, or is an empty branch


@pytest.mark.parametrize(("pattern", "states"), [
    ("", 0), ("a", 1), ("ab", 2), ("a|b", 3), ("a||", 3), ("()", 0), ("(|)", 1), ("a*", 2), ("a+", 2), ("a?", 2),
    ("()*", 0), ("(){0,1000}", 0), ("a{3}", 3), ("a{2,5}", 2 + 3 * 2), ("a{0,}", 2), ("a{4,}", 5), ("(ab){3,}", 7),
    ("(a|b){2}", 6), ("((){0,1000}){8}", 0), ("(a|||||||||){819}", 8190), ("a{0}", 0), ("(ab){0,0}", 0),
    ("(){1000,}", 0), ("a()()b", 2), ("((a))", 1), ("(|){0,1000}", 2000), ("((|)|)", 2),
])
def test_the_state_rule_on_each_construct(pattern: str, states: int) -> None:
    compiled = iregexp._compile(pattern)
    assert compiled.states == states == len(compiled.kinds) - 1


@pytest.mark.parametrize("pattern", STATE_ATTACKS)
def test_a_pattern_over_the_state_limit_is_refused_in_milliseconds(pattern: str) -> None:
    with pytest.raises(iregexp._Refused):  # by the parser's count, before the compiler's backstop is reached
        iregexp._parse(pattern)
    started = time.perf_counter()
    assert iregexp.problem(pattern) == "constraint_regex_invalid"
    assert constraints.problem({"type": "regex", "regex": pattern}) == "constraint_regex_invalid"
    assert time.perf_counter() - started < 0.1


def test_the_position_limit_still_refuses_what_the_state_limit_admits() -> None:
    for pattern in ("(a{1000}){5}", "a{1000}b{1000}c{1000}d{1000}e{1000}"):
        assert iregexp.problem(pattern) == "constraint_regex_invalid"


def test_the_compiler_refuses_past_the_state_limit_even_when_the_parse_gate_is_skipped() -> None:
    """The backstop: a tree the parser would refuse, handed straight to the compiler, stops at MAX_STATES."""
    empty: Any = ("alt", [("seq", []), ("seq", [])])
    tree = ("rep", ("rep", empty, 0, 1000), 0, 1000)
    started = time.perf_counter()
    with pytest.raises(iregexp._Refused):
        iregexp._Compiled(tree, 0)
    assert time.perf_counter() - started < 0.5
    edge = ("seq", [("rep", empty, 0, 1000)] * (iregexp.MAX_STATES // 2000) + [("rep", empty, 0, iregexp.MAX_STATES % 2000 // 2)])
    assert len(iregexp._Compiled(edge, iregexp.MAX_STATES).kinds) == iregexp.MAX_STATES + 1


def test_the_emit_counter_alone_refuses_a_tree_under_the_visit_limit() -> None:
    """The first backstop on its own: x{8193} over a literal makes 8194 visits, far under the visit limit, and emits
    one state per copy, so only the emit counter stops it; x{8192} is exactly MAX_STATES plus the accept state."""
    lit: Any = ("m", (97, 97))
    over = ("rep", lit, iregexp.MAX_STATES + 1, iregexp.MAX_STATES + 1)
    with pytest.raises(iregexp._Refused):
        iregexp._Compiled(over, 0)
    at = iregexp._Compiled(("rep", lit, iregexp.MAX_STATES, iregexp.MAX_STATES), iregexp.MAX_STATES)
    assert len(at.kinds) == iregexp.MAX_STATES + 1
    assert at.calls == iregexp.MAX_STATES + 1 < 4 * iregexp.MAX_STATES + 1  # the visit backstop never fires here
    assert at.run("a" * iregexp.MAX_STATES) is True
    assert at.run("a" * (iregexp.MAX_STATES - 1)) is False


# Empty-group shapes with an outer quantifier past MAX_QUANT, and their in-limit siblings: a 0-state operand never
# lifts the quantifier limit, because the parser refuses the number before it counts a state.
OVER_QUANT_EMPTY = ["((){1000,}){8191}", "((){1000}){1001}", "(a" + "()" * 500 + "){4000}", "((){0,1000}){0,1001}",
                    "(){1001,}"]
AT_QUANT_EMPTY = [("((){1000,}){1000}", 0), ("((){1000}){1000}", 0), ("(a" + "()" * 500 + "){1000}", 1000),
                  ("((){0,1000}){0,1000}", 0), ("(){1000,}", 0)]


@pytest.mark.parametrize("pattern", OVER_QUANT_EMPTY)
def test_a_quantifier_past_max_quant_is_refused_even_over_an_empty_operand(pattern: str) -> None:
    started = time.perf_counter()
    with pytest.raises(iregexp._Refused):
        iregexp._parse(pattern)
    assert iregexp.problem(pattern) == "constraint_regex_invalid"
    assert constraints.problem({"type": "regex", "regex": pattern}) == "constraint_regex_invalid"
    assert time.perf_counter() - started < 0.1


@pytest.mark.parametrize(("pattern", "states"), AT_QUANT_EMPTY)
def test_the_same_shapes_at_max_quant_are_admitted_in_milliseconds(pattern: str, states: int) -> None:
    started = time.perf_counter()
    assert iregexp.problem(pattern) is None
    compiled = iregexp._compile(pattern)
    assert compiled.states == states == len(compiled.kinds) - 1
    assert compiled.calls <= 4 * compiled.states + 1
    assert iregexp.matches(pattern, "") is (states == 0)
    assert time.perf_counter() - started < 0.1


def test_the_compiler_refuses_past_the_visit_limit_on_work_that_emits_nothing() -> None:
    """The second backstop: exact repeats of the empty sequence emit no state, so only a count of visits sees them."""
    tree: Any = ("rep", ("rep", ("seq", []), 1000, 1000), 1000, 1000)
    started = time.perf_counter()
    with pytest.raises(iregexp._Refused):
        iregexp._Compiled(tree, 0)
    assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize("pattern", EMPTY_ONLY)
def test_a_pattern_of_empty_groups_is_the_empty_sequence(pattern: str) -> None:
    started = time.perf_counter()
    assert iregexp.problem(pattern) is None
    assert iregexp._compile(pattern).states == 0
    assert iregexp.matches(pattern, "") is True
    assert iregexp.matches(pattern, "a" * 100000) is False
    assert time.perf_counter() - started < 0.1


def test_the_cache_holds_at_most_cache_states_states() -> None:
    """At most CACHE_STATES states stay cached however many large patterns pass; an evicted pattern recompiles."""
    big = "(a|){0,1000}" * 2 + "(a|){0,600}"  # 7800 states
    first = big + "x0"
    for i in range(300):
        assert iregexp.matches(big + f"x{i}", "x") is False
        assert sum(c.states for c in iregexp._CACHE.values()) <= iregexp.CACHE_STATES
        assert len(iregexp._CACHE) <= iregexp.CACHE_SIZE
    assert iregexp._cached_states() == sum(c.states for c in iregexp._CACHE.values())
    assert first not in iregexp._CACHE
    assert iregexp.matches(first, "ax0") is True


def test_the_budget_counts_states_not_positions() -> None:
    assert iregexp.matches("(|){0,1000}", "a" * (iregexp.WORK_BUDGET // 2000)) is False
    assert iregexp.matches("(|){0,1000}", "a" * (iregexp.WORK_BUDGET // 2000 + 1)) is None
    assert iregexp.matches("(a|aa)*", "a" * (iregexp.WORK_BUDGET // 5 + 1)) is None


@pytest.mark.parametrize("pattern", [
    "([^" + r"\p{L}" * 195 + "]?){1000}", "([^" + "b" * 900 + "]?){1000}", "([^" + "".join(chr(0x4E00 + 2 * i) for i in range(900)) + "]?){1000}",
    "([" + r"\P{Lu}\P{Ll}" * 80 + "]?){1000}",
])
def test_a_wide_class_costs_one_state_step_not_one_step_per_member(pattern: str) -> None:
    """A class is one sorted range list and one category mask, so a step over it costs one lookup, whatever its width."""
    compiled = iregexp._compile(pattern)
    length = iregexp.WORK_BUDGET // compiled.states
    started = time.perf_counter()
    assert iregexp.matches(pattern, "1" * length) is True
    assert time.perf_counter() - started < 5.0  # the benchmark records the real time; at the head this took ~130 s


# ---- Review fixes (20 Dec 2026): input-sized allocations come after the limits, and the compile cache is thread-safe ----

_MEMORY_CHILD = r"""
import json, resource
from probity_records import iregexp

N = 100_000_000
big = "a" * N
bad = big[:-1] + "\ud800"


def vm() -> int:
    with open("/proc/self/status") as f:
        return next(int(line.split()[1]) for line in f if line.startswith("VmSize:")) * 1024


resource.setrlimit(resource.RLIMIT_AS, (vm() + 64 * 2**20,) * 2)  # room for the work, none for a copy of a 100 MB input
out = {}


def attempt(key, call):
    try:
        out[key] = call()
    except ValueError as e:
        out[key] = "ValueError " + str(e)
    except MemoryError:
        out[key] = "MemoryError"


attempt("problem_of_a_huge_pattern", lambda: iregexp.problem(big))
attempt("matches_with_a_huge_pattern", lambda: iregexp.matches(big, "a"))
attempt("star_over_a_huge_value", lambda: iregexp.matches("a*", big))
attempt("empty_over_a_huge_value", lambda: iregexp.matches("", big))
attempt("empty_over_a_huge_value_with_a_lone_surrogate", lambda: iregexp.matches("", bad))
print(json.dumps(out))
"""


def test_a_huge_pattern_or_value_is_judged_before_any_input_sized_copy() -> None:
    """With the address space held 64 MB over what the 100 MB inputs already take, no limit check may first build a
    code point list or an encoded copy of the whole input. Each answer is the one the limits give."""
    done = subprocess.run([sys.executable, "-c", _MEMORY_CHILD], capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    assert json.loads(done.stdout) == {
        "problem_of_a_huge_pattern": "constraint_regex_invalid",
        "matches_with_a_huge_pattern": "ValueError constraint_regex_invalid",
        "star_over_a_huge_value": None,
        "empty_over_a_huge_value": False,
        "empty_over_a_huge_value_with_a_lone_surrogate": None,
    }


def test_a_pattern_over_max_pattern_is_refused_whatever_it_holds() -> None:
    assert iregexp.problem("a" * iregexp.MAX_PATTERN) is None
    assert iregexp.problem("a" * (iregexp.MAX_PATTERN + 1)) == "constraint_regex_invalid"
    assert iregexp.problem("\U0001F600" * (iregexp.MAX_PATTERN + 1)) == "constraint_regex_invalid"
    assert iregexp.problem("\ud800") == "constraint_regex_invalid"


@pytest.fixture
def fresh_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(iregexp, "_CACHE", type(iregexp._CACHE)())
    monkeypatch.setattr(iregexp, "_HELD", [0])


def _consistent() -> bool:
    return (iregexp._cached_states() == sum(c.states for c in iregexp._CACHE.values())
            and len(iregexp._CACHE) <= iregexp.CACHE_SIZE and iregexp._cached_states() <= iregexp.CACHE_STATES)


def test_a_hit_evicted_by_another_thread_between_lookup_and_promotion_is_still_a_hit(
        fresh_cache: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """A second thread floods the cache the moment the first one has found its entry. With the cache one critical
    section the flood waits for the lookup to finish; without it the promotion finds the entry gone (KeyError)."""
    target = "x"
    assert iregexp.matches(target, "x") is True
    base = type(iregexp._CACHE)

    class Racer(base):  # type: ignore[valid-type, misc]
        armed = True

        def get(self, key: str, default: Any = None) -> Any:
            found = super().get(key, default)
            if self.armed and key == target and found is not None:
                self.armed = False
                flood = threading.Thread(target=lambda: [iregexp.matches(f"f{i}", "f") for i in range(iregexp.CACHE_SIZE + 50)])
                flood.start()
                flood.join(timeout=0.5)  # a locked cache keeps the flood out for this long; the join then gives up
                racer_flood.append(flood)
            return found

    racer_flood: list[threading.Thread] = []
    racer = Racer(iregexp._CACHE)
    monkeypatch.setattr(iregexp, "_CACHE", racer)
    assert iregexp.matches(target, "x") is True
    for flood in racer_flood:
        flood.join(timeout=30)
    assert racer_flood and not racer_flood[0].is_alive()
    assert _consistent()


def test_two_cold_misses_of_one_pattern_charge_the_cache_once(fresh_cache: None, monkeypatch: pytest.MonkeyPatch) -> None:
    pattern = "(a|b){10}c"
    meeting = threading.Barrier(2, timeout=2)
    real = iregexp._parse

    def parse_together(text: str) -> Any:
        tree = real(text)
        try:
            meeting.wait()  # both threads are past the lookup and holding a compiled copy
        except threading.BrokenBarrierError:
            pass  # a cache that compiles inside its lock lets only one thread in
        return tree

    monkeypatch.setattr(iregexp, "_parse", parse_together)
    answers: list[bool | None] = []
    threads = [threading.Thread(target=lambda: answers.append(iregexp.matches(pattern, "ababababab" + "c"))) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert answers == [True, True]
    assert len(iregexp._CACHE) == 1
    assert iregexp._cached_states() == iregexp._compile(pattern).states
    assert _consistent()


def test_many_threads_hammering_a_small_cache_keep_it_exact(fresh_cache: None) -> None:
    patterns = [f"p{i}(a|b)" for i in range(iregexp.CACHE_SIZE + 64)]
    failures: list[BaseException] = []

    def hammer(seed: int) -> None:
        try:
            for step in range(1500):
                i = (seed * 7919 + step * 31) % len(patterns)
                assert iregexp.matches(patterns[i], f"p{i}a") is True
        except BaseException as e:  # noqa: BLE001 - the thread's failure is the test's
            failures.append(e)

    switch = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=hammer, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=120)
    finally:
        sys.setswitchinterval(switch)
    assert failures == []
    assert _consistent()
