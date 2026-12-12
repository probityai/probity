"""The ``regex`` constraint is I-Regexp (RFC 9485) with Unicode tables pinned to UCD 18.0.0: shared vectors, the table
pin, the limits and the generated files. The TypeScript twin reads the same ``vectors/shared/regex.json``."""

from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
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
    """Each runs on the longest value the budget admits (one code point less for the trailing c), so the matcher runs."""
    length = iregexp.WORK_BUDGET // iregexp._compile(pattern).states - 1
    started = time.perf_counter()
    assert iregexp.matches(pattern, "a" * length + ("c" if pattern.endswith("b") else "")) is not None
    assert time.perf_counter() - started < 5.0  # the benchmark records the real time; this only catches a backtracker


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
