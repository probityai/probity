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
    assert (HEADER["max_positions"], HEADER["work_budget"]) == (iregexp.MAX_POSITIONS, iregexp.WORK_BUDGET)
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


@pytest.mark.parametrize(
    ("pattern", "length"),
    [("(a|aa)*", iregexp.WORK_BUDGET // 4), (r"([\p{L}a]|a)*", iregexp.WORK_BUDGET // 3),
     ("(a?){64}a{64}", iregexp.WORK_BUDGET // 192), ("(a*)*b", 40)],
)
def test_adversarial_patterns_finish_in_linear_time(pattern: str, length: int) -> None:
    started = time.perf_counter()
    iregexp.matches(pattern, "a" * length + ("c" if pattern.endswith("b") else ""))
    assert time.perf_counter() - started < 5.0  # the benchmark records the real time; this only catches a backtracker
