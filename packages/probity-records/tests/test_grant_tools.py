"""The public tools validator: one code path with ``body_problem`` on the tools axis, never a raise."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from probity_records import constraints
from probity_records.constraints import MAX_DEPTH
from probity_records.grant_body_vectors import TOOLS, base, nested
from probity_records.grants import body_problem, tools_problem

SHARED = Path(__file__).resolve().parents[1] / "vectors" / "shared"
BODIES = json.loads((SHARED / "grant_bodies.json").read_text(encoding="utf-8"))
TOOL_VECTORS = [
    v for v in BODIES if isinstance(v["body"], dict) and "tools" in v["body"]
]

# Any JSON value: what a token's or a grant's ``tools`` member can hold.
JSON = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=8),
    lambda inner: (
        st.lists(inner, max_size=4)
        | st.dictionaries(st.text(max_size=6), inner, max_size=4)
    ),
    max_leaves=20,
)
# Constraints drawn from the well-formed ones the vectors use, plus any JSON value.
CONSTRAINTS = (
    st.sampled_from([c for spec in TOOLS.values() for c in spec["args"].values()])
    | JSON
)
SPECS = (
    st.fixed_dictionaries(
        {"args": st.dictionaries(st.text(max_size=6), CONSTRAINTS, max_size=3) | JSON},
        optional={
            "approval": st.sampled_from(["none", "required", "sometimes"]) | JSON,
            "when": st.lists(
                st.sampled_from(["value > 1", "", "args.x ==", "true"]) | JSON,
                max_size=2,
            )
            | JSON,
            "quorum": JSON,
        },
    )
    | JSON
)
TOOL_MAPS = st.dictionaries(st.text(max_size=8), SPECS, max_size=3) | JSON


def _in_body(tools: Any) -> str | None:
    return body_problem({**base(), "tools": tools})


def test_the_base_body_is_well_formed_on_every_axis() -> None:
    assert body_problem(base()) is None


def test_the_vectors_carry_tools_cases() -> None:
    heads = {_in_body(v["body"]["tools"]) for v in TOOL_VECTORS}
    assert None in heads
    assert len(heads) > 5


@pytest.mark.parametrize("v", TOOL_VECTORS, ids=lambda v: v["id"])
def test_every_vector_tools_member_reads_as_inside_a_body(v: dict) -> None:
    assert tools_problem(v["body"]["tools"]) == _in_body(v["body"]["tools"])


@pytest.mark.parametrize(
    ("tools", "code"),
    [
        (TOOLS, None),
        ({}, "grant_tools_empty"),
        ([], "grant_tools_empty"),
        (None, "grant_tools_empty"),
        ({"t": []}, "grant_tool_shape:t"),
        ({"t": {}}, "grant_tool_shape:t"),
        ({"t": {"args": []}}, "grant_tool_shape:t"),
        ({"t": {"args": {}, "approval": "sometimes"}}, "grant_approval_level:t"),
        ({"t": {"args": {}, "when": "value > 1"}}, "grant_when_shape:t"),
        ({"t": {"args": {}, "when": [1]}}, "grant_when_shape:t"),
        (
            {"t": {"args": {}, "when": ["value =="]}},
            "grant_when_invalid:t.0:cel_syntax_invalid",
        ),
        (
            {"t": {"args": {}, "quorum": "x"}},
            "grant_quorum_invalid:t:quorum_policy_shape",
        ),
    ],
)
def test_named_cases_agree_with_the_body_reader(tools: Any, code: str | None) -> None:
    assert tools_problem(tools) == code
    assert _in_body(tools) == code


def test_the_first_defect_is_named_in_code_point_order_of_tool_names() -> None:
    tools = {"b": {"args": []}, "a": {"args": {}, "approval": "x"}}
    assert tools_problem(tools) == "grant_approval_level:a"


def test_the_issuer_type_check_is_not_part_of_the_verifier_reading() -> None:
    # 1 + 'a' parses but never type-checks: issue_grant refuses it, a verifier reading the tools does not.
    tools = {"refund": {**TOOLS["refund"], "when": ["1 + 'a' == 2"]}}
    assert tools_problem(tools) is None
    assert _in_body(tools) is None


@settings(max_examples=600, deadline=None)
@given(TOOL_MAPS)
def test_tools_problem_is_body_problem_on_the_tools_axis_and_never_raises(
    tools: Any,
) -> None:
    got = tools_problem(tools)
    assert got is None or isinstance(got, str)
    assert got == _in_body(tools)


# Nesting: a constraint deeper than ``constraints.MAX_DEPTH`` is refused before anything recurses, so no depth of
# ``all``, ``any`` or ``not`` reaches the interpreter's recursion limit (depth 1000 once raised RecursionError).
DEEP = [32, 33, 34, 990, 1000, 1500, 3000, 10_000, 100_000]


def _answer(read: Any, value: Any) -> str | None:
    """What ``read(value)`` returns, or ``raised <exception name>`` when it raises.

    A deep-value test asserts on this string, never on the call. A reader that raises then fails the test at once with a
    named assertion. Letting the exception reach pytest would not: pytest compares the locals of each of the 1000 frames
    of a RecursionError to find the recursion and renders them, and on a value 1000 or more levels deep that took about
    27 s per case and more as the depth grew (a mutant that drops the bound ran past a 900 s limit and was read as not
    killed). The comparison is on a short string, so the assertion never shows the deep value either."""
    try:
        return read(value)
    except Exception as e:  # noqa: BLE001 - any raise is the defect these tests name; its type is the answer
        return f"raised {type(e).__name__}"


def test_the_bound_is_32_in_both_twins() -> None:
    # verify.ts CONSTRAINT_MAX_DEPTH holds the same number; the shared vectors GBN1 to GBN6 pin it in both readers.
    assert MAX_DEPTH == 32


@pytest.mark.parametrize("kind", ["not", "all", "any"])
@pytest.mark.parametrize("depth", DEEP)
def test_nesting_at_any_depth_is_a_code_never_a_raise(kind: str, depth: int) -> None:
    tools = {"t": {"args": {"a": nested(kind, depth)}}}
    want = (
        None
        if depth <= MAX_DEPTH
        else f"grant_arg_constraint_invalid:t.a:constraint_member_invalid:{kind}.of"
    )
    got = _answer(tools_problem, tools)
    assert got == want, f"tools_problem, {kind} at depth {depth}: {got}"
    got = _answer(_in_body, tools)
    assert got == want, f"body_problem, {kind} at depth {depth}: {got}"


@pytest.mark.parametrize("depth", DEEP)
def test_a_deep_context_constraint_is_a_code_never_a_raise(depth: int) -> None:
    body = {**base(), "context": {"w": nested("any", depth)}}
    want = (
        None
        if depth <= MAX_DEPTH
        else "grant_context_constraint_invalid:w:constraint_member_invalid:any.of"
    )
    got = _answer(body_problem, body)
    assert got == want, f"body_problem, context at depth {depth}: {got}"


def test_the_bound_is_named_before_a_defect_under_it() -> None:
    assert (
        constraints.problem(nested("not", MAX_DEPTH + 1, leaf=5))
        == "constraint_member_invalid:not.of"
    )
    assert constraints.problem(nested("not", MAX_DEPTH, leaf=5)) == "constraint_unknown"


def test_mixed_composites_count_one_depth() -> None:
    c: Any = {"type": "range", "min": 1}
    for n in range(MAX_DEPTH):
        c = [
            {"type": "not", "of": c},
            {"type": "all", "of": [c]},
            {"type": "any", "of": [c]},
        ][n % 3]
    # MAX_DEPTH composites put the leaf at MAX_DEPTH + 1: the innermost composite (n = 0, a not) is at the bound and
    # is the one named. The outermost (n = 31) is an all; one level in, the leaf is at MAX_DEPTH and admitted.
    assert c["type"] == "all"
    assert constraints.problem(c) == "constraint_member_invalid:not.of"
    assert constraints.problem(c["of"][0]) is None


def test_check_on_a_deep_constraint_refuses_with_the_code() -> None:
    def refusal(c: Any) -> str:
        try:
            constraints.check(c, 1)
        except constraints.ConstraintError as e:
            return f"ConstraintError {e}"
        return "no refusal"

    got = _answer(refusal, nested("not", 100_000))
    assert got == "ConstraintError constraint_member_invalid:not.of", got


def test_a_deep_quorum_approver_object_is_a_code_never_a_raise() -> None:
    deep: dict[str, Any] = {}
    cursor = deep
    for _ in range(100_000):
        cursor["k"] = {}
        cursor = cursor["k"]
    quorum = {"approvers": {"a": deep}, "threshold": 1, "proposerBound": True}
    tools = {"t": {"args": {}, "approval": "required", "quorum": quorum}}
    want = "grant_quorum_invalid:t:quorum_approver_key_shape"
    got = _answer(tools_problem, tools)
    assert got == want, got
    got = _answer(_in_body, tools)
    assert got == want, got


@settings(max_examples=300, deadline=None)
@given(
    # The length is drawn first, so chains on both sides of the bound (and far past it) are as likely as short ones.
    st.integers(1, 3000).flatmap(
        lambda n: st.lists(
            st.sampled_from(["not", "all", "any"]), min_size=n, max_size=n
        )
    ),
    CONSTRAINTS,
)
def test_any_composite_chain_over_any_leaf_is_body_problem_and_never_raises(
    kinds: list[str], leaf: Any
) -> None:
    c = leaf
    for kind in kinds:
        c = {"type": "not", "of": c} if kind == "not" else {"type": kind, "of": [c]}
    tools = {"t": {"args": {"a": c}}}
    got = tools_problem(tools)
    assert got is None or isinstance(got, str)
    assert got == _in_body(tools)
    if len(kinds) >= MAX_DEPTH:
        outer_at_bound = kinds[len(kinds) - MAX_DEPTH]
        assert (
            got
            == f"grant_arg_constraint_invalid:t.a:constraint_member_invalid:{outer_at_bound}.of"
        )
