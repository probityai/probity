"""The public tools validator: one code path with ``body_problem`` on the tools axis, never a raise."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from probity_records.grant_body_vectors import TOOLS, base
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
