"""The GitHub expression evaluator the CI batch check proves conditions with (scripts/workflow_expr.py)."""

from __future__ import annotations

import importlib.util
import math
import sys
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("workflow_expr", ROOT / "scripts/workflow_expr.py")
wx = importlib.util.module_from_spec(_spec)
sys.modules["workflow_expr"] = wx
_spec.loader.exec_module(wx)


def run(text: str, **contexts):
    return wx.evaluate(wx.parse(text), wx.Context({k: v for k, v in contexts.items()}))


@pytest.mark.parametrize("text,value", [
    ("null", None), ("true", True), ("false", False), ("'it''s'", "it's"), ("0x1F", 31.0),
    ("-2.5e1", -25.0), (".5", 0.5), ("1e400", math.inf),
])
def test_literals(text, value):
    assert run(text) == value


@pytest.mark.parametrize("text,expected", [
    ("''", False), ("0", False), ("-0", False), ("null", False), ("false", False),
    ("'0'", True), ("'false'", True), ("1", True), ("fromJSON('[]')", True), ("fromJSON('{}')", True),
])
def test_truthiness_follows_github(text, expected):
    assert wx.truth(run(text)) is expected


@pytest.mark.parametrize("text,expected", [
    ("'ABC' == 'abc'", True),            # strings compare without case
    ("'1' == 1", True),                  # different types coerce to numbers
    ("null == 0", True),
    ("true == 1", True),
    ("'' == 0", True),
    ("' 0x10 ' == 16", True),
    ("'a' == 0", False),                 # NaN equals nothing
    ("fromJSON('[]') == fromJSON('[]')", False),  # arrays compare by identity
    ("fromJSON('{}') == 0", False),
    ("'b' > 'A'", True),
    ("'a' < 1", False),
    ("2 >= 2", True),
    ("1 != 2", True),
])
def test_comparisons_follow_github(text, expected):
    assert run(text) is expected


def test_and_or_return_an_operand_and_short_circuit():
    assert run("'' || 'x'") == "x"
    assert run("'a' && 'b'") == "b"
    assert run("0 && fromJSON('not json')") == 0.0
    assert run("'a' || fromJSON('not json')") == "a"


def test_unknown_values_combine_in_three_valued_logic():
    u = wx.Unknown("u")
    assert wx.truth(run("x || true", x=u)) is True
    assert wx.truth(run("x && false", x=u)) is False
    assert wx.truth(run("x || false", x=u)) is None
    assert wx.truth(run("!x", x=u)) is None
    assert wx.truth(run("x == 'a'", x=u)) is None


def test_a_known_prefix_decides_comparisons():
    ref = wx.Unknown("ref", True, prefix="refs/heads/gh-readonly-queue/")
    assert run("x == 'refs/heads/main'", x=ref) is False
    assert run("startsWith(x, 'refs/heads/')", x=ref) is True
    assert run("startsWith(x, 'REFS/HEADS/GH-READONLY-QUEUE/main')", x=ref) is not False
    assert run("startsWith(x, 'refs/tags/')", x=ref) is False
    head = wx.Unknown("head", None, not_prefix="merge-train/")
    assert run("startsWith(x, 'Merge-Train/')", x=head) is False
    assert run("startsWith(x, 'merge-train/a')", x=head) is False
    assert run("x == 'merge-train/a'", x=head) is False
    assert isinstance(run("startsWith(x, 'merge')", x=head), wx.Unknown)
    assert isinstance(run("x == 'feature'", x=head), wx.Unknown)


def test_contexts_and_properties_ignore_case():
    gh = wx.Obj({"event_name": "push"}, closed=True, name="github")
    assert run("GitHub.Event_Name", github=gh) == "push"
    assert run("github['EVENT_NAME']", github=gh) == "push"
    assert run("github.other", github=gh) is None
    assert isinstance(run("github.other", github=wx.Obj({}, name="github")), wx.Unknown)
    assert run("fromJSON('{\"A\": 1}').a") == 1.0
    assert isinstance(run("fromJSON('{\"a\": 1, \"A\": 2}').a"), wx.Unknown)


@pytest.mark.parametrize("text,value", [
    ("contains('Hello', 'ELL')", True),
    ("contains(fromJSON('[\"push\",\"merge_group\"]'), 'MERGE_GROUP')", True),
    ("contains(fromJSON('[1, 2]'), '2')", True),
    ("contains(fromJSON('{}'), 'a')", False),
    ("startsWith('Hello', 'he')", True),
    ("endsWith('Hello', 'LO')", True),
    ("format('{0}-{{x}}-{1}', 'a', 1)", "a-{x}-1"),
    ("join(fromJSON('[\"a\",\"b\"]'), '+')", "a+b"),
    ("join('a')", "a"),
    ("fromJSON('true')", True),
    ("fromJSON('[1]')[0]", 1.0),
    ("fromJSON('[1]')[5]", None),
    ("fromJSON('[1]')['a']", None),
    ("'abc'.length", None),
    ("toJSON(1)", "1"),
])
def test_functions(text, value):
    assert run(text) == value


@pytest.mark.parametrize("text", [
    "fromJSON('NaN')", "fromJSON('Infinity')", "fromJSON('nope')", "hashFiles('x')",
    "format('{3}', 'a')", "format('}')", "format('{x}')", "fromJSON('{}').*", "contains(x, 'a')",
    "contains(fromJSON('[\"a\"]'), x)", "startsWith('a', x)", "join(x)", "x[y]", "x < 1",
])
def test_what_it_cannot_know_is_unknown(text):
    u = wx.Unknown("u")
    assert isinstance(run(text, x=u, y=u), wx.Unknown)


def test_status_functions_read_the_given_status():
    ctx = wx.Context({}, {"always": True})
    assert wx.evaluate(wx.parse("always()"), ctx) is True
    assert isinstance(wx.evaluate(wx.parse("success()"), ctx), wx.Unknown)


@pytest.mark.parametrize("text", [
    "'open", "1x", "0o0", "1.2.3", "a ?? b", "a +", "nope(1)", "contains(1)", "always(1)",
    "(a", "a)", "a.", " a", "a[*", "",
])
def test_text_it_cannot_read_is_an_error(text):
    with pytest.raises(wx.ExprError):
        wx.parse(text)


def test_nesting_has_a_limit():
    wx.parse("(" * 30 + "a" + ")" * 30)
    with pytest.raises(wx.ExprError):
        wx.parse("(" * 200 + "a" + ")" * 200)
    with pytest.raises(wx.ExprError):
        wx.parse("!" * 200 + "a")


@pytest.mark.parametrize("raw,ok", [
    ("${{ a }}", True), ("  ${{ a }}\n", True), ("a == 'b'", True),
    ("${{ a }} && b", False), ("a && ${{ b }}", False), ("${{ a }}${{ b }}", False),
])
def test_if_text_is_wrapped_whole_or_not_at_all(raw, ok):
    if ok:
        wx.parse_if(raw)
    else:
        with pytest.raises(wx.ExprError):
            wx.parse_if(raw)


def test_template_parts_and_references():
    parts = wx.template_parts("x-${{ needs.a.outputs['B'] }}-${{ github.ref }}")
    refs = [r for p in parts for r in wx.references(p)]
    assert refs == [("needs", "a", "outputs", "b"), ("github", "ref")]
    with pytest.raises(wx.ExprError):
        wx.template_parts("${{ a")
    assert wx.references(wx.parse("x[y.z] || success() || hashFiles('a') || x.*")) == [
        ("y", "z"), ("x",), ("()", "success"), ("()", "hashfiles"), ("x",)]


def test_conjuncts_split_only_the_top_level_and():
    node = wx.parse("a && (b || c) && !d")
    assert [wx.render(n) for n in wx.conjuncts(node)] == ["a", "(b || c)", "!d"]
    assert wx.calls_status_function(wx.parse("a && always()"))
    assert not wx.calls_status_function(wx.parse("a && hashFiles('x')"))


def test_render_keeps_negated_comparisons_negated():
    assert wx.render(wx.parse("!(a == 'b')")) == "!(a == 'b')"


_leaf = st.one_of(
    st.builds(lambda v: ("lit", v), st.one_of(st.none(), st.booleans(), st.text(max_size=5),
                                               st.integers(0, 99).map(float))),
    st.sampled_from(["github", "needs", "x"]).map(lambda n: ("ctx", n)),
)


def _grow(children):
    return st.one_of(
        st.builds(lambda c, n: ("prop", c, n), children, st.sampled_from(["a", "event_name", "b-c"])),
        st.builds(lambda c: ("not", c), children),
        st.builds(lambda a, b: ("and", a, b), children, children),
        st.builds(lambda a, b: ("or", a, b), children, children),
        st.builds(lambda o, a, b: ("cmp", o, a, b), st.sampled_from(["==", "!="]), children, children),
        st.builds(lambda a, b: ("call", "contains", (a, b)), children, children),
    )


@given(st.recursive(_leaf, _grow, max_leaves=12))
def test_render_parses_back_to_the_same_tree(node):
    assert wx.parse(wx.render(node)) == node
