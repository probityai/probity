"""The GitHub expression subset the CI batch check proves conditions with (scripts/workflow_expr.py).

One differential table: each row is an expression, the value GitHub gives it or UNKNOWN where the
evaluator leaves the subset, and the runner source that fixes GitHub's value (actions/runner at
ff017d18, src/Sdk/DTExpressions2). Rows A1 to A12 and B1 to B3 are the payloads that broke the
previous evaluator; each must now be UNKNOWN, never a value GitHub would not give.
"""

from __future__ import annotations

import importlib.util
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

UNKNOWN = object()


def contexts() -> wx.Context:
    event = wx.Obj({"action": "checks_requested", "pull_request": None}, closed=True, name="github.event")
    github = wx.Obj({"event_name": "merge_group", "event": event, "ref_type": "branch"}, closed=True, name="github")
    return wx.Context({
        "github": github,
        "open": wx.Obj({"a": "x"}, name="open"),
        "cased": wx.Obj({"k": "1", "K": "2"}, closed=True, name="cased"),
        "wide": wx.Obj({"k": "1", "İ": "2"}, closed=True, name="wide"),
        "u": wx.Unknown("u"),
    }, {"always": True})


def run(text: str):
    return wx.evaluate(wx.parse(text), contexts())


TABLE = [
    # literals: LexicalAnalyzer.ReadKeywordToken (Ordinal keywords), ReadStringToken ('' escapes a quote)
    ("null", None, "LexicalAnalyzer: null"),
    ("true", True, "LexicalAnalyzer: true"),
    ("false", False, "LexicalAnalyzer: false"),
    ("'it''s'", "it's", "ReadStringToken"),
    ("''", "", "ReadStringToken"),
    # numbers are read and never decided (ReadNumberToken, ExpressionUtility.ParseNumber, G15)
    ("0x1F", UNKNOWN, "ParseNumber: hexadecimal"),
    ("0o17", UNKNOWN, "ParseNumber: octal"),
    ("-2.5e1", UNKNOWN, "ParseNumber: decimal"),
    (".5", UNKNOWN, "ReadNumberToken: a point where a value is expected"),
    ("1.", UNKNOWN, "Double.TryParse reads a trailing point"),
    ("+1", UNKNOWN, "ReadNumberToken: a leading +"),
    ("1e400", UNKNOWN, "ParseNumber: infinity"),
    ("NaN", UNKNOWN, "ReadKeywordToken: NaN"),
    ("Infinity", UNKNOWN, "ReadKeywordToken: Infinity"),
    ("-Infinity", UNKNOWN, "ParseNumber: -Infinity"),
    # == and != (EvaluationResult.AbstractEqual): OrdinalIgnoreCase strings, same-kind booleans and nulls
    ("'ABC' == 'abc'", True, "AbstractEqual: OrdinalIgnoreCase on ASCII"),
    ("'a_' == 'A_'", True, "AbstractEqual: OrdinalIgnoreCase on ASCII"),
    ("'ab' != 'AB'", False, "AbstractEqual"),
    ("'ab' == 'abc'", False, "AbstractEqual"),
    ("true == true", True, "AbstractEqual: booleans"),
    ("true != false", True, "AbstractEqual: booleans"),
    ("null == null", True, "AbstractEqual: nulls"),
    ("null != null", False, "AbstractEqual: nulls"),
    ("'1' == 1", UNKNOWN, "CoerceTypes: ParseNumber"),
    ("null == 0", UNKNOWN, "CoerceTypes"),
    ("null == false", UNKNOWN, "CoerceTypes"),
    ("true == 1", UNKNOWN, "CoerceTypes"),
    ("'' == 0", UNKNOWN, "CoerceTypes"),
    ("' 0x10 ' == 16", UNKNOWN, "ParseNumber: Trim"),
    ("'a' == 0", UNKNOWN, "ParseNumber: NaN"),
    ("'true' == true", UNKNOWN, "CoerceTypes"),
    ("fromJSON('[]') == fromJSON('[]')", UNKNOWN, "objects compare by reference"),
    ("github == github", UNKNOWN, "objects compare by reference"),
    ("'é' == 'é'", UNKNOWN, "OrdinalIgnoreCase on text that is not ASCII is not ported"),
    # ordering (EvaluationResult.AbstractLessThan and the rest) is left out
    ("'b' > 'A'", UNKNOWN, "ordering"),
    ("2 >= 2", UNKNOWN, "ordering"),
    ("'a' <= 'a'", UNKNOWN, "ordering"),
    ("1 != 2", UNKNOWN, "numbers"),
    # truthiness through ! (EvaluationResult.IsFalsy): null, false, '' falsy; other text and objects truthy
    ("!''", True, "IsFalsy: ''"),
    ("!null", True, "IsFalsy: null"),
    ("!false", True, "IsFalsy: false"),
    ("!'0'", False, "IsFalsy: '0' is text"),
    ("!'false'", False, "IsFalsy: 'false' is text"),
    ("!github", False, "IsFalsy: an object"),
    ("!github.event", False, "IsFalsy: an object"),
    ("!0", UNKNOWN, "a number"),
    ("!u", UNKNOWN, "an unknown"),
    # && and || return the deciding operand (And.cs, Or.cs)
    ("'' || 'x'", "x", "Or.cs"),
    ("'a' && 'b'", "b", "And.cs"),
    ("'a' || u", "a", "Or.cs stops at a truthy left"),
    ("false && u", False, "And.cs stops at a falsy left"),
    ("u && 'x'", UNKNOWN, "And.cs"),
    # lookups (DictionaryContextData: StringComparer.OrdinalIgnoreCase; Index.cs)
    ("GitHub.Event_Name", "merge_group", "context and property names ignore ASCII case"),
    ("github['EVENT_NAME']", "merge_group", "an index ignores ASCII case"),
    ("github.other", None, "a closed context has no other key"),
    ("open.b", UNKNOWN, "an open context may hold any key"),
    ("open.A", "x", "ASCII case"),
    ("cased.k", UNKNOWN, "two keys that differ only by case"),
    ("wide.k", UNKNOWN, "an object holding a key that is not ASCII"),
    ("github['ſx']", UNKNOWN, "OrdinalIgnoreCase folds text that is not ASCII"),
    ("github[1]", UNKNOWN, "an index that is not text"),
    ("github[null]", UNKNOWN, "an index that is not text"),
    ("github[u]", UNKNOWN, "an index by an unknown"),
    ("github.*", UNKNOWN, "a filter"),
    ("'abc'.length", None, "Index.cs: a property of text is null"),
    ("null.a", None, "Index.cs: a property of null is null"),
    ("true['a']", None, "Index.cs: a property of a boolean is null"),
    ("u.a", UNKNOWN, "a property of an unknown"),
    ("nope.a", UNKNOWN, "a context the caller does not give"),
    # startsWith (StartsWith.cs) over two ASCII strings
    ("startsWith('Hello', 'he')", True, "StartsWith.cs: OrdinalIgnoreCase"),
    ("startsWith('Hello', 'lo')", False, "StartsWith.cs"),
    ("startsWith('a', '')", True, "StartsWith.cs"),
    ("startsWith('a', 1)", UNKNOWN, "a number"),
    ("startsWith(null, '')", UNKNOWN, "null is not text"),
    ("startsWith('ﬁx', 'fi')", UNKNOWN, "text that is not ASCII"),
    ("startsWith('fix', 'ﬁ')", UNKNOWN, "text that is not ASCII"),
    ("startsWith(u, 'a')", UNKNOWN, "an unknown"),
    ("startsWith('a', u)", UNKNOWN, "an unknown"),
    # every other function is left out (Contains.cs, EndsWith.cs, Format.cs, Join.cs, ToJson.cs, FromJson.cs, Case.cs)
    ("contains('Hello', 'ELL')", UNKNOWN, "Contains.cs"),
    ("endsWith('Hello', 'LO')", UNKNOWN, "EndsWith.cs"),
    ("format('{0}', 'a')", UNKNOWN, "Format.cs"),
    ("join('a')", UNKNOWN, "Join.cs"),
    ("toJSON('a')", UNKNOWN, "ToJson.cs"),
    ("fromJSON('true')", UNKNOWN, "FromJson.cs"),
    ("hashFiles('x')", UNKNOWN, "hashFiles reads the workspace"),
    ("case(true, 'a', 'b')", UNKNOWN, "Case.cs (F4)"),
    # status functions: as the caller gives them
    ("always()", True, "given"),
    ("success()", UNKNOWN, "not given"),
    # the payloads that broke the previous evaluator, each in the merge queue context
    ("startsWith(github.event, '')", UNKNOWN, "A1: StartsWith.cs is false for an object"),
    ("startsWith(github, 'obj')", UNKNOWN, "A2"),
    ("endsWith(fromJSON('[]'), 'ray')", UNKNOWN, "A3: EndsWith.cs"),
    ("contains('Object', github.event)", UNKNOWN, "A4: Contains.cs"),
    ("github.event_name < 'mergea'", UNKNOWN, "A5: OrdinalIgnoreCase ordering upper-cases"),
    ("'STRASSE' == 'straße'", UNKNOWN, "A6: no multi-character folding"),
    ("contains('profile', 'ﬁ')", UNKNOWN, "A7"),
    ("format('{0}', 1000000000000000) == '1000000000000000'", UNKNOWN, "A8: G15 gives 1E+15"),
    ("format('{0}', 0.30000000000000004) == '0.30000000000000004'", UNKNOWN, "A9: G15 gives 0.3"),
    ("'0X10' == 16", UNKNOWN, "A10: ParseNumber reads only a lower-case 0x"),
    ("'0x80000000' == 2147483648", UNKNOWN, "A11: Int32 two's complement"),
    ("format('{0}', -0) == '0'", UNKNOWN, "A12: G15 prints -0"),
    ("github.event_name == 'merge_group' && '0o20' == 16", UNKNOWN, "B1: ParseNumber reads 0o octal"),
    ("github.event_name > 'mergea' && github.event_name < 'n'", UNKNOWN, "B2: ordering"),
    ("github.event_name == 'merge_group' && '16 ' == 16", UNKNOWN, "B3: .NET Trim removes a no-break space"),
    ("toJSON(github.event) != ''", UNKNOWN, "C13: never serialised"),
    ("contains(toJSON(github), 'merge_group')", UNKNOWN, "C14"),
    ("fromJSON('" + "[" * 1500 + "]" * 1500 + "')", UNKNOWN, "C15: never parsed"),
]


@pytest.mark.parametrize("text,expected,source", TABLE, ids=[row[0][:60] for row in TABLE])
def test_the_subset_agrees_with_github_and_leaves_the_rest_unknown(text, expected, source):
    got = run(text)
    if expected is UNKNOWN:
        assert isinstance(got, wx.Unknown), source
        assert got.truth is None, source
    else:
        assert got == expected and type(got) is type(expected), source


def test_unknown_values_combine_in_three_valued_logic():
    u = wx.Unknown("u")
    ctx = wx.Context({"x": u, "t": wx.Unknown("t", True)})
    assert wx.truth(wx.evaluate(wx.parse("x || true"), ctx)) is True
    assert wx.truth(wx.evaluate(wx.parse("x && false"), ctx)) is False
    assert wx.truth(wx.evaluate(wx.parse("x || false"), ctx)) is None
    assert wx.truth(wx.evaluate(wx.parse("x && true"), ctx)) is None
    assert wx.truth(wx.evaluate(wx.parse("t && 'a'"), ctx)) is True
    assert wx.truth(wx.evaluate(wx.parse("!t"), ctx)) is False
    assert wx.truth(wx.evaluate(wx.parse("x == 'a'"), ctx)) is None


def test_truth_and_text_of_each_kind():
    assert [wx.truth(v) for v in (None, False, True, "", "0", wx.Obj())] == [False, False, True, False, True, True]
    assert wx.truth(1.0) is None
    assert [wx.text(v) for v in (None, True, False, "x")] == ["", "true", "false", "x"]
    assert isinstance(wx.text(wx.Obj()), wx.Unknown)
    u = wx.Unknown("u")
    assert wx.text(u) is u


def test_a_known_prefix_decides_comparisons():
    ref = wx.Unknown("ref", True, prefix="refs/heads/gh-readonly-queue/")
    ctx = wx.Context({"x": ref})
    assert wx.evaluate(wx.parse("x == 'refs/heads/main'"), ctx) is False
    assert wx.evaluate(wx.parse("x != 'refs/heads/main'"), ctx) is True
    assert wx.evaluate(wx.parse("startsWith(x, 'refs/heads/')"), ctx) is True
    assert wx.evaluate(wx.parse("startsWith(x, 'REFS/HEADS/GH-READONLY-QUEUE/')"), ctx) is True
    assert isinstance(wx.evaluate(wx.parse("startsWith(x, 'REFS/HEADS/GH-READONLY-QUEUE/main')"), ctx), wx.Unknown)
    assert isinstance(wx.evaluate(wx.parse("x == 'refs/heads/gh-readonly-queue/main'"), ctx), wx.Unknown)
    assert wx.evaluate(wx.parse("startsWith(x, 'refs/tags/')"), ctx) is False
    assert isinstance(wx.evaluate(wx.parse("startsWith(x, 'é')"), ctx), wx.Unknown)
    assert isinstance(wx.evaluate(wx.parse("x == 'é'"), ctx), wx.Unknown)
    head = wx.Context({"x": wx.Unknown("head", None, not_prefix="merge-train/")})
    assert wx.evaluate(wx.parse("startsWith(x, 'Merge-Train/')"), head) is False
    assert wx.evaluate(wx.parse("startsWith(x, 'merge-train/a')"), head) is False
    assert wx.evaluate(wx.parse("x == 'merge-train/a'"), head) is False
    assert wx.evaluate(wx.parse("'MERGE-TRAIN/a' == x"), head) is False
    assert isinstance(wx.evaluate(wx.parse("startsWith(x, 'merge')"), head), wx.Unknown)
    assert isinstance(wx.evaluate(wx.parse("x == 'feature'"), head), wx.Unknown)


@pytest.mark.parametrize("text", [
    "'open", "1x", "1.2.3", "0X10", "-0x10", "1e", "--1", "+", "a ?? b", "a +", "a=b", "a&b", "a|b", "a$",
    "nope(1)", "contains(1)", "always(1)", "case(true, 1)", "(a", "a)", "a.", "a.5", " a", "a[*", "",
    "'a' 'b'", "!", "a == ", "1-2", "x.1",
])
def test_text_it_cannot_read_is_an_error(text):
    with pytest.raises(wx.ExprError):
        wx.parse(text)


@pytest.mark.parametrize("text,tree", [
    ("x.true", ("prop", ("ctx", "x"), "true")),
    ("x.NaN", ("prop", ("ctx", "x"), "NaN")),
    ("a-b", ("ctx", "a-b")),
    ("(.5)", ("num", ".5")),
    ("x[.5]", ("index", ("ctx", "x"), ("num", ".5"))),
    ("!.5", ("not", ("num", ".5"))),
    ("contains(.5, -1)", ("call", "contains", (("num", ".5"), ("num", "-1")))),
    ("a == +1.5e-3", ("cmp", "==", ("ctx", "a"), ("num", "+1.5e-3"))),
    ("case(true, 'a', 'b', 'c', 'd')", ("call", "case", (("lit", True), ("lit", "a"), ("lit", "b"), ("lit", "c"),
                                                           ("lit", "d")))),
    ("StartsWith ( a , 'b' )", ("call", "startswith", (("ctx", "a"), ("lit", "b")))),
    ("x.*['a']", ("index", ("filter", ("ctx", "x")), ("lit", "a"))),
])
def test_the_lexer_reads_what_github_reads(text, tree):
    assert wx.parse(text) == tree


@pytest.mark.parametrize("build,deepest", [
    (lambda k: "(" * k + "a" + ")" * k, 99),        # each group adds an expression level below the top one
    (lambda k: "!" * k + "a", 99),
    (lambda k: "a" + ".b" * k, 99),                 # counted by depth() after parsing
    (lambda k: " && ".join(["a"] * k), 100),
])
def test_nesting_has_an_exact_limit(build, deepest):
    wx.parse(build(deepest))
    with pytest.raises(wx.ExprError, match="nests deeper than 100"):
        wx.parse(build(deepest + 1))


def test_numbers_end_at_a_boundary():
    assert wx.parse("1==1") == ("cmp", "==", ("num", "1"), ("num", "1"))
    assert wx.parse("a[1.]") == ("index", ("ctx", "a"), ("num", "1."))
    assert wx.parse("1.e5") == ("num", "1.e5")


SUCCESS = ("call", "success", ())


@pytest.mark.parametrize("raw,tree", [
    # no ${{: the text is the condition (ConvertToIfCondition)
    ("a == 'b'", ("cmp", "==", ("ctx", "a"), ("lit", "b"))),
    ("", SUCCESS), ("  \t\n", SUCCESS), ("\v\f", SUCCESS),
    # one ${{ }} spanning the whole text: its expression, nothing stripped around it
    ("${{ a }}", ("ctx", "a")),
    ("${{a}}", ("ctx", "a")),
    ("${{ '}}' == a }}", ("cmp", "==", ("lit", "}}"), ("ctx", "a"))),
    ("${{ a == 'x}}y' }}", ("cmp", "==", ("ctx", "a"), ("lit", "x}}y"))),
    # an expression of quoted strings only is text, and that text is the condition (ParseScalar 580-587)
    ("${{ 'github.event_name == ''push''' }}", ("cmp", "==", ("prop", ("ctx", "github"), "event_name"), ("lit", "push"))),
    ("${{ '' }}", SUCCESS),
    ("${{ ' ' }}", SUCCESS),
    ("${{ 'a' }}", ("ctx", "a")),
    # literal text around or between segments: a format() string template
    ("  ${{ a }}\n", ("template", ("  ", ("ctx", "a"), "\n"))),
    ("${{ a }} && false", ("template", (("ctx", "a"), " && false"))),
    ("a && ${{ b }}", ("template", ("a && ", ("ctx", "b")))),
    ("${{ a }}${{ b }}", ("template", (("ctx", "a"), ("ctx", "b")))),
])
def test_if_text_is_read_as_github_reads_it(raw, tree):
    assert wx.parse_if(raw) == tree


@pytest.mark.parametrize("raw", [
    "${{ a", "${{ 'a }}", "${{ }}", "${{ a }} ${{ ( }}", " ", "  ", "$­{{ a }}", "${‍{ a }}",
    "${{ 'a' 'b' }}", "${{ 'a ' }}",
])
def test_if_text_it_cannot_read_is_an_error(raw):
    with pytest.raises(wx.ExprError):
        wx.parse_if(raw)


def test_a_template_is_true_only_when_its_literal_text_is_not_empty():
    ctx = wx.Context({"a": wx.Unknown("a")})
    assert wx.evaluate(wx.parse_if("x${{ a }}"), ctx).truth is True
    assert wx.evaluate(wx.parse_if("${{ a }}${{ a }}"), ctx).truth is None
    node = wx.parse_if("{'${{ a }}'}${{ b.c }}")
    assert wx.references(node) == [("a",), ("b", "c")]
    assert wx.render(node) == "format('{{''{0}''}}{1}', a, b.c)"


def test_whole_templates_and_their_parts():
    assert wx.whole_template("${{ a }}") == ("ctx", "a")
    assert wx.whole_template("${{ 'x' }}") == ("lit", "x")
    assert wx.whole_template(" ${{ a }}") is None
    assert wx.whole_template("${{ a }}${{ b }}") is None
    assert wx.whole_template("plain") is None
    assert wx.segments("plain") is None
    assert wx.segments("a${{ b }}c${{ '}}' }}") == [(1, 9, " b "), (10, 21, " '}}' ")]
    with pytest.raises(wx.ExprError):
        wx.whole_template("${{ a")


def test_template_parts_and_references():
    parts = wx.template_parts("x-${{ needs.a.outputs['B'] }}-${{ github.ref }}")
    refs = [r for p in parts for r in wx.references(p)]
    assert refs == [("needs", "a", "outputs", "b"), ("github", "ref")]
    with pytest.raises(wx.ExprError):
        wx.template_parts("${{ a")
    assert wx.references(wx.parse("x[y.z] || success() || hashFiles('a') || x.* || 1 || n['é'].k")) == [
        ("y", "z"), ("x",), ("()", "success"), ("()", "hashfiles"), ("x",), ("n",)]


def test_conjuncts_split_only_the_top_level_and():
    node = wx.parse("a && (b || c) && !d")
    assert [wx.render(n) for n in wx.conjuncts(node)] == ["a", "(b || c)", "!d"]
    assert wx.calls_status_function(wx.parse("a && always()"))
    assert not wx.calls_status_function(wx.parse("a && hashFiles('x')"))


def test_render_keeps_negated_comparisons_negated():
    assert wx.render(wx.parse("!(a == 'b')")) == "!(a == 'b')"


_leaf = st.one_of(
    st.builds(lambda v: ("lit", v), st.one_of(st.none(), st.booleans(), st.text(max_size=5))),
    st.sampled_from(["0", "-1", "+2", ".5", "1e3", "0x1F", "0o7", "NaN", "Infinity", "-Infinity"]).map(
        lambda n: ("num", n)),
    st.sampled_from(["github", "needs", "x"]).map(lambda n: ("ctx", n)),
)


def _grow(children):
    return st.one_of(
        st.builds(lambda c, n: ("prop", c, n), children, st.sampled_from(["a", "event_name", "b-c", "true", "NaN"])),
        st.builds(lambda c, k: ("index", c, k), children, children),
        st.builds(lambda c: ("filter", c), children),
        st.builds(lambda c: ("not", c), children),
        st.builds(lambda a, b: ("and", a, b), children, children),
        st.builds(lambda a, b: ("or", a, b), children, children),
        st.builds(lambda o, a, b: ("cmp", o, a, b), st.sampled_from(["==", "!=", "<", ">="]), children, children),
        st.builds(lambda a, b: ("call", "contains", (a, b)), children, children),
    )


@given(st.recursive(_leaf, _grow, max_leaves=12))
def test_render_parses_back_to_the_same_tree(node):
    assert wx.parse(wx.render(node)) == node
