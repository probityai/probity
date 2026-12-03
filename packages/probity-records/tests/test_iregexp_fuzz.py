"""Differential fuzz: both twins must give the same ``problem`` and the same ``matches`` on every draw.

A Hypothesis strategy builds patterns from RFC 9485 Figure 1, plus near-miss mutations (one inserted host-dialect
token, a flipped escape, a digit run), and values drawn from the pattern's own alphabet and the table's category
boundaries. Every batch goes through JSON text both ways, so the decoders of the two runtimes are part of the test, and
the Python twin is run on the decoded text. One Node child process answers a whole batch. A disagreement found here
becomes a fixed vector in ``regex_vectors.py``.

Equality alone cannot see a pattern on which both twins hang, so each draw also has two oracles of its own: ``problem``
answers in bounded time, and an admitted pattern's state count is exactly what the compiler builds and at most
``MAX_STATES``. Empty groups, empty branches and wide bounded repeats are drawn on purpose, since those are the shapes
whose states outnumber their positions.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from probity_records import iregexp

ROOT = Path(__file__).resolve().parents[1]
CHILD = ROOT.parents[1] / "node" / "probity-records-verify" / "test" / "iregexp-fuzz-child.ts"
TABLE = json.loads((ROOT / "src" / "probity_records" / "iregexp_categories.json").read_text(encoding="utf-8"))["categories"]
BOUNDARY = sorted({c for ranges in TABLE.values() for lo, hi in ranges for c in (lo, hi, lo - 1, hi + 1) if 0 <= c <= 0x10FFFF
                   and not 0xD800 <= c <= 0xDFFF})
LITERALS = ["a", "b", "c", "A", "1", "-", ",", "^", "$", " ", "é", "١", "\U0001d400", "꟝", "Ᲊ", "~", ":"]
ESCAPES = [r"\n", r"\r", r"\t", r"\.", r"\(", r"\)", r"\*", r"\+", r"\?", r"\[", r"\]", r"\\", r"\{", r"\}", r"\|", r"\-", r"\^"]
PROPS = [r"\p{L}", r"\p{Lu}", r"\P{Ll}", r"\p{N}", r"\p{Nd}", r"\P{N}", r"\p{Z}", r"\p{Cc}", r"\p{Cn}", r"\p{Co}", r"\p{Sc}", r"\p{Mn}"]
HOST = [r"\d", r"\w", r"\s", r"(?:", r"(?P<n>", r"(?=", r"\b", r"\1", r"{,3}", r"*?", r"[[:alpha:]]", r"\p{Cs}", r"\pL", "["]

cc_member = st.one_of(
    st.sampled_from(["a", "b", "c", "1", "^", ".", "(", "١", "\U0001d400"]),
    st.sampled_from(ESCAPES[:5] + [r"\-", r"\]", r"\\"]),
    st.sampled_from(PROPS),
    st.tuples(st.sampled_from(["a", "0", "A"]), st.sampled_from(["c", "9", "Z", "z"])).map(lambda t: f"{t[0]}-{t[1]}"),
)
char_class = st.tuples(st.booleans(), st.lists(cc_member, min_size=1, max_size=4), st.sampled_from(["", "-"]), st.booleans()).map(
    lambda t: "[" + ("^" if t[0] else "") + ("-" if t[3] and not t[2] else "") + "".join(t[1]) + t[2] + "]")
atom_leaf = st.one_of(st.sampled_from(LITERALS), st.sampled_from(ESCAPES), st.sampled_from(PROPS), st.just("."), char_class,
                      st.sampled_from(["()", "(|)", "(||)"]))
quantifier = st.sampled_from(["", "", "", "*", "+", "?", "{2}", "{0}", "{1,}", "{1,3}", "{0,2}", "{007}", "{1000}", "{3,2}", "{00001}",
                              "{0,1000}", "{0,500}", "{9,}", "{90}"])


def pieces(inner: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    return st.tuples(inner, quantifier).map("".join)


pattern_tree = st.recursive(
    atom_leaf,
    lambda sub: st.one_of(
        st.lists(pieces(sub), min_size=0, max_size=4).map("".join),
        st.lists(st.lists(pieces(sub), max_size=3).map("".join), min_size=2, max_size=3).map("|".join),
        st.lists(pieces(sub), max_size=3).map(lambda xs: "(" + "".join(xs) + ")"),
    ),
    max_leaves=10,
)


@st.composite
def patterns(draw: st.DrawFn) -> str:
    pattern = "".join(draw(st.lists(pieces(pattern_tree), min_size=0, max_size=4)))
    if draw(st.integers(0, 3)) == 0:  # a near-miss: one host-dialect token, or a cut
        at = draw(st.integers(0, len(pattern)))
        pattern = pattern[:at] + draw(st.sampled_from(HOST)) + pattern[at:]
    elif draw(st.integers(0, 9)) == 0:
        pattern = pattern[: draw(st.integers(0, len(pattern)))]
    return pattern


@st.composite
def values(draw: st.DrawFn) -> str:
    chars = st.one_of(st.sampled_from(LITERALS + ["\n", "\r", "\t", " ", "\x00"]),
                      st.sampled_from(BOUNDARY).map(chr))
    value = "".join(draw(st.lists(chars, max_size=8)))
    if draw(st.integers(0, 15)) == 0:
        value += draw(st.sampled_from(["\ud800", "\udc00", "\udc00\ud835"]))
    return value


def python_answer(regex: str, value: str) -> dict[str, Any]:
    started = time.perf_counter()
    found = iregexp.problem(regex)
    assert time.perf_counter() - started < 2.0, regex
    if found is not None:
        return {"problem": found, "states": None, "matches": None}
    compiled = iregexp._compile(regex)
    assert compiled.states == len(compiled.kinds) - 1 <= iregexp.MAX_STATES, regex
    return {"problem": None, "states": compiled.states, "matches": iregexp.matches(regex, value)}


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(st.lists(st.tuples(patterns(), values()), min_size=20, max_size=60))
def test_the_twins_agree_on_every_draw(batch: list[tuple[str, str]]) -> None:
    node = shutil.which("node")
    assert node is not None, "the differential fuzz test needs node on PATH"
    wire = json.dumps([{"regex": r, "value": v} for r, v in batch])  # lone surrogates travel as \\u escapes
    decoded = json.loads(wire)
    done = subprocess.run([node, str(CHILD)], input=wire, capture_output=True, text=True, check=True, timeout=120)
    theirs = json.loads(done.stdout)
    ours = [python_answer(d["regex"], d["value"]) for d in decoded]
    assert ours == theirs, [(d, a, b) for d, a, b in zip(decoded, ours, theirs, strict=True) if a != b][:3]
