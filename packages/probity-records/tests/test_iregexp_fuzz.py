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

import base64
import importlib.util
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, NamedTuple

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from probity_records import iregexp
from probity_records.grant_body_vectors import AGENT, AT, EXP, NB, ROOT, judge_received
from probity_records.grants import issue_grant, raw_public
from probity_records.possession import cnf_for_signer

PKG = Path(__file__).resolve().parents[1]
CHILD = PKG.parents[1] / "node" / "probity-records-verify" / "test" / "iregexp-fuzz-child.ts"
GRANT_CHILD = PKG.parents[1] / "node" / "probity-records-verify" / "test" / "grant-fuzz-child.ts"
TABLE = json.loads((PKG / "src" / "probity_records" / "iregexp_categories.json").read_text(encoding="utf-8"))["categories"]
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
                              "{0,1000}", "{0,500}", "{9,}", "{90}", "{1}", "{1,1}"])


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
    assert compiled.calls <= 4 * compiled.states + 1, regex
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


def run_node(child: Path, payload: Any) -> Any:
    node = shutil.which("node")
    assert node is not None, "the differential fuzz test needs node on PATH"
    done = subprocess.run([node, str(child)], input=json.dumps(payload), capture_output=True, text=True, check=True,
                          timeout=300)
    return json.loads(done.stdout)


# Patterns refused in round 2 (or hung before it) that are admitted now: each is built only from empty groups, so it is
# the empty sequence. The reference for such a pattern is the language {""}; Python's re is a second reference where it
# can compile the pattern in bounded time (two levels of repeats).
MOVED = [
    "((){0,1000}){0,1000}", "(((){0,1000}){0,1000}){0,1000}", "(((){0,1000})*){0,1000}", "((){0,1000}){1000}",
    "((){0,1000}){9,}", "((()*){0,1000}){5}", "((){1000}){1000}", "(((){1000}){100}){100}", "(((){1000}){1000}){1000}",
    "((((){1000}){1000}){1000}){1000}", "((((a){0}){1000}){1000}){1000}", "((((){1}){1000}){1000}){1000}",
    "((){1000,}){1000}", "(" * 31 + "(){1000}" + "){1000}" * 31, "(((){0,1000}){0,1000}a)*",
    "(a(){0,1000}){9}", "(ab(){0,1000}|c){9}",
]
# Python's re backtracks over nested empty repeats: ((){0,1000}){1000} does not finish, so only these are read by it.
HOST_REFERENCE = {"((){0,1000}){0,1000}", "((){0,1000}){9,}", "((()*){0,1000}){5}"}
_SPEC = importlib.util.spec_from_file_location("iregexp_r2_reference", PKG / "tests" / "fixtures" / "iregexp_r2_reference.py")
assert _SPEC is not None and _SPEC.loader is not None
R2: Any = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(R2)
R2_STATES = 200_000  # the largest round 2 compile (states, and compiler visits) the reference runs


def test_the_round_2_reference_reads_its_category_table() -> None:
    """The reference loads the table only for a \\p class; a pattern with one used to raise AttributeError."""
    assert R2.matches(r"(\p{L}(){0,1000}){9}", "aaaaaaaaa") is True
    assert R2.matches(r"(\p{L}(){0,1000}){9}", "aaaaaaaa1") is False
    assert R2.matches(r"\p{L}(\P{Lu}){0,1000}", "aab") is True
    assert R2.matches(r"\p{L}(\P{Lu}){0,1000}", "aaB") is False


def reference(pattern: str, value: str) -> bool:
    if pattern == "(((){0,1000}){0,1000}a)*":
        return set(value) <= {"a"}
    if pattern in ("(a(){0,1000}){9}", "(ab(){0,1000}|c){9}"):
        return re.fullmatch(pattern, value) is not None
    return value == ""


class R2Parser(iregexp._Parser):
    """Round 2's count, with no rewrite and no limit: a test-only reference for which patterns round 4 moved. Each
    production returns (visits, positions, states): visits are the calls round 2's compiler makes on the subtree, which
    bound how long the round 2 engine takes to compile it (a node that is not a group counts one)."""

    def alt(self, depth: int) -> tuple[Any, int, int]:
        visits, pos, states, first = 1, 0, 0, True
        while True:
            v, p, s = self.seq(depth)
            states += s + (0 if first else 1)
            first = False
            visits += v
            pos += p
            if self.peek() != ord("|"):
                return visits, pos, states
            self.i += 1

    def seq(self, depth: int) -> tuple[Any, int, int]:
        visits, pos, states = 1, 0, 0
        while self.peek() not in (None, ord("|"), ord(")")):
            v, p, s = self.piece(depth)
            visits += v
            pos += p
            states += s
        return visits, pos, states

    def piece(self, depth: int) -> tuple[Any, int, int]:
        node, p, s = self.atom(depth)
        v = node if isinstance(node, int) else 1
        c = self.peek()
        if c in (ord("*"), ord("+"), ord("?")):
            self.i += 1
            return v + 1, p + 1, s + 1
        if c != ord("{"):
            return v, p, s
        self.i += 1
        lo, hi = self.quantity()
        if hi is None:
            return 1 + max(lo, 1) * v, p * (lo + 1), max(lo, 1) * s + 1
        return 1 + hi * v, p * hi, lo * s + (hi - lo) * (s + 1)


def r2_count(pattern: str) -> tuple[int, int, int] | None:
    """Round 2's (positions, states, compile visits) for a pattern the grammar reads, else None."""
    if any(0xD800 <= ord(c) <= 0xDFFF for c in pattern) or len(pattern) > iregexp.MAX_PATTERN:
        return None
    parser = R2Parser([ord(c) for c in pattern])
    try:
        visits, pos, states = parser.alt(0)
    except iregexp._Refused:
        return None
    return (pos, states, visits) if parser.peek() is None else None


def r2_runs(old: tuple[int, int, int] | None) -> bool:
    """Whether the round 2 engine compiles the pattern in well under a second (states and visits both bounded)."""
    return old is not None and old[1] <= R2_STATES and old[2] <= R2_STATES


class Mover(NamedTuple):
    """A drawn pattern round 2 refused only by its state count and admitted now, with the value it is checked on."""

    regex: str
    value: str
    small: bool  # round 2's engine compiles it in well under a second


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(st.lists(st.tuples(patterns(), values()), min_size=20, max_size=60))
def test_round_4_moves_only_refusals_and_each_mover_keeps_its_language(batch: list[tuple[str, str]]) -> None:
    """Against round 2's count: no pattern round 2 admitted is refused now; a pattern round 2 refused only by its state
    count and admitted now is checked in both twins, and against Python's re where re reads it the same way."""
    movers: list[Mover] = []
    for regex, value in batch:
        old = r2_count(regex)
        now = iregexp.problem(regex)
        if old is None:
            continue
        r2_admits = old[0] <= iregexp.MAX_POSITIONS and old[1] <= iregexp.MAX_STATES
        if r2_admits:
            assert now is None, regex
        elif now is None:
            movers.append(Mover(regex, value, r2_runs(old)))
    if not movers:
        return
    theirs = run_node(CHILD, [{"regex": m.regex, "value": m.value} for m in movers])
    for m, other in zip(movers, theirs, strict=True):
        ours = python_answer(m.regex, m.value)
        assert ours == other, (m, ours, other)
        if m.small and ours["matches"] is not None:  # round 2's engine, every part compiled as written
            assert ours["matches"] is R2.matches(m.regex, m.value), m


@settings(max_examples=10, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(st.lists(st.one_of(st.just(""), st.just("a"), st.just("aa"), values()), min_size=10, max_size=30))
def test_moved_patterns_agree_with_the_reference_in_both_twins(drawn: list[str]) -> None:
    wire = json.dumps([{"regex": p, "value": v} for p in MOVED for v in drawn])
    decoded = json.loads(wire)
    theirs = run_node(CHILD, decoded)
    for d, other in zip(decoded, theirs, strict=True):
        ours = python_answer(d["regex"], d["value"])
        assert ours == other, (d, ours, other)
        assert ours["problem"] is None, d
        value = d["value"]
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            assert ours["matches"] is None, d
            continue
        assert ours["matches"] is reference(d["regex"], value), d
        if r2_runs(r2_count(d["regex"])):
            assert ours["matches"] is R2.matches(d["regex"], value), d
        if d["regex"] in HOST_REFERENCE:
            assert ours["matches"] is (re.fullmatch(d["regex"], value) is not None), d


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8", "surrogatepass")).decode("ascii")


@settings(max_examples=12, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(st.lists(st.tuples(patterns(), values()), min_size=10, max_size=40))
def test_signed_grant_calls_agree_on_drawn_regexes(batch: list[tuple[str, str]]) -> None:
    """Each admitted draw is signed into a grant whose argument v carries the regex; both twins read the grant record
    and the call's argument bytes through jcs-admit (escaped lone surrogates included) and judge the call."""
    cases: list[dict[str, Any]] = []
    batch = [(r"\p{Lu}\p{Ll}*", "\ud800"), (r"\p{Lu}\p{Ll}*", "\U0001d400bc"), *batch]  # always one of each
    for regex, value in batch:
        if iregexp.problem(regex) is not None or len(cases) >= 16:
            continue
        grant = issue_grant(ROOT, grant_id=f"g-fuzz-{len(cases)}", holder_key=raw_public(AGENT), cnf=cnf_for_signer(AGENT),
                            tools={"t": {"args": {"v": {"type": "regex", "regex": regex}}}}, not_before=NB,
                            expires_at=EXP, context={})
        case = {"chainB64": [_b64(json.dumps(grant, ensure_ascii=True))], "roots": [ROOT.key_id], "tool": "t",
                "argsB64": _b64(json.dumps({"v": value}, ensure_ascii=True)), "ctx": {}, "at": AT}
        cases.append(case)
        decided = iregexp.matches(regex, value)
        ours = judge_received(case)
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            assert ours == {"refused": "jcs_refused:StringNotScalar"}, (regex, value, ours)
        else:
            assert (ours == {"decision": "allow", "reason": "ok"}) is (decided is True), (regex, value, ours)
        case["expected"] = ours
    if not cases:
        return
    theirs = run_node(GRANT_CHILD, cases)
    assert [c["expected"] for c in cases] == theirs
