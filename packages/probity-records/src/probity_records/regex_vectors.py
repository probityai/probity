"""Shared vectors for the ``regex`` constraint (I-Regexp, RFC 9485): ``vectors/shared/regex.json``.

Both verifier twins (``iregexp.py`` and ``iregexp.ts``) read this file and must give each case its ``expect``. The
expectations are written by hand from RFC 9485 and from the pinned Unicode 18.0.0 table, never computed by an
implementation; only the per-category boundary cases read the table, as data. The header repeats the constraint's
definition (the pin and every limit) so that both twins' tests can assert it; it does not set it.

A case is ``{id, op, ...}``:

* ``problem``: ``regex`` (or ``regex_rep``); ``expect`` is null or ``constraint_regex_invalid``.
* ``check``: ``regex`` and ``value`` (or ``value_rep``); the primitive's tri-state ``expect``: true, false or
  ``"undecided"``. A non-string ``value`` is allowed.
* ``judge``: ``constraint`` and ``value``; ``expect`` is the boolean ``constraints.check`` admits.

``*_rep`` is a list of ``[text, count]`` pairs joined in order, so that a limit case does not carry a megabyte.
Every ``check`` case's regex also gets a generated ``problem`` case that expects null.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# The constraint's definition (iregexp.py and iregexp.ts must agree with these).
UNICODE = "18.0.0"
MAX_PATTERN, MAX_DEPTH, MAX_QUANT_DIGITS, MAX_QUANT, MAX_POSITIONS, MAX_STATES = 1024, 32, 4, 1000, 4096, 8192
WORK_BUDGET = 1 << 18
# MAX_STATES patterns: (a|) is 2 states (a, and one SPLIT for the empty branch) and 1 position, so (a|){0,m} is 3m
# states and m positions. These two have exactly MAX_STATES and MAX_STATES + 1 states, and 2732 and 2733 positions,
# so the state limit alone decides them.
AT_STATES = "(a|){0,1000}" * 2 + "(a|){0,730}" + "aa"
OVER_STATES = AT_STATES + "a"
# Patterns built only from empty groups (and anything under {0}): each matches only the empty string, so each is the
# empty sequence with 0 states. They were refused in round 2, or hung both twins before it.
EMPTY_ONLY = [
    "((){0,1000}){0,1000}", "(((){0,1000}){0,1000}){0,1000}", "(((){0,1000})*){0,1000}", "((){0,1000}){1000}",
    "((){0,1000}){9,}", "((()*){0,1000}){5}", "((){1000}){1000}", "(((){1000}){100}){100}", "(((){1000}){1000}){1000}",
    "((((){1000}){1000}){1000}){1000}", "((((a){0}){1000}){1000}){1000}", "((((){1}){1000}){1000}){1000}",
    "((){1000,}){1000}", "(" * 31 + "(){1000}" + "){1000}" * 31,
]
# The same empty-group shapes with an outer quantifier past MAX_QUANT: the parser refuses the number before it counts
# a state, so a 0-state operand never lifts the quantifier limit.
OVER_QUANT_EMPTY = ["((){1000,}){8191}", "((){1000}){1001}", "(a" + "()" * 500 + "){4000}"]
# Its in-limit sibling: 500 empty groups drop out of the sequence, leaving 1000 states and 1000 positions.
EMPTY_DROP_AT_QUANT = "(a" + "()" * 500 + "){1000}"
BAD ="constraint_regex_invalid"
UNDECIDED = "undecided"
NAMES = ["L", "Lu", "Ll", "Lt", "Lm", "Lo", "M", "Mn", "Mc", "Me", "N", "Nd", "Nl", "No", "P", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "S", "Sm", "Sc", "Sk", "So", "Z", "Zs", "Zl", "Zp", "C", "Cc", "Cf", "Cn", "Co"]
_UNION = {
    "L": "Lu Ll Lt Lm Lo", "M": "Mn Mc Me", "N": "Nd Nl No", "P": "Pc Pd Ps Pe Pi Pf Po", "S": "Sm Sc Sk So",
    "Z": "Zs Zl Zp", "C": "Cc Cf Cs Co Cn",
}
TABLE = Path(__file__).with_name("iregexp_categories.json")


def _rx(pattern: str) -> dict[str, Any]:
    return {"regex": pattern}


def _refused() -> list[tuple[str, str | list[list[Any]]]]:
    """(description, pattern) pairs that are not I-Regexps within the limits."""
    prop = [
        r"\pL", r"\p{l}", r"\p{lu}", r"\p{}", r"\p{L", r"\p{Lx}", r"\p{LC}", r"\p{L&}", r"\p{Cs}", r"\p{Any}",
        r"\p{IsBasicLatin}", r"\p{Latin}", r"\p{Script=Latin}", r"\p{gc=L}", r"\p{General_Category=L}", r"\p{ L}",
        r"\P{}", r"\p{L}{,2}",
    ]
    escapes = [
        r"\d", r"\D", r"\w", r"\W", r"\s", r"\S", r"\b", r"\B", r"\A", r"\z", r"\Z", r"\x41", r"\u0041", r"\u{41}",
        r"\0", r"\1", r"\/", r"\$", r"\a", r"\e", r"\f", r"\v", r"\i", r"\c", "\\",
    ]
    groups = [r"(?:a)", r"(?P<n>a)", r"(?<n>a)", r"(?=a)", r"(?!a)", r"(?<=a)", r"(?<!a)", r"(?i)a", r"(?i:a)", r"(a)\1"]
    quant = [
        "a{2,1}", "a{1001}", "a{0,1001}", "a{,3}", "a{}", "a{x}", "a**", "a+?", "a*+", "*a", "+", "?", "{1}",
        "(a{1000}){5}", "a{1000}b{1000}c{1000}d{1000}e{1000}", "a{00001}", "a{99999999999999999999}",
        "a{1,99999999999999999999}", *OVER_QUANT_EMPTY,
    ]
    classes = [
        r"[\--\/]", "[^]", "[]", "[a-b-c]", "[--a]", "[z-a]", r"[a-\p{L}]", r"[\p{L}-z]", "[a-[b]]", "[[a]]", "[a",
        "a]", r"[\d]", "[b-a]",
    ]
    anchors = ["^a$", "^a", "a$", "^", "$", "(^a|b$)", "a|^b", "^rm .*$", "a{2}$", "^*"]
    brackets = ["(", ")", "(a", "a)", "{", "}", "|*"]
    out: list[tuple[str, str | list[list[Any]]]] = [("a property written in a form I-Regexp does not have", p) for p in prop]
    out += [("an escape that only a host engine reads", p) for p in escapes]
    out += [("a group form or flag that I-Regexp does not have", p) for p in groups]
    out += [("a quantifier that is malformed or over a limit", p) for p in quant]
    out += [("a malformed character class", p) for p in classes]
    out += [("an anchor of a host engine, which RFC 9485 reads as a character: refused, never read as either", p) for p in anchors]
    out += [("an unbalanced or stray bracket", p) for p in brackets]
    out += [
        ("1025 code points, one over the pattern limit", [["a", MAX_PATTERN + 1]]),
        ("groups nested one deeper than the limit", [["(", MAX_DEPTH + 1], ["a", 1], [")", MAX_DEPTH + 1]]),
        ("100000 open brackets, refused without a stack overflow", [["(", 100000]]),
        ("a lone surrogate in the pattern", "\ud800"),
        ("a lone low surrogate in the pattern", "a[\udc00]"),
    ]
    # Group R, states: an empty group or an empty branch has no position, but every copy a quantifier makes of it, and
    # every branch, is a state the matcher walks. Each of these is under MAX_POSITIONS and over MAX_STATES.
    out += [
        ("an empty alternation repeated in a repeat: 2,001,000 states", "((|){0,1000}){0,1000}"),
        ("500 empty branches repeated 1000 times: 501,000 states", [["(", 1], ["|", 500], ["){0,1000}", 1]]),
        ("ten branches, nine empty, repeated 1000 times: 1000 positions and 10,000 states", "(a|||||||||){1000}"),
        ("an empty alternation in three levels of exact repeats: 1,000,000,000 states", "(((|){1000}){1000}){1000}"),
        ("one state over the state limit, under the position limit", OVER_STATES),
        ("one position over the position limit: an open repeat counts its operand once more than its least", "(ab){1000,}(ab){1000,}" + "a" * 93),
    ]
    return out


def _check_cases() -> list[dict[str, Any]]:
    """Check cases: (regex, value, expect) with an optional value or regex repeat."""
    a = "a"
    b = WORK_BUDGET
    rows: list[tuple[Any, ...]] = []

    def add(rx: str, value: Any, expect: Any, **extra: Any) -> None:
        rows.append((rx, value, expect, extra))

    # Group P: \p and \P
    add(r"\p{L}", "a", True)
    add(r"\p{L}", "1", False)
    add(r"\p{Lu}", "\U0001d400", True)
    add(r"\p{Lu}*", "\udc00\ud835", UNDECIDED)
    add(".", "\U0001d400", True)
    add("..", "\U0001d400", False)
    add(r"\p{Nd}", "\u0661", True)
    add("[0-9]", "\u0661", False)
    add(r"\p{N}", "\u2167", True)
    add(r"\P{L}", "a", False)
    add(r"\P{L}", "1", True)
    add(r"[\P{L}a]", "a", True)
    add(r"[\P{L}a]", "b", False)
    add(r"[^\p{L}]", "b", False)
    add(r"[^\p{L}]", "-", True)
    add(r"[^\P{L}]", "b", True)
    add(r"[\p{Lu}\p{Nd}]+", "A1\u0661", True)
    add(r"\p{Co}", "\ue000", True)
    add(r"\p{Co}", "\U000f0000", True)
    add(r"\p{Cc}", "\x00", True)
    add(r"\p{Cc}", "\x7f", True)
    add(r"\p{Cf}", "\u200d", True)
    add(r"\p{Cn}", "\u0378", True)
    add(r"\p{Cn}", "\U0010ffff", True)
    add(r"\p{C}", "\u0378", True)
    add(r"\p{Zs}", "\u3000", True)
    add(r"\p{Zs}", "\t", False)
    add(r"\p{Zl}", "\u2028", True)
    add(r"\p{Pd}", "-", True)
    add(r"\p{Sc}", "$", True)
    add(r"\p{Lt}", "\u01c5", True)
    add(r"\p{Mn}", "\u0301", True)
    add(r"\p{L}\p{Mn}", "e\u0301", True)
    add(r"\p{L}", "e\u0301", False)
    add(r"\p{L}", "\u00e9", True)
    add(r"\p{L}*", "", True)
    add(r"\p{L}{2,3}", "abcd", False)
    # Group U: the pin is the only source of these answers
    add(r"\p{Lu}", "\ua7dd", True)
    add(r"\p{Cn}", "\ua7dd", False)
    add(r"\p{Lu}", "\u1c89", True)
    add(r"\P{Cn}", "\u1c89", True)
    # Group S: literal semantics where host engines disagree with I-Regexp
    add(r"\^a[$]", "^a$", True)  # the way to write the characters: a bare ^ or $ is refused
    add(r"\^a[$]", "a", False)
    add("[$^]", "^", True)
    add("a", "a\n", False)
    add(".", "\n", False)
    add(".", "\r", False)
    add(".", "\u2028", True)
    add(".", "\u0085", True)
    add("[^a]", "\n", True)
    add(r"\n", "\n", True)
    add(r"\^", "^", True)
    add("[a^]", "^", True)
    add("[^-]", "-", False)
    add("[--]", "-", True)
    add("[a-]", "-", True)
    add("[-a]", "-", True)
    add("[a-c]", "b", True)
    add("[a-c]", "d", False)
    add("[a-zc]", "x", True)  # a member inside an earlier range: merging keeps the wider end
    add("[c-ea-z]", "y", True)
    add("[a-cd-f]", "d", True)  # adjacent ranges
    add("[ac]", "b", False)  # a gap of one code point is no part of the class
    add("[^a-cd-f]", "g", True)
    add(r"[\p{Lu}\P{Lu}]", "1", True)  # a property and its complement cover every scalar value
    add(r"[^\p{L}\P{L}]", "a", False)
    add("(a*)*b", "a" * 40 + "c", False)
    add("(a*)*b", "a" * 40 + "b", True)
    add("a{0}", "", True)
    add("a{0}", "a", False)
    add("a{3,}", "aaaaa", True)
    add("a{3,}", "aa", False)
    add("a{2,4}", "aaa", True)
    add("a{007}", "a" * 7, True)
    add("", "", True)
    add("", "a", False)
    add(".*", "x\ud800", UNDECIDED)
    add(".*", 1, False)
    add("a|", "", True)
    add("a|", "a", True)
    add(r"a\|b", "a|b", True)
    add(r"a\|b", "a", False)
    add(r"a\|b", "b", False)
    add("a[|]b", "a|b", True)
    add("(a|aa)*", None, True, value_rep=[[a, 5000]])
    add("|", "", True)
    add("|", "|", False)
    add("(a|b)+c?", "abba", True)
    add("(ab)*", "ababab", True)
    add("(ab)*", "ababa", False)
    # Group L: limits admitted at the edge
    add("a" * MAX_PATTERN, "a" * (b // MAX_PATTERN), False)
    add("a" * MAX_PATTERN, "a" * (b // MAX_PATTERN + 1), UNDECIDED)
    add("(" * MAX_DEPTH + "a" + ")" * MAX_DEPTH, "a", True)
    add("a{0001}", "a", True)
    add("a{500}", None, True, value_rep=[[a, 500]])
    add("a{1000}", None, False, value_rep=[[a, b // 1000]])
    add("a{1000}", None, UNDECIDED, value_rep=[[a, b // 1000 + 1]])
    add("(a{1000}){4}", None, False, value_rep=[[a, b // 4000]])
    add("(a{1000}){4}", None, UNDECIDED, value_rep=[[a, b // 4000 + 1]])
    add("a*", None, True, value_rep=[[a, b // 2]])
    add("a*", None, UNDECIDED, value_rep=[[a, b // 2 + 1]])
    # Group L, states: the budget counts states (a, a a, one SPLIT for the branch and one for the loop: 5), so a pattern
    # with no position is budgeted too, and the pattern at exactly MAX_STATES is admitted.
    add("(a|aa)*", None, True, value_rep=[[a, b // 5]])
    add("(a|aa)*", None, UNDECIDED, value_rep=[[a, b // 5 + 1]])
    add("(|){0,1000}", "", True)  # 2000 states: (|) is one SPLIT, and each optional copy adds one
    add("(|){0,1000}", None, False, value_rep=[[a, b // 2000]])
    add("(|){0,1000}", None, UNDECIDED, value_rep=[[a, b // 2000 + 1]])
    # Group L, empty: a pattern built only from empty groups is the empty sequence (0 states), so it matches "" and
    # nothing else, at any length, without work.
    for pattern in EMPTY_ONLY:
        add(pattern, "", True)
        add(pattern, "a", False)
    add("(((){0,1000}){0,1000}a)*", None, True, value_rep=[[a, b // 2]])  # the empty part drops: (a)*, 2 states
    add("a(){0,1000}b", "ab", True)
    add("(a" + "()" * 100 + "){10}", "a" * 10, True)  # 10 states: the empty groups drop out of the sequence
    add(EMPTY_DROP_AT_QUANT, "", False)  # 1000 states, so a full match of 1000 code points is over the budget
    add(EMPTY_DROP_AT_QUANT, None, False, value_rep=[[a, b // 1000]])
    add(EMPTY_DROP_AT_QUANT, None, UNDECIDED, value_rep=[[a, b // 1000 + 1]])
    add("((((((((a)))))))){200}", None, True, value_rep=[[a, 200]])  # 200 states: one-branch groups are their item
    # Visit-bound edges: exact repeats emit no state of their own, so their copies must number two or more.
    add("((|){2}){2}", "", True)  # 4 states
    add("(" * 13 + "(|)" + "){2}" * 13, "", True)  # exactly MAX_STATES (2^13 SPLITs) and 4 * MAX_STATES - 1 visits
    add("(" * 31 + "a" + "){1}" * 30 + "){200}", None, True, value_rep=[[a, 200]])  # x{1} is x: 200 states
    add("(a(){0,1000}){9}", "a" * 9, True)  # 9 states; round 2 counted 9009 and refused it
    add(AT_STATES, "", False)  # it needs at least "aa"
    add(AT_STATES, None, True, value_rep=[[a, b // MAX_STATES]])
    add(AT_STATES, None, UNDECIDED, value_rep=[[a, b // MAX_STATES + 1]])
    add("(a|||||||||){819}", "a" * 3, True)
    return [{"regex": r, "expect": e, **({} if "value_rep" in x else {"value": v}), **x} for r, v, e, x in rows]


def _judge_cases() -> list[dict[str, Any]]:
    """Composites keep the budget and the surrogate rule fail closed: ``expect`` is what ``check`` admits."""
    over = [["a", WORK_BUDGET // 8 + 1]]
    star_over = [["a", WORK_BUDGET // 2 + 1]]
    secret = {"type": "regex", "regex": "secret.*"}
    star = {"type": "regex", "regex": "a*"}
    dots = {"type": "regex", "regex": ".*"}
    rows: list[tuple[dict[str, Any], dict[str, Any], bool]] = [
        ({"type": "not", "of": secret}, {"value_rep": over}, False),
        ({"type": "not", "of": secret}, {"value": "public"}, True),
        ({"type": "not", "of": dots}, {"value": "x\ud800"}, False),
        ({"type": "any", "of": [star, {"type": "exact", "value": "zzz"}]}, {"value_rep": star_over}, False),
        ({"type": "any", "of": [star, {"type": "wildcard"}]}, {"value_rep": star_over}, True),
        ({"type": "all", "of": [dots, dots]}, {"value": "x\ud800"}, False),
        ({"type": "all", "of": [star, {"type": "wildcard"}]}, {"value_rep": star_over}, False),
        ({"type": "not", "of": {"type": "not", "of": star}}, {"value_rep": star_over}, False),
        ({"type": "not", "of": star}, {"value": "b"}, True),
        ({"type": "not", "of": {"type": "regex", "regex": "rm .*"}}, {"value": "rm -rf /"}, False),
        ({"type": "not", "of": {"type": "regex", "regex": ".*rm.*"}}, {"value": "x\rrm"}, True),  # . matches no CR
    ]
    return [{"constraint": c, "expect": e, **v} for c, v, e in rows]


def _category_cases() -> list[dict[str, Any]]:
    """For each of the 36 property names: the lowest code point in it matches, the lowest outside it does not."""
    table = json.loads(TABLE.read_text(encoding="utf-8"))["categories"]
    out: list[dict[str, Any]] = []
    for name in NAMES:
        members = _UNION.get(name, name).split()
        spans = sorted(r for m in members for r in table[m])
        inside = spans[0][0]
        outside = 0
        for lo, hi in spans:  # the first code point not covered
            if lo > outside:
                break
            outside = hi + 1
        assert not (0xD800 <= inside <= 0xDFFF or 0xD800 <= outside <= 0xDFFF), name
        out.append({"regex": rf"\p{{{name}}}", "value": chr(inside), "expect": True})
        out.append({"regex": rf"\p{{{name}}}", "value": chr(outside), "expect": False})
        out.append({"regex": rf"\P{{{name}}}", "value": chr(inside), "expect": False})
        out.append({"regex": rf"\P{{{name}}}", "value": chr(outside), "expect": True})
    return out


def vectors() -> dict[str, Any]:
    table = json.loads(TABLE.read_text(encoding="utf-8"))
    header = {
        "unicode": UNICODE, "table_sha256": table["table_sha256"], "max_pattern": MAX_PATTERN, "max_depth": MAX_DEPTH,
        "max_quant_digits": MAX_QUANT_DIGITS, "max_quant": MAX_QUANT, "max_positions": MAX_POSITIONS,
        "max_states": MAX_STATES, "work_budget": WORK_BUDGET, "names": NAMES,
    }
    checks = _check_cases() + _category_cases()
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in checks:
        regex = row["regex"]
        if regex not in seen:
            seen.add(regex)
            cases.append({"op": "problem", "regex": regex, "expect": None, "note": "a regex a check case uses is valid"})
    for row in checks:
        cases.append({"op": "check", **row})
    for desc, pattern in _refused():
        key = "regex_rep" if isinstance(pattern, list) else "regex"
        cases.append({"op": "problem", key: pattern, "expect": BAD, "note": desc})
    for row in _judge_cases():
        cases.append({"op": "judge", **row})
    for i, case in enumerate(cases, start=1):
        case["id"] = f"RX{i:03d}"
    return {"header": header, "cases": cases}
