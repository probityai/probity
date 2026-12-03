"""I-Regexp (RFC 9485): a checking parser and a linear-time matcher, with Unicode tables pinned to UCD 18.0.0.

The ``regex`` constraint is a signed value, so it must mean the same thing to every verifier. Host engines do not
agree on ``\\d``, named groups, lookaround, ``$``, astral code points or ``\\p``, and their Unicode tables drift with
the runtime. This module is the one definition: ``problem`` accepts exactly RFC 9485 Figure 1 (plus the prose rule
that bans ``[^]``) within the limits below, and ``matches`` runs a Thompson NFA (a Pike VM, no backtracking) over code
points. The only Unicode data it reads is ``iregexp_categories.json``, generated from UCD 18.0.0 by
``scripts/gen_iregexp_tables.py`` and shared byte for byte with the TypeScript twin (``src/iregexp.ts``). The pin and
every constant below are part of the constraint's definition; no release changes them.

Limits, checked in this order on the pattern's code points: at most ``MAX_PATTERN`` code points; groups nested at most
``MAX_DEPTH`` deep; each quantifier number at most ``MAX_QUANT_DIGITS`` digits, then at most ``MAX_QUANT``; ``{n,m}``
with m < n refused; at most ``MAX_POSITIONS`` expanded positions. A lone surrogate in the pattern is refused. RFC 9485
section 8 allows these limits. ``matches`` answers ``None`` (undecided, never False) when the value holds a lone
surrogate or when positions times the value's code points exceeds ``WORK_BUDGET``, so ``not`` never turns a refusal
to decide into an admit.
"""

from __future__ import annotations

import bisect
import json
from collections import OrderedDict
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any

MAX_PATTERN = 1024
MAX_DEPTH = 32
MAX_QUANT_DIGITS = 4
MAX_QUANT = 1000
MAX_POSITIONS = 4096
WORK_BUDGET = 1 << 18
CACHE_SIZE = 256
INVALID = "constraint_regex_invalid"

CHAR_PROPS = ["L", "Lu", "Ll", "Lt", "Lm", "Lo", "M", "Mn", "Mc", "Me", "N", "Nd", "Nl", "No", "P", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "S", "Sm", "Sc", "Sk", "So", "Z", "Zs", "Zl", "Zp", "C", "Cc", "Cf", "Cn", "Co"]
_UNION = {
    "L": ("Lu", "Ll", "Lt", "Lm", "Lo"), "M": ("Mn", "Mc", "Me"), "N": ("Nd", "Nl", "No"),
    "P": ("Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po"), "S": ("Sm", "Sc", "Sk", "So"), "Z": ("Zs", "Zl", "Zp"),
    "C": ("Cc", "Cf", "Cs", "Co", "Cn"),
}
# Code points that are not NormalChar: ( ) * + . ? [ \ ] { | }. Inside a class: - [ \ ] are not CCchar.
_NOT_NORMAL = frozenset(map(ord, "()*+.?[\\]{|}"))
_NOT_CC = frozenset(map(ord, "-[\\]"))
_ESC = {ord(c): ord(c) for c in "()*+-.?[\\]^{|}"} | {ord("n"): 10, ord("r"): 13, ord("t"): 9}
_CHAR, _SPLIT, _MATCH, _LIT = 0, 1, 2, 3
_Matcher = Callable[[int], bool]


class _Refused(Exception):
    """The pattern is not an I-Regexp within the limits."""


@cache
def _table() -> dict[str, tuple[list[int], list[int]]]:
    raw = json.loads(Path(__file__).with_name("iregexp_categories.json").read_text(encoding="utf-8"))
    return {k: ([r[0] for r in v], [r[1] for r in v]) for k, v in raw["categories"].items()}


def _in_category(names: tuple[str, ...], cp: int) -> bool:
    table = _table()
    for name in names:
        starts, ends = table[name]
        i = bisect.bisect_right(starts, cp) - 1
        if i >= 0 and cp <= ends[i]:
            return True
    return False


def _matcher(neg: bool, ranges: list[tuple[int, int]], cats: list[tuple[tuple[str, ...], bool]]) -> _Matcher | tuple[int, int]:
    """A class: any member holds (a literal range, or membership in a category, flipped for ``\\P``), then ``neg``.
    A single literal range is the tuple ``(lo, hi)`` itself, which the matcher compares without a call."""
    if not cats and len(ranges) == 1 and not neg:
        return ranges[0]

    def hit(cp: int) -> bool:
        found = any(lo <= cp <= hi for lo, hi in ranges) or any(_in_category(n, cp) != flip for n, flip in cats)
        return found != neg

    return hit


def _dot(cp: int) -> bool:
    return cp != 10 and cp != 13


class _Parser:
    def __init__(self, cps: list[int]) -> None:
        self.cps = cps
        self.i = 0

    def peek(self, ahead: int = 0) -> int | None:
        j = self.i + ahead
        return self.cps[j] if j < len(self.cps) else None

    def take(self) -> int:
        c = self.cps[self.i]
        self.i += 1
        return c

    def alt(self, depth: int) -> tuple[Any, int]:
        branches: list[Any] = []
        total = 0
        while True:
            node, pos = self.seq(depth)
            branches.append(node)
            total += pos
            if total > MAX_POSITIONS:
                raise _Refused
            if self.peek() != ord("|"):
                return ("alt", branches), total
            self.i += 1

    def seq(self, depth: int) -> tuple[Any, int]:
        items: list[Any] = []
        total = 0
        while self.peek() not in (None, ord("|"), ord(")")):
            node, pos = self.piece(depth)
            items.append(node)
            total += pos
            if total > MAX_POSITIONS:
                raise _Refused
        return ("seq", items), total

    def piece(self, depth: int) -> tuple[Any, int]:
        node, pos = self.atom(depth)
        c = self.peek()
        if c in (ord("*"), ord("+"), ord("?")):
            self.i += 1
            lo, hi = {ord("*"): (0, None), ord("+"): (1, None), ord("?"): (0, 1)}[c]
            cost = pos + 1
        elif c == ord("{"):
            self.i += 1
            lo, hi = self.quantity()
            cost = pos * (lo + 1 if hi is None else hi)
        else:
            return node, pos
        if cost > MAX_POSITIONS:
            raise _Refused
        return ("rep", node, lo, hi), cost

    def number(self) -> int | None:
        start = self.i
        while (c := self.peek()) is not None and 0x30 <= c <= 0x39:
            self.i += 1
        digits = self.cps[start:self.i]
        if len(digits) > MAX_QUANT_DIGITS:
            raise _Refused
        if not digits:
            return None
        value = int("".join(map(chr, digits)))
        if value > MAX_QUANT:
            raise _Refused
        return value

    def quantity(self) -> tuple[int, int | None]:
        lo = self.number()
        if lo is None:
            raise _Refused
        if self.peek() == ord("}"):
            self.i += 1
            return lo, lo
        if self.peek() != ord(","):
            raise _Refused
        self.i += 1
        hi = self.number()
        if self.peek() != ord("}"):
            raise _Refused
        self.i += 1
        if hi is not None and hi < lo:
            raise _Refused
        return lo, hi

    def atom(self, depth: int) -> tuple[Any, int]:
        c = self.peek()
        if c is None:
            raise _Refused
        if c == ord("("):
            if depth + 1 > MAX_DEPTH:
                raise _Refused
            self.i += 1
            node, pos = self.alt(depth + 1)
            if self.peek() != ord(")"):
                raise _Refused
            self.i += 1
            return node, pos
        if c == ord("."):
            self.i += 1
            return ("m", _dot), 1
        if c == ord("["):
            self.i += 1
            return ("m", self.char_class()), 1
        if c == ord("\\"):
            if self.peek(1) in (ord("p"), ord("P")):
                return ("m", _matcher(False, [], [self.cat_esc()])), 1
            cp = self.single_esc()
            return ("m", _matcher(False, [(cp, cp)], [])), 1
        if c in _NOT_NORMAL:
            raise _Refused
        self.i += 1
        return ("m", _matcher(False, [(c, c)], [])), 1

    def single_esc(self) -> int:
        self.i += 1  # the backslash
        c = self.peek()
        if c is None or c not in _ESC:
            raise _Refused
        self.i += 1
        return _ESC[c]

    def cat_esc(self) -> tuple[tuple[str, ...], bool]:
        flip = self.cps[self.i + 1] == ord("P")
        self.i += 2
        if self.peek() != ord("{"):
            raise _Refused
        self.i += 1
        start = self.i
        while self.peek() not in (None, ord("}")):
            self.i += 1
        if self.peek() is None:
            raise _Refused
        name = "".join(map(chr, self.cps[start:self.i]))
        self.i += 1
        if name not in CHAR_PROPS:
            raise _Refused
        return (_UNION.get(name, (name,)), flip)

    def cc_char(self) -> int | None:
        c = self.peek()
        if c is None:
            return None
        if c == ord("\\"):
            return self.single_esc() if self.peek(1) in _ESC else None
        if c in _NOT_CC:
            return None
        self.i += 1
        return c

    def char_class(self) -> _Matcher | tuple[int, int]:
        neg = self.peek() == ord("^")
        if neg:
            self.i += 1
        ranges: list[tuple[int, int]] = []
        cats: list[tuple[tuple[str, ...], bool]] = []
        first = True
        if self.peek() == ord("-"):
            self.i += 1
            ranges.append((45, 45))
            first = False
        while True:
            c = self.peek()
            if c is None:
                raise _Refused
            if c == ord("]"):
                if first:
                    raise _Refused
                self.i += 1
                return _matcher(neg, ranges, cats)
            if c == ord("-"):
                if self.peek(1) != ord("]"):
                    raise _Refused
                self.i += 1
                ranges.append((45, 45))
            elif c == ord("\\") and self.peek(1) in (ord("p"), ord("P")):
                cats.append(self.cat_esc())
                first = False
            else:
                lo = self.cc_char()
                if lo is None:
                    raise _Refused
                first = False
                hi = lo
                if self.peek() == ord("-") and self.peek(1) != ord("]"):
                    self.i += 1
                    got = self.cc_char()
                    if got is None or got < lo:
                        raise _Refused
                    hi = got
                ranges.append((lo, hi))


class _Compiled:
    """A pattern's NFA: parallel arrays of state kind, first and second successor, and class matcher."""

    def __init__(self, tree: Any, positions: int) -> None:
        self.positions = positions
        self.kinds: list[int] = []
        self.a: list[int] = []
        self.b: list[int] = []
        self.fn: list[_Matcher | None] = []
        self.hi: list[int] = []
        accept = self._emit(_MATCH, -1, -1, None)
        self.start = self._comp(tree, accept)

    def _emit(self, kind: int, a: int, b: int, fn: _Matcher | None) -> int:
        self.kinds.append(kind)
        self.a.append(a)
        self.b.append(b)
        self.fn.append(fn)
        self.hi.append(-1)
        return len(self.kinds) - 1

    def _comp(self, node: Any, nxt: int) -> int:
        t = node[0]
        if t == "m":
            m = node[1]
            if isinstance(m, tuple):  # a single literal range: compared inline, never through a call
                at = self._emit(_LIT, m[0], nxt, None)
                self.hi[at] = m[1]
                return at
            return self._emit(_CHAR, -1, nxt, m)
        if t == "seq":
            for item in reversed(node[1]):
                nxt = self._comp(item, nxt)
            return nxt
        if t == "alt":
            starts = [self._comp(branch, nxt) for branch in node[1]]
            cur = starts[-1]
            for s in reversed(starts[:-1]):
                cur = self._emit(_SPLIT, s, cur, None)
            return cur
        _, inner, lo, hi = node
        if hi is None:
            loop = self._emit(_SPLIT, -1, nxt, None)
            self.a[loop] = body = self._comp(inner, loop)
            cur = body if lo >= 1 else loop
            for _ in range(max(lo - 1, 0)):
                cur = self._comp(inner, cur)
            return cur
        cur = nxt
        for _ in range(hi - lo):
            cur = self._emit(_SPLIT, self._comp(inner, cur), nxt, None)
        for _ in range(lo):
            cur = self._comp(inner, cur)
        return cur

    def run(self, value: str) -> bool:
        """Whether the whole value matches. Each step walks the epsilon edges once per state, by a generation mark."""
        kinds, a, b, fn, hi = self.kinds, self.a, self.b, self.fn, self.hi
        mark = [0] * len(kinds)
        gen = 1
        active: list[int] = []
        stack = [self.start]
        while stack:  # the epsilon closure of the start state
            s = stack.pop()
            if mark[s] != gen:
                mark[s] = gen
                if kinds[s] == _SPLIT:
                    stack.append(b[s])
                    stack.append(a[s])
                else:
                    active.append(s)
        for ch in value:
            cp = ord(ch)
            gen += 1
            nxt: list[int] = []
            for s in active:
                k = kinds[s]
                if k == _LIT:
                    if not a[s] <= cp <= hi[s]:
                        continue
                elif k != _CHAR or not fn[s](cp):  # type: ignore[misc]
                    continue
                stack.append(b[s])
                while stack:
                    t = stack.pop()
                    if mark[t] != gen:
                        mark[t] = gen
                        if kinds[t] == _SPLIT:
                            stack.append(b[t])
                            stack.append(a[t])
                        else:
                            nxt.append(t)
            if not nxt:
                return False
            active = nxt
        return any(kinds[s] == _MATCH for s in active)


def _parse(pattern: str) -> tuple[Any, int]:
    cps = [ord(c) for c in pattern]
    if any(0xD800 <= c <= 0xDFFF for c in cps) or len(cps) > MAX_PATTERN:
        raise _Refused
    parser = _Parser(cps)
    tree, positions = parser.alt(0)
    if parser.peek() is not None:
        raise _Refused
    return tree, positions


_CACHE: OrderedDict[str, _Compiled] = OrderedDict()


def _compile(pattern: str) -> _Compiled:
    """The compiled pattern; ValueError(``constraint_regex_invalid``) when it is not an I-Regexp. A miss recompiles."""
    hit = _CACHE.get(pattern)
    if hit is not None:
        _CACHE.move_to_end(pattern)
        return hit
    try:
        tree, positions = _parse(pattern)
    except _Refused:
        raise ValueError(INVALID) from None
    compiled = _Compiled(tree, positions)
    _CACHE[pattern] = compiled
    if len(_CACHE) > CACHE_SIZE:
        _CACHE.popitem(last=False)
    return compiled


def problem(pattern: str) -> str | None:
    """None when ``pattern`` is an I-Regexp within the limits, else ``constraint_regex_invalid``."""
    try:
        _compile(pattern)
    except ValueError:
        return INVALID
    return None


def matches(pattern: str, value: Any) -> bool | None:
    """Whether the whole ``value`` matches ``pattern``: True or False; None (undecided) when the value holds a lone
    surrogate or the work (positions times code points) exceeds ``WORK_BUDGET``; False for a value that is not a
    string. Raises ValueError(``constraint_regex_invalid``) for a pattern that ``problem`` refuses."""
    compiled = _compile(pattern)
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if compiled.positions * len(value) > WORK_BUDGET:
        return None
    return compiled.run(value)
