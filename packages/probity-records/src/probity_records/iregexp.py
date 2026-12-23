"""I-Regexp (RFC 9485): a checking parser and a linear-time matcher, with Unicode tables pinned to UCD 18.0.0.

The ``regex`` constraint is a signed value, so it must mean the same thing to every verifier. Host engines do not
agree on ``\\d``, named groups, lookaround, ``$``, astral code points or ``\\p``, and their Unicode tables drift with
the runtime. This module is the one definition: ``problem`` accepts exactly RFC 9485 Figure 1 (plus the prose rule
that bans ``[^]``) within the limits below, less one form: a ``^`` or ``$`` that stands for itself outside a class is
refused. RFC 9485 reads both as ordinary characters and a host engine reads them as anchors, so a constraint written
for a host engine would keep its text and change its meaning, and under ``not`` the change admits what it refused:
``not ^rm .*$`` refused ``rm -rf /`` and would now admit it. ``\\^``, ``[$]`` and a class holding either write the
characters. A match is always of the whole value, so no anchor is ever needed. ``matches`` runs a Thompson NFA (a Pike
VM, no backtracking) over code points. The only Unicode data it reads is ``iregexp_categories.json``, generated from UCD 18.0.0 by
``scripts/gen_iregexp_tables.py`` and shared byte for byte with the TypeScript twin (``src/iregexp.ts``). The pin and
every constant below are part of the constraint's definition; no release changes them.

Limits, checked in this order on the pattern's code points: at most ``MAX_PATTERN`` code points; groups nested at most
``MAX_DEPTH`` deep; each quantifier number at most ``MAX_QUANT_DIGITS`` digits, then at most ``MAX_QUANT``; ``{n,m}``
with m < n refused; at most ``MAX_POSITIONS`` expanded positions and at most ``MAX_STATES`` NFA states, both checked
the moment a partial sum passes them. A lone surrogate in the pattern is refused. RFC 9485 section 8 allows these
limits.

Positions count what a pattern can consume: an atom 1, ``x{n,m}`` pos(x)*m, ``x{n,}`` pos(x)*(n+1), ``x*``, ``x+`` and
``x?`` pos(x)+1. States count what the matcher walks, which positions miss: an empty group or an empty branch has no
position, but every copy of it a quantifier makes is a SPLIT state. The state rule, with s the operand's states, is
exactly the number of states the compiler builds (the accept state aside): an atom or a class 1; an alternation of k
branches the sum plus k-1; ``x{n,m}`` n*s + (m-n)*(s+1); ``x{n,}`` max(n,1)*s + 1; ``x*``, ``x+`` and ``x?`` s+1.
The compiler also counts each state it emits and refuses past ``MAX_STATES``, so a rule that undercounted could still
never build more.

A subtree with no states (an empty group, or anything under ``{0}``) matches only the empty string, and so does every
repeat of it. The parser therefore makes any repeat whose operand has 0 states, or whose upper bound is 0, the empty
sequence; drops 0-state items from a sequence; keeps a one-item sequence or one-branch alternation as that item; and
keeps ``x{1}`` and ``x{1,1}`` as ``x``. Then a visited node with one child emits a state of its own, a node with no
state of its own has at least two children, and an empty leaf is a branch of an alternation (whose k-1 SPLITs pay for
its k branches), so the compiler makes at most 4 * states + 1 visits. It counts them and refuses past
4 * ``MAX_STATES`` + 1, a second backstop that sees work which emits nothing.

A step of the matcher visits each state at most once and tests a class with one lookup (a class is one sorted range
list and one bit mask over the 30 general categories, however many members it was written with), so the work of a
check is states times the value's code points. ``matches`` answers ``None`` (undecided, never False) when that product
exceeds ``WORK_BUDGET`` or when the value holds a lone surrogate, so ``not`` never turns a refusal to decide into an
admit. No limit is checked after an allocation the size of its input: the pattern's length is judged before its code
points are listed, and the value's length before the value is scanned (a value is scanned in slices, so a 100 MB value
costs no 100 MB copy). The budget is one regex's: a constraint that holds many is judged regex by regex, so its cost
grows with the number the grant carries. The compile cache is shared by threads and guarded by one lock.
"""

from __future__ import annotations

import bisect
import json
import threading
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
MAX_STATES = 8192
WORK_BUDGET = 1 << 18
CACHE_SIZE = 256
CACHE_STATES = 1 << 20  # the cache holds at most this many states in total (256 x 4096), however large each pattern
INVALID = "constraint_regex_invalid"

CHAR_PROPS = ["L", "Lu", "Ll", "Lt", "Lm", "Lo", "M", "Mn", "Mc", "Me", "N", "Nd", "Nl", "No", "P", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "S", "Sm", "Sc", "Sk", "So", "Z", "Zs", "Zl", "Zp", "C", "Cc", "Cf", "Cn", "Co"]
_UNION = {
    "L": ("Lu", "Ll", "Lt", "Lm", "Lo"), "M": ("Mn", "Mc", "Me"), "N": ("Nd", "Nl", "No"),
    "P": ("Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po"), "S": ("Sm", "Sc", "Sk", "So"), "Z": ("Zs", "Zl", "Zp"),
    "C": ("Cc", "Cf", "Cs", "Co", "Cn"),
}
# Code points that are not NormalChar: ( ) * + . ? [ \ ] { | }. Inside a class: - [ \ ] are not CCchar.
_NOT_NORMAL = frozenset(map(ord, "()*+.?[\\]{|}"))
_ANCHORS = frozenset(map(ord, "^$"))  # NormalChar in RFC 9485 and refused here: see the module docstring
_NOT_CC = frozenset(map(ord, "-[\\]"))
_ESC = {ord(c): ord(c) for c in "()*+-.?[\\]^{|}"} | {ord("n"): 10, ord("r"): 13, ord("t"): 9}
_CHAR, _SPLIT, _MATCH, _LIT = 0, 1, 2, 3
_Matcher = Callable[[int], bool]
# The 30 general categories of the table, one bit each; a property name is the mask of its union.
_LEAVES = ("Cc", "Cf", "Cn", "Co", "Cs", "Ll", "Lm", "Lo", "Lt", "Lu", "Mc", "Me", "Mn", "Nd", "Nl", "No", "Pc", "Pd",
           "Pe", "Pf", "Pi", "Po", "Ps", "Sc", "Sk", "Sm", "So", "Zl", "Zp", "Zs")
_ALL = (1 << len(_LEAVES)) - 1


class _Refused(Exception):
    """The pattern is not an I-Regexp within the limits."""


@cache
def _partition() -> tuple[list[int], list[int]]:
    """The table as one partition of 0..0x10FFFF: the start of each run and the bit of its general category."""
    raw = json.loads(Path(__file__).with_name("iregexp_categories.json").read_text(encoding="utf-8"))
    runs = sorted((lo, _LEAVES.index(name)) for name, spans in raw["categories"].items() for lo, _ in spans)
    return [lo for lo, _ in runs], [bit for _, bit in runs]


def _mask(names: tuple[str, ...], flip: bool) -> int:
    mask = 0
    for name in names:
        mask |= 1 << _LEAVES.index(name)
    return _ALL ^ mask if flip else mask


def _merged(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    """Sorted, disjoint, non-adjacent ranges as parallel lists of starts and ends."""
    los: list[int] = []
    his: list[int] = []
    for lo, hi in sorted(ranges):
        if his and lo <= his[-1] + 1:
            his[-1] = max(his[-1], hi)
        else:
            los.append(lo)
            his.append(hi)
    return los, his


def _matcher(neg: bool, ranges: list[tuple[int, int]], cats: list[tuple[tuple[str, ...], bool]]) -> _Matcher | tuple[int, int]:
    """A class: the code point is in a literal range or its general category is in the mask (each ``\\p`` adds its
    categories, each ``\\P`` the complement of them), then ``neg``. The ranges are merged and the categories folded at
    compile time, so a test is one search in each, however many members the class was written with. A single literal
    range is the tuple ``(lo, hi)`` itself, which the matcher compares without a call."""
    if not cats and len(ranges) == 1 and not neg:
        return ranges[0]
    los, his = _merged(ranges)
    mask = 0
    for names, flip in cats:
        mask |= _mask(names, flip)
    starts, bits = _partition()

    def hit(cp: int) -> bool:
        i = bisect.bisect_right(los, cp) - 1
        found = (i >= 0 and cp <= his[i]) or (mask >> bits[bisect.bisect_right(starts, cp) - 1]) & 1 == 1
        return found != neg

    return hit


def _dot(cp: int) -> bool:
    return cp != 10 and cp != 13


def _limit(positions: int, states: int) -> None:
    if positions > MAX_POSITIONS or states > MAX_STATES:
        raise _Refused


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

    def alt(self, depth: int) -> tuple[Any, int, int]:
        branches: list[Any] = []
        pos = states = 0
        while True:
            node, p, s = self.seq(depth)
            states += s + (1 if branches else 0)  # each branch after the first adds one SPLIT
            branches.append(node)
            pos += p
            _limit(pos, states)
            if self.peek() != ord("|"):
                return (branches[0] if len(branches) == 1 else ("alt", branches)), pos, states
            self.i += 1

    def seq(self, depth: int) -> tuple[Any, int, int]:
        items: list[Any] = []
        pos = states = 0
        while self.peek() not in (None, ord("|"), ord(")")):
            node, p, s = self.piece(depth)
            if s:  # a 0-state item matches only "" and adds nothing to a sequence
                items.append(node)
            pos += p
            states += s
            _limit(pos, states)
        return (items[0] if len(items) == 1 else ("seq", items)), pos, states

    def piece(self, depth: int) -> tuple[Any, int, int]:
        node, p, s = self.atom(depth)
        c = self.peek()
        if c in (ord("*"), ord("+"), ord("?")):
            self.i += 1
            lo, hi = {ord("*"): (0, None), ord("+"): (1, None), ord("?"): (0, 1)}[c]
            pos, states = p + 1, s + 1
        elif c == ord("{"):
            self.i += 1
            lo, hi = self.quantity()
            if hi is None:
                pos, states = p * (lo + 1), max(lo, 1) * s + 1
            else:
                pos, states = p * hi, lo * s + (hi - lo) * (s + 1)
        else:
            return node, p, s
        if s == 0 or hi == 0:  # matches only "", as the empty sequence does, with no state and no compile work
            return ("seq", []), 0, 0
        if lo == hi == 1:  # x{1} is x
            return node, p, s
        _limit(pos, states)
        return ("rep", node, lo, hi), pos, states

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

    def atom(self, depth: int) -> tuple[Any, int, int]:
        c = self.peek()
        if c is None:
            raise _Refused
        if c == ord("("):
            if depth + 1 > MAX_DEPTH:
                raise _Refused
            self.i += 1
            group = self.alt(depth + 1)
            if self.peek() != ord(")"):
                raise _Refused
            self.i += 1
            return group
        if c == ord("."):
            self.i += 1
            return ("m", _dot), 1, 1
        if c == ord("["):
            self.i += 1
            return ("m", self.char_class()), 1, 1
        if c == ord("\\"):
            if self.peek(1) in (ord("p"), ord("P")):
                return ("m", _matcher(False, [], [self.cat_esc()])), 1, 1
            cp = self.single_esc()
            return ("m", _matcher(False, [(cp, cp)], [])), 1, 1
        if c in _NOT_NORMAL or c in _ANCHORS:
            raise _Refused
        self.i += 1
        return ("m", _matcher(False, [(c, c)], [])), 1, 1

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
    """A pattern's NFA: parallel arrays of state kind, first and second successor, and class matcher. ``states`` is
    the parser's count, which the budget reads; ``_emit`` refuses the state after ``MAX_STATES`` whatever the count."""

    def __init__(self, tree: Any, states: int) -> None:
        self.states = states
        self.calls = 0  # visits of _comp: at most 4 * states + 1 for a parsed tree
        self.kinds: list[int] = []
        self.a: list[int] = []
        self.b: list[int] = []
        self.fn: list[_Matcher | None] = []
        self.hi: list[int] = []
        accept = self._emit(_MATCH, -1, -1, None)
        self.start = self._comp(tree, accept)

    def _emit(self, kind: int, a: int, b: int, fn: _Matcher | None) -> int:
        if len(self.kinds) > MAX_STATES:  # the accept state is first, so this state would be number MAX_STATES + 1
            raise _Refused
        self.kinds.append(kind)
        self.a.append(a)
        self.b.append(b)
        self.fn.append(fn)
        self.hi.append(-1)
        return len(self.kinds) - 1

    def _comp(self, node: Any, nxt: int) -> int:
        self.calls += 1
        if self.calls > 4 * MAX_STATES + 1:  # the second backstop: work that emits no state
            raise _Refused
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
    """The parse tree and its state count."""
    if len(pattern) > MAX_PATTERN:  # the length first: a huge pattern is refused before any copy of it is made
        raise _Refused
    cps = [ord(c) for c in pattern]
    if any(0xD800 <= c <= 0xDFFF for c in cps):
        raise _Refused
    parser = _Parser(cps)
    tree, _, states = parser.alt(0)
    if parser.peek() is not None:
        raise _Refused
    return tree, states


_CACHE: OrderedDict[str, _Compiled] = OrderedDict()
_HELD = [0]  # the states the cache holds
_LOCK = threading.Lock()  # guards _CACHE and _HELD: every read, promotion, insertion, charge and eviction happens under it


def _cached_states() -> int:
    return _HELD[0]


def _lookup(pattern: str) -> _Compiled | None:
    """The cached pattern, promoted to most recently used. The caller holds ``_LOCK``."""
    hit = _CACHE.get(pattern)
    if hit is not None:
        _CACHE.move_to_end(pattern)
    return hit


def _compile(pattern: str) -> _Compiled:
    """The compiled pattern; ValueError(``constraint_regex_invalid``) when it is not an I-Regexp. A miss recompiles.
    The cache is shared by threads: a miss compiles outside the lock, then looks again under it, so two threads that
    miss together keep one entry and charge it once."""
    with _LOCK:
        hit = _lookup(pattern)
    if hit is not None:
        return hit
    try:
        compiled = _Compiled(*_parse(pattern))
    except _Refused:
        raise ValueError(INVALID) from None
    with _LOCK:
        known = _lookup(pattern)
        if known is not None:  # another thread compiled and cached it while this one did
            return known
        _CACHE[pattern] = compiled
        _HELD[0] += compiled.states
        while len(_CACHE) > CACHE_SIZE or _HELD[0] > CACHE_STATES:  # least recently used first
            _HELD[0] -= _CACHE.popitem(last=False)[1].states
    return compiled


_SCAN = 1 << 16


def _has_surrogate(value: str) -> bool:
    """Whether the value holds a lone surrogate. A value no pattern state works on (the empty pattern) can be of any
    length, so it is scanned in slices, never encoded whole."""
    for i in range(0, len(value), _SCAN):
        try:
            value[i:i + _SCAN].encode("utf-8")
        except UnicodeEncodeError:
            return True
    return False


def problem(pattern: str) -> str | None:
    """None when ``pattern`` is an I-Regexp within the limits, else ``constraint_regex_invalid``."""
    try:
        _compile(pattern)
    except ValueError:
        return INVALID
    return None


def matches(pattern: str, value: Any) -> bool | None:
    """Whether the whole ``value`` matches ``pattern``: True or False; None (undecided) when the value holds a lone
    surrogate or the work (states times code points) exceeds ``WORK_BUDGET``; False for a value that is not a
    string. Raises ValueError(``constraint_regex_invalid``) for a pattern that ``problem`` refuses."""
    compiled = _compile(pattern)
    if not isinstance(value, str):
        return False
    if compiled.states * len(value) > WORK_BUDGET:  # len is a stored count: the budget is judged before any scan of the value
        return None
    if _has_surrogate(value):
        return None
    return compiled.run(value)
