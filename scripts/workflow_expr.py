"""Parse and evaluate GitHub Actions expressions, with unknown values where a value is not known.

`check_ci_batch_only.py` uses this to prove what a job's `if:` does on a given event. The
evaluator follows the documented semantics of the expression language
(https://docs.github.com/en/actions/reference/workflows-and-actions/expressions):

- literals null, true, false, numbers (decimal, exponent, hexadecimal) and 'strings' ('' escapes a quote);
- operators, from tightest: ( ), [ ] and ., !, < <= > >=, == !=, &&, ||;
- && and || return one of their operands and stop at the first operand that decides them;
- false, 0, -0, '', null and NaN are falsy; every other value, every object and array included, is truthy;
- == and the ordering operators compare strings without regard to case, coerce operands of different
  types to numbers (null 0, true 1, false 0, a string by JavaScript's Number(), an object or array NaN),
  and compare objects and arrays by identity;
- context names, property names and function names are matched without regard to case;
- contains, startsWith, endsWith, format, join, toJSON, fromJSON, hashFiles and the status functions
  success, always, failure and cancelled.

A value the caller cannot know is an `Unknown`. It may still carry what is known about it: whether it is
truthy, a prefix the string is known to start with, or a prefix it is known not to start with. && and ||
combine unknowns in three-valued (Kleene) logic, so `x || true` is known to be truthy for any x. Anything
this module does not implement (an object filter `.*`, an unlisted function, a token it cannot read) is
an error or an unknown value, never a guess: a caller that needs a proof refuses what it cannot prove.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import Any

MAX_DEPTH = 100
STATUS_FUNCTIONS = frozenset({"success", "always", "failure", "cancelled"})
# name -> (min args, max args); None means no upper bound.
FUNCTIONS = {
    "contains": (2, 2), "startswith": (2, 2), "endswith": (2, 2), "format": (1, None),
    "join": (1, 2), "tojson": (1, 1), "fromjson": (1, 1), "hashfiles": (1, None),
    "success": (0, 0), "always": (0, 0), "failure": (0, 0), "cancelled": (0, 0),
}


class ExprError(ValueError):
    """The text is not an expression this module can read."""


@dataclass(frozen=True)
class Unknown:
    """A value the evaluation cannot know. `truth` is True or False when its truthiness is known."""

    why: str
    truth: bool | None = None
    prefix: str | None = None      # a string known to start with this (compared without case)
    not_prefix: str | None = None  # a string known not to start with this (compared without case)


@dataclass
class Obj:
    """A context object. A key it does not hold reads as null when it is closed, else as unknown."""

    fields: dict[str, Any] = field(default_factory=dict)
    closed: bool = False
    name: str = "context"

    def get(self, key: str) -> Any:
        hit = _lookup(self.fields, key)
        if hit is not _MISSING:
            return hit
        return None if self.closed else Unknown(f"{self.name}.{key}")


_MISSING = object()


def _lookup(mapping: dict, key: str) -> Any:
    folded = [k for k in mapping if isinstance(k, str) and k.casefold() == key.casefold()]
    if len(folded) == 1:
        return mapping[folded[0]]
    if folded:
        return Unknown(f"two keys differ only by case: {key}")
    return _MISSING


# --- lexer -------------------------------------------------------------------------------------

_NUMBER = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_PUNCT = ("==", "!=", "<=", ">=", "&&", "||", "(", ")", "[", "]", ",", ".", "!", "<", ">", "*")
_SPACE = " \t\r\n"


def tokenize(text: str) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in _SPACE:
            i += 1
            continue
        if ch == "'":
            j, buf = i + 1, []
            while True:
                if j >= len(text):
                    raise ExprError("a string literal is not closed")
                if text[j] == "'":
                    if text[j + 1:j + 2] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(text[j])
                j += 1
            out.append(("str", "".join(buf)))
            i = j + 1
            continue
        m = _NUMBER.match(text, i)
        if m and (ch.isdigit() or ch in "-." and m.end() > i + 1):
            end = m.end()
            if end < len(text) and (text[end].isalnum() or text[end] in "_."):
                raise ExprError(f"cannot read the number at {text[i:end + 1]!r}")
            out.append(("num", _parse_number(m.group())))
            i = end
            continue
        m = _NAME.match(text, i)
        if m:
            out.append(("name", m.group()))
            i = m.end()
            continue
        for p in _PUNCT:
            if text.startswith(p, i):
                out.append(("op", p))
                i += len(p)
                break
        else:
            raise ExprError(f"cannot read the character {ch!r}")
    return out


def _parse_number(raw: str) -> float:
    sign = -1.0 if raw.startswith("-") else 1.0
    body = raw.lstrip("-")
    if body[:2].lower() == "0x":
        return sign * _hex(body)
    return sign * float(body)


# --- parser ------------------------------------------------------------------------------------
# AST nodes are tuples: ("lit", v) ("ctx", name) ("prop", node, name) ("index", node, node)
# ("filter", node) ("not", node) ("and", l, r) ("or", l, r) ("cmp", op, l, r) ("call", name, args)


class _Parser:
    def __init__(self, tokens: list[tuple[str, Any]]):
        self.t = tokens
        self.i = 0
        self.depth = 0

    def peek(self) -> tuple[str, Any] | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, kind: str, value: Any = None) -> tuple[str, Any]:
        tok = self.peek()
        if tok is None or tok[0] != kind or (value is not None and tok[1] != value):
            raise ExprError(f"expected {value or kind}, found {tok[1] if tok else 'the end'}")
        self.i += 1
        return tok

    def at(self, value: str) -> bool:
        tok = self.peek()
        return tok is not None and tok[0] == "op" and tok[1] == value

    def nest(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ExprError(f"the expression nests deeper than {MAX_DEPTH}")

    def expr(self) -> tuple:
        self.nest()
        node = self.and_()
        while self.at("||"):
            self.i += 1
            node = ("or", node, self.and_())
        self.depth -= 1
        return node

    def and_(self) -> tuple:
        node = self.eq()
        while self.at("&&"):
            self.i += 1
            node = ("and", node, self.eq())
        return node

    def eq(self) -> tuple:
        node = self.cmp()
        while self.at("==") or self.at("!="):
            op = self.take("op")[1]
            node = ("cmp", op, node, self.cmp())
        return node

    def cmp(self) -> tuple:
        node = self.unary()
        while any(self.at(o) for o in ("<", "<=", ">", ">=")):
            op = self.take("op")[1]
            node = ("cmp", op, node, self.unary())
        return node

    def unary(self) -> tuple:
        if self.at("!"):
            self.i += 1
            self.nest()
            node = ("not", self.unary())
            self.depth -= 1
            return node
        return self.postfix(self.primary())

    def primary(self) -> tuple:
        tok = self.peek()
        if tok is None:
            raise ExprError("the expression ends where a value is expected")
        kind, value = tok
        if kind in ("str", "num"):
            self.i += 1
            return ("lit", value)
        if kind == "op" and value == "(":
            self.i += 1
            node = self.expr()
            self.take("op", ")")
            return node
        if kind == "name":
            self.i += 1
            if value in ("true", "false", "null"):
                return ("lit", {"true": True, "false": False, "null": None}[value])
            if self.at("("):
                return self.call(value)
            return ("ctx", value.casefold())
        raise ExprError(f"unexpected {value!r}")

    def call(self, name: str) -> tuple:
        folded = name.casefold()
        if folded not in FUNCTIONS:
            raise ExprError(f"unknown function {name}()")
        self.take("op", "(")
        args: list[tuple] = []
        if not self.at(")"):
            args.append(self.expr())
            while self.at(","):
                self.i += 1
                args.append(self.expr())
        self.take("op", ")")
        low, high = FUNCTIONS[folded]
        if len(args) < low or (high is not None and len(args) > high):
            raise ExprError(f"{name}() takes {low}{'' if high == low else '+' if high is None else f'-{high}'} arguments")
        return ("call", folded, tuple(args))

    def postfix(self, node: tuple) -> tuple:
        while True:
            if self.at("."):
                self.i += 1
                if self.at("*"):
                    self.i += 1
                    node = ("filter", node)
                else:
                    node = ("prop", node, self.take("name")[1])
            elif self.at("["):
                self.i += 1
                if self.at("*"):
                    self.i += 1
                    node = ("filter", node)
                else:
                    node = ("index", node, self.expr())
                self.take("op", "]")
            else:
                return node


def _hex(digits: str) -> float:
    try:
        return float(int(digits, 16))
    except OverflowError:
        return math.inf


def depth(node: tuple) -> int:
    """How deep the tree nests, counted without recursion."""
    deepest, stack = 0, [(node, 1)]
    while stack:
        n, d = stack.pop()
        deepest = max(deepest, d)
        stack += [(c, d + 1) for c in n[1:] if isinstance(c, tuple) and c and isinstance(c[0], str)]
        if n[0] == "call":
            stack += [(a, d + 1) for a in n[2]]
    return deepest


def parse(text: str) -> tuple:
    p = _Parser(tokenize(text))
    node = p.expr()
    if p.peek() is not None:
        raise ExprError(f"unexpected {p.peek()[1]!r} after the expression")
    if depth(node) > MAX_DEPTH:
        raise ExprError(f"the expression nests deeper than {MAX_DEPTH}")
    return node


def parse_if(raw: str) -> tuple:
    """Parse the text of an `if:`: an expression, either bare or wrapped whole in one ${{ }}.

    GitHub reads a value that holds ${{ }} anywhere but around the whole text as a string
    template, whose result is a non-empty string and so always true. That form is refused.
    """
    text = raw.strip(_SPACE)
    if text.startswith("${{") and text.endswith("}}"):
        inner = text[3:-2]
        if "${{" not in inner:
            return parse(inner)
    if "${{" in text:
        raise ExprError("${{ }} does not wrap the whole condition, so GitHub reads it as a string")
    return parse(text)


def template_parts(raw: str) -> list[tuple]:
    """The expressions inside a value that may hold ${{ }} templates (a `with:` or `outputs:` value)."""
    out = []
    rest = raw
    while (start := rest.find("${{")) >= 0:
        end = rest.find("}}", start + 3)
        if end < 0:
            raise ExprError("a ${{ is not closed")
        out.append(parse(rest[start + 3:end]))
        rest = rest[end + 2:]
    return out


# --- references --------------------------------------------------------------------------------


def references(node: tuple) -> list[tuple[str, ...]]:
    """Every context path the expression reads, as far as its literal property names reach,
    and ("()", name) for each status or file function it calls."""
    out: list[tuple[str, ...]] = []

    def chain(n: tuple) -> tuple[str, ...] | None:
        if n[0] == "ctx":
            return (n[1],)
        if n[0] == "prop":
            base = chain(n[1])
            return None if base is None else (*base, n[2].casefold())
        if n[0] == "index":
            base = chain(n[1])
            walk(n[2])
            if base is not None and n[2][0] == "lit" and isinstance(n[2][1], str):
                return (*base, n[2][1].casefold())
            if base is not None:
                out.append(base)
            return None
        if n[0] == "filter":
            base = chain(n[1])
            if base is not None:
                out.append(base)
            return None
        walk(n)
        return None

    def walk(n: tuple) -> None:
        kind = n[0]
        if kind == "lit":
            return
        if kind in ("ctx", "prop", "index", "filter"):
            path = chain(n)
            if path is not None:
                out.append(path)
            return
        if kind == "not":
            walk(n[1])
        elif kind in ("and", "or"):
            walk(n[1])
            walk(n[2])
        elif kind == "cmp":
            walk(n[2])
            walk(n[3])
        elif kind == "call":
            if n[1] in STATUS_FUNCTIONS or n[1] == "hashfiles":
                out.append(("()", n[1]))
            for a in n[2]:
                walk(a)

    walk(node)
    return out


def conjuncts(node: tuple) -> list[tuple]:
    """The operands of a top-level chain of &&. `a && b` is truthy exactly when both are."""
    if node[0] == "and":
        return conjuncts(node[1]) + conjuncts(node[2])
    return [node]


def calls_status_function(node: tuple) -> bool:
    return any(p[0] == "()" and p[1] in STATUS_FUNCTIONS for p in references(node))


# --- evaluation --------------------------------------------------------------------------------


def truth(v: Any) -> bool | None:
    if isinstance(v, Unknown):
        return v.truth
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return not (v == 0 or math.isnan(v))
    if isinstance(v, str):
        return v != ""
    return True


def to_number(v: Any) -> float:
    if v is None:
        return 0.0
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        s = v.strip(" \t\r\n\f\v")
        if s == "":
            return 0.0
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
            return _hex(s)
        if re.fullmatch(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?", s):
            return float(s)
        if re.fullmatch(r"[+-]?Infinity", s):
            return -math.inf if s.startswith("-") else math.inf
        return math.nan
    return math.nan


def to_string(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        v = float(v)
    if isinstance(v, float):
        if math.isnan(v):
            return "NaN"
        if math.isinf(v):
            return "Infinity" if v > 0 else "-Infinity"
        return str(int(v)) if v == int(v) and abs(v) < 1e21 else repr(v)
    if isinstance(v, str):
        return v
    return "Object" if isinstance(v, (dict, Obj)) else "Array"


def loose_equal(a: Any, b: Any) -> bool | Unknown:
    if isinstance(a, Unknown) or isinstance(b, Unknown):
        known, unk = (b, a) if isinstance(a, Unknown) else (a, b)
        if isinstance(known, str) and not isinstance(known, Unknown):
            k = known.casefold()
            if unk.prefix is not None and not k.startswith(unk.prefix.casefold()):
                return False
            if unk.not_prefix is not None and k.startswith(unk.not_prefix.casefold()):
                return False
        return Unknown(f"compares {_why(a, b)}")
    if type(a) is type(b) or (a is None and b is None):
        if isinstance(a, str):
            return a.casefold() == b.casefold()
        if isinstance(a, (dict, list, Obj)):
            return a is b
        return a == b
    if isinstance(a, (dict, list, Obj)) or isinstance(b, (dict, list, Obj)):
        return False
    x, y = to_number(a), to_number(b)
    return x == y


def _why(*vals: Any) -> str:
    return ", ".join(v.why for v in vals if isinstance(v, Unknown)) or "values"


def _order(op: str, a: Any, b: Any) -> bool | Unknown:
    if isinstance(a, Unknown) or isinstance(b, Unknown):
        return Unknown(f"orders {_why(a, b)}")
    if isinstance(a, str) and isinstance(b, str):
        x, y = a.casefold(), b.casefold()
    else:
        x, y = to_number(a), to_number(b)
        if math.isnan(x) or math.isnan(y):
            return False
    return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


@dataclass
class Context:
    """The contexts an expression reads (lower-case names) and the result of each status function."""

    contexts: dict[str, Any]
    status: dict[str, Any] = field(default_factory=dict)


def evaluate(node: tuple, ctx: Context) -> Any:
    kind = node[0]
    if kind == "lit":
        v = node[1]
        return float(v) if isinstance(v, int) and not isinstance(v, bool) else v
    if kind == "ctx":
        if node[1] in ctx.contexts:
            return ctx.contexts[node[1]]
        return Unknown(f"the {node[1]} context")
    if kind == "prop":
        return _member(evaluate(node[1], ctx), node[2])
    if kind == "index":
        base = evaluate(node[1], ctx)
        key = evaluate(node[2], ctx)
        if isinstance(key, Unknown):
            return Unknown(f"an index by {key.why}")
        if isinstance(base, list):
            if isinstance(key, str):
                return None
            n = to_number(key)
            if math.isnan(n) or n != int(n) or not 0 <= n < len(base):
                return None
            return base[int(n)]
        return _member(base, to_string(key))
    if kind == "filter":
        return Unknown("an object filter")
    if kind == "not":
        t = truth(evaluate(node[1], ctx))
        return Unknown("a negation", None) if t is None else not t
    if kind == "and":
        left = evaluate(node[1], ctx)
        t = truth(left)
        if t is False:
            return left
        right = evaluate(node[2], ctx)
        if t is True:
            return right
        r = truth(right)
        return Unknown(f"{_why(left)} && ...", False if r is False else None)
    if kind == "or":
        left = evaluate(node[1], ctx)
        t = truth(left)
        if t is True:
            return left
        right = evaluate(node[2], ctx)
        if t is False:
            return right
        r = truth(right)
        return Unknown(f"{_why(left)} || ...", True if r is True else None)
    if kind == "cmp":
        op, a, b = node[1], evaluate(node[2], ctx), evaluate(node[3], ctx)
        if op in ("==", "!="):
            eq = loose_equal(a, b)
            if isinstance(eq, Unknown):
                return eq
            return eq if op == "==" else not eq
        return _order(op, a, b)
    if kind == "call":
        return _call(node[1], [evaluate(a, ctx) for a in node[2]], ctx)
    raise ExprError(f"unknown node {kind}")


def _member(base: Any, name: str) -> Any:
    if isinstance(base, Unknown):
        return Unknown(f"{base.why}.{name}")
    if isinstance(base, Obj):
        return base.get(name)
    if isinstance(base, dict):
        hit = _lookup(base, name)
        return None if hit is _MISSING else hit
    return None


def _call(name: str, args: list[Any], ctx: Context) -> Any:
    if name in STATUS_FUNCTIONS:
        return ctx.status.get(name, Unknown(f"{name}()"))
    if name == "hashfiles":
        return Unknown("hashFiles()")
    if name == "contains":
        hay, needle = args
        if isinstance(hay, list):
            results = [loose_equal(x, needle) for x in hay]
            if any(r is True for r in results):
                return True
            if any(isinstance(r, Unknown) for r in results):
                return Unknown(f"contains over {_why(*results)}")
            return False
        if isinstance(hay, Unknown) or isinstance(needle, Unknown):
            return Unknown(f"contains over {_why(hay, needle)}")
        if isinstance(hay, (dict, Obj)):
            return False
        return to_string(needle).casefold() in to_string(hay).casefold()
    if name in ("startswith", "endswith"):
        s, part = args
        if isinstance(part, Unknown):
            return Unknown(f"{name} of {part.why}")
        p = to_string(part).casefold()
        if isinstance(s, Unknown):
            if name == "startswith":
                if s.prefix is not None:
                    known = s.prefix.casefold()
                    if known.startswith(p):
                        return True
                    if not p.startswith(known):
                        return False
                if s.not_prefix is not None and p.startswith(s.not_prefix.casefold()):
                    return False
            return Unknown(f"{name} of {s.why}")
        text = to_string(s).casefold()
        return text.startswith(p) if name == "startswith" else text.endswith(p)
    if any(isinstance(a, Unknown) for a in args):
        return Unknown(f"{name}() of {_why(*args)}", True if name == "tojson" else None)
    if name == "fromjson":
        try:
            return _from_json(json.loads(to_string(args[0]), parse_constant=_no_constant))
        except ValueError:
            return Unknown("fromJSON of text that is not JSON")
    if name == "tojson":
        return json.dumps(_plain(args[0]), indent=2)
    if name == "join":
        sep = to_string(args[1]) if len(args) > 1 else ","
        items = args[0] if isinstance(args[0], list) else [args[0]]
        return sep.join(to_string(x) for x in items)
    if name == "format":
        return _format(to_string(args[0]), [to_string(a) for a in args[1:]])
    raise ExprError(f"unknown function {name}()")


def _no_constant(name: str) -> Any:
    raise ValueError(f"JSON has no {name}")


def _from_json(v: Any) -> Any:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, list):
        return [_from_json(x) for x in v]
    return {k: _from_json(x) for k, x in v.items()}


def _plain(v: Any) -> Any:
    if isinstance(v, Obj):
        return {k: _plain(x) for k, x in v.fields.items()}
    if isinstance(v, float) and v == int(v) and not math.isinf(v):
        return int(v)
    return v


def _format(fmt: str, args: list[str]) -> Any:
    out, i = [], 0
    while i < len(fmt):
        if fmt.startswith("{{", i):
            out.append("{")
            i += 2
        elif fmt.startswith("}}", i):
            out.append("}")
            i += 2
        elif fmt[i] == "{":
            m = re.match(r"\{(\d+)\}", fmt[i:])
            if not m or int(m.group(1)) >= len(args):
                return Unknown("format() with a bad placeholder")
            out.append(args[int(m.group(1))])
            i += m.end()
        elif fmt[i] == "}":
            return Unknown("format() with a bad placeholder")
        else:
            out.append(fmt[i])
            i += 1
    return "".join(out)


def render(node: tuple) -> str:
    """The expression an AST node stands for: parse(render(node)) == node."""
    kind = node[0]
    if kind == "lit":
        v = node[1]
        if isinstance(v, str):
            return "'" + v.replace("'", "''") + "'"
        if v is None:
            return "null"
        if isinstance(v, bool):
            return "true" if v else "false"
        return to_string(v)
    if kind == "ctx":
        return node[1]
    if kind == "prop":
        return f"{_postfix_base(node[1])}.{node[2]}"
    if kind == "index":
        return f"{_postfix_base(node[1])}[{render(node[2])}]"
    if kind == "filter":
        return f"{_postfix_base(node[1])}.*"
    if kind == "not":
        inner = render(node[1])
        return f"!({inner})" if node[1][0] == "cmp" else f"!{inner}"
    if kind in ("and", "or"):
        op = "&&" if kind == "and" else "||"
        return f"({render(node[1])} {op} {render(node[2])})"
    if kind == "cmp":
        left, right = (f"({render(n)})" if n[0] == "cmp" else render(n) for n in node[2:])
        return f"{left} {node[1]} {right}"
    return f"{node[1]}({', '.join(render(a) for a in node[2])})"


def _postfix_base(node: tuple) -> str:
    number = node[0] == "lit" and isinstance(node[1], (int, float)) and not isinstance(node[1], bool)
    plain = node[0] in ("ctx", "prop", "index", "call", "filter", "lit") and not number
    return render(node) if plain else f"({render(node)})"
