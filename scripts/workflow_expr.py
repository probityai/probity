"""Parse GitHub Actions expressions, and decide the subset of them whose meaning is proven.

`check_ci_batch_only.py` uses this to prove what a condition does on a given event. The sources it
follows are the expression and template library GitHub's service and runner share, actions/runner at
ff017d18 (src/Sdk/DTExpressions2 and src/Sdk/DTObjectTemplating).

The parser reads the whole language the way LexicalAnalyzer.cs reads it, so the references of every
expression are complete: null, true and false (case-sensitive); numbers (a token that starts with a
sign, a digit, or a point where a value is expected, read to the next boundary, plus the keywords NaN
and Infinity); 'strings' ('' escapes a quote); ( ), [ ] and ., !, < <= > >=, == !=, && and ||; and
calls of the functions GitHub defines, with GitHub's argument counts.

The evaluator decides only a subset whose meaning the runner source fixes without an assumption. Outside
it the result is an Unknown with no known truth (UNKNOWN), never a guess, and a caller that needs a
proof refuses it:

- values are text, booleans, null and context objects (Obj); a number is UNKNOWN, because printing and
  parsing numbers (G15, ParseNumber) is not ported;
- null, false and '' are falsy; every other text and every object is truthy (EvaluationResult.IsFalsy);
- a context, property or index is looked up without regard to ASCII case (DictionaryContextData uses
  StringComparer.OrdinalIgnoreCase, which on ASCII is the ASCII upper-case map); a name that is not
  ASCII, or an object holding a key that is not ASCII, is UNKNOWN, because OrdinalIgnoreCase folds
  other text by rules not ported here; a property of null, text or a boolean is null; an index that is
  not text, and the filter .*, are UNKNOWN;
- ! and the Kleene && and ||, which return the operand that decides them (Not.cs, And.cs, Or.cs);
- == and != between two ASCII strings (by ASCII upper case), two booleans or two nulls; every other
  comparison and every ordering is UNKNOWN;
- startsWith over two ASCII strings; success(), always(), failure() and cancelled() as the caller gives
  them; every other function (contains, endsWith, format, join, toJSON, fromJSON, hashFiles, case) is
  UNKNOWN.

An Unknown may still carry what is known about it: whether it is truthy, a prefix the string is known
to start with, or a prefix it is known not to start with, each compared by ASCII upper case. So
`x || true` is truthy for any x.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

# GitHub's own limit is 50 (ExpressionConstants.MaxDepth). An expression deeper than that is an invalid
# workflow, a red run and never a skip, so reading up to 100 accepts nothing a proof depends on.
MAX_DEPTH = 100
STATUS_FUNCTIONS = frozenset({"success", "always", "failure", "cancelled"})
# name -> (min args, max args); None means no upper bound (ExpressionConstants.cs and the workflow contexts).
FUNCTIONS = {
    "contains": (2, 2), "startswith": (2, 2), "endswith": (2, 2), "format": (1, None),
    "join": (1, 2), "tojson": (1, 1), "fromjson": (1, 1), "hashfiles": (1, None), "case": (3, None),
    "success": (0, 0), "always": (0, 0), "failure": (0, 0), "cancelled": (0, 0),
}


class ExprError(ValueError):
    """The text is not an expression this module can read."""


@dataclass(frozen=True)
class Unknown:
    """A value the evaluation cannot know. `truth` is True or False when its truthiness is known."""

    why: str
    truth: bool | None = None
    prefix: str | None = None      # a string known to start with this (by ASCII upper case)
    not_prefix: str | None = None  # a string known not to start with this (by ASCII upper case)


@dataclass
class Obj:
    """A context object. A key it does not hold reads as null when it is closed, else as unknown."""

    fields: dict[str, Any] = field(default_factory=dict)
    closed: bool = False
    name: str = "context"

    def get(self, key: str) -> Any:
        if not key.isascii() or not all(k.isascii() for k in self.fields):
            return Unknown(f"a lookup of {key!r} that GitHub folds by rules this check does not port")
        hits = [k for k in self.fields if k.upper() == key.upper()]
        if len(hits) > 1:
            return Unknown(f"two keys differ only by case: {key}")
        if hits:
            return self.fields[hits[0]]
        return None if self.closed else Unknown(f"{self.name}.{key}")


# --- lexer -------------------------------------------------------------------------------------
# A port of LexicalAnalyzer.cs. Whitespace is only space, tab, CR and LF: any other character GitHub
# counts as whitespace (Char.IsWhiteSpace) is read here as a character that is an error.

_SPACE = " \t\r\n"
_BOUNDARY = frozenset("()[],.!><=&|")  # TestTokenBoundary, apart from whitespace
_PUNCT = ("==", "!=", "<=", ">=", "&&", "||", "(", ")", "[", "]", ",", ".", "!", "<", ">", "*")
# After these tokens a "." starts a number, not a property (LexicalAnalyzer.TryGetNextToken).
_VALUE_EXPECTED = frozenset({",", "(", "[", "!", "==", "!=", "<", "<=", ">", ">=", "&&", "||"})
# What ExpressionUtility.ParseNumber reads. A number's value is never used here, so the Int32 range
# GitHub checks on 0x and 0o is not ported: a token it rejects only makes the workflow invalid.
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?|0x[0-9a-fA-F]+|0o[0-7]+|-?Infinity")
_KEYWORD = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")  # ExpressionUtility.IsLegalKeyword


def _boundary(ch: str) -> bool:
    return ch in _BOUNDARY or ch.isspace()


def _read_to_boundary(text: str, i: int, dots: bool) -> int:
    j = i + 1
    while j < len(text) and (not _boundary(text[j]) or (dots and text[j] == ".")):
        j += 1
    return j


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
        if ch in "+-0123456789" or (ch == "." and (not out or out[-1][0] == "op" and out[-1][1] in _VALUE_EXPECTED)):
            end = _read_to_boundary(text, i, dots=True)
            if not _NUMBER.fullmatch(text[i:end]):
                raise ExprError(f"cannot read the number {text[i:end]!r}")
            out.append(("num", text[i:end]))
            i = end
            continue
        for p in _PUNCT:
            if text.startswith(p, i):
                out.append(("op", p))
                i += len(p)
                break
        else:
            end = _read_to_boundary(text, i, dots=False)
            if not _KEYWORD.fullmatch(text[i:end]):
                raise ExprError(f"cannot read {text[i:end]!r}")
            out.append(("name", text[i:end]))
            i = end
    return out


# --- parser ------------------------------------------------------------------------------------
# AST nodes are tuples: ("lit", v) ("num", text) ("ctx", name) ("prop", node, name) ("index", node, node)
# ("filter", node) ("not", node) ("and", l, r) ("or", l, r) ("cmp", op, l, r) ("call", name, args), and
# ("template", pieces) for a string template, whose pieces are literal text and expression nodes.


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
        self.i += 1
        if kind == "str":
            return ("lit", value)
        if kind == "num":
            return ("num", value)
        if kind == "op" and value == "(":
            node = self.expr()
            self.take("op", ")")
            return node
        if kind == "name":
            if value in ("true", "false", "null"):
                return ("lit", {"true": True, "false": False, "null": None}[value])
            if value in ("NaN", "Infinity"):
                return ("num", value)
            if self.at("("):
                return self.call(value)
            return ("ctx", value.lower())
        raise ExprError(f"unexpected {value!r}")

    def call(self, name: str) -> tuple:
        folded = name.lower()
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


# --- templates ---------------------------------------------------------------------------------
# A port of TemplateReader.ParseScalar (TemplateReader.cs lines 484 to 620) and of
# PipelineTemplateConverter.ConvertToIfCondition (lines 665 to 688). Nothing is stripped first.

_TRIM = " \t\n\r\v\f"  # the ASCII characters .NET's Trim and IsNullOrWhiteSpace remove


def _hidden(raw: str) -> str:
    # .NET's String.IndexOf(String) compares by culture, which skips characters such as a soft hyphen or a
    # zero-width joiner (Unicode format characters). Text where they could hide or reveal a ${{ is refused.
    return "".join(c for c in raw if unicodedata.category(c) != "Cf")


def segments(raw: str) -> list[tuple[int, int, str]] | None:
    """The ${{ }} segments of a scalar as ParseScalar finds them: (start, end, inner), with `end` one past
    the closing }}. A }} inside a quoted string does not close a segment. None when there is no ${{."""
    if _hidden(raw).count("${{") != raw.count("${{"):
        raise ExprError("${{ is split by a character GitHub's text search may skip")
    if "${{" not in raw:
        return None
    out, i = [], 0
    while (start := raw.find("${{", i)) >= 0:
        end, in_string = -1, False
        for j in range(start + 3, len(raw)):
            if raw[j] == "'":
                in_string = not in_string
            elif not in_string and raw[j] == "}" and raw[j - 1] == "}":
                end = j
                break
        if end < 0:
            raise ExprError("a ${{ is not closed")
        out.append((start, end + 1, raw[start + 3:end - 1]))
        i = end + 1
    return out


def _whole(segs: list[tuple[int, int, str]] | None, raw: str) -> str | None:
    """The inner text when one segment spans the whole scalar, else None."""
    if segs and len(segs) == 1 and segs[0][0] == 0 and segs[0][1] == len(raw):
        return segs[0][2]
    return None


def _expression_string(trimmed: str) -> str | None:
    """TemplateReader.IsExpressionString: the text of an expression that is only quoted strings, else None."""
    out, in_string = [], False
    for i, c in enumerate(trimmed):
        if c == "'":
            in_string = not in_string
            if in_string and i != 0:
                out.append(c)
        elif not in_string:
            return None
        else:
            out.append(c)
    return "".join(out)


def _blank(text: str) -> bool:
    """String.IsNullOrWhiteSpace, decided where Python and .NET agree on what whitespace is."""
    if text.strip(_TRIM) == "":
        return True
    if text.isspace():
        raise ExprError("the text is only whitespace that GitHub and this check may count differently")
    return False


def parse_if(raw: str) -> tuple:
    """The condition GitHub runs for the text of an `if:`.

    - text with no ${{ is the condition itself;
    - one ${{ }} that spans the whole text is its expression, except that an expression made only of
      quoted strings is read as text (ParseScalar), and that text is then the condition;
    - a condition that is empty or whitespace is success() (ConvertToIfCondition);
    - anything else is a string template: GitHub joins the literal text and the values with format(),
      so the condition is a string, truthy whenever the literal text outside the segments is not empty.
    """
    segs = segments(raw)
    inner = _whole(segs, raw)
    if segs is None:
        condition = raw
    elif inner is not None:
        node = parse(inner)
        condition = _expression_string(inner.strip(_TRIM))
        if condition is None:
            return node
    else:
        return _template(raw, segs)
    return ("call", "success", ()) if _blank(condition) else parse(condition)


def _template(raw: str, segs: list[tuple[int, int, str]]) -> tuple:
    pieces: list[Any] = []
    last = 0
    for start, end, inner in segs:
        if start > last:
            pieces.append(raw[last:start])
        pieces.append(parse(inner))
        last = end
    if last < len(raw):
        pieces.append(raw[last:])
    return ("template", tuple(pieces))


def template_parts(raw: str) -> list[tuple]:
    """The expressions inside a value that may hold ${{ }} templates (a `with:` or `outputs:` value)."""
    return [parse(inner) for _, _, inner in segments(raw) or []]


def whole_template(raw: str) -> tuple | None:
    """The expression when one ${{ }} spans the whole text, else None. (A whole expression made only of
    quoted strings reads as its text, which is the value that expression has, so no special case.)"""
    inner = _whole(segments(raw), raw)
    return None if inner is None else parse(inner)


# --- evaluation --------------------------------------------------------------------------------


def truth(v: Any) -> bool | None:
    """GitHub's truthiness of a value this module decides (EvaluationResult.IsFalsy); None when unknown."""
    if isinstance(v, Unknown):
        return v.truth
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v != ""
    if isinstance(v, Obj):
        return True
    return None


def text(v: Any) -> str | Unknown:
    """A value as GitHub's ConvertToString writes it, for the values whose text is exact."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (str, Unknown)):
        return v
    return Unknown("the text of a value this check does not print")


def _ascii(v: Any) -> bool:
    return isinstance(v, str) and v.isascii()


def equal(a: Any, b: Any) -> bool | Unknown:
    """GitHub's == (EvaluationResult.AbstractEqual) where this module decides it."""
    if isinstance(a, Unknown) or isinstance(b, Unknown):
        known, unk = (b, a) if isinstance(a, Unknown) else (a, b)
        if _ascii(known) and isinstance(unk, Unknown):
            k = known.upper()
            if unk.prefix is not None and not k.startswith(unk.prefix.upper()):
                return False
            if unk.not_prefix is not None and k.startswith(unk.not_prefix.upper()):
                return False
        return Unknown(f"compares {_why(a, b)}")
    if _ascii(a) and _ascii(b):
        return a.upper() == b.upper()
    if (a is None and b is None) or (isinstance(a, bool) and isinstance(b, bool)):
        return a == b
    return Unknown("compares values this check does not compare")


def _why(*vals: Any) -> str:
    return ", ".join(v.why for v in vals if isinstance(v, Unknown)) or "values"


@dataclass
class Context:
    """The contexts an expression reads (lower-case names) and the result of each status function."""

    contexts: dict[str, Any]
    status: dict[str, Any] = field(default_factory=dict)


def evaluate(node: tuple, ctx: Context) -> Any:
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "num":
        return Unknown(f"the number {node[1]}")
    if kind == "ctx":
        if node[1] in ctx.contexts:
            return ctx.contexts[node[1]]
        return Unknown(f"the {node[1]} context")
    if kind == "prop":
        return _member(evaluate(node[1], ctx), node[2])
    if kind == "index":
        key = evaluate(node[2], ctx)
        if isinstance(key, str):
            return _member(evaluate(node[1], ctx), key)
        return Unknown("an index that is not text")
    if kind == "filter":
        return Unknown("an object filter")
    if kind == "not":
        t = truth(evaluate(node[1], ctx))
        return Unknown("a negation") if t is None else not t
    if kind == "and":
        left = evaluate(node[1], ctx)
        t = truth(left)
        if t is False:
            return left
        right = evaluate(node[2], ctx)
        if t is True:
            return right
        return Unknown(f"{_why(left)} && ...", False if truth(right) is False else None)
    if kind == "or":
        left = evaluate(node[1], ctx)
        t = truth(left)
        if t is True:
            return left
        right = evaluate(node[2], ctx)
        if t is False:
            return right
        return Unknown(f"{_why(left)} || ...", True if truth(right) is True else None)
    if kind == "cmp":
        if node[1] not in ("==", "!="):
            return Unknown("an ordering")
        eq = equal(evaluate(node[2], ctx), evaluate(node[3], ctx))
        if isinstance(eq, Unknown) or node[1] == "==":
            return eq
        return not eq
    if kind == "template":
        # format() keeps the literal text, so the string is truthy when that text is not empty.
        literal = "".join(p for p in node[1] if isinstance(p, str))
        return Unknown("a string template", True if literal else None)
    if kind == "call":
        name = node[1]
        if name in STATUS_FUNCTIONS:
            return ctx.status.get(name, Unknown(f"{name}()"))
        if name == "startswith":
            return _starts(evaluate(node[2][0], ctx), evaluate(node[2][1], ctx))
        return Unknown(f"{name}()")
    raise ExprError(f"unknown node {kind}")


def _starts(s: Any, part: Any) -> bool | Unknown:
    """startsWith (StartsWith.cs) over two ASCII strings, or a string known only by a prefix."""
    if not _ascii(part):
        return Unknown("startsWith of a value that is not ASCII text")
    p = part.upper()
    if _ascii(s):
        return s.upper().startswith(p)
    if not isinstance(s, Unknown):
        return Unknown("startsWith of a value that is not ASCII text")
    if s.prefix is not None:
        known = s.prefix.upper()
        if known.startswith(p):
            return True
        if not p.startswith(known):
            return False
    if s.not_prefix is not None and p.startswith(s.not_prefix.upper()):
        return False
    return Unknown(f"startsWith of {s.why}")


def _member(base: Any, name: str) -> Any:
    if isinstance(base, Unknown):
        return Unknown(f"{base.why}.{name}")
    if isinstance(base, Obj):
        return base.get(name)
    return None


# --- references --------------------------------------------------------------------------------


def references(node: tuple) -> list[tuple[str, ...]]:
    """Every context path the expression reads, as far as its literal ASCII property names reach,
    and ("()", name) for each status or file function it calls."""
    out: list[tuple[str, ...]] = []

    def chain(n: tuple) -> tuple[str, ...] | None:
        if n[0] == "ctx":
            return (n[1],)
        if n[0] == "prop":
            base = chain(n[1])
            return None if base is None else (*base, n[2].lower())
        if n[0] == "index":
            base = chain(n[1])
            walk(n[2])
            # A literal ASCII key extends the path; any other key reads the whole base.
            if base is not None and n[2][0] == "lit" and _ascii(n[2][1]):
                return (*base, n[2][1].lower())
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
        if kind in ("lit", "num"):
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
        elif kind == "template":
            for p in n[1]:
                if not isinstance(p, str):
                    walk(p)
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


def render(node: tuple) -> str:
    """The expression an AST node stands for: parse(render(node)) == node."""
    kind = node[0]
    if kind == "lit":
        v = node[1]
        if isinstance(v, str):
            return "'" + v.replace("'", "''") + "'"
        if v is None:
            return "null"
        return "true" if v else "false"
    if kind in ("num", "ctx"):
        return node[1]
    if kind == "prop":
        return f"{_postfix_base(node[1])}.{node[2]}"
    if kind == "index":
        return f"{_postfix_base(node[1])}[{render(node[2])}]"
    if kind == "filter":
        return f"{_postfix_base(node[1])}.*"
    if kind == "template":
        # The format() call GitHub builds for a string template (ParseScalar lines 595 to 619).
        fmt, args = "", []
        for p in node[1]:
            if isinstance(p, str):
                fmt += p.replace("'", "''").replace("{", "{{").replace("}", "}}")
            else:
                fmt += "{" + str(len(args)) + "}"
                args.append(render(p))
        return f"format('{fmt}', {', '.join(args)})"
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
    return render(node) if node[0] in ("ctx", "prop", "index", "call", "filter", "lit") else f"({render(node)})"
