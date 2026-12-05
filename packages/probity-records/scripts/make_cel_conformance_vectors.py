"""Write ``vectors/shared/cel_conformance.json``: the CEL conformance suite, cut to the grant environment.

Two steps. ``cut <clone of cel-expr/cel-conformance> [out.json]`` needs only the standard library and writes the file
without answers. ``record <file>`` runs both twins (the locked environment and node installed) and adds each twin's answer
and the class of the pair to every case, in place. Both run from the repository root. The clone must be at
``PINNED_COMMIT``; the script refuses any other, so the committed file names the source it was cut from. The suite's
``tests/simple/testdata/*.textproto`` files are parsed with a small generic reader (the cel.expr protos are not
compiled), and each test the grant environment can state becomes one ``holds`` question over the variables a condition
may name (``value``, ``args``, ``tool``, ``ctx``), all null:

* a test with an expected value ``E`` becomes ``(expr) == E``, with ``type(expr) == type(E)`` first when ``E`` is a scalar,
  and is expected to hold;
* a test whose expected result is an evaluation error becomes ``[(expr)].size() == 1``, expected not to hold: a list that
  holds an error is an error, so a twin that returns ANY value shows up, which the plain expression would hide.

Every other test is excluded and counted by its reason. The file records what each twin answers to every case and the
class of the pair; ``tests/test_cel_conformance.py`` and ``test/cel-conformance.test.ts`` hold each twin to its recorded
answer, and the Python test holds the file's classes to the answers, so a twin that changes any answer, and a split that
closes, show as a red test until the file is regenerated.
"""

from __future__ import annotations

import json
import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SOURCE = "https://github.com/cel-expr/cel-conformance"
PINNED_COMMIT = "549243b8796f7256d9a454c07c5faf0de220d850"
DATA = "tests/simple/testdata"
VARIABLES = {"value", "args", "tool", "ctx"}

_TOKEN = re.compile(
    r"""\s+|\#[^\n]*|(?P<str>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?P<num>[-+]?(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?[fF]?))
    |(?P<ident>-?[A-Za-z_][A-Za-z_0-9]*)|(?P<ext>\[[^\]]*\](?=\s*[{:]))|(?P<punct>[{}\[\]:,;<>])""",
    re.VERBOSE,
)
_SIMPLE = {
    "n": 10,
    "r": 13,
    "t": 9,
    "a": 7,
    "b": 8,
    "f": 12,
    "v": 11,
    "\\": 92,
    "'": 39,
    '"': 34,
    "?": 63,
}


def _unescape(literal: str) -> bytes:
    body, out, i = literal[1:-1], bytearray(), 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode()
            i += 1
        elif body[i + 1] in _SIMPLE:
            out.append(_SIMPLE[body[i + 1]])
            i += 2
        elif body[i + 1] in "xX":
            m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 :])
            assert m
            out.append(int(m.group(), 16))
            i += 2 + len(m.group())
        elif body[i + 1] in "uU":
            n = 4 if body[i + 1] == "u" else 8
            out += chr(int(body[i + 2 : i + 2 + n], 16)).encode(
                "utf-8", "surrogatepass"
            )
            i += 2 + n
        else:
            m = re.match(r"[0-7]{1,3}", body[i + 1 :])
            assert m, literal
            out.append(int(m.group(), 8))
            i += 1 + len(m.group())
    return bytes(out)


def tokens(text: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            raise ValueError(f"cannot read textproto at {text[pos : pos + 40]!r}")
        pos = m.end()
        if m.lastgroup:
            out.append((m.lastgroup, m.group()))
    return out


def parse_message(
    toks: list[tuple[str, str]], at: int, closer: str | None
) -> tuple[list[tuple[str, Any]], int]:
    """The fields of a message as (name, value) pairs in order; a scalar is a str (ident), int, float, bytes (string
    literals, adjacent ones joined) and a message is a list of pairs."""
    fields: list[tuple[str, Any]] = []
    while at < len(toks):
        kind, text = toks[at]
        if closer and text == closer:
            return fields, at + 1
        if text in ",;":
            at += 1
            continue
        assert kind in ("ident", "ext"), (kind, text)
        name = text
        at += 1
        if toks[at][1] == ":":
            at += 1
        value, at = parse_value(toks, at)
        fields.append((name, value))
    assert closer is None
    return fields, at


def parse_value(toks: list[tuple[str, str]], at: int) -> tuple[Any, int]:
    kind, text = toks[at]
    if text in "{<" and kind == "punct":
        return parse_message(toks, at + 1, "}" if text == "{" else ">")
    if text == "[" and kind == "punct":
        items, at = [], at + 1
        while toks[at][1] != "]":
            if toks[at][1] == ",":
                at += 1
                continue
            item, at = parse_value(toks, at)
            items.append(item)
        return ("list", items), at + 1
    if kind == "str":
        joined = b""
        while at < len(toks) and toks[at][0] == "str":
            joined += _unescape(toks[at][1])
            at += 1
        return joined, at
    if kind == "num":
        t = text.rstrip("fF") if not text.lower().startswith(("0x", "-0x")) else text
        try:
            return int(t, 0), at + 1
        except ValueError:
            return float(t), at + 1
    if kind == "ident":
        low = text.lower()
        if low.lstrip("-") in ("inf", "infinity", "nan"):
            return float(low), at + 1
        return text, at + 1
    raise ValueError(f"unexpected {text!r}")


def get(fields: list[tuple[str, Any]], name: str) -> list[Any]:
    return [v for k, v in fields if k == name]


class Unstatable(Exception):
    """A value the grant environment cannot write as a CEL literal; the message is the exclusion reason."""


def literal(msg: list[tuple[str, Any]]) -> tuple[str, bool]:
    """The CEL literal of a conformance Value message, and whether it is a scalar."""
    ((kind, val),) = msg
    if kind == "int64_value":
        return (f"({val})" if val < 0 else str(val)), True
    if kind == "uint64_value":
        return f"{val}u", True
    if kind == "double_value":
        if math.isnan(val) or math.isinf(val):
            raise Unstatable("a non-finite double has no literal")
        text = repr(float(val))
        return (f"({text})" if val < 0 or text.startswith("-") else text), True
    if kind == "bool_value":
        return ("true" if val == "true" or val is True else "false"), True
    if kind == "null_value":
        return "null", True
    if kind == "string_value":
        try:
            return _string(val.decode("utf-8")), True
        except UnicodeDecodeError as exc:
            raise Unstatable("a string that is not UTF-8") from exc
    if kind == "bytes_value":
        return 'b"' + "".join(f"\\x{b:02x}" for b in val) + '"', True
    if kind == "list_value":
        return "[" + ", ".join(literal(v)[0] for v in get(val, "values")) + "]", False
    if kind == "map_value":
        parts = []
        for entry in get(val, "entries"):
            key, value = get(entry, "key")[0], get(entry, "value")[0]
            parts.append(f"{literal(key)[0]}: {literal(value)[0]}")
        return "{" + ", ".join(parts) + "}", False
    raise Unstatable(f"an expected {kind}")


def _string(text: str) -> str:
    esc = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return (
        '"'
        + "".join(
            esc.get(c, f"\\u{ord(c):04x}" if ord(c) < 32 or ord(c) == 127 else c)
            for c in text
        )
        + '"'
    )


def case(test: list[tuple[str, Any]]) -> dict[str, Any]:
    """The vector of one conformance test, or Unstatable."""
    for field, why in (
        ("container", "a container"),
        ("type_env", "a type environment"),
        ("bindings", "variable bindings"),
        ("check_only", "a check-only test"),
        ("disable_macros", "macros off"),
        ("locals", "local bindings"),
    ):
        if get(test, field):
            raise Unstatable(why)
    expr = get(test, "expr")[0].decode("utf-8")
    if get(test, "eval_error") or get(test, "any_eval_errors"):
        return {
            "expr": f"[({expr})].size() == 1",
            "expected": False,
            "spec": "evaluation error",
        }
    if get(test, "unknown") or get(test, "any_unknowns"):
        raise Unstatable("an unknown result")
    values = get(test, "value")
    if len(values) != 1:
        raise Unstatable(
            "a typed result or no value" if not values else "several values"
        )
    text, scalar = literal(values[0])
    compare = (
        f"type({expr}) == type({text}) && ({expr}) == {text}"
        if scalar and text != "null"
        else f"({expr}) == {text}"
    )
    return {"expr": compare, "expected": True, "spec": "value"}


def answer(cases: list[dict[str, Any]]) -> None:
    """Record each twin's answer (``python``, ``ts``) and the class of the pair: ``agree`` (both give the specification's
    answer), ``outside`` (both give the same answer, not the specification's: a function or form the grant environment
    does not enable, which both refuse) or ``split`` (the twins differ: a condition one verifier admits and the other
    refuses). Needs both engines, so it runs where the locked environment and node are installed."""
    from probity_records.celexpr import holds

    node = Path(__file__).resolve().parents[3] / "node" / "probity-records-verify"
    asked = json.dumps([{"id": c["id"], "expr": c["expr"]} for c in cases])
    ts = json.loads(
        subprocess.run(
            ["node", "test/cel-answers.ts"],
            cwd=node,
            input=asked,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    for c in cases:
        c["python"], c["ts"] = holds(c["expr"], {}), ts[c["id"]]
        c["class"] = (
            "split"
            if c["python"] != c["ts"]
            else "agree"
            if c["python"] == c["expected"]
            else "outside"
        )


def main(clone: Path, out: Path | None) -> None:
    head = subprocess.run(
        ["git", "-C", str(clone), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if head != PINNED_COMMIT:
        raise SystemExit(f"{clone} is at {head}, not the pinned {PINNED_COMMIT}")
    cases: list[dict[str, Any]] = []
    excluded: Counter[str] = Counter()
    files: dict[str, int] = {}
    for path in sorted((clone / DATA).glob("*.textproto")):
        fields, _ = parse_message(tokens(path.read_text(encoding="utf-8")), 0, None)
        kept = 0
        for section in get(fields, "section"):
            for test in get(section, "test"):
                name = get(test, "name")[0].decode()
                try:
                    built = case(test)
                except Unstatable as why:
                    excluded[f"{path.name}: {why}"] += 1
                    continue
                built["disableCheck"] = bool(get(test, "disable_check"))
                built["id"] = f"{path.stem}/{get(section, 'name')[0].decode()}/{name}"
                cases.append(built)
                kept += 1
        files[path.name] = kept
    document = {
        "about": "cel-expr/cel-conformance simple tests cut to the grant environment (scripts/make_cel_conformance_vectors.py)",
        "source": SOURCE,
        "commit": PINNED_COMMIT,
        "kept": files,
        "excluded": dict(sorted(excluded.items())),
        "cases": cases,
    }
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    (
        out
        or Path(__file__).resolve().parents[1]
        / "vectors"
        / "shared"
        / "cel_conformance.json"
    ).write_text(text)
    print(f"{len(cases)} cases, {sum(excluded.values())} excluded")


def record(path: Path) -> None:
    """Add each twin's answer and the class to every case of the file ``cut`` wrote, in place."""
    document = json.loads(path.read_text())
    answer(document["cases"])
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    for kind, n in sorted(Counter(c["class"] for c in document["cases"]).items()):
        print(f"CEL_CLASS {kind} {n}")


if __name__ == "__main__":
    if sys.argv[1] == "cut":
        main(Path(sys.argv[2]), Path(sys.argv[3]) if len(sys.argv) > 3 else None)
    elif sys.argv[1] == "record":
        record(Path(sys.argv[2]))
    else:
        raise SystemExit(
            "usage: make_cel_conformance_vectors.py cut <clone> [out] | record <file>"
        )
