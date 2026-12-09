"""A grant's subpath constraint reads a path by one grammar, in both languages: ``grammar/subpath.json``.

The accepted language: a slash, then any characters except the C0 and C1 controls with DEL and the characters a
platform's trim or split reads as white space. These tests state that language three ways and hold both readers to it:
the refused set is derived here from the Unicode database (independent of the reader's pattern) and compared with the
pattern code point by code point; a property over generated paths says a path is admitted exactly when it starts with a
slash, holds no refused character and normalises inside the root; and the TypeScript twin judges every generated value
and every narrowing pair as Python does.
"""

from __future__ import annotations

import json
import posixpath
import subprocess
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from probity_records import constraints

PACKAGE = Path(__file__).resolve().parents[1]
TWIN = PACKAGE.parents[1] / "node" / "probity-records-verify" / "src" / "verify.ts"
GRAMMAR = PACKAGE / "grammar" / "subpath.json"
LAST = 0x10FFFF
#: The refused set, from the Unicode database: every control (category Cc), every character ``str.isspace`` reads as
#: white space (the Unicode White_Space property, with U+001C to U+001F, which are controls too) and U+FEFF, which
#: ECMAScript's trim removes. Written out, it is the class of ``grammar/subpath.json``.
REFUSED = frozenset(
    cp for cp in range(LAST + 1)
    if unicodedata.category(chr(cp)) == "Cc" or chr(cp).isspace() or cp == 0xFEFF
)  # fmt: skip
ROOTS = ("/", "/srv/data", "/srv/data/", "//srv", "/srv/da ta", "/srv/café")


def subpath(root: str) -> dict[str, Any]:
    return {"type": "subpath", "root": root}


def inside(path: str, root: str) -> bool:
    """The containment rule of a path the grammar accepts: its normal form is the root or under it."""
    base = root.rstrip("/") or "/"
    norm = posixpath.normpath(path)
    return norm == base or norm.startswith(base if base == "/" else base + "/")


def admitted(root: str, path: object) -> bool:
    """The accepted language, stated without the reader's pattern."""
    return (isinstance(path, str) and path.startswith("/") and not any(ord(ch) in REFUSED for ch in path)
            and inside(path, root))  # fmt: skip


def test_the_refused_set_is_written_out_exactly() -> None:
    expected = {*range(0x21), *range(0x7F, 0xA1), 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F,
                0x205F, 0x3000, 0xFEFF}  # fmt: skip
    assert expected == REFUSED
    assert json.loads(GRAMMAR.read_text())["productions"]["value"]["pattern"] == constraints.SUBPATH.pattern


@pytest.mark.parametrize("where", ["lead", "middle", "tail"])
def test_every_code_point_is_refused_exactly_when_the_set_holds_it(where: str) -> None:
    """Each of the 1,114,112 code points (lone surrogates too) after the slash, inside a segment and at the end."""
    shape = {"lead": "/{}srv/data/a", "middle": "/srv/data/a{}b", "tail": "/srv/data/a{}"}[where]
    root = subpath("/")
    wrong = [hex(cp) for cp in range(LAST + 1)
             if constraints._check_subpath(root, shape.format(chr(cp))) == (cp in REFUSED)]  # fmt: skip
    assert wrong == []


_REFUSED_TEXT = st.sampled_from(sorted(chr(cp) for cp in REFUSED))
_PATH_TEXT = st.sampled_from(["/", "srv", "data", "a.md", ".", "..", "q3", "café", "\u200b", "\U0001f600", "x"])
_SEGMENTS = st.lists(st.one_of(_PATH_TEXT, _REFUSED_TEXT, st.text(max_size=4)), max_size=12)


@settings(max_examples=3000, deadline=None)
@given(root=st.sampled_from(ROOTS), lead=st.sampled_from(["/", "", "//", " /", "\t/"]), parts=_SEGMENTS)
def test_a_path_is_admitted_exactly_when_the_accepted_language_holds_it(root: str, lead: str, parts: list[str]) -> None:
    path = lead + "".join(parts)
    assert constraints.check(subpath(root), path) is admitted(root, path), (root, path)


@settings(max_examples=1500, deadline=None)
@given(root=st.sampled_from(ROOTS), path=st.text())
def test_any_text_is_admitted_exactly_when_the_accepted_language_holds_it(root: str, path: str) -> None:
    assert constraints.check(subpath(root), path) is admitted(root, path)
    assert constraints.check(subpath(root), "/srv/data/" + path) is admitted(root, "/srv/data/" + path)


@pytest.mark.parametrize("value", [None, 1, 1.5, True, [], {}, ["/srv/data"], b"/srv/data"])
def test_a_value_that_is_not_text_is_not_a_path(value: object) -> None:
    assert constraints.check(subpath("/"), value) is False


@pytest.mark.parametrize("child", ["/srv/data/a ", "/srv/data/a\t", "/srv/data/ ", "/srv/data/a﻿"])
def test_a_child_root_the_parent_refuses_does_not_narrow(child: str) -> None:
    assert not constraints.narrows(subpath(child), subpath("/srv/data"))
    assert constraints.narrows(subpath("/srv/data/a"), subpath("/srv/data"))


# ---- the TypeScript twin judges every value and every narrowing pair as Python does ---------------------------------

_JUDGE = """
import(process.argv[1]).then((m) => {
  const { values, roots, pairs } = JSON.parse(require("node:fs").readFileSync(process.argv[2], "utf8"));
  const run = (f) => { try { return f(); } catch (e) { return "RAISED:" + e.constructor.name; } };
  const checks = values.map((v) => roots.map((root) => run(() => m.check({ type: "subpath", root }, v))));
  const narrows = pairs.map(([c, p]) => run(() => m.narrows({ type: "subpath", root: c }, { type: "subpath", root: p })));
  require("node:fs").writeFileSync(process.argv[3], JSON.stringify({ pattern: m.SUBPATH, checks, narrows }));
});
"""
_SHAPES = ("/{}", "/srv/data/a{}", "/srv/data/{}b", "/{}srv/data")
_SPECIAL = (0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xFEFF, 0xFFFE, 0xFFFF, 0x10000, 0x1F600, 0x10FFFF)
_STRUCTURE = ("", "/", "//", "///", "//srv", "//srv/x", "///srv", "/srv//data/a", "/srv/data/.", "/srv/data/..",
              "/srv/./data", "/./srv/data", "/srv/data/a/../../data/b", "/srv/data/../../..", "srv/data", "./srv",
              "/srv/data/a/", "/srv/database", "/SRV/DATA", "/srv/da ta/x", "/srv/café/x",
              "/srv/café/x")  # fmt: skip


def _run(f: Any) -> Any:
    try:
        return f()
    except Exception as exc:  # noqa: BLE001 - a raise is itself the finding
        return f"RAISED:{type(exc).__name__}"


def _values() -> list[Any]:
    points = [*range(0x3100), *_SPECIAL]
    return [*_STRUCTURE, *(shape.format(chr(cp)) for cp in points for shape in _SHAPES), None, 1, True, [], {}]


@pytest.fixture(scope="module")
def judged(tmp_path_factory: pytest.TempPathFactory) -> tuple[list[Any], list[list[str]], dict[str, Any]]:
    values = _values()
    pairs = [[c, p] for c in (*ROOTS, *_STRUCTURE[:12], "/srv/data/a ") for p in ROOTS]
    work = tmp_path_factory.mktemp("subpath")
    (work / "in.json").write_text(json.dumps({"values": values, "roots": list(ROOTS), "pairs": pairs}))
    done = subprocess.run(["node", "-e", _JUDGE, str(TWIN), str(work / "in.json"), str(work / "out.json")],
                          capture_output=True, text=True, check=False)  # fmt: skip
    assert done.returncode == 0, f"the TypeScript twin did not run: {done.stderr[-800:]}"
    return values, pairs, json.loads((work / "out.json").read_text())


def test_the_twin_holds_the_grammar_pattern(judged: tuple[list[Any], list[list[str]], dict[str, Any]]) -> None:
    assert judged[2]["pattern"] == constraints.SUBPATH.pattern


def test_both_readers_give_every_value_one_verdict(judged: tuple[list[Any], list[list[str]], dict[str, Any]]) -> None:
    values, _, twin = judged
    assert len(values) > 50_000
    differ = []
    for value, theirs in zip(values, twin["checks"], strict=True):
        ours = [_run(lambda r=r, value=value: constraints.check(subpath(r), value)) for r in ROOTS]
        if ours != theirs:
            differ.append((value, ours, theirs))
        assert ours == [admitted(r, value) for r in ROOTS], value
    assert differ == []


def test_both_readers_narrow_every_pair_alike(judged: tuple[list[Any], list[list[str]], dict[str, Any]]) -> None:
    _, pairs, twin = judged
    ours = [_run(lambda c=c, p=p: constraints.narrows(subpath(c), subpath(p))) for c, p in pairs]
    assert ours == twin["narrows"]
