"""Every list of cases under ``vectors/shared`` names each case by a key no other case in the list uses.

A repeated id makes a failing case ambiguous in both twins' reports (the TypeScript runner names a test by
``id description``, and ``node:test`` accepts two tests of one name), and a fix that renumbers one of two cases
can silently drop the other.

``vectors/case_lists.json`` is the one table both twins read. It classifies every list the walk finds in every
shared file: a CASE LIST (members are objects, each carrying the table's key, a string no other member carries)
or NOT A CASE LIST (keys, entries, stages, tuples). The walk recurses through every object level and stops at a
list, so a list added anywhere in a file is unclassified until the table says what it is, and a table entry whose
list is gone fails too. The functions return stable problem codes and never assert; the attacks in
``vectors/case_list_attacks.json`` (inputs and the exact codes expected) run in both twins, so the two checks
are held to the same answers rather than assumed to agree. The TypeScript twin is
``node/probity-records-verify/test/case-lists.ts`` and ``case-lists.test.ts``.

What makes the twins agree on every file they read (the corpus, the table and the attack file go through the one
strict loader, ``parse``):

* One number model: every JSON number is read as an IEEE double, as JavaScript does (``parse_int=float``), so a
  5000-digit integer loads in both and ``1e400`` is infinity in both. No number value is compared.
* A depth cap: more than ``MAX_DEPTH`` (128) nested containers, the top-level one counting 1, raises. The count
  is iterative and runs after the parse, so neither twin's own stack decides the verdict.
* Path text is ASCII: every UTF-16 code unit from U+007F is written as a lower-case ``\\uXXXX`` escape.
* One sort order: every sort that orders codes is by UTF-16 code unit, which is JavaScript's own.
* A file name that is not UTF-8 fails the load: Python and Node list such a name differently.

Not detected by either twin: a repeated member name inside one JSON object (``json.loads`` and ``JSON.parse``
both keep the last). The vector files are written by ``json.dumps`` from a dict, which cannot emit one.
"""

from __future__ import annotations

import copy
import json
import math
import os
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import cast

import pytest

VECTORS = Path(__file__).resolve().parents[1] / "vectors"
SHARED = VECTORS / "shared"
TABLE = VECTORS / "case_lists.json"
ATTACKS = VECTORS / "case_list_attacks.json"

ListPath = tuple[str, ...]

# U+FF61 sorts before U+1F600 by code point and after it by UTF-16 code unit (U+1F600 is the pair D83D DE00).
FF61 = "\N{HALFWIDTH IDEOGRAPHIC FULL STOP}"
GRIN = "\N{GRINNING FACE}"


MAX_DEPTH = 128


def utf16_key(text: str) -> bytes:
    """A sort key that orders strings by UTF-16 code unit, JavaScript's own order. Python's default order is by
    code point, which puts U+FF61 before U+1F600 where JavaScript puts it after (the pair D83D DE00 is lower)."""
    return text.encode("utf-16-be", "surrogatepass")


def path_text(path: ListPath) -> str:
    """A path as compact ASCII JSON, the form both twins put in a problem code: every code unit from U+007F is a
    lower-case escape, so a lone surrogate, DEL and a pair read the same in both."""
    return json.dumps(list(path), separators=(",", ":"), ensure_ascii=True)


def _refuse_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _check_depth(document: object) -> None:
    """Raise when the document nests more than MAX_DEPTH containers (the top-level one is 1). Iterative, and it
    runs after the parse: Python's parser and walk run out of stack near depth 1000, and the TypeScript walk
    near 10000, so without a cap the twins would disagree on a file between those depths."""
    stack: list[tuple[object, int]] = [(document, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: Iterable[object] = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > MAX_DEPTH:
            raise ValueError(f"nested more than {MAX_DEPTH} containers deep")
        stack.extend((c, depth + 1) for c in children if isinstance(c, (dict, list)))


def parse(raw: bytes) -> object:
    """The one strict loader of every file both twins read. Strict UTF-8, no byte-order mark (json.loads
    refuses it), no NaN or Infinity, every number an IEEE double, at most MAX_DEPTH nested containers: the same
    input set the TypeScript twin's TextDecoder (fatal, ignoreBOM) and JSON.parse accept."""
    document = json.loads(
        raw.decode("utf-8"), parse_int=float, parse_constant=_refuse_constant
    )
    _check_depth(document)
    return document


def load_documents(directory: Path) -> dict[str, object]:
    """Every file of a vector directory by name; anything that is not a ``.json`` file is a failure, not a skip."""
    names = os.listdir(directory)
    for name in names:
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(f"{name!r} is not a UTF-8 file name") from None
    documents: dict[str, object] = {}
    for name in sorted(names, key=utf16_key):
        path = directory / name
        if not path.is_file() or not name.endswith(".json"):
            raise ValueError(f"{name} is not a .json file")
        documents[name] = parse(path.read_bytes())
    return documents


def load_json(path: Path) -> object:
    """One file, through the same loader as every other: the table and the attack file."""
    return parse(path.read_bytes())


def walk_lists(
    document: object, path: ListPath = ()
) -> list[tuple[ListPath, list[object]]]:
    """Every list of a document with its path: the document itself if it is a list, else the lists found through
    object members at any depth. The walk never enters a list, so lists inside a case are not lists of the file."""
    if isinstance(document, list):
        return [(path, document)]
    found: list[tuple[ListPath, list[object]]] = []
    if isinstance(document, dict):
        # Member names in UTF-16 code unit order, which is JavaScript's own sort: neither runtime's iteration
        # order (Python keeps file order, JavaScript puts integer-like names first) decides the order of codes.
        for name in sorted(document, key=utf16_key):
            found.extend(walk_lists(document[name], (*path, name)))
    return found


def check_case_list(members: list[object], key: str) -> list[str]:
    """Problem codes of one case list: empty, a member that is not an object, a member without the key (a
    failure for every member, never a skip), a key that is not a string, a key another member already uses."""
    if not members:
        return ["empty"]
    problems: list[str] = []
    first: dict[str, int] = {}
    for n, member in enumerate(members):
        if not isinstance(member, dict):
            problems.append(f"not_object:{n}")
        elif key not in member:
            problems.append(f"missing_key:{n}")
        elif not isinstance(member[key], str):
            problems.append(f"key_not_string:{n}")
        else:
            value = member[key]
            if value in first:
                problems.append(f"duplicate_key:{first[value]}:{n}")
            else:
                first[value] = n
    return problems


def _entry_ok(entry: object, fields: set[str]) -> bool:
    if not isinstance(entry, dict) or set(entry) != fields:
        return False
    file, path = entry["file"], entry["path"]
    if not isinstance(file, str) or not file.endswith(".json") or "/" in file:
        return False
    if not isinstance(path, list) or not all(isinstance(p, str) for p in path):
        return False
    return "key" not in fields or (isinstance(entry["key"], str) and entry["key"] != "")


def check_table(table: object) -> list[str]:
    """Problem codes of the table: its shape, each entry's shape (no extra or missing member), and an entry
    named twice, in either list or across both."""
    if not isinstance(table, dict) or set(table) != {"cases", "not_cases"}:
        return ["table:shape"]
    if not isinstance(table["cases"], list) or not isinstance(table["not_cases"], list):
        return ["table:shape"]
    problems: list[str] = []
    seen: set[tuple[str, ListPath]] = set()
    for which, fields in (
        ("cases", {"file", "path", "key"}),
        ("not_cases", {"file", "path"}),
    ):
        for n, entry in enumerate(table[which]):
            if not _entry_ok(entry, fields):
                problems.append(f"table:bad_entry:{which}:{n}")
                continue
            ident = (entry["file"], tuple(entry["path"]))
            if ident in seen:
                problems.append(f"table:duplicate:{ident[0]}:{path_text(ident[1])}")
            seen.add(ident)
    return problems


def check_document(name: str, document: object, table: object) -> list[str]:
    """Problem codes of one file: a list the table does not classify, a case list that fails its check, a table
    entry for this file whose list the walk did not find."""
    bad = check_table(table)
    if bad:
        return bad
    classified = cast("dict[str, list[dict[str, object]]]", table)
    case_keys = {
        tuple(cast("list[str]", e["path"])): cast("str", e["key"])
        for e in classified["cases"]
        if e["file"] == name
    }
    not_cases = list(
        dict.fromkeys(
            tuple(cast("list[str]", e["path"]))
            for e in classified["not_cases"]
            if e["file"] == name
        )
    )
    problems: list[str] = []
    found: set[ListPath] = set()
    for path, members in walk_lists(document):
        found.add(path)
        if path in case_keys:
            problems.extend(
                f"{path_text(path)} {p}"
                for p in check_case_list(members, case_keys[path])
            )
        elif path not in not_cases:
            problems.append(f"unclassified:{path_text(path)}")
    for path in [*case_keys, *not_cases]:
        if path not in found:
            problems.append(f"not_found:{path_text(path)}")
    return problems


def check_corpus(documents: dict[str, object], table: object) -> list[str]:
    """Problem codes of a whole directory: the table's own, each file's, and a table file the directory lacks."""
    bad = check_table(table)
    if bad:
        return bad
    classified = cast("dict[str, list[dict[str, object]]]", table)
    problems: list[str] = []
    for name in sorted(documents, key=utf16_key):
        problems.extend(
            f"{name} {p}" for p in check_document(name, documents[name], table)
        )
    listed = sorted(
        {
            cast("str", e["file"])
            for e in [*classified["cases"], *classified["not_cases"]]
        },
        key=utf16_key,
    )
    problems.extend(f"{name} absent" for name in listed if name not in documents)
    return problems


ATTACK_SET = cast("dict[str, list[dict[str, object]]]", load_json(ATTACKS))


def test_the_attack_file_is_read_whole() -> None:
    assert {k: len(v) for k, v in ATTACK_SET.items()} == {
        "case_lists": 23,
        "documents": 25,
        "tables": 17,
        "corpora": 4,
    }
    families = {
        cast("str", a["family"]) for section in ATTACK_SET.values() for a in section
    }
    assert {"A1", "A2", "A3", "A4", "A5", "A7", "A8", "A9", "A10"} <= families
    for section in ATTACK_SET.values():
        assert check_case_list(cast("list[object]", section), "id") == [], (
            "attack ids are unique and present"
        )


@pytest.mark.parametrize(
    "attack", ATTACK_SET["case_lists"], ids=lambda a: cast("str", a["id"])
)
def test_case_list_attacks(attack: dict[str, object]) -> None:
    got = check_case_list(
        cast("list[object]", attack["members"]), cast("str", attack["key"])
    )
    assert got == attack["expected"], attack["description"]


@pytest.mark.parametrize(
    "attack", ATTACK_SET["documents"], ids=lambda a: cast("str", a["id"])
)
def test_document_attacks(attack: dict[str, object]) -> None:
    got = check_document(
        cast("str", attack["name"]), attack["document"], attack["table"]
    )
    assert got == attack["expected"], attack["description"]


@pytest.mark.parametrize(
    "attack", ATTACK_SET["tables"], ids=lambda a: cast("str", a["id"])
)
def test_table_attacks(attack: dict[str, object]) -> None:
    assert check_table(attack["table"]) == attack["expected"], attack["description"]


@pytest.mark.parametrize(
    "attack", ATTACK_SET["corpora"], ids=lambda a: cast("str", a["id"])
)
def test_corpus_attacks(attack: dict[str, object]) -> None:
    got = check_corpus(cast("dict[str, object]", attack["documents"]), attack["table"])
    assert got == attack["expected"], attack["description"]


def test_the_old_check_missed_the_ids_stripped_list() -> None:
    """The check this one replaces read only lists in which some member carried an id: a list with every id
    removed returned nothing and passed. It is refused now, for every member."""
    assert check_case_list([{"x": 1}, {"x": 1}], "id") == [
        "missing_key:0",
        "missing_key:1",
    ]


# Loader attacks: bytes and files the strict read must fail, each in a directory of its own.


def _directory(tmp_path: Path, files: dict[str, bytes]) -> Path:
    for name, raw in files.items():
        (tmp_path / name).write_bytes(raw)
    return tmp_path


def test_a_file_that_is_not_utf8_fails_the_load(tmp_path: Path) -> None:
    with pytest.raises(UnicodeDecodeError):
        load_documents(_directory(tmp_path, {"a.json": b'[{"id":"\xff"}]'}))


def test_encoded_surrogates_in_a_file_fail_the_load(tmp_path: Path) -> None:
    """ED A0 80 is U+D800 written as three UTF-8 style bytes: not UTF-8, so the load fails in both twins."""
    with pytest.raises(UnicodeDecodeError):
        load_documents(_directory(tmp_path, {"a.json": b'[{"id":"\xed\xa0\x80"}]'}))


def test_a_byte_order_mark_fails_the_load(tmp_path: Path) -> None:
    with pytest.raises(json.JSONDecodeError):
        load_documents(_directory(tmp_path, {"a.json": b'\xef\xbb\xbf[{"id":"a"}]'}))


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_a_non_json_constant_fails_the_load(tmp_path: Path, constant: str) -> None:
    with pytest.raises(ValueError, match="not JSON"):
        load_documents(
            _directory(tmp_path, {"a.json": f'[{{"id":"a","v":{constant}}}]'.encode()})
        )


def test_a_truncated_file_fails_the_load(tmp_path: Path) -> None:
    """A write that stopped half way leaves a prefix of valid JSON: it is a failure, never an empty list."""
    with pytest.raises(json.JSONDecodeError):
        load_documents(_directory(tmp_path, {"a.json": b'[{"id":"a"},{"id":'}))


def test_an_empty_file_fails_the_load(tmp_path: Path) -> None:
    with pytest.raises(json.JSONDecodeError):
        load_documents(_directory(tmp_path, {"a.json": b""}))


@pytest.mark.parametrize("name", ["A.JSON", "a.json.bak", "README.md", "a"])
def test_a_file_that_is_not_dot_json_fails_the_load(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="is not a .json file"):
        load_documents(_directory(tmp_path, {name: b"[]"}))


def test_a_subdirectory_fails_the_load(tmp_path: Path) -> None:
    (tmp_path / "sub.json").mkdir()
    with pytest.raises(ValueError, match="is not a .json file"):
        load_documents(tmp_path)


def test_a_missing_directory_fails_the_load(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_documents(tmp_path / "absent")


def test_a_missing_table_fails_the_load(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_json(tmp_path / "case_lists.json")


def test_a_malformed_table_fails_the_load(tmp_path: Path) -> None:
    (tmp_path / "t.json").write_bytes(b'{"cases": [')
    with pytest.raises(json.JSONDecodeError):
        load_json(tmp_path / "t.json")


@pytest.mark.parametrize("raw", [b"\xff", b"\xed\xa0\x80", b"\xc0\x80"])
def test_a_file_name_that_is_not_utf8_fails_the_load(
    tmp_path: Path, raw: bytes
) -> None:
    """Python lists such a name as surrogate escapes and Node as U+FFFD (then cannot open it): both twins refuse
    the directory by name. The test needs a file system that keeps raw bytes in names (Linux)."""
    (tmp_path / "ok.json").write_bytes(b"[]")
    Path(os.fsdecode(os.fsencode(tmp_path) + b"/" + raw + b".json")).write_bytes(b"[]")
    with pytest.raises(ValueError, match="is not a UTF-8 file name"):
        load_documents(tmp_path)


def test_the_loader_names_files_in_utf16_order(tmp_path: Path) -> None:
    files = {f"{FF61}.json": b"[]", f"{GRIN}.json": b"[]"}
    assert list(load_documents(_directory(tmp_path, files))) == [
        f"{GRIN}.json",
        f"{FF61}.json",
    ]


# The number model: every JSON number is an IEEE double, as in JavaScript. No number value is compared.


def _integers(document: object) -> list[int]:
    """Every int (not bool) in a parsed document, found without recursion."""
    found: list[int] = []
    stack = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, int) and not isinstance(node, bool):
            found.append(node)
    return found


def test_every_number_is_read_as_a_double() -> None:
    numbers = cast("list[object]", parse(b"[1, 2.5, -0, 9007199254740993]"))
    assert [type(n) for n in numbers] == [float, float, float, float]


@pytest.mark.parametrize("name", ["attack file", "corpus", "table"])
def test_no_file_both_twins_read_holds_an_integer(name: str) -> None:
    loaded = {"attack file": ATTACK_SET, "corpus": REAL, "table": REAL_TABLE}[name]
    assert _integers(loaded) == []


def test_a_five_thousand_digit_integer_loads_as_a_double(tmp_path: Path) -> None:
    """Python's own int parse refuses more than 4300 digits and JavaScript reads the number as Infinity: the
    two twins gave different verdicts on one file until both read doubles."""
    raw = b'[{"id":"a","v":' + b"1" * 5000 + b"}]"
    loaded = load_documents(_directory(tmp_path, {"a.json": raw}))
    assert loaded == {"a.json": [{"id": "a", "v": math.inf}]}


def test_a_number_beyond_a_double_loads_as_infinity(tmp_path: Path) -> None:
    loaded = load_documents(_directory(tmp_path, {"a.json": b'[{"id":"a","v":1e400}]'}))
    assert loaded == {"a.json": [{"id": "a", "v": math.inf}]}


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_a_non_json_constant_in_the_attack_file_fails_the_load(
    tmp_path: Path, constant: str
) -> None:
    """The attack file is read by the same loader as the table and the corpus: it never takes a constant JSON lacks."""
    text = f'{{"case_lists":[{constant}],"documents":[],"tables":[],"corpora":[]}}'
    (tmp_path / "attacks.json").write_bytes(text.encode())
    with pytest.raises(ValueError, match="not JSON"):
        load_json(tmp_path / "attacks.json")


# The depth cap: a document with more than 128 nested containers (the top-level one is 1) is refused by the loader.


def _chain(depth: int, shape: str) -> bytes:
    """A document of exactly ``depth`` nested containers: all lists, all objects, or alternating."""
    opens: list[bytes] = []
    closes: list[bytes] = []
    for n in range(depth):
        if shape == "lists" or (shape == "mixed" and (depth - 1 - n) % 2 == 0):
            opens.append(b"[")
            closes.append(b"]")
        elif n == depth - 1:
            opens.append(b"{")
            closes.append(b"}")
        else:
            opens.append(b'{"a":')
            closes.append(b"}")
    return b"".join(opens) + b"".join(reversed(closes))


def _refused(call: Callable[[], object]) -> None:
    """The call raises. The contract does not name the class: json and UTF-8 errors are ValueErrors, and a parser
    that runs out of stack on extreme depth raises RecursionError."""
    with pytest.raises((ValueError, RecursionError)):
        call()


@pytest.mark.parametrize("shape", ["lists", "objects", "mixed"])
def test_a_document_at_the_depth_cap_loads(shape: str) -> None:
    assert parse(_chain(128, shape)) is not None


@pytest.mark.parametrize("shape", ["lists", "objects", "mixed"])
def test_a_document_one_level_over_the_depth_cap_is_refused(shape: str) -> None:
    _refused(lambda: parse(_chain(129, shape)))


@pytest.mark.parametrize("shape", ["lists", "objects"])
def test_a_document_far_over_the_depth_cap_is_refused(shape: str) -> None:
    _refused(lambda: parse(_chain(100000, shape)))


def test_a_file_over_the_depth_cap_fails_the_load(tmp_path: Path) -> None:
    _refused(
        lambda: load_documents(_directory(tmp_path, {"a.json": _chain(129, "lists")}))
    )


def test_a_document_at_the_depth_cap_is_walked_in_one_piece() -> None:
    """The deepest list a loadable document can hold: 127 objects and the list make 128 containers."""
    document: object = []
    for _ in range(127):
        document = {"a": document}
    table = {"cases": [], "not_cases": [{"file": "f.json", "path": ["a"] * 127}]}
    loaded = parse(json.dumps(document).encode())
    assert check_document("f.json", loaded, table) == []


# Path text: ASCII, with every UTF-16 code unit from U+007F written as a lower-case escape.


def test_path_text_is_ascii_for_every_code_unit() -> None:
    backslash = chr(92)
    for unit in range(0x10000):
        text = path_text((chr(unit),))
        assert text.isascii(), unit
        assert json.loads(text) == [chr(unit)], unit
        if unit >= 0x7F:
            assert text == f'["{backslash}u{unit:04x}"]', unit


def test_an_empty_directory_reports_every_table_file_absent(tmp_path: Path) -> None:
    table = cast("dict[str, list[dict[str, object]]]", load_json(TABLE))
    files = sorted(
        {cast("str", e["file"]) for e in [*table["cases"], *table["not_cases"]]}
    )
    assert len(files) == 33
    assert check_corpus(load_documents(tmp_path), table) == [
        f"{name} absent" for name in files
    ]


def test_a_directory_whose_list_lost_every_id_fails_end_to_end(tmp_path: Path) -> None:
    table = {"cases": [{"file": "f.json", "path": [], "key": "id"}], "not_cases": []}
    documents = load_documents(_directory(tmp_path, {"f.json": b'[{"x":1},{"x":1}]'}))
    assert check_corpus(documents, table) == [
        "f.json [] missing_key:0",
        "f.json [] missing_key:1",
    ]


# The real corpus: the files in vectors/shared against the table.

REAL = load_documents(SHARED)
REAL_TABLE = cast("dict[str, list[dict[str, object]]]", load_json(TABLE))


def test_every_list_of_the_real_corpus_is_classified_and_checked() -> None:
    assert check_corpus(REAL, REAL_TABLE) == []


def test_the_real_corpus_census_is_the_recorded_one() -> None:
    """The counts are literals: a file or list that disappears changes them, and so does a new one."""
    assert len(REAL) == 33
    assert len(REAL_TABLE["cases"]) == 35
    assert len(REAL_TABLE["not_cases"]) == 9
    assert sum(len(walk_lists(d)) for d in REAL.values()) == 44
    assert {cast("str", e["key"]) for e in REAL_TABLE["cases"]} == {
        "id",
        "name",
        "label",
    }


def test_the_table_is_valid_and_names_each_file_it_reads() -> None:
    assert check_table(REAL_TABLE) == []
    files = {
        cast("str", e["file"]) for e in [*REAL_TABLE["cases"], *REAL_TABLE["not_cases"]]
    }
    assert files <= set(REAL)


def _mutated(name: str, change: Callable[[object], None]) -> dict[str, object]:
    documents = copy.deepcopy(REAL)
    change(documents[name])
    return documents


def test_stripping_every_id_of_a_real_file_is_refused() -> None:
    def strip(doc: object) -> None:
        for member in cast("list[dict[str, object]]", doc):
            del member["id"]

    problems = check_corpus(_mutated("authority.json", strip), REAL_TABLE)
    assert problems == [f"authority.json [] missing_key:{n}" for n in range(79)]


def test_repeating_an_id_of_a_real_file_is_refused() -> None:
    def repeat(doc: object) -> None:
        members = cast("list[dict[str, object]]", doc)
        members.append(dict(members[0]))

    problems = check_corpus(_mutated("approvers.json", repeat), REAL_TABLE)
    assert problems == ["approvers.json [] duplicate_key:0:13"]


def test_a_new_list_in_a_real_file_is_refused() -> None:
    def add(doc: object) -> None:
        cast("dict[str, object]", doc)["extra"] = [{"id": "x"}]

    problems = check_corpus(_mutated("receipt-map.json", add), REAL_TABLE)
    assert problems == ['receipt-map.json unclassified:["extra"]']


def test_a_removed_list_of_a_real_file_is_refused() -> None:
    def remove(doc: object) -> None:
        del cast("dict[str, object]", doc)["vkeys"]

    problems = check_corpus(_mutated("c2sp-conformance.json", remove), REAL_TABLE)
    assert problems == ['c2sp-conformance.json not_found:["vkeys"]']


def test_a_missing_real_file_is_refused() -> None:
    documents = {k: v for k, v in REAL.items() if k != "loss.json"}
    assert check_corpus(documents, REAL_TABLE) == ["loss.json absent"]
