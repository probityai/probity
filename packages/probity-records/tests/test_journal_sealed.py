"""Sealed values inside the signed journal: what append admits.

Every value outside the accepted set is refused at append with its one reason and nothing written. Members are judged
as given, never after a JSON round trip, so a type the round trip would change is refused by its own reason instead of
being laundered into an accepted one. Labels come from the mutation each case applies, never from the code under test.
"""

from __future__ import annotations

import base64
import collections
import copy
import enum
import hashlib
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from probity_records import (
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
    seal_value,
)
from probity_records import sealed as sv
from probity_records.clock import FixedClock, from_datetime
from probity_records.erasure import KEPT, PAYLOAD, PSEUDONYM, Rule, Schema
from probity_records.journal import CHECKED_TYPES

CLOCK = FixedClock(from_datetime(datetime(2026, 12, 18, 12, 0, tzinfo=UTC)))
TYPE = "https://example.test/note"
FORMAT = "probity-sealed-value/v1"
ONE = Schema("example-note@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True)))
TWO = Schema("example-pair@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True),
                                Rule("alias", PSEUDONYM, "user", personal=True),
                                Rule("note", PAYLOAD, "agent", personal=True)))  # fmt: skip
RECORD = {"kind": "note", "name": "Example Person One"}
PAIR = {"kind": "pair", "name": "Example Person One", "alias": "example-one", "note": "Example Agent Note"}


class _Setup:
    def __init__(self, root: Path, *, keys: bool = True) -> None:
        (root / "keys").mkdir(parents=True, exist_ok=True)
        self.store = FileSubjectKeys(root / "keys" / "subject-keys.json")
        self.signer = Signer.generate()
        self.journal = Journal(root / "journal", self.signer, clock=CLOCK, subject_keys=self.store if keys else None)

    def seal(self, schema: Schema = ONE, record: dict[str, Any] = RECORD, roles: tuple[str, ...] = ("user",),
             subject_role: str | None = None) -> Any:  # fmt: skip
        return seal_value(schema, record, {r: self.store.create() for r in roles}, self.store,
                          subject_role=subject_role)  # fmt: skip

    def written(self) -> bytes:
        return self.journal.path.read_bytes() if self.journal.path.exists() else b""

    def last_predicate(self) -> dict[str, Any]:
        return dict(self.journal.statements()[-1]["predicate"])


def _value_of(doc: dict[str, Any]) -> Any:
    """A SealedValue built by hand from any members (the constructor checks nothing)."""
    extra = {k: v for k, v in doc.items() if k not in ("format", "handles", "kept", "erasure", "ciphertexts")}
    return sv.SealedValue(doc.get("handles"), doc.get("kept"), doc.get("erasure"), doc.get("ciphertexts"),
                          doc.get("format"), extra)  # fmt: skip


def _first(doc: dict[str, Any]) -> str:
    return min(doc["handles"])


def _reblob(doc: dict[str, Any], blob: bytes) -> None:
    """Replace the first ciphertext with ``blob``, its entry's digest and length made to match."""
    entry = doc["erasure"]["ciphertexts"][0]
    del doc["ciphertexts"][entry["sha256"]]
    entry["sha256"], entry["bytes"] = hashlib.sha256(blob).hexdigest(), len(blob)
    doc["ciphertexts"][entry["sha256"]] = base64.b64encode(blob).decode()


def _text(doc: dict[str, Any]) -> tuple[str, Any]:
    digest = doc["erasure"]["ciphertexts"][0]["sha256"]
    return digest, doc["ciphertexts"][digest]


def _set_text(doc: dict[str, Any], text: Any) -> None:
    doc["ciphertexts"][_text(doc)[0]] = text


def _set_handle(doc: dict[str, Any], handle: Any) -> None:
    doc["handles"][_first(doc)] = handle


class _StrSub(str):
    pass


#: (label, mutation of a deep copy of a value's JSON, given the store). Each label is the reason its mutation meets.
SPELLINGS: list[tuple[str, Callable[[dict[str, Any], FileSubjectKeys], None]]] = [
    ("value_shape", lambda d, s: d.update(format="Probity-Sealed-Value/v1")),
    ("value_shape", lambda d, s: d.update(format=FORMAT.upper())),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)].upper())),
    ("ciphertext_encoding", lambda d, s: _set_text(d, _text(d)[1].rstrip("="))),
    ("ciphertext_encoding", lambda d, s: _set_text(d, base64.urlsafe_b64encode(b"\xfb\xff" * 150).decode())),
]
WHITESPACE: list[tuple[str, Callable[[dict[str, Any], FileSubjectKeys], None]]] = [
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)][:31] + " ")),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)][:16] + "\n" + d["handles"][_first(d)][17:])),
    ("handle_malformed", lambda d, s: _set_handle(d, " " + d["handles"][_first(d)])),
    ("ciphertext_encoding", lambda d, s: _set_text(d, _text(d)[1] + "\n")),
    ("ciphertext_encoding", lambda d, s: _set_text(d, _text(d)[1][:8] + " " + _text(d)[1][8:])),
]  # fmt: skip


def _refused_at_append(s: _Setup, label: str, value: Any, predicate_type: str = TYPE) -> None:
    """Append refuses ``value`` with ``label`` (a SealedValueRefused, never another exception) and writes nothing."""
    before = s.written()
    with pytest.raises(SealedValueRefused) as refused:
        s.journal.append(predicate_type, "note", "0" * 64, {"note": value})
    assert refused.value.reason == label, (label, refused.value.reason)
    assert str(refused.value).startswith(f"sealed_value_refused: {label}")
    assert s.written() == before


def _mutated(s: _Setup, mutate: Callable[[dict[str, Any], FileSubjectKeys], None]) -> Any:
    doc = copy.deepcopy(s.seal().to_json())
    mutate(doc, s.store)
    return _value_of(doc)


def test_a_handle_format_or_ciphertext_in_another_spelling_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})  # the accepted spelling appends
    for label, mutate in SPELLINGS:
        _refused_at_append(s, label, _mutated(s, mutate))


def test_whitespace_inside_a_handle_ciphertext_or_pointer_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    for label, mutate in WHITESPACE:
        _refused_at_append(s, label, _mutated(s, mutate))
    value = s.seal()
    s.journal.append(TYPE, "note", "0" * 64, {"note ": value, "a/b": value, "c~d": value})
    assert s.last_predicate()["sealedValues"] == ["/a~1b", "/c~0d", "/note "]  # written exactly, escaped by RFC 6901


def test_pointer_lists_and_handle_maps_out_of_order_or_repeated_are_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    s.journal.append(TYPE, "note", "0" * 64, {"z": value, "b": [value], "a": value})  # one value at three pointers
    assert s.last_predicate()["sealedValues"] == ["/a", "/b/0", "/z"]  # sorted by code point, each once
    s.journal.append(TYPE, "note", "0" * 64, {"c": value})  # and in a second line
    assert s.last_predicate()["sealedValues"] == ["/c"]
    shared = copy.deepcopy(s.seal(TWO, PAIR, ("agent", "user"), subject_role="user").to_json())
    shared["handles"]["agent"] = shared["handles"]["user"]
    _refused_at_append(s, "handle_shared", _value_of(shared))


def test_every_length_and_index_at_its_edge_is_accepted_and_one_past_it_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    assert {len(base64.b64decode(t)) for t in value.to_json()["ciphertexts"].values()} == {28 + 256}  # the edge
    s.journal.append(TYPE, "note", "0" * 64, {"list": [{"n": n} for n in range(10)] + [value]})
    assert s.last_predicate()["sealedValues"] == ["/list/10"]
    edges: list[tuple[str, Callable[[dict[str, Any], FileSubjectKeys], None]]] = [
        ("ciphertext_padding", lambda d, k: _reblob(d, os.urandom(28 + 255))),
        ("ciphertext_padding", lambda d, k: _reblob(d, os.urandom(28 + 257))),
        ("ciphertext_padding", lambda d, k: _reblob(d, os.urandom(28))),
        ("handle_malformed", lambda d, k: _set_handle(d, d["handles"][_first(d)][:31])),
        ("handle_malformed", lambda d, k: _set_handle(d, d["handles"][_first(d)] + "0")),
    ]
    for label, mutate in edges:
        _refused_at_append(s, label, _mutated(s, mutate))


@pytest.mark.parametrize("member", ["sealedValues", "erases"])
def test_a_caller_predicate_carrying_a_reserved_member_is_refused_before_the_lock(tmp_path: Path, member: str) -> None:
    s = _Setup(tmp_path)
    with pytest.raises(ValueError, match=f"^journal_predicate_reserved_member: {member}$"):
        s.journal.append(TYPE, "note", "0" * 64, {member: [], "note": s.seal()})
    with pytest.raises(ValueError, match=f"^journal_predicate_reserved_member: {member}$"):
        s.journal.append(TYPE, "note", "0" * 64, {member: ["/x"], "text": "no value"})
    assert sorted(p.name for p in s.journal.directory.iterdir()) == []  # no journal file, no lock file


def test_a_sealed_value_shape_outside_the_declared_pointers_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    for predicate in ({"note": value, "copy": value.to_json()},  # a caller that forgot SealedValue.from_json
                      {"copy": [{"format": FORMAT}]},  # a look-alike with no value beside it
                      {"note": value, "deep": {"x": [{"format": FORMAT, "kept": {}}]}}):  # fmt: skip
        with pytest.raises(SealedValueRefused) as refused:
            s.journal.append(TYPE, "note", "0" * 64, predicate)
        assert refused.value.reason == "undeclared"
    s.journal.append(TYPE, "note", "0" * 64, {"note": {"format": "another-format/v1"}})  # another format is data
    assert "sealedValues" not in s.last_predicate()
    bare = _Setup(tmp_path / "bare", keys=False)
    with pytest.raises(SealedValueRefused) as absent:
        bare.journal.append(TYPE, "note", "0" * 64, {"note": value})
    assert absent.value.reason == "subject_keys_absent" and sorted(bare.journal.directory.iterdir()) == []


@pytest.mark.parametrize("checked", CHECKED_TYPES)
def test_a_sealed_value_in_a_type_verify_checks_in_clear_is_refused(tmp_path: Path, checked: str) -> None:
    s = _Setup(tmp_path)
    with pytest.raises(SealedValueRefused) as refused:
        s.journal.append(checked, "note", "0" * 64, {"note": s.seal()})
    assert refused.value.reason == "checked_type" and sorted(s.journal.directory.iterdir()) == []


def test_a_value_naming_another_handle_than_the_key_that_sealed_it_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    doc = copy.deepcopy(s.seal().to_json())
    _set_handle(doc, s.store.create())  # a live key, not the one that sealed the value
    _refused_at_append(s, "open:ciphertext_refused", _value_of(doc))


class _Spy:
    def __init__(self, inner: FileSubjectKeys) -> None:
        self.inner = inner
        self.asked: list[Any] = []

    @property
    def provenance(self) -> dict[str, str]:
        return {"backend": "spy"}

    def key(self, handle: str) -> bytes:
        self.asked.append(handle)
        return self.inner.key(handle)


def _laundered() -> dict[str, Callable[[dict[str, Any]], None]]:
    """Each member a JSON round trip would change: a str subclass becomes a str, bytes raise TypeError, a tuple becomes
    a list and a float stays a float the format does not hold."""
    return {
        "value_shape:format subclass": lambda x: x.update(format=_StrSub(FORMAT)),
        "value_shape:member name subclass": lambda x: x.update(kept={_StrSub(k): v for k, v in x["kept"].items()}),
        "value_shape:bytes in kept": lambda x: x["kept"].update(kind=b"note"),
        "value_shape:tuple in kept": lambda x: x["kept"].update(kind=("a", "tuple")),
        "value_shape:float in kept": lambda x: x["kept"].update(kind=1.5),
        "value_shape:tuple in erasure": lambda x: x["erasure"].update(ciphertexts=tuple(x["erasure"]["ciphertexts"])),
        "value_shape:bytes in erasure": lambda x: x["erasure"].update(leaf=x["erasure"]["leaf"].encode()),
        "handle_malformed:bytes": lambda x: _set_handle(x, x["handles"][_first(x)].encode()),
        "handle_malformed:subclass": lambda x: _set_handle(x, _StrSub(x["handles"][_first(x)])),
        "ciphertext_encoding:bytes": lambda x: _set_text(x, _text(x)[1].encode()),
        "ciphertext_encoding:subclass": lambda x: _set_text(x, _StrSub(_text(x)[1])),
    }


def test_a_subclass_or_bytes_member_is_refused_by_its_reason_and_never_laundered_through_json(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    seen = set()
    for case, mutate in _laundered().items():
        label = case.split(":")[0]
        doc = copy.deepcopy(s.seal().to_json())
        mutate(doc)
        _refused_at_append(s, label, _value_of(doc))
        with pytest.raises(SealedValueRefused) as read:
            sv.SealedValue.from_json(doc)  # judged as given here too
        assert read.value.reason == label, case
        seen.add(label)
    assert seen == {"value_shape", "handle_malformed", "ciphertext_encoding"}
    spy = _Spy(s.store)
    for handle in (_StrSub(s.store.create()), s.store.create().encode()):
        with pytest.raises(SealedValueRefused) as sealing:
            seal_value(ONE, RECORD, {"user": handle}, spy)
        assert sealing.value.reason == "handle_malformed"
    assert spy.asked == []  # refused before any key is read


class _NeverEqual(str):
    """A text that is the format and compares equal to nothing."""

    def __eq__(self, other: object) -> bool:
        return False

    def __ne__(self, other: object) -> bool:
        return True

    __hash__ = str.__hash__


class _OwnHash(str):
    """A name that hashes as no plain name does and equals only itself, so a lookup by the plain name misses it."""

    def __hash__(self) -> int:
        return 7

    def __eq__(self, other: object) -> bool:
        return self is other


class _Formats(str, enum.Enum):
    SEALED = FORMAT


class _HidesMembers(dict[str, Any]):
    """An object that answers no to every membership question while holding the members."""

    def __contains__(self, name: object) -> bool:
        return False


def _hidden(value: Any) -> dict[str, tuple[str, Any]]:
    """(the message a refusal starts with, the predicate) for each name or text whose type is not exactly ``str``, or
    whose object answers for itself, that would hide a reserved member or the format from append's checks."""
    copy_of = {} if value is None else value.to_json()  # None: only the case names are read
    own_format = {_OwnHash(k) if k == "format" else k: v for k, v in copy_of.items()}
    undeclared, shape = "sealed_value_refused: undeclared", "sealed_value_refused: value_shape"
    return {
        "format subclass": (undeclared, {"copy": {"format": _StrSub(FORMAT)}}),
        "format enum": (undeclared, {"copy": {"format": _Formats.SEALED}}),
        "format subclass beside a value": (undeclared, {"note": value, "copy": {"format": _StrSub(FORMAT)}}),
        "format enum beside a value": (undeclared, {"note": value, "copy": {"format": _Formats.SEALED}}),
        "format subclass in a whole copy": (undeclared, {"copy": {**copy_of, "format": _StrSub(FORMAT)}}),
        "format enum in a whole copy": (undeclared, {"copy": {**copy_of, "format": _Formats.SEALED}}),
        "format equal to nothing": (undeclared, {"copy": {"format": _NeverEqual(FORMAT)}}),
        "format in an object hiding its members": (undeclared, {"copy": _HidesMembers(format=FORMAT)}),
        "look-alike in a tuple": (undeclared, {"copy": ({"format": FORMAT},)}),
        "look-alike in an ordered dict": (undeclared, {"copy": collections.OrderedDict(format=FORMAT)}),
        "look-alike in a user dict": (undeclared, {"copy": collections.UserDict(format=FORMAT)}),
        "format name subclass": (shape, {"copy": {_StrSub("format"): FORMAT}}),
        "format name with its own hash": (shape, {"copy": {_OwnHash("format"): FORMAT}}),
        "sealedValues name with its own hash": (shape, {_OwnHash("sealedValues"): ["/x"], "x": {"a": 1}}),
        "erases name with its own hash": (shape, {_OwnHash("erases"): {"handles": ["0" * 32], "keyStore": {}}}),
        "a declared value append never opened": (shape, {_OwnHash("sealedValues"): ["/note"], "note": own_format}),
        "sealedValues hidden beside a value": (shape, {_OwnHash("sealedValues"): ["/zzz"], "note": value}),
        "a value with a second format member": (shape, {"note": sv.SealedValue(
            copy_of.get("handles"), copy_of.get("kept"), copy_of.get("erasure"), copy_of.get("ciphertexts"), FORMAT,
            {_OwnHash("format"): FORMAT})}),
        "an int name": (shape, {1: value}),
        "an int name beside its text": (shape, {1: value, "1": {"x": 1}}),
        "a value as the whole predicate": ("sealed_value_refused: pointer_malformed", value),
        "sealedValues in an object hiding its members": (
            "journal_predicate_reserved_member: sealedValues", _HidesMembers(sealedValues=["/x"], x={"a": 1})),
        "erases in an object hiding its members": (
            "journal_predicate_reserved_member: erases", _HidesMembers(erases={"handles": ["0" * 32]})),
    }  # fmt: skip


@pytest.mark.parametrize("case", sorted(_hidden(None)))
def test_a_name_or_format_not_exactly_str_is_refused_before_anything_is_written(tmp_path: Path, case: str) -> None:
    s = _Setup(tmp_path)
    start, predicate = _hidden(s.seal())[case]
    with pytest.raises(ValueError) as refused:  # SealedValueRefused is a ValueError; never a TypeError
        s.journal.append(TYPE, "note", "0" * 64, predicate)
    assert str(refused.value).startswith(start), (case, str(refused.value))
    assert sorted(s.journal.directory.iterdir()) == []  # refused before the lock: no journal file, no lock file


def test_a_value_whose_member_names_are_not_exactly_str_is_refused_as_given(tmp_path: Path) -> None:
    doc = _Setup(tmp_path).seal().to_json()
    for make in (_StrSub, _OwnHash):
        for target in sorted(doc):
            renamed = {make(k) if k == target else k: v for k, v in doc.items()}
            for judge in (sv.SealedValue.from_json, sv.check_value):
                with pytest.raises(SealedValueRefused) as refused:
                    judge(renamed)
                assert refused.value.reason == "value_shape", (make.__name__, target, judge)
    assert sv.SealedValue.from_json(doc).to_json() == doc  # the exact names are admitted
