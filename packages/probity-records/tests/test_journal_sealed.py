"""Sealed values inside the signed journal: what append admits, what verify_journal reports, and that the two agree.

Every value outside the accepted set is refused at append with its one reason and nothing written. Members are judged
as given, never after a JSON round trip, so a type the round trip would change is refused by its own reason instead of
being laundered into an accepted one. The same value signed into a line by a key holder who skips the journal fails
verify with that reason (a key state is reported once per subject instead). Labels come from the mutation each case
applies, never from the code under test.
"""

from __future__ import annotations

import base64
import collections
import copy
import enum
import hashlib
import itertools
import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from probity_records import (
    FileSubjectKeys,
    Journal,
    SealedValueRefused,
    Signer,
    seal_value,
    verify_journal,
)
from probity_records import sealed as sv
from probity_records.authority import Trust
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
    report = _verify(s)
    assert report["verdict"] == "PASS" and [(v["line"], v["pointer"], v["status"]) for v in report["sealed"]["values"]] == [
        (1, "/a", "opened"), (1, "/b/0", "opened"), (1, "/z", "opened"), (2, "/c", "opened")]  # fmt: skip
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


# ---- verify: the same values read back -----------------------------------------------------------------------------
WAIVED = Trust(waive_revocation=True)
LIST = Schema("example-approvers@1", (Rule("kind", KEPT),
                                      Rule("principals.approver", PSEUDONYM, "approver", personal=True, members=True)))  # fmt: skip
TWIN = Path(__file__).resolve().parents[3] / "node" / "probity-records-verify"


def _verify(s: _Setup, keys: Any = "store", trust: Trust | None = WAIVED) -> dict[str, Any]:
    return verify_journal(s.journal.directory, [s.signer.public_pem()], s.journal.checkpoint(), trust=trust,
                          subject_keys=s.store if keys == "store" else keys)  # fmt: skip


def _hand_sign(s: _Setup, predicate: dict[str, Any], predicate_type: str = TYPE) -> int:
    """A line a key holder writes without the journal's admission: the bytes any signer can produce."""
    state, _ = s.journal._refresh()
    _, line = s.journal._line(predicate_type, "note", "0" * 64, predicate, state)
    with s.journal.path.open("ab") as fh:
        fh.write(line)
    return int(state.seq) + 1


def _keep(doc: dict[str, Any], **fields: Any) -> None:
    """Add kept fields to a value, their classes made to match."""
    doc["kept"].update(fields)
    doc["erasure"]["classes"].update(dict.fromkeys(fields, "kept"))


def _flip(doc: dict[str, Any]) -> None:
    blob = bytearray(base64.b64decode(_text(doc)[1]))
    blob[-1] ^= 1
    _set_text(doc, base64.b64encode(bytes(blob)).decode())


#: (label, mutation of a deep copy of a value's JSON, given the store). Each label is the reason its mutation meets.
MUTATIONS: list[tuple[str, Callable[[dict[str, Any], FileSubjectKeys], None]]] = [
    ("value_shape", lambda d, s: d.update(extra=1)),
    *SPELLINGS[:2],
    ("value_shape", lambda d, s: d["kept"].update(kind=("a", "tuple"))),
    ("value_shape", lambda d, s: d["kept"].update(kind=1.5)),
    ("value_shape", lambda d, s: d["kept"].update(kind=float("nan"))),
    ("block:not_envelope_v2", lambda d, s: d["erasure"].update(format="probity-record-envelope/v1")),
    ("block:leaf_id_malformed", lambda d, s: d["erasure"].update(leaf="ZZ")),
    ("block:ciphertexts_malformed", lambda d, s: d["erasure"]["ciphertexts"][0].update(bytes=True)),
    ("block:field_inside_field", lambda d, s: _keep(d, a=1) or _keep(d, **{"a.b": 2})),
    ("block:field_inside_field", lambda d, s: _keep(d, a={"b": 1}) or _keep(d, **{"a.b": 2})),
    ("block:field_inside_field", lambda d, s: _keep(d, a=1) or _keep(d, **{"a.": 2})),
    ("block:schema_malformed", lambda d, s: d["erasure"].pop("schema")),
    ("block:schema_malformed", lambda d, s: d["erasure"].update(schema=None)),
    ("handles_roles_mismatch", lambda d, s: d["handles"].update(session="0" * 32)),
    *SPELLINGS[2:3], *WHITESPACE[:3],
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)][:31])),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)] + "0")),
    ("kept_mismatch", lambda d, s: d["kept"].update(extra="x")),
    ("ciphertexts_mismatch", lambda d, s: d["ciphertexts"].update({"0" * 64: "AAAA"})),
    *SPELLINGS[3:], *WHITESPACE[3:],
    ("ciphertext_digest", lambda d, s: _flip(d)),
    ("ciphertext_length", lambda d, s: d["erasure"]["ciphertexts"][0].update(bytes=d["erasure"]["ciphertexts"][0]["bytes"] + 256)),
    ("ciphertext_padding", lambda d, s: _reblob(d, os.urandom(28 + 255))),
    ("ciphertext_padding", lambda d, s: _reblob(d, os.urandom(28 + 257))),
    ("subject_key_destroyed", lambda d, s: s.destroy(d["handles"][_first(d)])),
    ("subject_key_unknown", lambda d, s: _set_handle(d, "f" * 32)),
    ("open:ciphertext_refused", lambda d, s: _set_handle(d, s.create())),
]  # fmt: skip
#: A key state at verify is reported once per subject, never as a line failure (spec D7 (i)).
KEY_STATES = {"subject_key_destroyed": "subject_key_destroyed_without_erasure",
              "subject_key_unknown": "subject_key_unknown"}  # fmt: skip


def _jsonable(doc: Any) -> bool:
    try:
        return bool(json.loads(json.dumps(doc, allow_nan=False)) == doc and sv._exact_json(doc))
    except (TypeError, ValueError):
        return False


def _check_refused(s: _Setup, label: str, doc: dict[str, Any]) -> None:
    """Append refuses ``doc`` with ``label`` and writes nothing; signed by hand, verify and open_values agree."""
    _refused_at_append(s, label, _value_of(copy.deepcopy(doc)))
    if not _jsonable(doc):
        return
    n = _hand_sign(s, {"note": doc, "sealedValues": ["/note"]})
    report = _verify(s)
    assert report["verdict"] == "FAIL"
    values = [v for v in report["sealed"]["values"] if v["line"] == n]
    if label in KEY_STATES:
        assert f"{KEY_STATES[label]}:{doc['handles'][_first(doc)]}" in report["failures"]
        assert [v["status"] for v in values] == ["unopened"]
        assert not [f for f in report["failures"] if f.startswith(f"line_{n}:")]
    else:
        assert f"line_{n}:sealed_value_refused:{label}" in report["failures"]
        assert [v["status"] for v in values] == ["refused"]
    statement = s.journal.statements()[n - 1]
    assert [status for _, status, _ in sv.open_values(statement, s.store, {})] == [
        "unopened" if label in KEY_STATES else "refused"]  # fmt: skip


@pytest.mark.parametrize(("label", "mutate"), MUTATIONS, ids=[f"{n}-{m[0]}" for n, m in enumerate(MUTATIONS)])
def test_append_verify_and_open_values_agree_on_every_value(tmp_path: Path, label: str, mutate: Any) -> None:
    s = _Setup(tmp_path)
    value = s.seal(TWO, PAIR, ("agent", "user"), subject_role="user")
    s.journal.append(TYPE, "note", "0" * 64, {"note": value})
    report = _verify(s)
    assert report["verdict"] == "PASS" and [v["status"] for v in report["sealed"]["values"]] == ["opened"]
    assert report["sealedOpening"] == "checked"
    [(where, status, opened)] = sv.open_values(s.journal.statements()[0], s.store, {})
    assert (where, status) == ("/note", "opened") and opened is not None and opened.fields == PAIR
    doc = value.to_json()
    mutate(doc, s.store)
    _check_refused(s, label, doc)


def test_a_hand_signed_value_in_a_checked_type_outside_its_pointers_or_misplaced_fails_verify(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    ok = _hand_sign(s, {"note": s.seal().to_json(), "sealedValues": ["/note"]})
    doc = s.seal().to_json()
    lines = {
        "checked_type": _hand_sign(s, {"note": doc, "sealedValues": ["/note"]}, CHECKED_TYPES[0]),
        "undeclared": _hand_sign(s, {"note": doc, "copy": {"format": FORMAT}, "sealedValues": ["/note"]}),
        "pointer_malformed": _hand_sign(s, {"b": doc, "a": doc, "sealedValues": ["/b", "/a"]}),
        "pointer_unresolved": _hand_sign(s, {"note": doc, "sealedValues": ["/gone"]}),
    }
    for bad in (["/a", "/a"], [], [""], ["/seq"], ["/a", "/a/kept"], ["/a~2"], "/a"):
        lines[f"pointer_malformed {bad}"] = _hand_sign(s, {"a": doc, "sealedValues": bad})
    lines["undeclared look-alike"] = _hand_sign(s, {"copy": [doc]})
    report = _verify(s)
    assert report["verdict"] == "FAIL"
    for label, n in lines.items():
        assert f"line_{n}:sealed_value_refused:{label.split()[0]}" in report["failures"], label
    assert f"line_{ok}:" not in " ".join(report["failures"])
    assert [v["status"] for v in report["sealed"]["values"] if v["line"] == ok] == ["opened"]


def test_a_sealed_journal_verified_without_keys_is_not_established_unless_waived(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    bare = _verify(s, keys=None)
    assert bare["verdict"] == "NOT_ESTABLISHED" and bare["sealedOpening"] == "not_supplied"
    assert bare["notEstablished"] == ["sealed_not_opened:1"]
    assert [v["status"] for v in bare["sealed"]["values"]] == ["not_opened"]
    assert [x["status"] for x in bare["sealed"]["subjects"]] == ["not_opened"]
    waived = _verify(s, keys=None, trust=Trust(waive_revocation=True, waive_sealed_opening=True))
    assert waived["verdict"] == "PASS" and waived["sealedOpening"] == "waived" and waived["notEstablished"] == []
    checked = _verify(s)
    assert checked["sealedOpening"] == "checked" and [x["status"] for x in checked["sealed"]["subjects"]] == ["live"]
    for loose in (1, "true", None):
        with pytest.raises(TypeError):
            Trust(waive_sealed_opening=loose)  # type: ignore[arg-type]


def test_a_key_store_that_cannot_answer_at_verify_fails_the_subject_and_never_reads_erased(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    s.journal.append(TYPE, "note", "0" * 64, {"note": value})
    s.store.path.chmod(0o640)  # group-readable: the store is unavailable, never a destroyed key
    report = _verify(s)
    handle = value.to_json()["handles"]["user"]
    assert report["verdict"] == "FAIL" and f"subject_keys_unavailable:{handle}" in report["failures"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"]
    assert [x["status"] for x in report["sealed"]["subjects"]] == ["keys_unavailable"]


def test_a_value_inside_an_encoded_payload_is_opaque_bytes_to_the_journal(tmp_path: Path) -> None:
    sealer = _Setup(tmp_path / "sealer")
    text = base64.b64encode(json.dumps(sealer.seal().to_json()).encode()).decode()
    s = _Setup(tmp_path / "writer", keys=False)
    s.journal.append(TYPE, "note", "0" * 64, {"envelope": {"payload": text}, "json": json.dumps({"format": FORMAT})})
    report = _verify(s, keys=None)
    assert report["verdict"] == "PASS" and report["sealedOpening"] == "none" and report["sealed"]["values"] == []


class _ReadOnly:
    def __init__(self, inner: FileSubjectKeys) -> None:
        self.inner = inner

    @property
    def provenance(self) -> dict[str, str]:
        return {"backend": "example"}

    def key(self, handle: str) -> bytes:
        return self.inner.key(handle)

    def create(self) -> str:
        raise AssertionError("verify created a key")

    def destroy(self, handle: str) -> None:
        raise AssertionError("verify destroyed a key")


def test_verify_reads_keys_and_never_creates_or_destroys_one(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    before = sorted((p.name, p.read_bytes()) for p in s.store.path.parent.iterdir())
    report = _verify(s, keys=_ReadOnly(s.store))
    assert report["verdict"] == "PASS" and [v["status"] for v in report["sealed"]["values"]] == ["opened"]
    assert sorted((p.name, p.read_bytes()) for p in s.store.path.parent.iterdir()) == before


#: Values no subject has: nothing sealed names a person, so nobody can be erased and no erase line can name them.
NO_SUBJECT: dict[str, tuple[Schema, dict[str, Any]]] = {
    "no_personal_field": (Schema("example-clear@1", (Rule("kind", KEPT), Rule("count", KEPT))), {"kind": "note", "count": 2}),
    "nested_field": (Schema("example-nested@1", (Rule("call.kind", KEPT), Rule("call.count", KEPT))),
                     {"call": {"kind": "note", "count": 2}}),
    "personal_field_absent": (ONE, {"kind": "note"}),
    "personal_field_null": (ONE, {"kind": "note", "name": None}),
}


@pytest.mark.parametrize("case", sorted(NO_SUBJECT))
def test_a_value_with_no_subject_reads_opened_and_never_erased(tmp_path: Path, case: str) -> None:
    schema, record = NO_SUBJECT[case]
    s = _Setup(tmp_path)
    value = s.seal(schema, record, ())
    assert value.to_json()["handles"] == {}
    s.journal.append(TYPE, "note", "0" * 64, {"note": value})
    report = _verify(s)
    assert report["verdict"] == "PASS"
    assert report["sealed"] == {"values": [{"line": 1, "pointer": "/note", "status": "opened"}], "subjects": []}
    statement = s.journal.statements()[0]
    [(where, status, opened)] = sv.open_values(statement, s.store, {})
    assert (where, status) == ("/note", "opened") and opened is not None and opened.fields == record
    assert [status for _, status, _ in sv.open_values(statement, None, {})] == ["not_opened"]


#: Every state one handle can be in when a value on line 5 is read: the store's answer, and where an erase names it.
ANSWERS = ("key", "another_key", sv.DESTROYED, sv.UNKNOWN, sv.UNAVAILABLE)
ERASES = (None, "at_or_before", "after", "unverified")


def _expected_status(states: tuple[tuple[str, str | None], ...], store: bool) -> str:
    """The status docs/erasure.md gives a value whose handles are in ``states``: a value is ``erased`` only on the
    evidence of an erase line and a destroyed key for each of its subjects, and it has at least one."""
    if any(erase == "at_or_before" for _, erase in states):
        return "refused"
    if not store:
        return "not_opened"
    live = sum(answer in ("key", "another_key") and erase is None for answer, erase in states)
    erased = sum(state == (sv.DESTROYED, "after") for state in states)
    if live + erased < len(states):
        return "unopened"
    if ("another_key", None) in states:
        return "refused"
    if erased == 0:
        return "opened"
    return "erased" if live == 0 else "partly_erased"


def test_every_combination_of_handle_states_reads_the_status_the_docs_give_it(tmp_path: Path) -> None:
    """Exhaustive, not sampled: no handle, one, two and three, each in all 20 states, with a store and without."""
    s = _Setup(tmp_path)
    roles = ("agent", "approver", "user")
    seen: collections.Counter[str] = collections.Counter()
    for count in range(len(roles) + 1):
        rules = (Rule("kind", KEPT), *(Rule(role, PAYLOAD, role, personal=True) for role in roles[:count]))
        record = {"kind": "note"} | {role: f"Example {role}" for role in roles[:count]}
        value = s.seal(Schema("example-states@1", rules), record, roles[:count], roles[0] if count else None)
        doc = value.to_json()
        handles = [doc["handles"][role] for role in roles[:count]]
        held = {h: s.store.key(h) for h in handles}
        for states in itertools.product(itertools.product(ANSWERS, ERASES), repeat=count):
            by_handle = dict(zip(handles, states, strict=True))
            answers = {h: {"key": held[h], "another_key": bytes(32)}.get(answer, answer)
                       for h, (answer, _) in by_handle.items()}  # fmt: skip
            erased_at = {h: 5 if erase == "at_or_before" else 6 for h, (_, erase) in by_handle.items()
                         if erase in ("at_or_before", "after")}  # fmt: skip
            unverified = {h for h, (_, erase) in by_handle.items() if erase == "unverified"}
            for answer in (answers.__getitem__, None):
                got = sv.read_value(doc, 5, erased_at, answer, unverified)
                want = _expected_status(states, answer is not None)
                assert got.status == want, (states, answer is not None)
                readable = {"kind"} | {r for r, state in zip(roles, states, strict=False) if state == ("key", None)}
                fields = {k: v for k, v in record.items() if k in readable}
                assert (got.opened and got.opened.fields) == (fields if want in ("opened", "partly_erased") else None)
                seen[want] += 1
    assert sum(seen.values()) == 2 * (1 + 20 + 20**2 + 20**3)
    assert set(seen) == {"refused", "not_opened", "unopened", "opened", "partly_erased", "erased"}


def _plain(root: Path) -> _Setup:
    s = _Setup(root, keys=False)
    s.journal.append(TYPE, "note", "0" * 64, {"text": "nothing sealed", "list": [1, {"format": "another-format/v1"}]})
    s.journal.append(TYPE, "note", "1" * 64, {"text": "a second line"})
    return s


def test_every_verify_report_carries_sealed_opening_and_sealed_and_a_plain_journal_reads_none(tmp_path: Path) -> None:
    s = _plain(tmp_path / "plain")
    bare, keyed = _verify(s, keys=None), _verify(s)  # a reader given for a plain journal changes nothing
    for report in (bare, keyed):
        assert report["sealedOpening"] == "none" and report["sealed"] == {"values": [], "subjects": []}
    assert bare == keyed and bare["verdict"] == "PASS" and bare["notEstablished"] == []
    sealed = _Setup(tmp_path / "sealed")
    sealed.journal.append(TYPE, "note", "0" * 64, {"note": sealed.seal()})
    report = _verify(sealed)
    assert set(report) == set(bare) and report["sealedOpening"] == "checked"
    assert [(v["line"], v["pointer"], v["status"]) for v in report["sealed"]["values"]] == [(1, "/note", "opened")]


def _ts_verify(directory: Path, pems: list[bytes], checkpoint: dict[str, Any] | None,
               more: tuple[str, ...] = ()) -> dict[str, Any]:  # fmt: skip
    """The TypeScript twin's CLI on one journal (``more``: further CLI arguments); a missing node_modules fails the
    test, never skips it."""
    assert (TWIN / "node_modules").is_dir(), "run npm ci in node/probity-records-verify: the twin is proved, not skipped"
    work = Path(tempfile.mkdtemp(dir=directory.parent))
    argv = ["node", str(TWIN / "src" / "cli.ts"), str(directory / "journal.jsonl")]
    for n, pem in enumerate(pems):
        (work / f"k{n}.pem").write_bytes(pem)
        argv += ["--key", str(work / f"k{n}.pem")]
    if checkpoint is not None:
        (work / "cp.json").write_text(json.dumps(checkpoint))
        argv += ["--checkpoint", str(work / "cp.json")]
    argv += more
    run = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    assert run.returncode in (0, 1), (run.returncode, run.stdout[-2000:], run.stderr[-2000:])
    return json.loads(run.stdout)  # type: ignore[no-any-return]


def test_the_typescript_twin_and_this_reader_agree_on_every_plain_journal(tmp_path: Path) -> None:
    cases: dict[str, tuple[Path, list[bytes], dict[str, Any] | None]] = {}
    # No clean journal here: with no trust this reader holds it NOT_ESTABLISHED (no revocation is pinned) and the twin,
    # which has no revocation rule, PASS. That gap predates sealed values and is the twin's to close.
    for name in ("tampered", "dropped", "foreign_key", "no_checkpoint"):
        s = _plain(tmp_path / name)
        checkpoint: dict[str, Any] | None = s.journal.checkpoint()
        lines = s.journal.path.read_bytes().splitlines(keepends=True)
        pems = [s.signer.public_pem()]
        if name == "tampered":
            s.journal.path.write_bytes(lines[0].replace(b'"payload":"', b'"payload":"e', 1) + lines[1])
        elif name == "dropped":
            s.journal.path.write_bytes(lines[1])
        elif name == "foreign_key":
            pems = [Signer.generate().public_pem()]
        elif name == "no_checkpoint":
            checkpoint = None
        cases[name] = (s.journal.directory, pems, checkpoint)
    verdicts = set()
    for name, (directory, pems, checkpoint) in cases.items():
        py = verify_journal(directory, pems, checkpoint)
        ts = _ts_verify(directory, pems, checkpoint)
        assert py["sealedOpening"] == "none" and py["sealed"] == {"values": [], "subjects": []}, name
        for member in ("verdict", "failures", "checkpoint"):
            assert ts[member] == py[member], (name, member, ts[member], py[member])
        assert ts.get("notEstablished", []) == py["notEstablished"], name
        verdicts.add(py["verdict"])
    assert "FAIL" in verdicts and len(verdicts) > 1  # the cases reach more than one verdict


# ---- generated ------------------------------------------------------------------------------------------------------
_TEXT = st.text(alphabet="abcdefghij KLMN-_.@\u00e9\u4e2d", min_size=1, max_size=40)
_SEG = st.one_of(st.text(alphabet="ab~/ x", min_size=1, max_size=4).filter(lambda t: t not in sv.RESERVED),
                 st.integers(0, 2))  # fmt: skip


@st.composite
def _cases(draw: Any) -> tuple[Schema, dict[str, Any], tuple[str, ...], str, list[str | int]]:
    kind = draw(st.sampled_from(["one", "two", "list"]))
    record: dict[str, Any]
    roles: tuple[str, ...]
    if kind == "one":
        schema, record, roles, subject = ONE, {"kind": draw(_TEXT), "name": draw(_TEXT)}, ("user",), "user"
    elif kind == "two":
        schema, roles, subject = TWO, ("agent", "user"), "user"
        record = {"kind": draw(_TEXT), "name": draw(_TEXT), "alias": draw(_TEXT), "note": draw(_TEXT)}
    else:
        n = draw(st.integers(1, 3))
        schema, roles, subject = LIST, tuple(f"approver.{i}" for i in range(n)), "approver.0"
        record = {"kind": draw(_TEXT), "principals": {"approver": [
            {"issuer": "https://idp.example", "subject": draw(_TEXT)} for _ in range(n)]}}  # fmt: skip
    first = draw(st.text(alphabet="ab~/ x", min_size=1, max_size=4).filter(
        lambda t: t not in ("at", "prev", "seq", *sv.RESERVED)))  # fmt: skip
    path = [first, *draw(st.lists(_SEG, max_size=2))]
    return schema, record, roles, subject, path


def _nest(path: list[str | int], leaf: Any) -> Any:
    if not path:
        return leaf
    head, rest = path[0], path[1:]
    if isinstance(head, int):
        return [{"pad": n} for n in range(head)] + [_nest(rest, leaf)]
    return {head: _nest(rest, leaf), "other": 1} if head != "other" else {head: _nest(rest, leaf)}


_SETTINGS = settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])


def test_generated_members_append_and_open_to_their_records() -> None:
    @_SETTINGS
    @given(_cases())
    def run(case: Any) -> None:
        schema, record, roles, subject, path = case
        with tempfile.TemporaryDirectory() as root:
            s = _Setup(Path(root))
            s.journal.append(TYPE, "note", "0" * 64, _nest(path, s.seal(schema, record, roles, subject)))
            statement = s.journal.statements()[0]
            assert statement["predicate"]["sealedValues"] == [sv.pointer(path)]
            report = _verify(s)
            assert report["verdict"] == "PASS" and [v["status"] for v in report["sealed"]["values"]] == ["opened"]
            [(where, status, opened)] = sv.open_values(statement, s.store, {})
            assert (where, status) == (sv.pointer(path), "opened") and opened is not None
            assert opened.fields == record

    run()


def test_generated_values_split_into_appended_and_refused_by_construction() -> None:
    drawn = {"member": 0, "refused": 0}

    @_SETTINGS
    @given(_cases(), st.one_of(st.just(-1), st.integers(0, len(MUTATIONS) - 1)))
    def run(case: Any, pick: int) -> None:
        schema, record, roles, subject, _ = case
        with tempfile.TemporaryDirectory() as root:
            s = _Setup(Path(root))
            value = s.seal(schema, record, roles, subject)
            if pick < 0:
                drawn["member"] += 1
                s.journal.append(TYPE, "note", "0" * 64, {"note": value})
                assert _verify(s)["verdict"] == "PASS"
                return
            label, mutate = MUTATIONS[pick]
            if label == "handles_roles_mismatch" and "session" in roles:
                return
            drawn["refused"] += 1
            doc = value.to_json()
            mutate(doc, s.store)
            _check_refused(s, label, doc)

    run()
    assert drawn["member"] and drawn["refused"]  # both sides of the split were drawn in this run


# ---- verify halves the tests above reach at append only --------------------------------------------------------------
class _Raising:
    def __init__(self, answer: Callable[[], Any]) -> None:
        self.answer = answer

    @property
    def provenance(self) -> dict[str, str]:
        return {"backend": "example"}

    def key(self, handle: str) -> bytes:
        return self.answer()  # type: ignore[no-any-return]


def _offline() -> Any:
    raise RuntimeError("store offline")


def _unreadable(s: _Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.open  # injected: a PermissionError is what any uid, root included, meets on such a file

    def refuse(path: Any, *args: Any, **kwargs: Any) -> int:
        if Path(path) == s.store.path:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", refuse)


def _short_key_file(s: _Setup) -> None:
    doc = json.loads(s.store.path.read_bytes())
    doc["keys"] = {h: k[:62] for h, k in doc["keys"].items()}
    s.store.path.write_text(json.dumps(doc))
    s.store.path.chmod(0o600)


#: How a key store fails at verify, and the reader verify is given (None: the file store itself).
STORE_FAILURES: dict[str, Callable[[_Setup, pytest.MonkeyPatch], Any]] = {
    "missing": lambda s, m: s.store.path.unlink(),
    "unreadable": _unreadable,
    "malformed": lambda s, m: s.store.path.write_bytes(b'{"format": "probity-subject-keys/v1", "keys": ') and None,
    "short_key_file": lambda s, m: _short_key_file(s),
    "group_readable": lambda s, m: s.store.path.chmod(0o640),
    "raising_store": lambda s, m: _Raising(_offline),
    "short_key_store": lambda s, m: _Raising(lambda: b"\x01" * 31),
}


@pytest.mark.parametrize("how", sorted(STORE_FAILURES))
def test_every_key_store_that_cannot_answer_at_verify_fails_its_subject_and_never_reads_erased(
        tmp_path: Path, how: str, monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    s = _Setup(tmp_path)
    value = s.seal()
    s.journal.append(TYPE, "note", "0" * 64, {"note": value})
    handle = value.to_json()["handles"]["user"]
    reader = STORE_FAILURES[how](s, monkeypatch)
    report = _verify(s, keys=reader or s.store)
    assert report["verdict"] == "FAIL" and f"subject_keys_unavailable:{handle}" in report["failures"], how
    assert [v["status"] for v in report["sealed"]["values"]] == ["unopened"], how
    assert [x["status"] for x in report["sealed"]["subjects"]] == ["keys_unavailable"], how
    assert [x["erasedLine"] for x in report["sealed"]["subjects"]] == [None], how
    assert not [f for f in report["failures"] if "erase" in f], how


def test_a_hand_signed_pointer_with_a_bad_index_or_a_space_the_member_lacks_does_not_resolve(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    doc = s.seal().to_json()
    ok = _hand_sign(s, {"list": [doc], "sealedValues": ["/list/0"]})  # index "0" resolves
    past = _hand_sign(s, {"list": [doc], "sealedValues": ["/list/1"]})  # one past the end does not
    bad = {p: _hand_sign(s, {"list": [{"pad": 0}, doc], "note": doc, "sealedValues": [p]})
           for p in ("/list/01", "/list/-", "/list/+1", "/note ", "/ note")}  # fmt: skip
    report = _verify(s)
    assert f"line_{ok}:" not in " ".join(report["failures"])
    assert [v["status"] for v in report["sealed"]["values"] if v["line"] == ok] == ["opened"]
    for p, n in {**bad, "/list/1": past}.items():
        assert f"line_{n}:sealed_value_refused:pointer_unresolved" in report["failures"], p
        assert [v["status"] for v in report["sealed"]["values"] if v["line"] == n] == ["refused"], p
        statement = s.journal.statements()[n - 1]
        assert [status for _, status, _ in sv.open_values(statement, s.store, {})] == ["refused"], p


@pytest.mark.parametrize("checked", CHECKED_TYPES)
def test_a_hand_signed_value_in_each_checked_type_fails_verify(tmp_path: Path, checked: str) -> None:
    s = _Setup(tmp_path)
    n = _hand_sign(s, {"note": s.seal().to_json(), "sealedValues": ["/note"]}, checked)
    report = _verify(s)
    assert report["verdict"] == "FAIL" and f"line_{n}:sealed_value_refused:checked_type" in report["failures"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["refused"]


def test_the_checked_types_are_one_list_for_append_verify_and_open_values() -> None:
    from probity_records.governance import GOVERNANCE_STEP
    from probity_records.journal import CHECKPOINT_TYPE, GAP_TYPE, TORN_TAIL_TYPE
    from probity_records.records import TOOL_CALL_RECORD

    assert CHECKED_TYPES is sv.CHECKED_TYPES
    assert CHECKED_TYPES == (TOOL_CALL_RECORD, GOVERNANCE_STEP, GAP_TYPE, TORN_TAIL_TYPE, CHECKPOINT_TYPE)


@pytest.mark.parametrize("host", ["probityai.github.io", "probityai.org"])
@pytest.mark.parametrize("checked", CHECKED_TYPES)
def test_open_values_refuses_a_value_in_each_checked_type_as_verify_does(tmp_path: Path, checked: str,
                                                                         host: str) -> None:  # fmt: skip
    s = _Setup(tmp_path)
    spelled = checked.replace("https://probityai.github.io/", f"https://{host}/")
    assert spelled.startswith(f"https://{host}/")
    n = _hand_sign(s, {"note": s.seal().to_json(), "sealedValues": ["/note"]}, spelled)
    plain = _hand_sign(s, {"note": s.seal().to_json(), "sealedValues": ["/note"]})  # the control opens
    report = _verify(s)
    assert f"line_{n}:sealed_value_refused:checked_type" in report["failures"]
    assert [v["status"] for v in report["sealed"]["values"]] == ["refused", "opened"]
    statements = s.journal.statements()
    assert sv.open_values(statements[n - 1], s.store, {}) == [("/note", "refused", None)]
    assert [st for _, st, _ in sv.open_values(statements[plain - 1], s.store, {})] == ["opened"]


_NAMES = st.sampled_from(["format", "note", "sealedValues", "erases", "kept"])
_KEYS = _NAMES | st.builds(_StrSub, _NAMES)
_TEXTS = st.sampled_from([FORMAT, "x"])
_PLAIN = st.recursive(st.none() | st.booleans() | st.integers(-3, 3) | _TEXTS | st.builds(_StrSub, _TEXTS),
                      lambda inner: st.lists(inner, max_size=3) | st.dictionaries(_KEYS, inner, max_size=3),
                      max_leaves=8)  # fmt: skip


@settings(max_examples=80, deadline=None)
@given(predicate=st.dictionaries(_KEYS, _PLAIN, max_size=3))
def test_a_predicate_append_admits_is_never_refused_by_verify_for_a_sealed_value(predicate: dict[Any, Any]) -> None:
    with tempfile.TemporaryDirectory() as root:
        s = _Setup(Path(root))
        try:
            s.journal.append(TYPE, "note", "0" * 64, predicate)
        except ValueError:
            assert s.written() == b""  # every refusal writes nothing
            return
        report = _verify(s)
        assert [f for f in report["failures"] if "_refused:" in f] == [], predicate
        assert not set(sv.RESERVED) & set(s.last_predicate()), predicate


def _shared(doc: dict[str, Any], s: FileSubjectKeys) -> None:
    first = _first(doc)
    for role in doc["handles"]:
        doc["handles"][role] = doc["handles"][first]


def test_a_shared_handle_or_an_undeclared_look_alike_is_refused_by_append_verify_and_open_values(
        tmp_path: Path) -> None:  # fmt: skip
    s = _Setup(tmp_path)
    doc = s.seal(TWO, PAIR, ("agent", "user"), subject_role="user").to_json()
    _shared(doc, s.store)
    _check_refused(s, "handle_shared", doc)
    n = _hand_sign(s, {"note": s.seal().to_json(), "copy": {"format": FORMAT}, "sealedValues": ["/note"]})
    report = _verify(s)
    assert f"line_{n}:sealed_value_refused:undeclared" in report["failures"]
    assert [v["status"] for v in report["sealed"]["values"] if v["line"] == n] == ["refused"]
    assert [status for _, status, _ in sv.open_values(s.journal.statements()[n - 1], s.store, {})] == ["refused"]


def test_generated_values_with_one_handle_under_two_roles_are_refused_everywhere() -> None:
    drawn = {"shared": 0}

    @_SETTINGS
    @given(_cases())
    def run(case: Any) -> None:
        schema, record, roles, subject, _ = case
        assume(len(roles) > 1)
        with tempfile.TemporaryDirectory() as root:
            s = _Setup(Path(root))
            doc = s.seal(schema, record, roles, subject).to_json()
            _shared(doc, s.store)
            drawn["shared"] += 1
            _check_refused(s, "handle_shared", doc)

    run()
    assert drawn["shared"]


# ---- the twin on every committed journal case ----------------------------------------------------------------------
SHARED = Path(__file__).resolve().parents[1] / "vectors" / "shared"
_TRUST_MEMBERS = {"grantRootKeyIds", "quorumPolicies", "identityIssuers", "identityProfile", "agentSponsors",
                  "standingGrants", "waiveRevocation"}  # fmt: skip


def _trust_of(doc: dict[str, Any] | None) -> Trust | None:
    """The Trust a committed case's trust document states (None: the case pins none); a member this reading does not
    map fails the test."""
    if doc is None:
        return None
    assert set(doc) <= _TRUST_MEMBERS, set(doc) - _TRUST_MEMBERS
    return Trust(grant_root_key_ids=frozenset(doc.get("grantRootKeyIds", ())),
                 quorum_policies=dict(doc.get("quorumPolicies", {})),
                 identity_issuers={k: frozenset(v) for k, v in doc.get("identityIssuers", {}).items()},
                 identity_profile=doc.get("identityProfile", "basic"),
                 agent_sponsors={k: frozenset(tuple(p) for p in v) for k, v in doc.get("agentSponsors", {}).items()},
                 standing_grants=tuple(tuple(g) for g in doc.get("standingGrants", ())),
                 waive_revocation=doc.get("waiveRevocation", False))  # fmt: skip


def _committed_journal_cases() -> list[tuple[str, dict[str, Any]]]:
    out = []
    for path in sorted(SHARED.glob("*.json")):
        rows = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(rows, list):
            out += [(f"{path.stem}:{row['id']}", row) for row in rows if isinstance(row, dict) and "journal" in row]
    return out


def test_the_typescript_twin_and_this_reader_agree_on_every_committed_journal_case(tmp_path: Path) -> None:
    cases = _committed_journal_cases()
    assert {name.split(":")[0] for name, _ in cases} >= {"loss", "grants", "approvals"} and len(cases) > 100
    for n, (name, row) in enumerate(cases):
        directory = tmp_path / str(n) / "journal"
        directory.mkdir(parents=True)
        (directory / "journal.jsonl").write_text("".join(line + "\n" for line in row["journal"]), encoding="utf-8")
        pems = [k.encode() for k in row["keys"]]
        py = verify_journal(directory, pems, row["checkpoint"], trust=_trust_of(row["trust"]))
        assert {k: py[k] for k in row["expected"]} == row["expected"], name  # the case is read as committed
        assert py["sealedOpening"] == "none" and py["sealed"] == {"values": [], "subjects": []}, name
        more: tuple[str, ...] = ()
        if row["trust"] is not None:
            (tmp_path / str(n) / "trust.json").write_text(json.dumps(row["trust"]))
            more = ("--trust", str(tmp_path / str(n) / "trust.json"))
        ts = _ts_verify(directory, pems, row["checkpoint"], more)
        for member in ("verdict", "failures", "checkpoint"):
            assert ts[member] == py[member], (name, member, ts[member], py[member])
        assert ts.get("notEstablished", []) == py["notEstablished"], name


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
