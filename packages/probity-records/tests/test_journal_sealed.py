"""Sealed values inside the signed journal: what append admits, what verify_journal reports, and that the two agree.

Every value outside the accepted set is refused at append with its one reason and nothing written, and the same value
signed into a line by a key holder who skips the journal fails verify with that reason (a key state is reported once per
subject instead). Labels come from the mutation each case applies, never from the code under test.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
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
WAIVED = Trust(waive_revocation=True)
ONE = Schema("example-note@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True)))
TWO = Schema("example-pair@1", (Rule("kind", KEPT), Rule("name", PAYLOAD, "user", personal=True, commit=True),
                                Rule("alias", PSEUDONYM, "user", personal=True),
                                Rule("note", PAYLOAD, "agent", personal=True)))
LIST = Schema("example-approvers@1", (Rule("kind", KEPT),
                                      Rule("principals.approver", PSEUDONYM, "approver", personal=True, members=True)))
RECORD = {"kind": "note", "name": "Example Person One"}
PAIR = {"kind": "pair", "name": "Example Person One", "alias": "example-one", "note": "Example Agent Note"}


class _Setup:
    def __init__(self, root: Path, *, keys: bool = True) -> None:
        (root / "keys").mkdir(parents=True, exist_ok=True)
        self.store = FileSubjectKeys(root / "keys" / "subject-keys.json")
        self.signer = Signer.generate()
        self.journal = Journal(root / "journal", self.signer, clock=CLOCK, subject_keys=self.store if keys else None)

    def seal(self, schema: Schema = ONE, record: dict[str, Any] = RECORD, roles: tuple[str, ...] = ("user",),
             subject_role: str | None = None) -> sv.SealedValue:
        return seal_value(schema, record, {r: self.store.create() for r in roles}, self.store,
                          subject_role=subject_role)

    def verify(self, keys: Any = "store", trust: Trust = WAIVED) -> dict[str, Any]:
        return verify_journal(self.journal.directory, [self.signer.public_pem()], self.journal.checkpoint(),
                              trust=trust, subject_keys=self.store if keys == "store" else keys)

    def hand_sign(self, predicate: dict[str, Any], predicate_type: str = TYPE) -> int:
        """A line a key holder writes without the journal's admission: the bytes any signer can produce."""
        seq, head = self.journal.head()
        _, line = self.journal._line(predicate_type, "note", "0" * 64, predicate, seq, head)
        with self.journal.path.open("ab") as fh:
            fh.write(line)
        return seq + 1


def _value_of(doc: dict[str, Any]) -> sv.SealedValue:
    """A SealedValue built by hand from any members (the constructor checks nothing)."""
    extra = {k: v for k, v in doc.items() if k not in ("format", "handles", "kept", "erasure", "ciphertexts")}
    return sv.SealedValue(doc.get("handles"), doc.get("kept"), doc.get("erasure"), doc.get("ciphertexts"),
                          doc.get("format"), extra)


def _first(doc: dict[str, Any]) -> str:
    return min(doc["handles"])


def _reblob(doc: dict[str, Any], blob: bytes) -> None:
    """Replace the first ciphertext with ``blob``, its entry's digest and length made to match."""
    entry = doc["erasure"]["ciphertexts"][0]
    del doc["ciphertexts"][entry["sha256"]]
    entry["sha256"], entry["bytes"] = __import__("hashlib").sha256(blob).hexdigest(), len(blob)
    doc["ciphertexts"][entry["sha256"]] = base64.b64encode(blob).decode()


def _text(doc: dict[str, Any]) -> tuple[str, str]:
    digest = doc["erasure"]["ciphertexts"][0]["sha256"]
    return digest, doc["ciphertexts"][digest]


def _set_text(doc: dict[str, Any], text: str) -> None:
    doc["ciphertexts"][_text(doc)[0]] = text


def _flip(doc: dict[str, Any]) -> None:
    blob = bytearray(base64.b64decode(_text(doc)[1]))
    blob[-1] ^= 1
    _set_text(doc, base64.b64encode(bytes(blob)).decode())


def _set_handle(doc: dict[str, Any], handle: Any) -> None:
    doc["handles"][_first(doc)] = handle


class _StrSub(str):
    pass


#: (label, mutation of a deep copy of a member's JSON, given the store). Each label is the reason its mutation must meet.
MUTATIONS: list[tuple[str, Callable[[dict[str, Any], FileSubjectKeys], None]]] = [
    ("value_shape", lambda d, s: d.update(extra=1)),
    ("value_shape", lambda d, s: d.update(format="Probity-Sealed-Value/v1")),
    ("value_shape", lambda d, s: d["kept"].update(kind=("a", "tuple"))),
    ("value_shape", lambda d, s: d["kept"].update(kind=float("nan"))),
    ("block:not_envelope_v2", lambda d, s: d["erasure"].update(format="probity-record-envelope/v1")),
    ("block:leaf_id_malformed", lambda d, s: d["erasure"].update(leaf="ZZ")),
    ("block:ciphertexts_malformed", lambda d, s: d["erasure"]["ciphertexts"][0].update(bytes=True)),
    ("handles_roles_mismatch", lambda d, s: d["handles"].update(session="0" * 32)),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)].upper())),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)][:31])),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)] + "0")),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)][:31] + " ")),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)][:16] + "\n" + d["handles"][_first(d)][17:])),
    ("handle_malformed", lambda d, s: _set_handle(d, d["handles"][_first(d)].encode())),
    ("handle_malformed", lambda d, s: _set_handle(d, _StrSub(d["handles"][_first(d)]))),
    ("kept_mismatch", lambda d, s: d["kept"].update(extra="x")),
    ("ciphertexts_mismatch", lambda d, s: d["ciphertexts"].update({"0" * 64: "AAAA"})),
    ("ciphertext_encoding", lambda d, s: _set_text(d, _text(d)[1].rstrip("="))),
    ("ciphertext_encoding", lambda d, s: _set_text(d, _text(d)[1] + "\n")),
    ("ciphertext_encoding", lambda d, s: _set_text(d, _text(d)[1][:8] + " " + _text(d)[1][8:])),
    ("ciphertext_encoding", lambda d, s: _set_text(d, base64.urlsafe_b64encode(b"\xfb\xff" * 150).decode())),
    ("ciphertext_digest", lambda d, s: _flip(d)),
    ("ciphertext_length", lambda d, s: d["erasure"]["ciphertexts"][0].update(bytes=d["erasure"]["ciphertexts"][0]["bytes"] + 256)),
    ("ciphertext_padding", lambda d, s: _reblob(d, os.urandom(28 + 255))),
    ("ciphertext_padding", lambda d, s: _reblob(d, os.urandom(28 + 257))),
    ("subject_key_destroyed", lambda d, s: s.destroy(d["handles"][_first(d)])),
    ("subject_key_unknown", lambda d, s: _set_handle(d, "f" * 32)),
    ("open:ciphertext_refused", lambda d, s: _set_handle(d, s.create())),
]
JSON_LABELS = {"value_shape", "handle_malformed"}  # mutations JSON cannot carry are judged at append only
KEY_STATES = {"subject_key_destroyed": "subject_key_destroyed_without_erasure", "subject_key_unknown": "subject_key_unknown"}


def _jsonable(doc: Any) -> bool:
    try:
        return json.loads(json.dumps(doc, allow_nan=False)) == doc and sv._exact_json(doc)
    except (TypeError, ValueError):
        return False


def _check_refused(s: _Setup, label: str, doc: dict[str, Any], predicate: Callable[[Any], dict[str, Any]]) -> None:
    """Append refuses ``doc`` with ``label`` and writes nothing; signed by hand, verify fails it with ``label``."""
    before = s.journal.path.read_bytes() if s.journal.path.exists() else b""
    with pytest.raises(SealedValueRefused) as refused:
        s.journal.append(TYPE, "note", "0" * 64, predicate(_value_of(copy.copy(doc))))
    assert refused.value.reason == label and str(refused.value).startswith("sealed_value_refused: ")
    assert (s.journal.path.read_bytes() if s.journal.path.exists() else b"") == before
    if not _jsonable(doc):
        return
    n = s.hand_sign({**predicate(doc), "sealedValues": ["/note"]})
    report = s.verify()
    assert report["verdict"] == "FAIL"
    values = [v for v in report["sealed"]["values"] if v["line"] == n]
    if label in KEY_STATES:
        handle = doc["handles"][_first(doc)]
        assert f"{KEY_STATES[label]}:{handle}" in report["failures"]
        assert [v["status"] for v in values] == ["unopened"]
    else:
        assert f"line_{n}:sealed_value_refused:{label}" in report["failures"]
        assert [v["status"] for v in values] == ["refused"]
    statement = s.journal.statements()[n - 1]
    assert [status for _, status, _ in sv.open_values(statement, s.store, {})] == [
        "unopened" if label in KEY_STATES else "refused"]


@pytest.mark.parametrize(("label", "mutate"), MUTATIONS, ids=[f"{n}-{m[0]}" for n, m in enumerate(MUTATIONS)])
def test_append_verify_and_open_values_agree_on_every_value(tmp_path: Path, label: str, mutate: Any) -> None:
    s = _Setup(tmp_path)
    value = s.seal(TWO, PAIR, ("agent", "user"), subject_role="user")
    s.journal.append(TYPE, "note", "0" * 64, {"note": value})
    report = s.verify()
    assert report["verdict"] == "PASS" and [v["status"] for v in report["sealed"]["values"]] == ["opened"]
    assert sv.open_values(s.journal.statements()[0], s.store, {})[0][2].fields == PAIR  # type: ignore[union-attr]
    doc = value.to_json()
    mutate(doc, s.store)
    _check_refused(s, label, doc, lambda v: {"note": v})


def test_a_handle_format_or_ciphertext_in_another_spelling_is_refused(tmp_path: Path) -> None:
    labels = {m[0] for m in MUTATIONS[:3] + MUTATIONS[8:15] + MUTATIONS[17:21]}
    assert labels == {"value_shape", "handle_malformed", "ciphertext_encoding"}  # the table holds every spelling
    s = _Setup(tmp_path)
    for label, mutate in [m for m in MUTATIONS if m[0] in ("handle_malformed", "ciphertext_encoding")]:
        doc = s.seal().to_json()
        mutate(doc, s.store)
        _check_refused(s, label, doc, lambda v: {"note": v})


def test_whitespace_inside_a_handle_ciphertext_or_pointer_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    doc = s.seal().to_json()
    n = s.hand_sign({"note": doc, "sealedValues": ["/note~2"]})
    m = s.hand_sign({"note": doc, "sealedValues": ["/note "]})
    failures = s.verify()["failures"]
    assert f"line_{n}:sealed_value_refused:pointer_malformed" in failures
    assert f"line_{m}:sealed_value_refused:pointer_unresolved" in failures


def test_pointer_lists_and_handle_maps_out_of_order_or_repeated_are_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    s.journal.append(TYPE, "note", "0" * 64, {"a": value, "b": [value]})  # one value at two pointers: accepted
    s.journal.append(TYPE, "note", "0" * 64, {"c": value})  # and in a second line
    assert s.journal.statements()[0]["predicate"]["sealedValues"] == ["/a", "/b/0"]
    report = s.verify()
    assert report["verdict"] == "PASS" and [v["status"] for v in report["sealed"]["values"]] == ["opened"] * 3
    shared = s.seal(TWO, PAIR, ("agent", "user"), subject_role="user").to_json()
    shared["handles"]["agent"] = shared["handles"]["user"]
    _check_refused(s, "handle_shared", shared, lambda v: {"note": v})
    doc = value.to_json()
    h = sorted([s.store.create(), s.store.create()])
    lines = [s.hand_sign({"a": doc, "b": doc, "sealedValues": pointers})
             for pointers in (["/b", "/a"], ["/a", "/a"], ["/a", "/a/kept"], [])]
    erases = [s.hand_sign({"erases": {"handles": hs, "keyStore": {"backend": "file"}}})
              for hs in ([h[1], h[0]], [h[0], h[0]])]
    failures = s.verify()["failures"]
    for n in lines:
        assert f"line_{n}:sealed_value_refused:pointer_malformed" in failures
    for n in erases:
        assert f"line_{n}:erasure_refused:erases_malformed" in failures


def test_every_length_and_index_at_its_edge_is_accepted_and_one_past_it_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    doc = s.seal().to_json()
    assert {len(base64.b64decode(t)) for t in doc["ciphertexts"].values()} == {28 + 256}  # the edge itself is accepted
    ok = s.hand_sign({"list": [doc], "sealedValues": ["/list/0"]})
    bad = [s.hand_sign({"list": [doc], "sealedValues": [p]}) for p in ("/list/01", "/list/-", "/list/1")]
    report = s.verify()
    assert [v["status"] for v in report["sealed"]["values"] if v["line"] == ok] == ["opened"]
    for n in bad:
        assert f"line_{n}:sealed_value_refused:pointer_unresolved" in report["failures"]
    assert f"line_{ok}:" not in " ".join(report["failures"])


def test_a_sealed_journal_verified_without_keys_is_not_established_unless_waived(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    bare = s.verify(keys=None)
    assert bare["verdict"] == "NOT_ESTABLISHED" and bare["sealedOpening"] == "not_supplied"
    assert bare["notEstablished"] == ["sealed_not_opened:1"]
    assert [v["status"] for v in bare["sealed"]["values"]] == ["not_opened"]
    waived = s.verify(keys=None, trust=Trust(waive_revocation=True, waive_sealed_opening=True))
    assert waived["verdict"] == "PASS" and waived["sealedOpening"] == "waived"
    assert s.verify()["sealedOpening"] == "checked"
    with pytest.raises(TypeError):
        Trust(waive_sealed_opening=1)  # type: ignore[arg-type]
    plain = _Setup(tmp_path / "plain", keys=False)
    plain.journal.append(TYPE, "note", "0" * 64, {"text": "nothing sealed"})
    report = plain.verify(keys=None)
    assert report["verdict"] == "PASS" and report["sealedOpening"] == "none"
    assert report["sealed"] == {"subjects": [], "values": []}


@pytest.mark.parametrize("member", sv.RESERVED)
def test_a_caller_predicate_carrying_a_reserved_member_is_refused_before_the_lock(tmp_path: Path, member: str) -> None:
    s = _Setup(tmp_path)
    with pytest.raises(ValueError, match=f"^journal_predicate_reserved_member: {member}$"):
        s.journal.append(TYPE, "note", "0" * 64, {member: [], "note": s.seal()})
    assert sorted(p.name for p in s.journal.directory.iterdir()) == []  # no journal file, no lock file


def test_a_sealed_value_shape_outside_the_declared_pointers_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    with pytest.raises(SealedValueRefused) as refused:  # a caller that forgot SealedValue.from_json
        s.journal.append(TYPE, "note", "0" * 64, {"note": value, "copy": value.to_json()})
    assert refused.value.reason == "undeclared" and not s.journal.path.exists()
    n = s.hand_sign({"note": value.to_json(), "copy": {"format": sv.FORMAT}, "sealedValues": ["/note"]})
    m = s.hand_sign({"copy": [value.to_json()]})
    report = s.verify()
    assert report["verdict"] == "FAIL"
    assert f"line_{n}:sealed_value_refused:undeclared" in report["failures"]
    assert f"line_{m}:sealed_value_refused:undeclared" in report["failures"]


def test_a_value_inside_an_encoded_payload_is_opaque_bytes_to_the_journal(tmp_path: Path) -> None:
    sealer = _Setup(tmp_path / "sealer")
    text = base64.b64encode(json.dumps(sealer.seal().to_json()).encode()).decode()
    s = _Setup(tmp_path / "writer", keys=False)
    s.journal.append(TYPE, "note", "0" * 64, {"envelope": {"payload": text}})
    report = s.verify(keys=None)
    assert report["verdict"] == "PASS" and report["sealedOpening"] == "none" and report["sealed"]["values"] == []


@pytest.mark.parametrize("checked", CHECKED_TYPES)
def test_a_sealed_value_in_a_type_verify_checks_in_clear_is_refused(tmp_path: Path, checked: str) -> None:
    s = _Setup(tmp_path)
    value = s.seal()
    with pytest.raises(SealedValueRefused) as refused:
        s.journal.append(checked, "note", "0" * 64, {"note": value})
    assert refused.value.reason == "checked_type" and not s.journal.path.exists()
    n = s.hand_sign({"note": value.to_json(), "sealedValues": ["/note"]}, checked)
    report = s.verify()
    assert report["verdict"] == "FAIL" and f"line_{n}:sealed_value_refused:checked_type" in report["failures"]


def test_a_value_naming_another_handle_than_the_key_that_sealed_it_is_refused(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    doc = s.seal().to_json()
    _set_handle(doc, s.store.create())  # a live key, not the one that sealed the value
    _check_refused(s, "open:ciphertext_refused", doc, lambda v: {"note": v})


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
    before = s.store.path.read_bytes()
    report = s.verify(keys=_ReadOnly(s.store))
    assert report["verdict"] == "PASS" and s.store.path.read_bytes() == before


def test_a_line_the_writer_cannot_read_refuses_every_later_call(tmp_path: Path) -> None:
    s = _Setup(tmp_path)
    s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    with s.journal.path.open("ab") as fh:
        fh.write(b"{}\n")  # a whole line no writer wrote
    for _ in range(3):  # never skipped by a retry: an erase line there would be passed over
        with pytest.raises((KeyError, ValueError, TypeError)):
            s.journal.append(TYPE, "note", "0" * 64, {"note": s.seal()})
    assert s.journal.path.read_bytes().endswith(b"{}\n")


# ---- generated ------------------------------------------------------------------------------------------------------
_TEXT = st.text(alphabet="abcdefghij KLMN-_.@é中", min_size=1, max_size=40)
_SEG = st.one_of(st.text(alphabet="ab~/ x", min_size=1, max_size=4).filter(lambda t: t not in sv.RESERVED),
                 st.integers(0, 2))


@st.composite
def _cases(draw: Any) -> tuple[Schema, dict[str, Any], tuple[str, ...], str, list[str | int]]:
    kind = draw(st.sampled_from(["one", "two", "list"]))
    if kind == "one":
        schema, record, roles, subject = ONE, {"kind": draw(_TEXT), "name": draw(_TEXT)}, ("user",), "user"
    elif kind == "two":
        schema, roles, subject = TWO, ("agent", "user"), "user"
        record = {"kind": draw(_TEXT), "name": draw(_TEXT), "alias": draw(_TEXT), "note": draw(_TEXT)}
    else:
        n = draw(st.integers(1, 3))
        schema, roles, subject = LIST, tuple(f"approver.{i}" for i in range(n)), "approver.0"
        record = {"kind": draw(_TEXT), "principals": {"approver": [
            {"issuer": "https://idp.example", "subject": draw(_TEXT)} for _ in range(n)]}}
    first = draw(st.text(alphabet="ab~/ x", min_size=1, max_size=4).filter(
        lambda t: t not in ("at", "prev", "seq", *sv.RESERVED)))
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
            value = s.seal(schema, record, roles, subject)
            s.journal.append(TYPE, "note", "0" * 64, _nest(path, value))
            statement = s.journal.statements()[0]
            assert statement["predicate"]["sealedValues"] == [sv.pointer(path)]
            report = s.verify()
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
                assert s.verify()["verdict"] == "PASS"
                return
            label, mutate = MUTATIONS[pick]
            if label == "handles_roles_mismatch" and "session" in roles:
                return
            drawn["refused"] += 1
            doc = value.to_json()
            mutate(doc, s.store)
            _check_refused(s, label, doc, lambda v: {"note": v})

    run()
    assert drawn["member"] and drawn["refused"]  # both sides of the split were drawn in this run
