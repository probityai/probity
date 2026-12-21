"""Sealed values inside the signed journal, and the subject keys that open them, held outside the journal.

A sealed value is one JSON object a caller seals once and places anywhere in a journal line's predicate::

    {"format": "probity-sealed-value/v1", "handles": {role: handle}, "kept": {path: value},
     "erasure": <the record envelope v2 block erasure.seal returns>, "ciphertexts": {sha256: base64}}

``ciphertexts`` holds the blobs (nonce || ciphertext) inline as padded standard base64, so the line's signature covers
the ciphertext bytes and destroying a key changes no signed byte. The journal admits a value only when its members, as
given, are in the accepted form and it opens under the keys its handles name, and writes the pointers of a line's values
in its reserved predicate member ``sealedValues``.

A subject key is the 32-byte key record envelope v2 derives one person's field keys from (docs/erasure.md). A handle
names it: 32 lower-case hex characters a key store minted at random, written in clear wherever the key is used, so a
reader tells a key a store destroyed from one it never held. Erasing a person is one act: the store replaces the key
with its tombstone, and nothing signed changes.

Keys are read through ``SubjectKeyReader`` (``key``) and kept by ``SubjectKeys`` (``create``, ``destroy``).
``FileSubjectKeys`` is the file backend. A store answers only for an exact handle: anything else, a ``str`` subclass
included, is a handle it never minted, so a value that compares or hashes like another handle never reads, matches or
destroys that handle's key.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Container, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol, runtime_checkable

from . import erasure
from .core import admitted_loads, decimal, unb64
from .erasure import EnvelopeError, Opened, Schema
from .identifiers import identifier, same_identifier

FORMAT: Final = "probity-sealed-value/v1"
#: The predicate types verify_journal re-judges in clear (journal.CHECKED_TYPES is this tuple): the tool-call record,
#: the governance step, and the journal's gap, torn-tail and checkpoint lines. A sealed value in one is refused.
CHECKED_TYPES: Final = tuple(identifier(f"agent-evidence-vectors/predicate/v1/{name}") for name in (
    "tool-call-record", "governance-step", "tool-call-journal-gap", "tool-call-journal-torn-tail",
    "tool-call-journal-checkpoint"))  # fmt: skip
#: The predicate members the journal writes: a caller's predicate never carries them.
SEALED_VALUES: Final = "sealedValues"
#: The member of an erase line naming the handles it erases and the key store's provenance (``Journal.erase``).
ERASES: Final = "erases"
RESERVED: Final = (SEALED_VALUES, ERASES)
ERASES_STORE: Final = "keyStore"
#: Members the journal sets on every line: no value is placed under one.
JOURNAL_MEMBERS: Final = frozenset({"at", "prev", "seq"})
_VALUE_MEMBERS: Final = frozenset({"format", "handles", "kept", "erasure", "ciphertexts"})
_SEALED_OVERHEAD: Final = erasure.NONCE_BYTES + erasure.TAG_BYTES
#: Nesting past this is not a sealed value's (jcs-admit's reader refuses past 128 levels in the whole line).
_MAX_DEPTH: Final = 64
KEYS_FORMAT: Final = "probity-subject-keys/v1"
HANDLE_BYTES: Final = 16
KEY_BYTES: Final = erasure.KEY_BYTES
_HANDLE = re.compile(r"[0-9a-f]{32}")
_KEY_HEX = re.compile(r"[0-9a-f]{64}")

#: What a key store answers for a handle whose key it cannot give: a tombstone, a handle never minted, any failure.
DESTROYED: Final = "subject_key_destroyed"
UNKNOWN: Final = "subject_key_unknown"
UNAVAILABLE: Final = "subject_keys_unavailable"
_ANSWERS: Final = (DESTROYED, UNKNOWN, UNAVAILABLE)
#: A subject status verify reports as a failure, and the failure code it reports (``<code>:<handle>``).
_SUBJECT_FAILURES: Final = {"keys_unavailable": UNAVAILABLE, "subject_key_unknown": UNKNOWN,
                            "key_destroyed_without_erasure": "subject_key_destroyed_without_erasure",
                            "erasure_incomplete": "erasure_incomplete"}


class SubjectKeyError(Exception):
    """A key store's answer for a handle it gives no key for: ``reason`` is ``subject_key_destroyed`` (the store holds
    its tombstone), ``subject_key_unknown`` (never minted, or not a handle) or ``subject_keys_unavailable`` (any read
    failure)."""

    def __init__(self, reason: str, handle: str = "") -> None:
        super().__init__(f"{reason}: {handle}" if handle else reason)
        # pickle and copy rebuild an exception from its message and then restore these two members, so a destroyed
        # answer from another process keeps its reason and never reads as an unavailable store
        self.reason = reason
        self.handle = handle


@runtime_checkable
class SubjectKeyReader(Protocol):
    """Reads subject keys: ``key(handle)`` is exactly 32 bytes or raises ``SubjectKeyError``. ``provenance`` names the
    backend and never a path, a user or a host."""

    @property
    def provenance(self) -> Mapping[str, str]: ...

    def key(self, handle: str) -> bytes: ...


@runtime_checkable
class SubjectKeys(SubjectKeyReader, Protocol):
    """A key store: ``create`` mints a fresh handle and key, durable before it returns, never a tombstoned handle;
    ``destroy`` replaces a key with its tombstone, durable before it returns, idempotent on a destroyed handle and
    ``SubjectKeyError(subject_key_unknown)`` for a handle never minted."""

    def create(self) -> str: ...

    def destroy(self, handle: str) -> None: ...


def is_handle(value: Any) -> bool:
    """A handle: an exact ``str`` (never a subclass) of 32 lower-case hex characters."""
    return type(value) is str and _HANDLE.fullmatch(value) is not None


def read_key(keys: SubjectKeyReader, handle: Any) -> bytes | str:
    """The key ``keys`` gives for ``handle`` (exactly 32 bytes), else the store's answer: ``subject_key_destroyed``,
    ``subject_key_unknown`` or ``subject_keys_unavailable``. A ``handle`` that is not an exact handle is
    ``subject_key_unknown`` and the store is never called with it. Any other exception, reason or return value is
    ``subject_keys_unavailable``: a store that fails is never read as having destroyed a key."""
    if not is_handle(handle):
        return UNKNOWN
    try:
        key = keys.key(handle)
    except SubjectKeyError as exc:
        return exc.reason if exc.reason in _ANSWERS else UNAVAILABLE
    except Exception:  # noqa: BLE001 - any failure of a store is an unavailable store, never a destroyed key
        return UNAVAILABLE
    return key if type(key) is bytes and len(key) == KEY_BYTES else UNAVAILABLE


def _fsync_directory(path: Path) -> None:
    directory = os.open(path, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class FileSubjectKeys:
    """Subject keys in one JSON file, ``{"format": "probity-subject-keys/v1", "keys": {handle: 64 hex}, "destroyed":
    [sorted handles]}``, mode 0600. Every call reads the file under a shared lock on ``<path>.lock`` with no cache, so
    an instance opened before another process destroyed a key never reads it or writes it back; every write is a
    temporary file, fsync, rename and directory fsync under an exclusive lock. A file that is missing, not a regular
    file, readable or writable by group or others, or not exactly this format is unavailable.

    Its claim: once ``destroy`` returns, the key is in no file of the store's directory that the store wrote, the
    temporary file of a write that died before its rename included. Device block remanence and copies the caller
    makes (backups) are outside it."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._temporary = re.compile(re.escape(f".{self.path.name}.") + r"[0-9a-f]{16}\.tmp")

    @property
    def provenance(self) -> Mapping[str, str]:
        return {"backend": "file"}

    @contextmanager
    def _locked(self, mode: int) -> Iterator[None]:
        try:
            fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        try:
            fcntl.flock(fd, mode)
            yield
        finally:
            os.close(fd)

    def _read(self, *, missing_ok: bool = False) -> tuple[dict[str, str], list[str]]:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError as exc:
            if missing_ok:
                return {}, []
            raise SubjectKeyError(UNAVAILABLE) from exc
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise SubjectKeyError(UNAVAILABLE)
            with os.fdopen(os.dup(fd), "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        finally:
            os.close(fd)
        try:
            doc = admitted_loads(data)
        except ValueError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        if not isinstance(doc, dict) or set(doc) != {"format", "keys", "destroyed"} or doc["format"] != KEYS_FORMAT:
            raise SubjectKeyError(UNAVAILABLE)
        keys, destroyed = doc["keys"], doc["destroyed"]
        if (not isinstance(keys, dict) or not isinstance(destroyed, list)
                or not all(is_handle(h) and isinstance(k, str) and _KEY_HEX.fullmatch(k) for h, k in keys.items())
                or not all(is_handle(h) for h in destroyed) or destroyed != sorted(set(destroyed))
                or set(destroyed) & set(keys)):  # fmt: skip
            raise SubjectKeyError(UNAVAILABLE)
        return keys, destroyed

    def _sweep(self) -> None:
        """Remove the temporary files of writes that died before their rename (each holds every key of its moment),
        then fsync the directory when one was removed, so the removal is durable before the write goes on. Called
        under the exclusive lock, where no write is in flight, so each one found is a leftover; only names of this
        store's own temporary form are removed."""
        try:
            removed = False
            for name in os.listdir(self.path.parent):
                if self._temporary.fullmatch(name):
                    try:
                        os.unlink(self.path.parent / name)
                    except FileNotFoundError:
                        continue
                    removed = True
            if removed:
                _fsync_directory(self.path.parent)
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc

    def _write(self, keys: Mapping[str, str], destroyed: Sequence[str]) -> None:
        doc = {"destroyed": sorted(destroyed), "format": KEYS_FORMAT, "keys": dict(sorted(keys.items()))}
        data = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
        temp = self.path.with_name(f".{self.path.name}.{os.urandom(8).hex()}.tmp")
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                written = 0
                while written < len(data):  # os.write may write fewer bytes (a full disk, a file size limit)
                    count = os.write(fd, data[written:])
                    if count <= 0:  # no progress is a failed write: the old store stays whole
                        raise OSError("short write to the key store's temporary file")
                    written += count
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temp, self.path)
            _fsync_directory(self.path.parent)
        except OSError as exc:
            temp.unlink(missing_ok=True)
            raise SubjectKeyError(UNAVAILABLE) from exc

    def key(self, handle: str) -> bytes:
        if not is_handle(handle):
            raise SubjectKeyError(UNKNOWN)
        with self._locked(fcntl.LOCK_SH):
            keys, destroyed = self._read()
        if handle in destroyed:
            raise SubjectKeyError(DESTROYED, handle)
        if handle not in keys:
            raise SubjectKeyError(UNKNOWN, handle)
        return bytes.fromhex(keys[handle])

    def create(self) -> str:
        with self._locked(fcntl.LOCK_EX):
            self._sweep()
            keys, destroyed = self._read(missing_ok=True)
            handle = os.urandom(HANDLE_BYTES).hex()
            while handle in keys or handle in destroyed:
                handle = os.urandom(HANDLE_BYTES).hex()
            self._write({**keys, handle: os.urandom(KEY_BYTES).hex()}, destroyed)
        return handle

    def destroy(self, handle: str) -> None:
        if not is_handle(handle):
            raise SubjectKeyError(UNKNOWN)  # before the lock: a value that is not a handle writes nothing
        with self._locked(fcntl.LOCK_EX):
            self._sweep()  # before any early return: a destroy leaves no leftover copy of a key behind
            keys, destroyed = self._read()
            if handle in destroyed:
                return
            if handle not in keys:
                raise SubjectKeyError(UNKNOWN, handle)
            self._write({h: k for h, k in keys.items() if h != handle}, [*destroyed, handle])


class ErasureRefused(ValueError):
    """An erase the journal refuses before its line is written: ``reason`` names the rule (``handles_malformed``,
    ``checked_type``, ``subject_keys_absent``, ``subject_already_erased`` or the store's answer for a handle), and
    nothing was written or destroyed."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"erasure_refused: {reason}" + (f" ({detail})" if detail else ""))
        # pickle and copy restore these two members after rebuilding the exception from its message
        self.reason = reason
        self.detail = detail


def erases_refusal(member: Any, checked: bool, erased: Mapping[str, Any]) -> str | None:
    """The one rule the writer's fold and verify_journal apply to a line's ``erases`` member: None when it is admitted,
    else the refusal ``erasure_refused:<detail>``. Admitted: the line's predicate type is not one verify_journal
    re-checks in clear (``checked_type``); the member is an object with exactly ``handles`` and ``keyStore``,
    ``handles`` a non-empty list of distinct handles sorted by code point and ``keyStore`` an object of str names and
    str values, each of its exact type (``erases_malformed``); no handle is in ``erased``, the handles earlier lines
    erased (``subject_already_erased``)."""
    if checked:
        return "erasure_refused:checked_type"
    if (type(member) is not dict or not all(type(name) is str for name in member)
            or set(member) != {"handles", ERASES_STORE} or type(member["handles"]) is not list
            or not member["handles"] or not all(is_handle(h) for h in member["handles"])
            or member["handles"] != sorted(set(member["handles"])) or type(member[ERASES_STORE]) is not dict
            or not all(type(k) is str and type(v) is str for k, v in member[ERASES_STORE].items())):  # fmt: skip
        return "erasure_refused:erases_malformed"
    if any(h in erased for h in member["handles"]):
        return "erasure_refused:subject_already_erased"
    return None


# ---- the sealed value ----------------------------------------------------------------------------------------------
class SealedValueRefused(ValueError):
    """A sealed value the journal refuses: ``reason`` names the rule (``handle_malformed``, ``block:<code>``,
    ``open:<code>`` and the rest of docs/erasure.md), and nothing was written."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"sealed_value_refused: {reason}" + (f" ({detail})" if detail else ""))
        # pickle and copy restore these two members after rebuilding the exception from its message
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class SealedValue:
    """One sealed value. The constructor takes any members and checks nothing; ``from_json`` admits only the accepted
    form, and the journal judges a value's members as given before it writes, so a value built by hand is judged where
    it is used."""

    handles: Any
    kept: Any
    erasure: Any
    ciphertexts: Any
    format: Any = FORMAT
    _extra: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def members(self) -> dict[str, Any]:
        """The value's members exactly as given (no copy, no conversion): what ``check_value`` judges."""
        return {**self._extra, "format": self.format, "handles": self.handles, "kept": self.kept,
                "erasure": self.erasure, "ciphertexts": self.ciphertexts}

    def to_json(self) -> dict[str, Any]:
        """The value's JSON object, a fresh copy, once ``check_value`` admits its members as given; else
        ``SealedValueRefused`` naming the first rule they break."""
        doc = self.members()
        check_value(doc)
        return json.loads(json.dumps(doc, allow_nan=False))  # type: ignore[no-any-return]

    @classmethod
    def from_json(cls, doc: Any) -> SealedValue:
        """The value of a JSON object in the accepted form, judged as given; ``SealedValueRefused`` naming the first
        rule it breaks."""
        check_value(doc)
        return cls(doc["handles"], doc["kept"], doc["erasure"], doc["ciphertexts"])


def _exact_json(value: Any, depth: int = 0) -> bool:
    """``value`` is JSON the format holds, each part of its exact type: dict with str keys, list, str, int, bool or None
    (never a subclass, a tuple, bytes, a set or a float), so a JSON round trip changes nothing and what is judged is
    what is written."""
    kind = type(value)
    if kind is str or kind is bool or kind is int or value is None:
        return True
    if depth > _MAX_DEPTH:
        return False
    if kind is dict:
        return all(type(k) is str and _exact_json(v, depth + 1) for k, v in value.items())
    if kind is list:
        return all(_exact_json(v, depth + 1) for v in value)
    return False


def check_value(doc: Any) -> None:
    """Admit one sealed value's JSON object, or raise ``SealedValueRefused`` with the first reason in this order:
    ``value_shape``, ``block:<code>``, ``handles_roles_mismatch``, ``handle_malformed``, ``handle_shared``,
    ``kept_mismatch``, ``ciphertexts_mismatch``, ``ciphertext_encoding``, ``ciphertext_digest``,
    ``ciphertext_length``, ``ciphertext_padding``.

    ``doc`` is judged as given, never after a JSON round trip: a member the round trip would change (a tuple, bytes, a
    ``str`` subclass, a float) is refused by its own rule, a handle as ``handle_malformed``, a ciphertext text as
    ``ciphertext_encoding`` and anything else as ``value_shape``."""
    if (type(doc) is not dict or not all(type(name) is str for name in doc)  # by type, before set() hashes a name
            or set(doc) != _VALUE_MEMBERS or type(doc["format"]) is not str
            or doc["format"] != FORMAT or not all(type(doc[m]) is dict for m in ("handles", "kept", "ciphertexts"))
            or not all(type(name) is str for m in ("handles", "ciphertexts") for name in doc[m])
            or not all(_exact_json(doc[m]) for m in ("kept", "erasure"))):  # fmt: skip
        raise SealedValueRefused("value_shape")
    block = doc["erasure"]
    if type(block) is not dict:
        raise SealedValueRefused("block:not_envelope_v2")
    try:
        erasure.check_block(block)
    except EnvelopeError as exc:
        raise SealedValueRefused(f"block:{exc.code}") from None
    entries = block["ciphertexts"]
    handles = doc["handles"]
    if set(handles) != {e["subject"] for e in entries}:
        raise SealedValueRefused("handles_roles_mismatch")
    for role in sorted(handles):
        if not is_handle(handles[role]):
            raise SealedValueRefused("handle_malformed", role)
    if len(set(handles.values())) != len(handles):
        raise SealedValueRefused("handle_shared")
    if set(doc["kept"]) != {p for p, c in block["classes"].items() if c == erasure.KEPT}:
        raise SealedValueRefused("kept_mismatch")
    texts = doc["ciphertexts"]
    if set(texts) != {e["sha256"] for e in entries}:
        raise SealedValueRefused("ciphertexts_mismatch")
    for entry in entries:
        text = texts[entry["sha256"]]
        try:
            if type(text) is not str:  # unb64 reads any str subclass: only the exact type is the format's text
                raise ValueError("not an exact str")
            blob = unb64(text)
        except ValueError:
            raise SealedValueRefused("ciphertext_encoding", entry["subject"]) from None
        if hashlib.sha256(blob).hexdigest() != entry["sha256"]:
            raise SealedValueRefused("ciphertext_digest", entry["subject"])
        if len(blob) != entry["bytes"]:
            raise SealedValueRefused("ciphertext_length", entry["subject"])
        if len(blob) <= _SEALED_OVERHEAD or (len(blob) - _SEALED_OVERHEAD) % erasure.PAD:
            raise SealedValueRefused("ciphertext_padding", entry["subject"])


def seal_value(schema: Schema, record: Mapping[str, Any], subjects: Mapping[str, Any], keys: SubjectKeyReader, *,
               subject_role: str | None = None, leaf: bytes | None = None,
               nonce: Mapping[tuple[str, str], bytes] | None = None) -> SealedValue:
    """Seal ``record`` under the keys of ``subjects`` (role -> handle), read from ``keys``. A client seals once and
    keeps the value: sealing again draws a new leaf and nonce and gives other bytes, so a retry re-sends the same
    value. ``subject_role`` None means the one role of ``subjects``; with two or more it must name one of them. The
    statement-subject commitment ``erasure.seal`` computes is dropped: the caller names the line's subject.

    A handle that is not an exact str of 32 lower-case hex is ``SealedValueRefused`` ``handle_malformed`` before any
    key is read. ``EnvelopeError`` from ``erasure.seal`` passes through; ``SubjectKeyError`` when a key cannot be read;
    ``leaf`` and ``nonce`` are fixed only by vectors."""
    roles = sorted(subjects)
    for role in roles:
        if not is_handle(subjects[role]):
            raise SealedValueRefused("handle_malformed", role)
    if subject_role is None and len(roles) == 1:
        subject_role = roles[0]
    elif (subject_role is None and len(roles) > 1) or (subject_role is not None and subject_role not in subjects):
        raise SealedValueRefused("subject_role_missing", "name the statement's subject role among the subjects")
    role_keys = {}
    for role in roles:
        key = read_key(keys, subjects[role])
        if not isinstance(key, bytes):
            raise SubjectKeyError(key, subjects[role])
        role_keys[role] = key
    sealed = erasure.seal(schema, record, role_keys, record, subject_role, leaf=leaf, nonce=nonce)
    value = SealedValue(dict(subjects), sealed.kept, sealed.erasure,
                        {d: base64.b64encode(b).decode("ascii") for d, b in sealed.blobs.items()})
    check_value(value.members())
    return value


def open_value(value: SealedValue | Mapping[str, Any], keys: Mapping[str, bytes]) -> Opened:
    """``erasure.open_sealed`` over one admitted value (``check_value`` passed) with role keys; a role with no key
    reads erased. ``EnvelopeError`` when the value does not open under those keys."""
    doc = value.to_json() if isinstance(value, SealedValue) else value
    blobs = {d: unb64(t) for d, t in doc["ciphertexts"].items()}
    return erasure.open_sealed(doc["kept"], doc["erasure"], blobs, keys)


# ---- where values sit ----------------------------------------------------------------------------------------------
def pointer(path: Sequence[str | int]) -> str:
    """The RFC 6901 pointer of ``path`` (member names and list indexes)."""
    return "".join("/" + (str(p) if isinstance(p, int) else p.replace("~", "~0").replace("/", "~1")) for p in path)


def _segments(text: str) -> list[str] | None:
    """The unescaped segments of an RFC 6901 pointer other than the root, None when it is not one (an escape other
    than ``~0`` and ``~1``)."""
    if not text.startswith("/"):
        return None
    out = []
    for raw in text[1:].split("/"):
        if re.search(r"~(?![01])", raw):
            return None
        out.append(raw.replace("~1", "/").replace("~0", "~"))
    return out


def resolve(predicate: Any, text: str) -> tuple[bool, Any]:
    """(True, the value at the pointer) when it resolves; an array index is ``0`` or ``[1-9][0-9]*``, never ``-``."""
    segments = _segments(text)
    if segments is None:
        return False, None
    node = predicate
    for seg in segments:
        if isinstance(node, dict):
            if seg not in node:
                return False, None
            node = node[seg]
        elif isinstance(node, list):
            if not re.fullmatch(r"0|[1-9][0-9]{0,14}", seg) or decimal(seg) >= len(node):
                return False, None
            node = node[decimal(seg)]
        else:
            return False, None
    return True, node


def placement_ok(pointers: Any) -> bool:
    """``sealedValues`` as the journal writes it: a non-empty list of distinct exact str sorted by code point, each an
    RFC 6901 pointer other than the root whose first segment is no member the journal sets or reserves, none an
    ancestor of another."""
    if type(pointers) is not list or not pointers or not all(type(p) is str for p in pointers):
        return False
    if pointers != sorted(set(pointers)):
        return False
    for p in pointers:
        segments = _segments(p)
        if not segments or segments[0] in JOURNAL_MEMBERS or segments[0] in RESERVED:
            return False
    return not any(b.startswith(a + "/") for a in pointers for b in pointers if a != b)


def _walk(node: Any, path: tuple[str | int, ...], visit: Callable[[tuple[str | int, ...], Any], bool]) -> None:
    """Visit every object member value and list item under ``node``; ``visit`` returns False to stop descending."""
    items = node.items() if isinstance(node, Mapping) else enumerate(node) if isinstance(node, list | tuple) else ()
    for key, value in items:
        here = (*path, key)
        if visit(here, value):
            _walk(value, here, visit)


def is_look_alike(value: Any) -> bool:
    """An object that claims the sealed form by its member ``format``, or whose ``format`` is a text of a type other
    than exactly ``str``: a subclass compares and hashes as it likes but is written as its text, so what it claims
    cannot be told before it is written, and it is refused as one."""
    if not isinstance(value, Mapping) or "format" not in value:
        return False
    text = value["format"]
    return isinstance(text, str) and (type(text) is not str or text == FORMAT)


def look_alikes(predicate: Any, declared: Sequence[str]) -> list[str]:
    """The pointers of every object outside the declared ones (and outside their subtrees) that claims the sealed
    form: never read as data, refused ``undeclared``."""
    covered = set(declared)
    found: list[str] = []

    def visit(path: tuple[str | int, ...], value: Any) -> bool:
        where = pointer(path)
        if where in covered:
            return False
        if is_look_alike(value):
            found.append(where)
        return True

    _walk(predicate, (), visit)
    return sorted(found)


def place(predicate: Mapping[str, Any]) -> tuple[Any, list[tuple[str, SealedValue]], list[str]]:
    """The caller's predicate with its objects and lists copied and each ``SealedValue`` left in place, the values by
    pointer (sorted by code point) and the pointers of plain objects that claim the sealed form. The journal judges
    the copy (member names, look-alikes) and each value's members as given, then writes ``written(tree)``, so what is
    judged is what is written. A member name that is not exactly ``str`` is refused ``value_shape`` by its type before
    it is hashed or compared: a subclass can hide a reserved name or ``format`` from both and is written as plain text."""
    values: list[tuple[str, SealedValue]] = []

    def build(node: Any, path: tuple[str | int, ...]) -> Any:
        if isinstance(node, SealedValue):
            values.append((pointer(path), node))
            return node
        if isinstance(node, Mapping):
            copied: dict[str, Any] = {}
            for name, value in node.items():
                if type(name) is not str:
                    raise SealedValueRefused("value_shape", pointer(path))
                copied[name] = build(value, (*path, name))
            return copied
        if isinstance(node, list | tuple):
            return [build(v, (*path, n)) for n, v in enumerate(node)]
        return node

    out = build(predicate, ())
    values.sort(key=lambda pv: pv[0])
    return out, values, look_alikes(out, [p for p, _ in values])


def written(node: Any) -> Any:
    """``node`` (``place``'s tree) with each admitted ``SealedValue`` replaced by its JSON copy."""
    if isinstance(node, SealedValue):
        return node.to_json()
    if isinstance(node, dict):
        return {k: written(v) for k, v in node.items()}
    if isinstance(node, list):
        return [written(v) for v in node]
    return node


# ---- reading values ------------------------------------------------------------------------------------------------
def values(statement: Mapping[str, Any]) -> list[tuple[str, SealedValue]]:
    """The declared sealed values of one statement, by pointer; ``SealedValueRefused`` for a malformed ``sealedValues``
    (``pointer_malformed``), a pointer that does not resolve to an object (``pointer_unresolved``) or a value outside
    the form."""
    predicate = statement.get("predicate") if isinstance(statement, Mapping) else None
    if not isinstance(predicate, dict) or SEALED_VALUES not in predicate:
        return []
    pointers = predicate[SEALED_VALUES]
    if not placement_ok(pointers):
        raise SealedValueRefused("pointer_malformed")
    out = []
    for p in pointers:
        found, doc = resolve(predicate, p)
        if not found or type(doc) is not dict:
            raise SealedValueRefused("pointer_unresolved", p)
        out.append((p, SealedValue.from_json(doc)))
    return out


class Reading(NamedTuple):
    """One value's status (refused, not_opened, unopened or opened), the reason of a refusal and what opened."""

    status: str
    reason: str | None
    opened: Opened | None


def subject_status(answer: bytes | str | None, erase: str | None) -> str:
    """A subject's status from the key store's answer for its handle (None: no store was given) and its erase:
    ``verified`` (an erases member of a line whose signature verified names it), ``unverified`` (only a line whose
    signature failed names it) or None. Only a verified erase and a store that answers destroyed read ``erased``; a key
    that is merely gone never does, and an unverified erase is never read as erased or live."""
    if erase == "unverified":
        return "erase_unverified"
    if answer is None:
        return "erase_declared" if erase else "not_opened"
    if isinstance(answer, bytes):
        return "erasure_incomplete" if erase else "live"
    if answer == DESTROYED:
        return "erased" if erase else "key_destroyed_without_erasure"
    return "subject_key_unknown" if answer == UNKNOWN else "keys_unavailable"


def read_value(doc: Mapping[str, Any], line: int, erased_at: Mapping[str, int],
               answer: Callable[[str], bytes | str] | None,
               unverified: Container[str] = frozenset()) -> Reading:  # fmt: skip
    """Judge one admitted value of line ``line``, given the line of each handle a verified erase line erased
    (``erased_at``), the store's answers (None: no store) and the handles only an unverified erase line names: refused
    ``subject_erased`` when an erase at or before its line names one of its handles, else not_opened with no store,
    unopened when a handle's subject status is neither live nor erased, erased when every handle is erased,
    partly_erased when the rest are live and it opens under their keys, opened when it opens under every key, and
    refused ``open:<code>`` when it does not open."""
    handles: Mapping[str, str] = doc["handles"]
    if any(erased_at.get(h, line + 1) <= line for h in handles.values()):
        return Reading("refused", "subject_erased", None)
    if answer is None:
        return Reading("not_opened", None, None)
    states = {role: subject_status(answer(h), "unverified" if h in unverified else "verified" if h in erased_at else None)
              for role, h in handles.items()}  # fmt: skip
    if not all(state in ("live", "erased") for state in states.values()):
        return Reading("unopened", None, None)  # fail closed: a key in any other state opens nothing
    keys = {role: answer(handles[role]) for role, state in states.items() if state == "live"}
    if not keys:
        return Reading("erased", None, None)
    try:
        opened = open_value(doc, {role: key for role, key in keys.items() if isinstance(key, bytes)})
    except EnvelopeError as exc:
        return Reading("refused", f"open:{exc.code}", None)
    return Reading("partly_erased" if len(keys) < len(states) else "opened", None, opened)


def _cached(keys: SubjectKeyReader) -> Callable[[str], bytes | str]:
    """``read_key`` over ``keys`` asked once per handle, so one subject reads one answer in a whole report."""
    seen: dict[str, bytes | str] = {}

    def answer(handle: str) -> bytes | str:
        if handle not in seen:
            seen[handle] = read_key(keys, handle)
        return seen[handle]

    return answer


def open_values(statement: Mapping[str, Any], keys: SubjectKeyReader | None,
                erased: Mapping[str, int]) -> list[tuple[str, str, Opened | None]]:  # fmt: skip
    """Each declared value of one statement with its status and what opened, given the line of each handle an erase
    line names (``erased``) and the key store (None: nothing is opened): erased, partly_erased, opened, unopened,
    not_opened or refused, as verify_journal reads it. A value outside the accepted form, in a line
    of a checked predicate type or holding an undeclared look-alike, or under a handle erased at or before the
    statement's line reads ``refused``, as verify_journal reads it (``outsider``). A statement whose ``sealedValues`` is
    malformed lists no value."""
    predicate = statement.get("predicate") if isinstance(statement, Mapping) else None
    if not isinstance(predicate, dict):
        return []
    line = predicate.get("seq")
    line = line if type(line) is int else 0
    answer = None if keys is None else _cached(keys)
    out: list[tuple[str, str, Opened | None]] = []
    for p, doc, opens in outsider(predicate, checked_type(statement.get("predicateType"))).values:
        if not opens:
            out.append((p, "refused", None))
            continue
        reading = read_value(doc, line, erased, answer)  # type: ignore[arg-type]  # opens: doc was admitted
        out.append((p, reading.status, reading.opened))
    return out


def checked_type(predicate_type: object) -> bool:
    """A predicate type verify_journal re-judges in clear, under either spelling of our identifier host."""
    return any(same_identifier(predicate_type, t) for t in CHECKED_TYPES)


class Outsider(NamedTuple):
    """The keyless checks of one line's sealed values: whether it declares any, each declared pointer with its value
    when the value is in the accepted form (else None) and whether it may be opened, and the refusal reasons."""

    declares: bool
    values: list[tuple[str, dict[str, Any] | None, bool]]
    reasons: list[str]


def outsider(predicate: Mapping[str, Any], checked: bool) -> Outsider:
    """The one reading of a line's sealed values that verify_journal and open_values share, so neither can open a
    value the other refuses: placement, a sealed value in a checked type, each value's form and an undeclared
    look-alike. A value opens only when its line has none of these refusals."""
    reasons: list[str] = []
    declared: list[str] = []
    declares = SEALED_VALUES in predicate
    if declares:
        if placement_ok(predicate[SEALED_VALUES]):
            declared = list(predicate[SEALED_VALUES])
        else:
            reasons.append("pointer_malformed")
        if checked:
            reasons.append("checked_type")
    undeclared = look_alikes(predicate, declared)
    values: list[tuple[str, dict[str, Any] | None, bool]] = []
    for p in declared:
        found, doc = resolve(predicate, p)
        try:
            if not found or type(doc) is not dict:
                raise SealedValueRefused("pointer_unresolved")
            check_value(doc)
        except SealedValueRefused as exc:
            reasons.append(exc.reason)
            values.append((p, None, False))
            continue
        values.append((p, doc, not checked and not undeclared))
    if undeclared:
        reasons.append("undeclared")
    return Outsider(declares, values, reasons)


# ---- the verify report ---------------------------------------------------------------------------------------------
@dataclass
class _Value:
    line: int
    pointer: str
    doc: Mapping[str, Any] | None
    status: str | None = None


@dataclass(frozen=True)
class _Erase:
    line: int
    at: Any
    key_store: Mapping[str, str]


@dataclass
class Ledger:
    """What ``verify_journal`` reads of sealed values and erase lines, line by line, before the key store is asked."""

    values: list[_Value] = field(default_factory=list)
    declared: bool = False
    #: Lines a value of which did not open (a line failure found once the key store was asked).
    refused_lines: set[int] = field(default_factory=set)
    #: Each handle an admitted erases member of a line whose signature verified names, with that line.
    erased: dict[str, _Erase] = field(default_factory=dict)
    #: Each handle only an erases member of a line whose signature failed names, with the first such line.
    unverified: dict[str, int] = field(default_factory=dict)

    def unsigned(self, i: int, predicate: Any) -> None:
        """A line whose signature did not verify (its failure is reported already): a well-formed erases member of it
        makes each handle it names read ``erase_unverified``, never erased and never live."""
        member = predicate.get(ERASES) if isinstance(predicate, Mapping) else None
        if member is not None and erases_refusal(member, False, {}) is None:
            self.declared = True
            for h in member["handles"]:
                self.unverified.setdefault(h, i)

    def line(self, i: int, predicate: Mapping[str, Any], checked: bool) -> list[str]:
        """The outsider checks of one line (no key is read): its erases member (``erases_refusal``), each declared
        value's placement and form, a sealed value in a checked type and an undeclared look-alike. Located failures."""
        problems: list[str] = []
        if ERASES in predicate:
            self.declared = True
            refusal = erases_refusal(predicate[ERASES], checked, self.erased)
            if refusal is not None:
                problems.append(f"line_{i}:{refusal}")
            else:
                for h in predicate[ERASES]["handles"]:
                    self.erased[h] = _Erase(i, predicate.get("at"), dict(predicate[ERASES][ERASES_STORE]))
        judged = outsider(predicate, checked)
        self.declared = self.declared or judged.declares
        for p, doc, opens in judged.values:  # a value that opens is judged by the report, once every line was read
            self.values.append(_Value(i, p, doc, None if opens else "refused"))
        where = f"line_{i}"
        for reason in judged.reasons:
            problems.append(f"{where}:sealed_value_refused:{reason}")
        return problems

    def report(self, keys: SubjectKeyReader | None, waived: bool) -> tuple[dict[str, Any], str, list[str], list[str]]:
        """(the ``sealed`` report member, ``sealedOpening``, failures, notEstablished) once every line was read. A key
        state is a failure of its subject, reported once per handle; only a value that does not open fails its line."""
        answer = None if keys is None else _cached(keys)
        failures: list[str] = []
        erased_at = {h: e.line for h, e in self.erased.items()}
        unverified = set(self.unverified) - set(erased_at)
        for v in self.values:
            if v.status is not None or v.doc is None:
                continue
            reading = read_value(v.doc, v.line, erased_at, answer, unverified)
            v.status = reading.status
            if reading.reason is not None:
                self.refused_lines.add(v.line)
                failures.append(f"line_{v.line}:sealed_value_refused:{reading.reason}")
        counts: dict[str, int] = dict.fromkeys([*self.erased, *unverified], 0)
        for v in self.values:
            for h in (v.doc or {}).get("handles", {}).values():
                counts[h] = counts.get(h, 0) + 1
        subjects = []
        for h in sorted(counts):
            erase = self.erased.get(h)
            kind = "verified" if erase is not None else "unverified" if h in unverified else None
            status = subject_status(None if answer is None else answer(h), kind)
            if status in _SUBJECT_FAILURES:
                failures.append(f"{_SUBJECT_FAILURES[status]}:{h}")
            subjects.append({"handle": h, "status": status, "values": counts[h],
                             "erasedLine": erase.line if erase is not None else self.unverified.get(h),
                             "erasedAt": None if erase is None else erase.at,
                             "keyStore": None if erase is None else dict(erase.key_store)})
        report = {"values": [{"line": v.line, "pointer": v.pointer, "status": v.status} for v in self.values],
                  "subjects": subjects}
        opening = opening_status(self.declared, keys is not None, waived)
        not_established: list[str] = []
        if opening == "not_supplied":
            not_established.append(f"sealed_not_opened:{sum(v.status == 'not_opened' for v in self.values)}")
        return report, opening, failures, not_established


def opening_status(declared: bool, keys_given: bool, waived: bool) -> str:
    """``sealedOpening``: none (no sealed value is declared), checked (a key store was given), waived (the auditor
    waived opening) or not_supplied, which keeps the verdict from PASS."""
    if not declared:
        return "none"
    if keys_given:
        return "checked"
    return "waived" if waived else "not_supplied"
