"""Sealed values inside the signed journal: personal fields a caller seals once, that the journal admits only when they
open, whose ciphertext the line's signature covers, and whose erasure is one act (destroying a subject key).

A sealed value is one JSON object, placed anywhere in a journal line's predicate::

    {"format": "probity-sealed-value/v1", "handles": {role: handle}, "kept": {path: value},
     "erasure": <the record envelope v2 block erasure.seal returns>, "ciphertexts": {sha256: base64}}

``erasure`` and ``kept`` are what ``erasure.seal`` returns; ``ciphertexts`` holds its blobs (nonce || ciphertext) inline
as padded standard base64, so the line's signature, the chain, every checkpoint and every witness leaf cover the
ciphertext bytes and destroying a key changes no signed byte. A role is a slot of the schema (``user``, ``approver.0``);
a handle names the key that fills it: 32 lower-case hex characters a key store minted at random, in clear, so a reader
tells a value whose subject was erased (a signed erase line names the handle and the store answers destroyed) from a
value whose key is merely gone, which never reads as erased. An outsider links the values of one handle, never their
content.

Keys live outside the journal behind ``SubjectKeyReader`` (``key``) and ``SubjectKeys`` (``create``, ``destroy``);
``FileSubjectKeys`` is the file backend. The journal writes the pointers of a line's values in its reserved predicate
member ``sealedValues`` and the handles an erase line erases in ``erases``. Spec: docs/erasure.md.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol, runtime_checkable

from . import erasure
from .core import admitted_loads, decimal, unb64
from .erasure import EnvelopeError, Opened, Schema

FORMAT: Final = "probity-sealed-value/v1"
KEYS_FORMAT: Final = "probity-subject-keys/v1"
#: The predicate members the journal writes: a caller's predicate never carries them.
SEALED_VALUES: Final = "sealedValues"
ERASES: Final = "erases"
RESERVED: Final = (SEALED_VALUES, ERASES)
#: Members the journal sets on every line; no pointer starts under one.
_JOURNAL_MEMBERS: Final = frozenset({SEALED_VALUES, ERASES, "at", "prev", "seq"})
HANDLE_BYTES: Final = 16
KEY_BYTES: Final = erasure.KEY_BYTES
_HANDLE = re.compile(r"[0-9a-f]{32}")
_KEY_HEX = re.compile(r"[0-9a-f]{64}")
_VALUE_MEMBERS: Final = frozenset({"format", "handles", "kept", "erasure", "ciphertexts"})
_SEALED_OVERHEAD: Final = erasure.NONCE_BYTES + erasure.TAG_BYTES
#: Nesting past this is not a sealed value's (jcs-admit's reader refuses past 128 levels in the whole line).
_MAX_DEPTH: Final = 64

#: What a key store answers for a handle whose key it cannot give: a tombstone, a handle never minted, any failure.
DESTROYED: Final = "subject_key_destroyed"
UNKNOWN: Final = "subject_key_unknown"
UNAVAILABLE: Final = "subject_keys_unavailable"
_ANSWERS: Final = (DESTROYED, UNKNOWN, UNAVAILABLE)

#: A subject's status in the verify report, and the failure a failing status adds.
_SUBJECT_FAILURES: Final = {"keys_unavailable": UNAVAILABLE, "erasure_incomplete": "erasure_incomplete",
                            "subject_key_unknown": UNKNOWN,
                            "key_destroyed_without_erasure": "subject_key_destroyed_without_erasure"}


class SealedValueRefused(ValueError):
    """A sealed value the journal refuses: ``reason`` names the rule (``handle_malformed``, ``block:<code>``,
    ``open:<code>``, ``subject_erased`` and the rest of docs/erasure.md), and nothing was written."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"sealed_value_refused: {reason}" + (f" ({detail})" if detail else ""))
        self.reason = reason
        self.detail = detail

    def __reduce__(self) -> tuple[Any, ...]:
        # pickle and copy rebuild an exception as cls(*self.args), and args holds the one message: rebuild from the
        # constructor's own arguments, so the refusal crosses a process pool with its reason intact
        return type(self), (self.reason, self.detail), self.__dict__


class ErasureRefused(ValueError):
    """An erase the journal refuses before its line is written: ``reason`` names the rule."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"erasure_refused: {reason}" + (f" ({detail})" if detail else ""))
        self.reason = reason
        self.detail = detail

    def __reduce__(self) -> tuple[Any, ...]:
        return type(self), (self.reason, self.detail), self.__dict__


class SubjectKeyError(Exception):
    """A key store's answer for a handle it gives no key for: ``reason`` is ``subject_key_destroyed`` (the store holds
    its tombstone), ``subject_key_unknown`` (never minted) or ``subject_keys_unavailable`` (any read failure)."""

    def __init__(self, reason: str, handle: str = "") -> None:
        super().__init__(f"{reason}: {handle}" if handle else reason)
        self.reason = reason
        self.handle = handle

    def __reduce__(self) -> tuple[Any, ...]:
        # a store answering across a process boundary keeps its reason: read whole, a destroyed key never reads as
        # an unavailable store (read_key keeps only the three known reasons)
        return type(self), (self.reason, self.handle), self.__dict__


@runtime_checkable
class SubjectKeyReader(Protocol):
    """Reads subject keys: ``key(handle)`` is exactly 32 bytes or raises ``SubjectKeyError``. ``provenance`` names the
    backend (an erase line records it) and never a path, a user or a host."""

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


def read_key(keys: SubjectKeyReader, handle: str) -> bytes | str:
    """The key ``keys`` gives for ``handle`` (exactly 32 bytes), else the store's answer: ``subject_key_destroyed``,
    ``subject_key_unknown`` or ``subject_keys_unavailable``. Any other exception, reason or return value is
    ``subject_keys_unavailable``: a store that fails is never read as having destroyed a key."""
    try:
        key = keys.key(handle)
    except SubjectKeyError as exc:
        return exc.reason if exc.reason in _ANSWERS else UNAVAILABLE
    except Exception:  # noqa: BLE001 - any failure of a store is an unavailable store, never a destroyed key
        return UNAVAILABLE
    return key if type(key) is bytes and len(key) == KEY_BYTES else UNAVAILABLE


# ---- the file key store --------------------------------------------------------------------------------------------
class FileSubjectKeys:
    """Subject keys in one JSON file, ``{"format": "probity-subject-keys/v1", "keys": {handle: 64 hex}, "destroyed":
    [sorted handles]}``, mode 0600. Every call reads the file under a shared lock on ``<path>.lock`` with no cache, so
    an instance opened before another process destroyed a key never reads it or writes it back; every write is a
    temporary file, fsync, rename and directory fsync under an exclusive lock. A file that is missing, not a regular
    file, readable or writable by group or others, or not exactly this format is unavailable.

    Its claim: a destroyed key is absent from the store file and from every file the store writes. Device block
    remanence and copies the caller makes (backups) are outside it."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")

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
        """Remove the temporary files of writes that died before their rename (a crash leaves one holding every key
        of its moment). Called under the exclusive lock, where no write is in flight, so each one found is a
        leftover; a destroy that ran after such a crash leaves no copy of the key in any file the store wrote."""
        prefix, suffix = f".{self.path.name}.", ".tmp"
        try:
            names = os.listdir(self.path.parent)
        except OSError as exc:
            raise SubjectKeyError(UNAVAILABLE) from exc
        for name in names:
            middle = name[len(prefix):-len(suffix)] if name.startswith(prefix) and name.endswith(suffix) else ""
            if len(middle) == 16 and all(c in "0123456789abcdef" for c in middle):
                try:
                    os.unlink(self.path.parent / name)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise SubjectKeyError(UNAVAILABLE) from exc

    def _write(self, keys: Mapping[str, str], destroyed: Sequence[str]) -> None:
        doc = {"destroyed": sorted(destroyed), "format": KEYS_FORMAT, "keys": dict(sorted(keys.items()))}
        data = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
        temp = self.path.with_name(f".{self.path.name}.{os.urandom(8).hex()}.tmp")
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temp, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as exc:
            temp.unlink(missing_ok=True)
            raise SubjectKeyError(UNAVAILABLE) from exc

    def key(self, handle: str) -> bytes:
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
        with self._locked(fcntl.LOCK_EX):
            self._sweep()  # before any early return: a destroy leaves no leftover copy of a key behind
            keys, destroyed = self._read()
            if handle in destroyed:
                return
            if handle not in keys:
                raise SubjectKeyError(UNKNOWN, handle)
            self._write({h: k for h, k in keys.items() if h != handle}, [*destroyed, handle])


# ---- the value -----------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class SealedValue:
    """One sealed value. The constructor takes any members and checks nothing; ``from_json`` admits only the accepted
    form, and the journal checks ``to_json()`` again before it writes, so a value built by hand is judged where it is
    used."""

    handles: Mapping[str, Any]
    kept: Mapping[str, Any]
    erasure: Mapping[str, Any]
    ciphertexts: Mapping[str, Any]
    format: Any = FORMAT
    _extra: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def members(self) -> dict[str, Any]:
        """The value's members exactly as given (no copy, no conversion): what ``check_value`` judges at append."""
        return {**self._extra, "format": self.format, "handles": self.handles, "kept": self.kept,
                "erasure": self.erasure, "ciphertexts": self.ciphertexts}

    def to_json(self) -> dict[str, Any]:
        """The value's JSON object, a fresh copy, once ``check_value`` admits its members as given; else
        ``SealedValueRefused`` naming the first rule they break."""
        doc = self.members()
        check_value(doc)
        return json.loads(json.dumps(doc, allow_nan=False))

    @classmethod
    def from_json(cls, doc: Any) -> SealedValue:
        """The value of a JSON object in the accepted form; ``SealedValueRefused`` naming the first rule it breaks."""
        check_value(doc)
        return cls(doc["handles"], doc["kept"], doc["erasure"], doc["ciphertexts"])

    def blobs(self) -> dict[str, bytes]:
        """The ciphertexts as bytes (nonce || ciphertext), by their SHA-256."""
        return {digest: unb64(text) for digest, text in self.ciphertexts.items()}


def _exact_json(value: Any, depth: int = 0) -> bool:
    """``value`` is JSON exactly as the journal writes and every reader reads it back: dict with str keys, list, str,
    int, a finite float, bool or None, each of its exact type (never a subclass, a tuple, bytes or NaN), so the JSON
    round trip changes nothing and what is judged is what is written."""
    kind = type(value)
    if kind is str or kind is bool or kind is int or value is None:
        return True
    if kind is float:
        return math.isfinite(value)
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

    ``doc`` is judged as given, never after a JSON round trip: a member the round trip would change (a tuple, a
    ``str`` subclass, a non-str key, NaN) is ``value_shape``, except a handle, which is judged by its own rule
    (``handle_malformed`` for bytes or a ``str`` subclass)."""
    if (type(doc) is not dict or set(doc) != _VALUE_MEMBERS or type(doc["format"]) is not str
            or doc["format"] != FORMAT or not all(type(doc[m]) is dict for m in ("handles", "kept", "ciphertexts"))
            or not all(type(role) is str for role in doc["handles"])
            or not all(_exact_json(doc[m]) for m in ("kept", "erasure", "ciphertexts"))):  # fmt: skip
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
        try:
            blob = unb64(texts[entry["sha256"]])
        except ValueError:
            raise SealedValueRefused("ciphertext_encoding", entry["subject"]) from None
        if hashlib.sha256(blob).hexdigest() != entry["sha256"]:
            raise SealedValueRefused("ciphertext_digest", entry["subject"])
        if len(blob) != entry["bytes"]:
            raise SealedValueRefused("ciphertext_length", entry["subject"])
        if len(blob) <= _SEALED_OVERHEAD or (len(blob) - _SEALED_OVERHEAD) % erasure.PAD:
            raise SealedValueRefused("ciphertext_padding", entry["subject"])


def seal_value(schema: Schema, record: Mapping[str, Any], subjects: Mapping[str, str], keys: SubjectKeyReader, *,
               subject_role: str | None = None, leaf: bytes | None = None,
               nonce: Mapping[tuple[str, str], bytes] | None = None) -> SealedValue:
    """Seal ``record`` under the keys of ``subjects`` (role -> handle), read from ``keys``. A client seals once and
    keeps the value: sealing again draws a new leaf and nonce and gives other bytes, so a retry re-sends the same
    value. ``subject_role`` None means the one role of ``subjects``; with two or more it must name one of them. The
    statement-subject commitment ``erasure.seal`` computes is dropped: the caller names the line's subject.
    ``EnvelopeError`` from ``erasure.seal`` passes through; ``SubjectKeyError`` when a key cannot be read; ``leaf`` and
    ``nonce`` are fixed only by vectors."""
    roles = sorted(subjects)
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


# ---- pointers ------------------------------------------------------------------------------------------------------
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
    """``sealedValues`` as the journal writes it: a non-empty list of distinct str sorted by code point, each an RFC
    6901 pointer other than the root whose first segment is no member the journal sets, none an ancestor of another."""
    if not isinstance(pointers, list) or not pointers or not all(type(p) is str for p in pointers):
        return False
    if pointers != sorted(set(pointers)):
        return False
    for p in pointers:
        segments = _segments(p)
        if not segments or segments[0] in _JOURNAL_MEMBERS:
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
    """An object that claims the sealed form by its member ``format``."""
    return isinstance(value, Mapping) and type(value.get("format")) is str and value["format"] == FORMAT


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


def place(predicate: Mapping[str, Any]) -> tuple[dict[str, Any], list[tuple[str, SealedValue]], list[str]]:
    """The caller's predicate as the journal writes it: each ``SealedValue`` replaced by its JSON object
    (``SealedValueRefused`` for a value whose members ``check_value`` refuses as given), with the values by pointer
    (sorted by code point) and the pointers of plain objects that claim the sealed form."""
    values: list[tuple[str, SealedValue]] = []

    def build(node: Any, path: tuple[str | int, ...]) -> Any:
        if isinstance(node, SealedValue):
            values.append((pointer(path), node))
            return node
        if isinstance(node, Mapping):
            return {k: build(v, (*path, k)) for k, v in node.items()}
        if isinstance(node, list | tuple):
            return [build(v, (*path, n)) for n, v in enumerate(node)]
        return node

    out = build(predicate, ())
    values.sort(key=lambda pv: pv[0])
    found = look_alikes(out, [p for p, _ in values])
    for where, value in values:  # D7 (a) to (e) on the members as given, in pointer order
        try:
            check_value(value.members())
        except SealedValueRefused as exc:
            raise SealedValueRefused(exc.reason, where) from None
    return _with_json(out), values, found


def _with_json(node: Any) -> Any:
    """``node`` with each admitted ``SealedValue`` replaced by its JSON copy."""
    if isinstance(node, SealedValue):
        return node.to_json()
    if isinstance(node, dict):
        return {k: _with_json(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_with_json(v) for v in node]
    return node


# ---- reading values ------------------------------------------------------------------------------------------------
def values(statement: Mapping[str, Any]) -> list[tuple[str, SealedValue]]:
    """The declared sealed values of one statement, by pointer; ``SealedValueRefused`` for a malformed ``sealedValues``
    (``pointer_malformed``), a pointer that does not resolve (``pointer_unresolved``) or a value outside the form."""
    predicate = statement.get("predicate") if isinstance(statement, Mapping) else None
    if not isinstance(predicate, dict) or SEALED_VALUES not in predicate:
        return []
    pointers = predicate[SEALED_VALUES]
    if not placement_ok(pointers):
        raise SealedValueRefused("pointer_malformed")
    out = []
    for p in pointers:
        found, doc = resolve(predicate, p)
        if not found or not isinstance(doc, dict):
            raise SealedValueRefused("pointer_unresolved", p)
        out.append((p, SealedValue.from_json(doc)))
    return out


def open_value(value: SealedValue | Mapping[str, Any], keys: Mapping[str, bytes]) -> Opened:
    """``erasure.open_sealed`` over one admitted value with role keys; a role with no key reads erased."""
    doc = value.to_json() if isinstance(value, SealedValue) else value
    blobs = {d: unb64(t) for d, t in doc["ciphertexts"].items()}
    return erasure.open_sealed(doc["kept"], doc["erasure"], blobs, keys)


class Reading(NamedTuple):
    """One value's status (refused, not_opened, unopened, erased, partly_erased, opened), the reason of a refusal and
    what opened."""

    status: str
    reason: str | None
    opened: Opened | None


def subject_status(erased: bool, answer: bytes | str | None) -> str:
    """A subject's status from whether a signed erase line names its handle and the store's answer (None: no reader)."""
    if answer is None:
        return "erase_declared" if erased else "not_opened"
    if answer == UNAVAILABLE:
        return "keys_unavailable"
    if answer == UNKNOWN:
        return "subject_key_unknown"
    if isinstance(answer, bytes):
        return "erasure_incomplete" if erased else "live"
    return "erased" if erased else "key_destroyed_without_erasure"


def read_value(doc: Mapping[str, Any], line: int, erased_at: Mapping[str, int],
               answer: Callable[[str], bytes | str] | None) -> Reading:
    """Judge one admitted value of line ``line`` given the line of each handle's erase (``erased_at``) and the store's
    answers (None: no reader): refused ``subject_erased`` when an erase at or before its line names a handle, else
    not_opened, unopened (a handle in a failing subject status), erased, partly_erased or opened (refused
    ``open:<code>`` when it does not open)."""
    handles: Mapping[str, str] = doc["handles"]
    if any(erased_at.get(h, line + 1) <= line for h in handles.values()):
        return Reading("refused", "subject_erased", None)
    if answer is None:
        return Reading("not_opened", None, None)
    statuses = {role: subject_status(h in erased_at, answer(h)) for role, h in handles.items()}
    if any(s in _SUBJECT_FAILURES for s in statuses.values()):
        return Reading("unopened", None, None)
    if statuses and all(s == "erased" for s in statuses.values()):
        return Reading("erased", None, None)
    live = {role: answer(handles[role]) for role, s in statuses.items() if s == "live"}
    try:
        opened = open_value(doc, {r: k for r, k in live.items() if isinstance(k, bytes)})
    except EnvelopeError as exc:
        return Reading("refused", f"open:{exc.code}", None)
    return Reading("partly_erased" if len(live) < len(statuses) else "opened", None, opened)


def open_values(statement: Mapping[str, Any], keys: SubjectKeyReader | None,
                erased: Mapping[str, int]) -> list[tuple[str, str, Opened | None]]:
    """Each declared value of one statement with its status and what opened, given the line each erased handle's
    erase line holds (``erased``) and the key store (None: nothing is opened). A value outside the accepted form, or
    under a handle an erase at or before the statement's line names, reads ``refused``."""
    predicate = statement.get("predicate") if isinstance(statement, Mapping) else None
    if not isinstance(predicate, dict) or SEALED_VALUES not in predicate or not placement_ok(predicate[SEALED_VALUES]):
        return []
    line = predicate.get("seq")
    line = line if type(line) is int else 0
    out: list[tuple[str, str, Opened | None]] = []
    undeclared = bool(look_alikes(predicate, predicate[SEALED_VALUES]))
    for p in predicate[SEALED_VALUES]:
        found, doc = resolve(predicate, p)
        try:
            if not found or not isinstance(doc, dict):
                raise SealedValueRefused("pointer_unresolved")
            check_value(doc)
        except SealedValueRefused:
            out.append((p, "refused", None))
            continue
        if undeclared:
            out.append((p, "refused", None))
            continue
        answer = None if keys is None else _cached(keys)
        reading = read_value(doc, line, erased, answer)
        out.append((p, reading.status, reading.opened))
    return out


def _cached(keys: SubjectKeyReader) -> Callable[[str], bytes | str]:
    seen: dict[str, bytes | str] = {}

    def answer(handle: str) -> bytes | str:
        if handle not in seen:
            seen[handle] = read_key(keys, handle)
        return seen[handle]

    return answer


# ---- the verify report ---------------------------------------------------------------------------------------------
@dataclass
class _Value:
    line: int
    pointer: str
    doc: Mapping[str, Any] | None
    status: str | None = None


@dataclass
class _Erase:
    line: int
    at: Any
    key_store: Mapping[str, str]


@dataclass
class Ledger:
    """What ``verify_journal`` reads of sealed values and erase lines, line by line, before the key store is asked."""

    values: list[_Value] = field(default_factory=list)
    erased: dict[str, _Erase] = field(default_factory=dict)
    declared: bool = False
    #: Lines a value of which did not open (a line failure found once the key store was asked).
    refused_lines: set[int] = field(default_factory=set)

    def line(self, i: int, predicate: Mapping[str, Any], checked: bool) -> list[str]:
        """The outsider checks of one line (no key needed): its ``erases`` member, then each declared value's form,
        placement, an undeclared look-alike and a handle erased at or before the line. Located failures."""
        where = f"line_{i}"
        problems: list[str] = []
        if ERASES in predicate:
            self.declared = True
            problems.extend(f"{where}:{p}" for p in self._erases(i, predicate, checked))
        if SEALED_VALUES not in predicate and not look_alikes(predicate, []):
            return problems
        pointers = predicate.get(SEALED_VALUES)
        declared: list[str] = []
        if SEALED_VALUES in predicate:
            self.declared = True
            if isinstance(pointers, list) and placement_ok(pointers):
                declared = list(pointers)
            else:
                problems.append(f"{where}:sealed_value_refused:pointer_malformed")
        if checked and SEALED_VALUES in predicate:
            problems.append(f"{where}:sealed_value_refused:checked_type")
        undeclared = look_alikes(predicate, declared)
        for p in declared:
            found, doc = resolve(predicate, p)
            entry = _Value(i, p, None, "refused")
            self.values.append(entry)
            if not found or not isinstance(doc, dict):
                problems.append(f"{where}:sealed_value_refused:pointer_unresolved")
                continue
            try:
                check_value(doc)
            except SealedValueRefused as exc:
                problems.append(f"{where}:sealed_value_refused:{exc.reason}")
                continue
            entry.doc = doc
            if checked or undeclared:
                continue
            if any(h in self.erased for h in doc["handles"].values()):
                problems.append(f"{where}:sealed_value_refused:subject_erased")
                continue
            entry.status = None
        if undeclared:
            problems.append(f"{where}:sealed_value_refused:undeclared")
        return problems

    def _erases(self, i: int, predicate: Mapping[str, Any], checked: bool) -> list[str]:
        handles, refused = erase_of(predicate, checked, self.erased)
        if refused is not None:
            return [refused]
        for h in handles:
            self.erased[h] = _Erase(i, predicate.get("at"), dict(predicate[ERASES]["keyStore"]))
        return []

    def report(self, keys: SubjectKeyReader | None, waived: bool) -> tuple[dict[str, Any], str, list[str], list[str]]:
        """(the ``sealed`` report member, ``sealedOpening``, failures, notEstablished) once every line was read."""
        answer = None if keys is None else _cached(keys)
        erased_at = {h: e.line for h, e in self.erased.items()}
        failures: list[str] = []
        for v in self.values:
            if v.status is not None or v.doc is None:
                continue
            reading = read_value(v.doc, v.line, erased_at, answer)
            v.status = reading.status
            if reading.reason is not None:
                self.refused_lines.add(v.line)
                failures.append(f"line_{v.line}:sealed_value_refused:{reading.reason}")
        counts: dict[str, int] = {}
        for v in self.values:
            for h in (v.doc or {}).get("handles", {}).values():
                counts[h] = counts.get(h, 0) + 1
        subjects = []
        for h in sorted({*counts, *self.erased}):
            erase = self.erased.get(h)
            status = subject_status(erase is not None, None if answer is None else answer(h))
            if status in _SUBJECT_FAILURES:
                failures.append(f"{_SUBJECT_FAILURES[status]}:{h}")
            subjects.append({"handle": h, "status": status, "values": counts.get(h, 0),
                             "erasedLine": erase.line if erase else None, "erasedAt": erase.at if erase else None,
                             "keyStore": dict(erase.key_store) if erase else None})
        report = {"values": [{"line": v.line, "pointer": v.pointer, "status": v.status} for v in self.values],
                  "subjects": subjects}
        not_established: list[str] = []
        opening = opening_status(self.declared, keys is not None, waived)
        if opening == "not_supplied":
            not_established.append(f"sealed_not_opened:{sum(v.status == 'not_opened' for v in self.values)}")
        return report, opening, failures, not_established


def erase_of(predicate: Mapping[str, Any], checked: bool,
             erased: Mapping[str, Any]) -> tuple[list[str], str | None]:  # fmt: skip
    """The handles a line's ``erases`` member erases, and None; or [] and why the member erases nothing:
    ``erasure_refused:erases_malformed`` (not exactly ``handles``, a non-empty list of distinct handles sorted by code
    point, and ``keyStore``, an object of str values), ``erasure_refused:checked_type`` (a type verify_journal
    re-checks in clear) or ``erasure_refused:subject_already_erased`` (a handle in ``erased``, the handles of earlier
    erase lines). The one rule the writer's fold, ``Journal.finish_erasures`` and ``verify_journal`` apply, so a key is
    destroyed only for a line every reader reads as an erase. ([], None) for a line with no ``erases`` member."""
    if ERASES not in predicate:
        return [], None
    block = predicate[ERASES]
    handles = block.get("handles") if type(block) is dict else None
    store = block.get("keyStore") if type(block) is dict else None
    if (type(block) is not dict or set(block) != {"handles", "keyStore"} or type(handles) is not list
            or not handles or not all(is_handle(h) for h in handles) or handles != sorted(set(handles))
            or type(store) is not dict or not all(type(v) is str for v in store.values())):  # fmt: skip
        return [], "erasure_refused:erases_malformed"
    if checked:
        return [], "erasure_refused:checked_type"
    if any(h in erased for h in handles):
        return [], "erasure_refused:subject_already_erased"
    return list(handles), None


def opening_status(declared: bool, keys_given: bool, waived: bool) -> str:
    """``sealedOpening``: none (no sealed value and no erase line), checked (a key store was given), waived (the auditor
    waived opening) or not_supplied, which keeps the verdict from PASS."""
    if not declared:
        return "none"
    if keys_given:
        return "checked"
    return "waived" if waived else "not_supplied"
