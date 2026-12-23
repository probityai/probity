"""Canonical bytes, digests, Ed25519 signers, DSSE envelopes and signed approvals.

Every digest a record carries is SHA-256 over RFC 8785 (JCS) bytes, so a verifier in any
language recomputes it from the JSON value alone.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Final, cast

import jcs_admit
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
APPROVAL_DOMAIN = b"probity-approval-v1\x00"
PERMIT_DOMAIN = b"probity-permit-v1\x00"


#: JCS prints every number as an IEEE double, so an integer beyond this has no one-to-one form:
#: 2**53 and 2**53 + 1 print the same bytes, and an approval over one would hold for the other.
MAX_EXACT_INT = 2**53 - 1


def _refuse_inexact_ints(value: Any, depth: int = 0) -> None:
    if depth > 256:
        raise ValueError("value_too_deep")
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -MAX_EXACT_INT <= value <= MAX_EXACT_INT:
            raise ValueError(f"integer_beyond_exact_json_range:{value}")
    elif isinstance(value, dict):
        for item in value.values():
            _refuse_inexact_ints(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _refuse_inexact_ints(item, depth + 1)


#: The deepest nesting, in containers, a token segment or a registry document may have; a JWT header and claim set
#: are flat objects with a few nested claims, so this is generous and a hostile document cannot reach the recursion
#: limit of any reader.
TOKEN_MAX_DEPTH: Final = 32


def as_itself(exc: BaseException) -> tuple[Any, ...]:
    """``exc.__reduce__()`` for an exception whose constructor is not ``cls(*args)``. ``args`` holds the finished message,
    so the default, which calls the class on ``args``, repeats the message's prefix or cannot call it at all. This
    rebuilds without calling the constructor: the message, the attributes and the notes are what they were, in a
    subclass with another constructor too."""
    default = cast("tuple[Any, ...]", BaseException.__reduce__(exc))
    return type(exc).__new__, (type(exc), *exc.args), *default[2:]


class JsonRefused(ValueError):
    """jcs-admit refused the bytes: ``str`` is ``jcs_refused:<native variant>``, the code the TypeScript twin reports
    for the same input, and ``variant`` is the variant alone (``TooDeep``, ``StringNotScalar``, ``DuplicateMember``,
    ``Syntax``, ``NonFiniteNumber`` and the rest), so a caller maps it to its own registered refusal code."""

    def __init__(self, variant: str) -> None:
        super().__init__(f"jcs_refused:{variant}")
        self.variant = variant

    def __reduce__(self) -> tuple[Any, ...]:
        return as_itself(self)


def _jcs(raw: bytes, *, max_depth: int = jcs_admit.DEFAULT_MAX_DEPTH,
         max_bytes: int | None = jcs_admit.DEFAULT_MAX_BYTES, i_json: bool = False) -> bytes:  # fmt: skip
    """jcs-admit over ``raw``; a refusal is ``JsonRefused``. ``i_json`` applies the I-JSON profile (RFC 7493) as the
    TypeScript twin's ``admit_ijson`` does: an integer token of magnitude 2**53 or more (``UnsafeInteger``; RFC 8785
    prints it as a double, so it has no one reading) and a Unicode noncharacter (``StringNotScalar``) are refused."""
    try:
        return jcs_admit.admit_with(raw, max_depth=max_depth, max_bytes=max_bytes, safe_integers=i_json,
                                    reject_noncharacters=i_json)
    except jcs_admit.JcsError as exc:
        raise JsonRefused(exc.variant) from exc


def canonical(value: Any) -> bytes:
    """The RFC 8785 bytes of a JSON value under the I-JSON profile: a number of magnitude 2**53 or more is refused.

    The value is serialized with ASCII escapes, so a lone surrogate reaches jcs-admit as an escape
    and is refused there with the same typed code as in the TypeScript twin.
    """
    _refuse_inexact_ints(value)
    raw = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    return _jcs(raw.encode("ascii"), i_json=True)


def value_key(value: Any) -> bytes:
    """The RFC 8785 bytes of a parsed JSON value, as a key that sorts and compares it.

    Two values have one key exactly when they are one JSON value: object members in any order are one object, and a
    number is its IEEE double, so ``1.0`` and ``1``, and ``1e16`` and ``10000000000000000``, are one number, as
    JavaScript's parse reads them (the TypeScript twin's ``valueKey`` gives the same bytes). Unlike ``canonical`` it
    does not refuse an integer beyond the exact range: received bytes were admitted, and jcs-admit reads every number
    as a double. ``true`` is never ``1``.
    """
    return _jcs(json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii"))


def admitted_loads(raw: bytes | str, *, max_depth: int = jcs_admit.DEFAULT_MAX_DEPTH,
                   max_bytes: int | None = jcs_admit.DEFAULT_MAX_BYTES, i_json: bool = True) -> Any:  # fmt: skip
    """Parse RECEIVED bytes after jcs-admit has read them raw: the package's one reader of untrusted JSON.

    A duplicate member, invalid UTF-8, a lone surrogate (raw or escaped), NaN, a number no double holds and nesting
    deeper than ``max_depth`` containers are refused, as ``JsonRefused``, before ``json.loads`` can keep the last
    duplicate, recurse past the interpreter's limit or decode the bytes into something other than what was signed.
    A value this returns therefore encodes as UTF-8 and re-serializes without error. ``max_bytes`` None removes the
    size cap for a caller that bounds its input itself. The TypeScript twin's ``parseReceived`` does the same.

    The bytes are read under the I-JSON profile (RFC 7493): a number whose value has magnitude 2**53 or more is refused
    as ``jcs_refused:UnsafeInteger``, since 2**53 and 2**53 + 1 share one canonical form, and a Unicode noncharacter as
    ``jcs_refused:StringNotScalar``. Writers should put a large value, and every decimal amount, in a string.
    ``i_json=False`` skips the profile for a caller that applies its own (the AI Passport reader's ``_ijson``) or reads
    older bytes itself; no verifier offers it as an option.
    """
    data = raw.encode("utf-8", "surrogatepass") if isinstance(raw, str) else bytes(raw)
    _jcs(data, max_depth=max_depth, max_bytes=max_bytes, i_json=i_json)
    value = json.loads(data)
    if i_json:
        _refuse_unsafe_doubles(value)
    return value


def _refuse_unsafe_doubles(value: Any) -> None:
    """Refuse a parsed number whose double has magnitude 2**53 or more: jcs-admit tests integer tokens, and a fraction
    such as ``9007199254740991.5`` parses to 2**53. The TypeScript twin's ``parseReceived`` walks the same way."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float) and abs(item) >= 2.0**53:
            raise JsonRefused("UnsafeInteger")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def is_utf8_text(text: Any) -> bool:
    """True for a string that encodes as UTF-8, False for a lone surrogate or a value that is not a string.

    ``str.encode()`` raises ``UnicodeEncodeError`` on a lone surrogate. Text a verifier receives as bytes or JSON
    never holds one, but a ``str`` handed in directly can, so a verifier asks this before it encodes.
    """
    if not isinstance(text, str):
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def exact_int(value: Any) -> bool:
    """Whether a received JSON value is an integer both readers hold exactly (``grammar/integer.json``): an ``int``,
    never a ``bool``, within 2**53 - 1 either side of zero. JavaScript reads 2**53 and 2**53 + 1 as one number, so a
    larger integer has two readings."""
    return isinstance(value, int) and not isinstance(value, bool) and -MAX_EXACT_INT <= value <= MAX_EXACT_INT


_DECIMAL = re.compile(r"[0-9]{1,15}")


def decimal(text: str) -> int:
    """The number a run of the digits 0 to 9 writes (at most 15 of them); ``ValueError`` for any other text.

    Every number a reader takes from received text comes through here, after the text matched its grammar: ``int`` alone
    also reads other scripts' digits, a sign, spaces and underscores, and refuses a run of more than 4300 digits."""
    if not isinstance(text, str) or not _DECIMAL.fullmatch(text):
        raise ValueError("decimal takes 1 to 15 of the digits 0 to 9")
    return int(text)


def ascii_lower(text: str) -> str:
    """``text`` with A to Z in lower case and every other character unchanged: ``str.lower`` also maps characters
    outside ASCII, by a table that is not JavaScript's."""
    return text.translate(_ASCII_LOWER)


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def same_text(a: Any, b: Any) -> bool:
    """Constant-time equality of two strings of any text; False when either is not a string.

    ``hmac.compare_digest`` on two ``str`` raises ``TypeError`` for a character outside ASCII and for a value that is
    not a string, and a received claim or digest can be either, so a verifier compares through this instead.
    """
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass"))


def canonical_of_received(raw: bytes) -> bytes:
    """The RFC 8785 bytes of received bytes: admitted, parsed, then canonicalized."""
    return canonical(admitted_loads(raw))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def args_sha256(args: Any) -> str:
    """SHA-256 (hex) of the JCS bytes of a call's arguments."""
    return sha256_hex(canonical(args))


def args_digest(tool: str, args: Any) -> str:
    """SHA-256 (hex) of the JCS bytes of ``{"tool": tool, "args": args}``: one call's identity."""
    return sha256_hex(canonical({"args": args, "tool": tool}))


def permit_id(pause_token: str, tool_call_id: str, args_sha256_hex: str) -> str:
    """The single-use permit identifier; it doubles as the Temporal Update id that carries the approval."""
    return sha256_hex(canonical({"argsSha256": args_sha256_hex, "pauseToken": pause_token,
                                 "toolCallId": tool_call_id}))


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding; lengths count bytes."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def key_id(key: Ed25519PublicKey) -> str:
    """SHA-256 of the raw public key, the identity agent-evidence-verify reports for a key."""
    return sha256_hex(key.public_bytes(Encoding.Raw, PublicFormat.Raw))


def load_public(pem_or_raw: bytes) -> Ed25519PublicKey:
    if len(pem_or_raw) == 32:
        return Ed25519PublicKey.from_public_bytes(pem_or_raw)
    key = load_pem_public_key(pem_or_raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("only Ed25519 public keys are supported")
    return key


@dataclass(frozen=True)
class Signer:
    """An Ed25519 signing key. Keep it out of the agent's process in production."""

    key: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> Signer:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, pem: bytes) -> Signer:
        key = load_pem_private_key(pem, None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("only Ed25519 private keys are supported")
        return cls(key)

    def private_pem(self) -> bytes:
        return self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

    def public_pem(self) -> bytes:
        return self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    @property
    def public(self) -> Ed25519PublicKey:
        return self.key.public_key()

    @property
    def key_id(self) -> str:
        return key_id(self.public)

    @property
    def provenance(self) -> dict[str, Any]:
        """A key in this process's memory: run it in the separate-uid authority service, never the worker."""
        return {"backend": "local"}

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class NoncanonicalBase64(ValueError):
    """Base64 text in the standard alphabet that decodes, but not in its one canonical spelling (stray low bits in the
    last digit). ``unb64`` raises it so a reader that names the way base64 failed asks the one rule, never a second
    decoder: every other ``ValueError`` from ``unb64`` is text that is not base64 at all."""


def unb64(text: Any) -> bytes:
    """The bytes of padded standard base64 text, read only in its canonical spelling: ``ValueError`` for anything
    else (a value that is not a string, a missing or extra ``=``, a byte outside the alphabet), and its subclass
    ``NoncanonicalBase64`` for stray low bits in the last digit. Every reader of received base64 goes through this one
    rule, as the TypeScript twin's ``unb64`` does, so a text one reader decodes the other never refuses."""
    if not isinstance(text, str):
        raise ValueError("expected base64 text")
    try:
        data = base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise ValueError("expected canonical base64") from exc
    if _b64(data) != text:
        raise NoncanonicalBase64("expected canonical base64")
    return data


def call_args_of(evidence: Any) -> tuple[bytes, Any]:
    """The bytes and the parsed value of the call arguments an authority block carries as ``argsB64``.

    An absent member or ``""`` is a call with no arguments, ``(b"", None)``. Otherwise the member is read with
    ``unb64`` (canonical base64 only) and the bytes with ``admitted_loads``, so ``ValueError`` covers every value that
    is not the arguments a call carried. The TypeScript twin ``callArgsOf`` reads by the same rules."""
    if not isinstance(evidence, dict) or "argsB64" not in evidence:
        return b"", None
    raw = unb64(evidence["argsB64"])
    return raw, (admitted_loads(raw) if raw else None)


def write_all(fd: int, data: bytes) -> None:
    """Write every byte of ``data`` to ``fd`` or raise ``OSError``: ``os.write`` may write fewer bytes than asked (a full
    disk, a file size or quota limit) without raising, and a caller that goes on after it acts on bytes that are not on
    disk. A write that makes no progress raises."""
    view, written = memoryview(data), 0
    while written < len(view):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError(f"short write: {written} of {len(view)} bytes written")
        written += count


def fsync_directory(directory: str | os.PathLike[str]) -> None:
    """Make a file this process created in ``directory`` durable by name: fsyncing the file alone leaves its directory
    entry in the page cache, so a crash can lose the whole file."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sign_envelope(signer: Any, payload: bytes, payload_type: str = IN_TOTO_PAYLOAD_TYPE) -> dict[str, Any]:
    """One DSSE envelope with one Ed25519 signature."""
    sig = signer.sign(pae(payload_type, payload))
    return {"payload": _b64(payload), "payloadType": payload_type,
            "signatures": [{"keyid": signer.key_id, "sig": _b64(sig)}]}


def open_envelope(envelope: Any, keys: list[Ed25519PublicKey],
                  payload_type: str = IN_TOTO_PAYLOAD_TYPE) -> tuple[bytes, str]:
    """The payload and the accepting key's id; ValueError when no key accepts or the type differs.

    ``keyid`` is unsigned, so it is never read: every key is tried against every signature.
    """
    if not isinstance(envelope, dict) or not {"payload", "payloadType", "signatures"} <= envelope.keys():
        raise ValueError("envelope_shape")
    kind = envelope["payloadType"]
    if not is_utf8_text(kind):
        raise ValueError("envelope_shape")
    payload = unb64(envelope["payload"])
    entries = envelope["signatures"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("envelope_shape")
    pre = pae(kind, payload)
    for key in keys:
        for entry in entries:
            try:
                key.verify(unb64(entry.get("sig") if isinstance(entry, dict) else None), pre)
            except (InvalidSignature, ValueError):
                continue
            if kind != payload_type:
                raise ValueError("payload_type_unexpected")
            return payload, key_id(key)
    raise ValueError("signature_unverified")


def statement(subject_name: str, subject_digest: str, predicate_type: str,
              predicate: dict[str, Any]) -> dict[str, Any]:
    return {"_type": STATEMENT_TYPE, "predicate": predicate, "predicateType": predicate_type,
            "subject": [{"digest": {"sha256": subject_digest}, "name": subject_name}]}


def sign_approval(signer: Any, body: dict[str, Any]) -> dict[str, Any]:
    """An approval signed by the approver's own key over a domain-separated JCS body."""
    data = canonical(body)
    return {"body": body, "sig": _b64(signer.sign(APPROVAL_DOMAIN + data))}


def verify_approval(signed: Any, approver_pems: dict[str, bytes]) -> dict[str, Any] | None:
    """The approval body when its signature verifies under the key pinned for its ``approver``.

    ``approver_pems`` maps an approver principal to that approver's public key. The
    approval-binding reader compares key identifiers by name only, so this check runs first.
    """
    if not isinstance(signed, dict) or not isinstance(signed.get("body"), dict):
        return None
    body = signed["body"]
    pem = approver_pems.get(str(body.get("approver", "")))
    if pem is None:
        return None
    try:
        load_public(pem).verify(unb64(signed.get("sig")), APPROVAL_DOMAIN + canonical(body))
    except (InvalidSignature, ValueError):
        return None
    return body


def sign_permit(signer: Any, claims: dict[str, Any]) -> dict[str, Any]:
    """A permit: the authority's signature over the claims of one exact call.

    The claims name the signing key's custody (``keyProvenance``); a permit signed by a delegated
    session key carries the root's certificate for it, so the system of record pins the root only.
    """
    claims = {**claims, "keyProvenance": dict(getattr(signer, "provenance", {"backend": "unstated"}))}
    permit = {"claims": claims, "sig": _b64(signer.sign(PERMIT_DOMAIN + canonical(claims)))}
    certificate = getattr(signer, "certificate", None)
    if certificate is not None:
        permit["delegation"] = certificate
    return permit


def verify_permit(permit: Any, authority_pem: bytes) -> dict[str, Any] | None:
    """The claims when the pinned authority key, or a session key it certified for the permit's
    ``issuedAt``, signed them; ``None`` otherwise."""
    if not isinstance(permit, dict) or not isinstance(permit.get("claims"), dict):
        return None
    root = load_public(authority_pem)
    keys = [root]
    if permit.get("delegation") is not None:
        from .signing import verify_session_key

        try:
            delegation = verify_session_key(permit["delegation"], [root], "authority")
        except ValueError:
            return None
        if not delegation.covers(str(permit["claims"].get("issuedAt"))):
            return None
        keys.append(delegation.session)
    message = PERMIT_DOMAIN + canonical(permit["claims"])
    for key in keys:
        try:
            key.verify(unb64(permit.get("sig")), message)
        except (InvalidSignature, ValueError):
            continue
        return permit["claims"]
    return None
