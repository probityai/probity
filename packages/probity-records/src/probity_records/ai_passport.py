"""AI Passport v1: the verifier of its section 1 and section 11, and the issuer's signing step.

AI Passport v1 (ServiceNow/ai-passport, 1.0-draft.1, 22 Oct 2026) is a signed JSON description of an AI asset: who
answers for it, which identities other systems know it by, and where to ask whether it is revoked. A verifier decides,
in this order, whether the Passport itself holds (``signature``, ``members``, ``validity``), whether it may be used for
the party in front of it (``bindings``), and whether its subject still stands (``parent``, ``status``, ``revocation``).
``verify`` returns the outcome the specification names (``accept``, ``reject``, ``deny`` or ``refetch``) and the step
that decided it. The revocation step is ``passport_check.decide``, the caller rule of Revocation Check v1, so a
verifier and a gateway that records a passport-check/v1 receipt apply one rule.

One owner per fact:

- ``_admitted`` is the only reader of received bytes: jcs-admit (no duplicate member at any depth, no lone surrogate,
  no number a double cannot hold), then ``_ijson`` for the two I-JSON rules jcs-admit leaves to the profile (no
  noncharacter, every integer within +-(2^53-1)). The Passport and its protected header both go through it, and every
  later step reads the object parsed from the bytes that were canonicalized and verified (section 4, last rule).
- ``Anchors`` is the verifier's configuration (section 9.1 and 9.2), checked once when it is built.
- ``members_of`` is the only structural check, used by ``verify`` and by ``sign``, so an issuer cannot sign what a
  verifier rejects.

Nothing here fetches: the caller hands in the revocation answer it received, and the answers higher-ranked issuers
gave (section 9.2); ``revocation_uri`` names the one URI the status step allows, expanded for the subject, so the caller
asks exactly what was checked. Business context is returned to policy as received; reading it (section 8.5) is the
policy's.

An ``accept`` says the Passport holds and its subject stands. It attributes the party in front of the verifier only when
``Verdict.attributed`` names that party's pair: with no presenter, section 1 step 4 does not run, the verdict is
``accept`` with ``attributed`` None, and nothing about the caller follows from it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import quote, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from . import passport_check
from .core import admitted_loads, ascii_lower, canonical, exact_int
from .grants import micros

ACCEPT: Final = "accept"
REJECT: Final = "reject"
DENY: Final = "deny"
REFETCH: Final = "refetch"
#: The checks in the order they run; ``step`` of a verdict is one of these.
STEPS: Final = ("signature", "members", "validity", "bindings", "parent", "status", "revocation")

#: Section 6 and 14: the window is half-open, ``valid_from <= now < valid_to``, on the verifier's clock with no skew.
#: Section 14 lets a verifier allow up to five minutes; this one allows none, so a Passport is never used outside the
#: window its issuer signed, and ``valid_to`` ends it at the instant the responder starts answering ``no_active_passport``
#: (Revocation Check v1 section 5.7).
#: The largest Passport this verifier reads. The specification sets none; a Passport is a description, not a payload.
MAX_PASSPORT_BYTES: Final = 1 << 20
MAX_HEADER_BYTES: Final = 4096
#: I-JSON (RFC 7493 section 2.2): the integers IEEE 754 double precision represents exactly.
MAX_INT: Final = 2**53 - 1
#: The magnitude from which a double no longer holds every integer. A number at or above it is refused, as an integer
#: or a float, so a reader that parses integers exactly and one that parses doubles read the same value for every
#: number this verifier admits (I-JSON, RFC 7493 section 2.2). It does NOT make the received text the signed text:
#: RFC 8785 canonicalizes the parsed double, so ``0.1``, ``1e-1`` and ``0.10000000000000000001`` share one canonical
#: form, and a reader that keeps the decimal text of a received Passport may see a spelling the issuer never wrote.
#: The verified value is the parsed one, handed to policy as ``Verdict.passport`` (section 4, last rule).
FLOAT_BOUND: Final = float(2**53)

SCHEMA_VERSION: Final = "1"
SUBJECT_TYPES: Final = frozenset({"agent", "harness", "tool_server", "model_endpoint"})
ISSUANCE_CLASSES: Final = frozenset({"owned", "proxy"})
#: Section 4: an absent ``typ`` or one of these, compared ASCII case-insensitively (RFC 7515 section 4.1.9).
TYPS: Final = frozenset({"ai-passport+jws", "application/ai-passport+jws", "jose", "application/jose"})
ALG: Final = "ES256"
#: Header parameters that name or carry a key. The key comes from the configured JWKS only (section 9.1), so a header
#: that points elsewhere is refused rather than ignored.
_KEY_REFERENCES: Final = frozenset({"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"})
_SIGNATURE_MEMBERS: Final = frozenset({"protected", "signature"})
_B64URL: Final = re.compile(r"[A-Za-z0-9_-]*")
#: RFC 3986 section 3.1: an absolute URI starts with a scheme and a colon, and has something after it.
_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[^\s]+")
#: The characters RFC 3986 allows in a URI. ``urlsplit`` silently drops tab, CR and LF, so a URI holding any character
#: outside this set is refused before it is split rather than read as another URI.
_URI_CHARS: Final = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
#: A path segment this verifier calls: RFC 3986 unreserved characters only. An allowlist, because every blocklist of
#: spellings a server normalizes into ``..`` has missed one (``..;``, ``..%3b``, ``%252e%252e``, ``%c0%ae``): no ``%``,
#: no ``;``, no sub-delimiter, nothing a server may decode or strip.
_SEGMENT: Final = re.compile(r"[A-Za-z0-9\-._~]*")
_PERCENT_BAD: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")
#: Section 7: the template token RFC 6570 simple expansion replaces with the percent-encoded subject.
SUBJECT_TOKEN: Final = "{subject}"
#: How a presenter's identifier was resolved (section 3.3). A value the presenter chose never resolves one.
RESOLVED_BY: Final = frozenset({"authentication", "configured_mapping"})
UNRESOLVED_IDENTITY: Final = "unresolved_identity"


@dataclass(frozen=True)
class Verdict:
    """The outcome, the step that decided it, and a sentence for a person. ``passport`` is the verified object, set
    only on ``accept``: the one policy may read (section 4). ``attributed`` is the presenter's (authority, identifier)
    pair, set only on an ``accept`` that matched it to a binding (section 3.3); an ``accept`` with ``attributed`` None
    was asked about no presenter and authorizes none."""

    outcome: str
    step: str
    why: str = ""
    passport: Mapping[str, Any] | None = field(default=None, compare=False, repr=False)
    attributed: tuple[str, str] | None = None


class AnchorsInvalid(ValueError):
    """A verifier configuration this module cannot apply soundly; raised once, when ``Anchors`` is built."""


@dataclass(frozen=True)
class Key:
    """One verification key of an issuer's JWKS: its ``kid``, its ``alg`` (ES256 only) and the P-256 public key."""

    kid: str
    alg: str
    public: ec.EllipticCurvePublicKey


@dataclass(frozen=True)
class Grant:
    """An authority whose identifiers an issuer may bind (section 9.2). ``tenants`` None accepts every tenant: the
    configuration knows the authority is one organisation's. A set makes it shared: only those tenants, and only when
    the authentication established the tenant."""

    authority: str
    tenants: frozenset[str] | None = None


@dataclass(frozen=True)
class IssuerAnchor:
    """One trusted issuer, compared exactly: its keys, the responders configured for it (origins with an optional path
    prefix), and the authorities it may bind (None: every authority, every tenant)."""

    issuer: str
    keys: Mapping[str, Key]
    responders: tuple[str, ...] = ()
    grants: tuple[Grant, ...] | None = None


@dataclass(frozen=True)
class Anchors:
    """The verifier's trust configuration (section 9.1, 9.2): each issuer, and per authority the rank of the issuers
    that accept it, highest first."""

    issuers: Mapping[str, IssuerAnchor]
    rank: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Every member of its type, checked once: a configuration that would raise or mislead at decision time is
        refused here, so ``verify`` never meets one."""
        if not isinstance(self.issuers, Mapping) or not isinstance(self.rank, Mapping):
            raise AnchorsInvalid("issuers and rank are mappings")
        for name, anchor in self.issuers.items():
            if not isinstance(name, str) or not isinstance(anchor, IssuerAnchor) or anchor.issuer != name:
                raise AnchorsInvalid(f"anchor for {name!r} names another issuer")
            _check_anchor(anchor)
        for authority, order in self.rank.items():
            if not (isinstance(authority, str) and _ABSOLUTE_URI.fullmatch(authority)):
                raise AnchorsInvalid(f"rank key {authority!r} is not an absolute URI")
            if not isinstance(order, tuple) or not all(isinstance(issuer, str) for issuer in order):
                raise AnchorsInvalid(f"rank for {authority!r} is not a tuple of issuer strings")
            if len(set(order)) != len(order) or any(issuer not in self.issuers for issuer in order):
                raise AnchorsInvalid(f"rank for {authority!r} repeats an issuer or names one not configured")


def _check_anchor(anchor: IssuerAnchor) -> None:
    name = anchor.issuer
    if _origin(name) is None:
        raise AnchorsInvalid(f"issuer {name!r} is not an https URL")
    if not isinstance(anchor.keys, Mapping):
        raise AnchorsInvalid(f"keys of {name!r} is not a mapping")
    for kid, key in anchor.keys.items():
        if not isinstance(key, Key) or not _text(kid) or key.kid != kid or key.alg != ALG:
            raise AnchorsInvalid(f"key {kid!r} of {name!r} is not an ES256 key under its own kid")
        if not isinstance(key.public, ec.EllipticCurvePublicKey) or not isinstance(key.public.curve, ec.SECP256R1):
            raise AnchorsInvalid(f"key {kid!r} of {name!r} is not on P-256")
    if not isinstance(anchor.responders, tuple):
        raise AnchorsInvalid(f"responders of {name!r} is not a tuple")
    for responder in anchor.responders:
        if _responder_prefix(responder) is None:
            raise AnchorsInvalid(f"responder {responder!r} of {name!r} is not an https origin with a plain path")
    if anchor.grants is None:
        return
    if not isinstance(anchor.grants, tuple):
        raise AnchorsInvalid(f"grants of {name!r} is not a tuple or None")
    seen: set[str] = set()
    for grant in anchor.grants:
        if not isinstance(grant, Grant) or not isinstance(grant.authority, str):
            raise AnchorsInvalid(f"grant {grant!r} of {name!r} is not a Grant")
        if not _ABSOLUTE_URI.fullmatch(grant.authority) or grant.authority in seen:
            raise AnchorsInvalid(f"authority {grant.authority!r} of {name!r} is not an absolute URI, or repeats")
        seen.add(grant.authority)
        tenants = grant.tenants
        if tenants is not None and not (isinstance(tenants, frozenset) and all(_text(t) for t in tenants)):
            raise AnchorsInvalid(f"tenants of {grant.authority!r} under {name!r} is not a frozenset of strings")


@dataclass(frozen=True)
class Presenter:
    """The party in front of the verifier, as its authentication resolved it (section 3.3). ``tenant`` is the tenant or
    account the authentication established, for a shared authority. Every field is read as received: one of another
    type (a list, an object, the string ``"false"``) is denied at ``bindings``, never hashed or read as true."""

    authority: str
    identifier: str
    authenticated: bool = True
    resolved_by: str = "authentication"
    tenant: str | None = None


def key_of_jwk(jwk: Mapping[str, Any]) -> Key:
    """A JWKS entry as a ``Key``: ``kty`` EC, ``crv`` P-256, ``alg`` ES256, a ``kid``, and 32-byte ``x`` and ``y`` that
    name a point on the curve. Anything else raises ``AnchorsInvalid``: a key set is configuration, read once."""
    if not isinstance(jwk, Mapping):
        raise AnchorsInvalid("a JWK is not an object")
    kid, alg = jwk.get("kid"), jwk.get("alg")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str) or not kid:
        raise AnchorsInvalid(f"JWK {kid!r} is not an ES256 P-256 key with a kid")
    if "d" in jwk:
        raise AnchorsInvalid(f"JWK {kid!r} carries a private key")
    try:
        x, y = _unb64url(jwk.get("x")), _unb64url(jwk.get("y"))
        if len(x) != 32 or len(y) != 32:
            raise ValueError("coordinate length")
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(x), int.from_bytes(y), ec.SECP256R1()).public_key()
    except ValueError as exc:
        raise AnchorsInvalid(f"JWK {kid!r} is not a point on P-256") from exc
    return Key(kid, alg, public)


def keys_of_jwks(jwks: Mapping[str, Any]) -> dict[str, Key]:
    """Every key of a JWKS by its ``kid``; a repeated ``kid`` raises ``AnchorsInvalid`` (section 9: a kid identifies a
    key)."""
    entries = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(entries, list):
        raise AnchorsInvalid("a JWKS has no keys array")
    found: dict[str, Key] = {}
    for entry in entries:
        key = key_of_jwk(entry)
        if key.kid in found:
            raise AnchorsInvalid(f"kid {key.kid!r} appears twice")
        found[key.kid] = key
    return found


def _unb64url(text: Any) -> bytes:
    """Unpadded base64url (RFC 7515 section 2) in its one canonical spelling, or ``ValueError``."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("not unpadded base64url")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except binascii.Error as exc:
        raise ValueError("not base64url") from exc
    if _b64url(data) != text:
        raise ValueError("noncanonical base64url")
    return data


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _noncharacter(text: str) -> bool:
    """RFC 7493 section 2.1 by way of Unicode: U+FDD0..U+FDEF and the last two code points of every plane."""
    return any(0xFDD0 <= ord(c) <= 0xFDEF or (ord(c) & 0xFFFE) == 0xFFFE for c in text)


def _ijson(value: Any, depth: int = 0) -> bool:
    """The I-JSON rules jcs-admit leaves to the profile: no noncharacter in a string or member name, every integer
    within +-(2^53-1), and every other number below 2^53 in magnitude (``FLOAT_BOUND``). Lone surrogates, duplicates
    and non-finite numbers were refused by jcs-admit already."""
    if depth > 64:
        return False
    if isinstance(value, str):
        return not _noncharacter(value)
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, float):
        return abs(value) < FLOAT_BOUND
    if isinstance(value, int):
        return -MAX_INT <= value <= MAX_INT
    if isinstance(value, list):
        return all(_ijson(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(not _noncharacter(k) and _ijson(v, depth + 1) for k, v in value.items())
    return False


def _admitted(raw: bytes, limit: int) -> Any:
    """Received bytes as one I-JSON value, or ``ValueError``."""
    if not isinstance(raw, bytes | bytearray) or len(raw) > limit:
        raise ValueError("not bytes within the size bound")
    value = admitted_loads(bytes(raw), max_bytes=limit)
    if not _ijson(value):
        raise ValueError("not I-JSON")
    return value


def _origin(url: Any) -> tuple[str, str, int] | None:
    """The (scheme, host, port) of an https URL with no user information, or None."""
    if not isinstance(url, str) or not _URI_CHARS.fullmatch(url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        return None
    return ("https", parts.hostname, 443 if port is None else port)


def _plain_path(path: str) -> bool:
    """A path that names only its spelling: empty, or ``/`` followed by segments each made of unreserved characters
    (``_SEGMENT``) and none of them made only of dots. Nothing in it can be decoded, stripped or normalized, by the
    caller's HTTP stack or the server, into a path outside the prefix it was matched against."""
    if path == "":
        return True
    if not path.startswith("/"):
        return False
    # A segment made only of dots (``.``, ``..``, ``...``) is refused: RFC 3986 normalizes the first two, and no
    # responder path needs the rest.
    return all(_SEGMENT.fullmatch(segment) and (segment == "" or segment.strip(".") != "")
               for segment in path[1:].split("/"))  # fmt: skip


def _responder_prefix(url: Any) -> tuple[tuple[str, str, int], str] | None:
    origin = _origin(url)
    if origin is None:
        return None
    parts = urlsplit(url)
    if parts.query or parts.fragment or "#" in url or "?" in url or not _plain_path(parts.path):
        return None
    return origin, parts.path.rstrip("/")


def percent_decoded(value: str) -> str | None:
    """A URI component as sent, percent-decoded (RFC 3986 section 2.1) and read as UTF-8; None when it holds a
    character outside the URI set, a ``%`` not followed by two hex digits, or decodes to bytes that are not UTF-8.
    ``+`` is a plus, not a space. The verifier's status step and the responder read query values with this one
    function."""
    if not isinstance(value, str) or (value and not _URI_CHARS.fullmatch(value)) or _PERCENT_BAD.search(value):
        return None
    raw = bytearray()
    at = 0
    while at < len(value):
        if value[at] == "%":
            raw.append(int(value[at + 1 : at + 3], 16))
            at += 3
        else:
            raw.append(ord(value[at]))
            at += 1
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _subject_query(query: str, subject: str) -> bool:
    """Section 7 and Revocation Check v1 section 4: the query is exactly one ``subject`` parameter whose value is the
    template token or a spelling of this Passport's own subject. A query naming another subject, a second parameter
    or a token anywhere else would make the caller ask about something other than the Passport it holds."""
    name, equals, value = query.partition("=")
    if "&" in query or not equals or name != "subject":
        return False
    return value == SUBJECT_TOKEN or percent_decoded(value) == subject


def _status_form(uri: Any, subject: str) -> tuple[tuple[str, str, int], str] | None:
    """Section 7, whoever answers: an https URI with no fragment and no user information, a plain path, and the subject
    query; its (origin, path), or None."""
    if not isinstance(uri, str) or "#" in uri:
        return None
    base, mark, query = uri.partition("?")
    if not mark or not _subject_query(query, subject):
        return None
    origin = _origin(base)
    path = urlsplit(base).path if origin is not None else ""
    if origin is None or not _plain_path(path):
        return None
    return origin, path


def _status_allowed(uri: str, anchor: IssuerAnchor, subject: str) -> bool:
    """Section 9.1: a ``_status_form`` URI on the issuer's origin, or under a responder configured for this issuer,
    matched by scheme, host, port and path prefix (whole segments)."""
    form = _status_form(uri, subject)
    if form is None:
        return False
    origin, path = form
    if origin == _origin(anchor.issuer):
        return True
    for responder in anchor.responders:
        configured = _responder_prefix(responder)
        if configured is not None and configured[0] == origin:
            prefix = configured[1]
            if not prefix or path == prefix or path.startswith(prefix + "/"):
                return True
    return False


def revocation_uri(passport: Mapping[str, Any]) -> str | None:
    """The URI to ask for a verified Passport's revocation state: ``status.revocation_check.uri`` with ``{subject}``
    replaced by the percent-encoded subject, every reserved character included (section 7, RFC 6570 simple
    expansion), or the URI as given when it is filled in already. Call it only on a Passport ``verify`` accepted or
    denied at ``revocation``, whose URI the status step allowed."""
    status = passport.get("status")
    check = status.get("revocation_check") if isinstance(status, Mapping) else None
    uri = check.get("uri") if isinstance(check, Mapping) else None
    subject = passport.get("subject")
    if not isinstance(uri, str) or not isinstance(subject, str):
        return None
    return uri.replace(SUBJECT_TOKEN, quote(subject, safe=""))


def _text(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _bounded(value: Any) -> bool:
    """A non-empty string within ``passport_check.MAX_TEXT``: the bound the caller rule admits for every text it reads
    (the held subject and issuer, the asked pair), so a value the verifier hands it is never refused there instead of
    at the step that read it."""
    return _text(value) and len(value) <= passport_check.MAX_TEXT


def _one_of(value: Any, allowed: frozenset[str]) -> bool:
    """Membership for a received value: a string first, so a list or object never reaches a hash (it would raise)."""
    return isinstance(value, str) and value in allowed


def _binding_ok(entry: Any) -> bool:
    """Section 3.3: an object whose ``authority`` is an object with a non-empty string ``id`` (an absolute URI) or
    ``name``, each present one a non-empty string, and whose ``identifier`` is a non-empty string."""
    if not isinstance(entry, dict) or not _text(entry.get("identifier")):
        return False
    authority = entry.get("authority")
    if not isinstance(authority, dict):
        return False
    has_id, has_name = "id" in authority, "name" in authority
    if not (has_id or has_name):
        return False
    if has_id and not (_text(authority["id"]) and _ABSOLUTE_URI.fullmatch(authority["id"])):
        return False
    return not has_name or _text(authority["name"])


def _has_manager(context: dict[str, Any]) -> bool:
    """Section 8.5: ``accountable`` is an array with a ``manager`` entry carrying a non-empty ``principal`` or ``name``;
    an entry with neither reads as absent."""
    accountable = context.get("accountable")
    return isinstance(accountable, list) and any(
        isinstance(entry, dict) and entry.get("role") == "manager"
        and (_text(entry.get("principal")) or _text(entry.get("name")))
        for entry in accountable)  # fmt: skip


def members_of(passport: Any) -> str | None:
    """Sections 3, 3.3 and 8.5, the structural checks: None when every REQUIRED member is present with its type, or
    the first that is not, as a sentence. Unrecognized members are ignored (section 3, extensibility)."""
    if not isinstance(passport, dict):
        return "a Passport is a JSON object"
    if passport.get("schema_version") != SCHEMA_VERSION:
        return "schema_version is not the supported '1'"
    if not _bounded(passport.get("subject")):
        return "subject is not a non-empty string of at most 2048 characters"
    if not _one_of(passport.get("subject_type"), SUBJECT_TYPES):
        return "subject_type is absent or not a recognized value"
    if _origin(passport.get("issuer")) is None or not _bounded(passport.get("issuer")):
        return "issuer is not an https URL of at most 2048 characters"
    revision = passport.get("revision")
    if not (isinstance(revision, int) and exact_int(revision) and revision >= 1):
        return "revision is not an integer of 1 or more"
    try:
        start, end = micros(passport.get("valid_from")), micros(passport.get("valid_to"))
    except (ValueError, OverflowError):
        return "valid_from or valid_to is not an RFC 3339 instant"
    if end <= start:
        return "valid_to is not after valid_from"
    if not isinstance(passport.get("status"), dict):
        return "status is not an object"
    bindings = passport.get("bindings")
    if not isinstance(bindings, list) or not all(_binding_ok(entry) for entry in bindings):
        return "bindings is not an array of well-formed bindings"
    context = passport.get("business_context")
    if not isinstance(context, dict):
        return "business_context is not an object"
    if not _has_manager(context):
        return "accountable names no manager"
    issuance = passport.get("issuance_class")
    if issuance is not None and not _one_of(issuance, ISSUANCE_CLASSES):
        return "issuance_class is not a recognized value"
    for member in ("name", "description", "issued_at"):
        if member in passport and not isinstance(passport[member], str):
            return f"{member} is not a string"
    return None


def _signature(raw: bytes, anchors: Anchors) -> tuple[dict[str, Any], bytes] | str:
    """Section 4 and 9.1: the verified Passport and its canonical bytes, or why not."""
    try:
        passport = _admitted(raw, MAX_PASSPORT_BYTES)
    except ValueError:
        return "the Passport is not I-JSON within the size bound"
    if not isinstance(passport, dict):
        return "the Passport is not a JSON object"
    signatures = passport.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        return "signatures does not hold exactly one entry"
    entry = signatures[0]
    if not isinstance(entry, dict) or set(entry) != _SIGNATURE_MEMBERS:
        return "the signature entry is not exactly protected and signature"
    try:
        header_bytes = _unb64url(entry["protected"])
        signature = _unb64url(entry["signature"])
        header = _admitted(header_bytes, MAX_HEADER_BYTES)
    except ValueError:
        return "the protected header or signature is not canonical base64url of I-JSON"
    if not isinstance(header, dict):
        return "the protected header is not a JSON object"
    if "crit" in header or "b64" in header or not _KEY_REFERENCES.isdisjoint(header):
        return "the protected header carries crit, b64 or a key reference"
    typ = header.get("typ")
    if typ is not None and not (isinstance(typ, str) and ascii_lower(typ) in TYPS):
        return "the protected header typ is not one section 4 accepts"
    issuer = passport.get("issuer")
    anchor = anchors.issuers.get(issuer) if isinstance(issuer, str) else None
    if anchor is None:
        return "issuer is not a configured trust anchor (compared exactly)"
    kid = header.get("kid")
    key = anchor.keys.get(kid) if isinstance(kid, str) else None
    if key is None:
        return "kid names no key in the JWKS configured for this issuer"
    if header.get("alg") != key.alg:
        return "alg is not the alg of the configured key"
    if len(signature) != 64:
        return "an ES256 signature is 64 bytes"
    body = {name: value for name, value in passport.items() if name != "signatures"}
    try:
        canon = canonical(body)
    except ValueError:
        return "the Passport has no RFC 8785 form"
    signing_input = entry["protected"].encode("ascii") + b"." + _b64url(canon).encode("ascii")
    der = encode_dss_signature(int.from_bytes(signature[:32]), int.from_bytes(signature[32:]))
    try:
        key.public.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "the signature does not verify over the canonical form"
    return passport, canon


def _presenter_ok(presenter: Any) -> str | None:
    """Every field of the presenter of its type before any is compared or hashed, or why not (section 3.3)."""
    if not isinstance(presenter, Presenter):
        return "the presenter is not a Presenter"
    if presenter.authenticated is not True:
        return "the presenter was not authenticated; a Passport is not a credential"
    if not _one_of(presenter.resolved_by, RESOLVED_BY):
        return "the presenter's identifier was not resolved by its authentication or a configured mapping"
    if not (_bounded(presenter.authority) and _ABSOLUTE_URI.fullmatch(presenter.authority)):
        return "the presenter's authority is not an absolute URI of at most 2048 characters"
    if not _bounded(presenter.identifier):
        return "the presenter's identifier is not a non-empty string of at most 2048 characters"
    if presenter.tenant is not None and not _text(presenter.tenant):
        return "the presenter's tenant is neither absent nor a non-empty string"
    return None


def _accepts(anchor: IssuerAnchor, presenter: Presenter) -> bool:
    """Section 9.2: this issuer may bind the presenter's authority, and for a shared one the tenant the authentication
    established. The presenter passed ``_presenter_ok``."""
    if anchor.grants is None:
        return True
    for grant in anchor.grants:
        if grant.authority == presenter.authority:
            return grant.tenants is None or (presenter.tenant is not None and presenter.tenant in grant.tenants)
    return False


def _unresolved(issuer: str, presenter: Presenter, answer: Any, now_us: int) -> bool:
    """Section 9.2: whether a higher-ranked issuer's responder said it holds no subject for the presenter's pair. The
    answer is judged by the caller rule itself, asked by identity at ``now_us`` (so its freshness, its ``Age``, its
    ``evaluated_at`` and when it was received hold as for any answer: section 9.2, last rule), and only the rule's
    ``passport_check_identity_unresolved`` with ``reason`` exactly ``unresolved_identity`` passes. Anything else,
    ``binding_revoked``, ``ambiguous_identity``, an answer for a subject, an absent reason, a stale answer, a status
    other than 200 or no answer, means that issuer may hold the pair."""
    decision = passport_check.decide(passport_check.Observation(
        asked={"authority": presenter.authority, "identifier": presenter.identifier}, held=None, answered_by=issuer,
        received=answer, applied=None, decided_at_us=now_us, reused=False, irreversible=False))  # fmt: skip
    if decision.code != "passport_check_identity_unresolved":
        return False
    # Revocation Check v1 section 3.1: a pair that resolves to no subject is answered revoked, with ``state_version``
    # 0 (it describes an identity, not a subject). An answer that says otherwise is not that answer. The floor is not
    # read: the section sets none for an identity answer, and the suite's P73 carries 1.
    body = admitted_loads(answer.body, max_bytes=None)
    return (isinstance(body, dict) and body.get("reason") == UNRESOLVED_IDENTITY and body.get("revoked") is True
            and body.get("state_version") == 0 and body.get("revoked_scopes") == [])  # fmt: skip


def _bindings(passport: dict[str, Any], anchors: Anchors, anchor: IssuerAnchor, presenter: Any, refetched: bool,
              asked: Mapping[str, Any], now_us: int) -> Verdict | tuple[str, str] | None:  # fmt: skip
    """Sections 3.3 and 9.2: None when there is no presenter, the attributed (authority, identifier) pair when the
    presenter is attributed to this Passport, otherwise the verdict."""
    if presenter is None:
        return None
    refused = _presenter_ok(presenter)
    if refused is not None:
        return Verdict(DENY, "bindings", refused)
    if not _accepts(anchor, presenter):
        return Verdict(DENY, "bindings", "this issuer may not bind the presenter's authority or tenant")
    co = [name for name, other in anchors.issuers.items() if _accepts(other, presenter)]
    if len(co) > 1:
        order = anchors.rank.get(presenter.authority, ())
        if any(name not in order for name in co):
            return Verdict(DENY, "bindings", "several issuers accept this authority and the configuration ranks none")
        for higher in order[: order.index(anchor.issuer)]:
            answer = asked.get(higher, passport_check.Unanswered("unreachable"))
            if higher in co and not _unresolved(higher, presenter, answer, now_us):
                return Verdict(DENY, "bindings", f"higher-ranked issuer {higher} may hold this identity")
    pair = (presenter.authority, presenter.identifier)
    if any((entry["authority"].get("id"), entry["identifier"]) == pair for entry in passport["bindings"]):
        return pair
    if refetched:
        return Verdict(DENY, "bindings", "the presenter is not in bindings after the one refetch")
    return Verdict(REFETCH, "bindings", "the presenter is not in bindings: fetch the current Passport by its pair")


def _parent(passport: dict[str, Any]) -> str | None:
    """Section 3.4: None for no parent or a parent under this issuer; otherwise why it is treated as revoked."""
    parent = passport.get("parent")
    if parent is None:
        return None
    if not isinstance(parent, dict) or not _text(parent.get("issuer")) or not _text(parent.get("subject")):
        return "parent names no issuer and subject, so it cannot be resolved"
    if parent["issuer"] != passport["issuer"]:
        return "parent.issuer differs from issuer"
    return None


def verify(raw: bytes, *, anchors: Anchors, now_us: int,
           revocation: passport_check.Response | passport_check.Unanswered,
           presenter: Presenter | None = None, refetched: bool = False,
           higher_ranked: Mapping[str, passport_check.Response | passport_check.Unanswered] | None = None,
           ) -> Verdict:  # fmt: skip
    """AI Passport v1 section 1 and 11 over the received bytes of one Passport at ``now_us`` (microseconds since the
    epoch). ``revocation`` is what the configured responder answered (section 7, 9.1); ``refetched`` is true when this
    Passport is already the verification's one refetch (section 10), which includes a first retrieval made by the
    presenter's authenticated pair (section 10 counts that retrieval as the refetch, so a pair then missing from
    bindings denies rather than refetching again); ``higher_ranked`` maps each higher-ranked issuer to
    the answer its responder gave to the presenter's pair (section 9.2). ``presenter`` None skips section 1 step 4: the
    verdict then attributes no one (``Verdict.attributed`` None), and an ``accept`` is no statement about the caller."""
    if not isinstance(anchors, Anchors) or not exact_int(now_us):
        raise TypeError("verify takes Anchors and an integer instant")
    refetched = refetched is True
    signed = _signature(raw, anchors)
    if isinstance(signed, str):
        return Verdict(REJECT, "signature", signed)
    passport, canon = signed
    problem = members_of(passport)
    if problem is not None:
        return Verdict(REJECT, "members", problem)
    if not micros(passport["valid_from"]) <= now_us < micros(passport["valid_to"]):
        return Verdict(REJECT, "validity", "now is outside valid_from..valid_to")
    anchor = anchors.issuers[passport["issuer"]]
    attributed = _bindings(passport, anchors, anchor, presenter, refetched,
                           higher_ranked if isinstance(higher_ranked, Mapping) else {}, now_us)  # fmt: skip
    if isinstance(attributed, Verdict):
        return attributed
    unresolvable = _parent(passport)
    if unresolvable is not None:
        return Verdict(DENY, "parent", unresolvable)
    check = passport["status"].get("revocation_check")
    uri = check.get("uri") if isinstance(check, dict) else None
    if not isinstance(uri, str) or not _status_allowed(uri, anchor, passport["subject"]):
        return Verdict(DENY, "status", "no revocation_check uri this verifier may call (section 7, 9.1)")
    held = passport_check.Held(passport["issuer"], passport["subject"], passport["revision"],
                               hashlib.sha256(canon).hexdigest(), refetched)  # fmt: skip
    decision = passport_check.decide(passport_check.Observation(
        asked={"subject": passport["subject"]}, held=held, answered_by=passport["issuer"], received=revocation,
        applied=None, decided_at_us=now_us, reused=False, irreversible=False))  # fmt: skip
    if decision.outcome == passport_check.PROCEED:
        return Verdict(ACCEPT, "revocation", "", passport, attributed)
    return Verdict(decision.outcome, "revocation", decision.code)


def sign(passport: Mapping[str, Any], private_key: ec.EllipticCurvePrivateKey, kid: str,
         typ: str = "ai-passport+jws", *, now_us: int) -> dict[str, Any]:  # fmt: skip
    """The issuer's signing step (section 4): the Passport with one ES256 detached-content JWS over its RFC 8785 form.
    A Passport ``members_of`` rejects, one that already carries ``signatures``, or a key not on P-256 raises
    ``ValueError``, and so does a ``parent`` under another issuer or a status URI no verifier may call (which origin
    is allowed is each verifier's configuration, so only the form is checked here), and so does a window that has
    ended at ``now_us``, the issuer's clock. The result is read back by the verifier's own signature step, under an
    anchor holding only this key, so the header rules (``typ``, I-JSON of ``kid``) and the body rules (I-JSON) have one
    owner. What ``sign`` cannot know is each verifier's own configuration (its responders, the authorities it accepts
    from this issuer) and its later clock and revocation answer; those steps can still deny a signed Passport."""
    if not exact_int(now_us):
        raise TypeError("sign takes an integer instant")
    body = dict(passport)
    if "signatures" in body:
        raise ValueError("the Passport to sign already carries signatures")
    problem = members_of(body)
    if problem is not None:
        raise ValueError(problem)
    if micros(body["valid_to"]) <= now_us:
        raise ValueError("valid_to has passed; every verifier would reject this Passport at validity")
    unresolvable = _parent(body)
    if unresolvable is not None:
        raise ValueError(unresolvable)
    check = body["status"].get("revocation_check")
    if _status_form(check.get("uri") if isinstance(check, dict) else None, body["subject"]) is None:
        raise ValueError("status names no revocation_check uri of the section 7 form; every verifier would deny it")
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        raise ValueError("ES256 signs with a P-256 key")
    if not _text(kid) or not isinstance(typ, str):
        raise ValueError("ES256 signs under a non-empty kid and a typ string")
    try:
        protected = _b64url(canonical({"alg": ALG, "kid": kid, "typ": typ}))
        signing_input = protected.encode("ascii") + b"." + _b64url(canonical(body)).encode("ascii")
    except (ValueError, TypeError) as exc:
        raise ValueError("the Passport or its header has no RFC 8785 form") from exc
    r, s = decode_dss_signature(private_key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    body["signatures"] = [{"protected": protected, "signature": _b64url(r.to_bytes(32) + s.to_bytes(32))}]
    own = Anchors({body["issuer"]: IssuerAnchor(body["issuer"], {kid: Key(kid, ALG, private_key.public_key())})})
    read = _signature(canonical(body), own)
    if isinstance(read, str):
        raise ValueError(f"the verifier would reject this Passport: {read}")
    return body


def content_hash(passport: Mapping[str, Any]) -> str:
    """Section 4: the SHA-256 of the canonical form as unpadded base64url, the spelling the suite's vectors give as the
    entity tag of section 10."""
    return _b64url(hashlib.sha256(canonical({k: v for k, v in passport.items() if k != "signatures"})).digest())


def ranked(order: Sequence[str], authorities: Sequence[str]) -> dict[str, tuple[str, ...]]:
    """One rank list applied to each of several authorities (a convenience for a configuration that ranks its issuers
    the same way everywhere)."""
    return {authority: tuple(order) for authority in authorities}
