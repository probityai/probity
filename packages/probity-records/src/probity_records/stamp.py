"""The agent stamp: an RFC 9421 HTTP message signature a service behind a gateway reads to learn who acts for whom.

A gateway that verified a request's principals forwards it upstream with one stamp instead of the inbound credentials,
which it never forwards. The stamp is four request fields:

    Probity-Principals: id="aid1!agent;user=...;chain=...;act=sha256:...;grants=sha256:...", client="...",
                        principals="sha256:..."
    Content-Digest: sha-256=:<base64 of the SHA-256 of the body>:
    Signature-Input: probity=("@method" "@target-uri" "@authority" "content-digest" "probity-principals");created=..;
                     expires=..;nonce="..";keyid="<hex SHA-256 of the raw Ed25519 key>";alg="ed25519";
                     tag="probity-principals/v1"
    Signature: probity=:<Ed25519 signature over the RFC 9421 signature base>:

``id`` is the canonical identity string of the request (``canonical_identity``): it names the user, the agent chain,
the digest of the user credential's RFC 8693 ``act`` claim and the digest of the capability grant chain, so the stamp
carries each exactly once. ``client`` is the agent's client id and ``principals`` the digest of the verified
principals block (``digests``). The covered components are exactly that list, in that order, so the signature binds
the method, the full target URI and its authority, the body bytes and the principals.

``verify_stamp`` is every check of one stamp that needs no memory of earlier stamps. The verifying key is the one the
service pins for the stamp issuer; ``keyid`` is compared with it and never used to find one. The lifetime is at most
``MAX_TTL_SECONDS``. The stamp is single-use: a service that keeps state spends ``(nonce, expires)`` in its own store
after this check passes. Structured fields are read and written by the one strict RFC 8941 reader of the tree,
``agent_evidence_verify.structured_fields``.

Refusal codes, in the order the checks run: ``stamp_dropped`` (no stamp), ``stamp_repeated`` (a stamp field given
twice), ``stamp_malformed`` (a field missing or not its structured type), ``stamp_header_invalid`` (the covered set,
the parameters, ``alg`` or ``tag``), ``stamp_key_mismatch``, ``stamp_request_mismatch`` (the content digest is not the
body's), ``stamp_forged``, ``stamp_lifetime_too_long``, ``stamp_not_yet_valid``, ``stamp_expired``, then the principals
field (``stamp_malformed``, ``stamp_identity_mismatch``, ``stamp_no_user``, ``stamp_downgraded``). A stamp signed for
another method, target or authority fails as ``stamp_forged``: the signature base is built from the request the
verifier received. The format and its reasons are in ``docs/verified-identities.md``.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from agent_evidence_verify import structured_fields as sf  # type: ignore[import-untyped]
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical_identity import CanonicalIdentity, IdentityStringError
from .clock import NS_PER_S, to_datetime
from .core import admitted_loads, ascii_lower, canonical, sha256_hex, unb64
from .digests import is_digest, stamp_digest
from .httpsig import (
    CONTENT_DIGEST_HEADER,
    MAX_NONCE_BYTES,  # noqa: F401 - stamp.MAX_NONCE_BYTES stays importable
    OWS,  # noqa: F401 - stamp.OWS stays importable
    PARAMS,  # noqa: F401 - stamp.PARAMS stays importable
    SIGNATURE_HEADER,
    SIGNATURE_INPUT_HEADER,
    Headers,
    SignatureInputInvalid,
    authority,  # noqa: F401 - stamp.authority stays importable
    content_digest,
    covered_params,
    field_lines,
    pairs,
    params_member,
)
from .httpsig import signature_base as _signature_base
from .signing import verify_delegation

#: The four request fields of a stamp (lower case: field names compare case-insensitively).
PRINCIPALS_HEADER: Final = "probity-principals"
STAMP_HEADERS: Final = (PRINCIPALS_HEADER, CONTENT_DIGEST_HEADER, SIGNATURE_INPUT_HEADER, SIGNATURE_HEADER)
#: The signature label, its covered components (exactly these, in this order), its algorithm and its tag.
LABEL: Final = "probity"
COVERED: Final = ("@method", "@target-uri", "@authority", CONTENT_DIGEST_HEADER, PRINCIPALS_HEADER)
ALG: Final = "ed25519"
TAG: Final = "probity-principals/v1"
#: The field carrying the certificate of the window key the stamp was signed with (base64 of its canonical JSON).
WINDOW_FIELD: Final = "probity-stamp-window"
PRINCIPALS_MEMBERS: Final = ("id", "client", "principals")
#: The longest lifetime a stamp may carry; a stamp names one request, so it is never a standing credential.
MAX_TTL_SECONDS: Final = 300


class StampRefused(ValueError):
    """A stamp a verifier will not accept; ``code`` is the registered reason."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class Stamp:
    """Who acts for whom on one request.

    ``identity`` is the canonical identity string; the user, the agent, ``act`` and ``grants`` are read from it, so they
    cannot disagree with it. ``agent_client`` is the agent's client id and ``principals`` the digest of the verified
    principals block. Build one with ``Stamp.of``."""

    user_issuer: str
    user_subject: str
    agent_issuer: str
    agent_subject: str
    agent_client: str
    principals: str
    act: str | None
    grants: str | None
    identity: str

    @classmethod
    def of(cls, identity: str, *, client: str, principals: str) -> Stamp:
        """The stamp of a canonical identity string; StampRefused unless it names an agent acting for a user."""
        if not isinstance(client, str) or not client:
            raise StampRefused("stamp_malformed", "client is a non-empty string")
        if not isinstance(principals, str) or not is_digest(principals):
            raise StampRefused("stamp_malformed", "principals is not a sha256: identity digest")
        try:
            found = CanonicalIdentity.parse(identity)
        except IdentityStringError as exc:
            raise StampRefused("stamp_identity_mismatch", f"{exc.code}: the identity is not a canonical string") from exc
        if found.kind != "agent" or found.agent is None:
            raise StampRefused("stamp_downgraded", f"the identity is of kind {found.kind}, not an agent acting")
        if found.user is None:
            raise StampRefused("stamp_no_user", "the identity names no user the agent acts for")
        agent, user = found.agent, found.user
        stamp = cls(user.domain, user.subject, agent.domain, agent.subject, client, principals, found.act,
                    found.grants, found.render())  # fmt: skip
        if stamp.alone:
            raise StampRefused("stamp_downgraded", "the identity names the user acting alone")
        return stamp

    @property
    def digest(self) -> str:
        """The digest of what crosses the hop (``digests.stamp_digest``)."""
        return stamp_digest(self.principals, self.act, self.grants)

    @property
    def alone(self) -> bool:
        """Whether this names the user acting alone: no agent, or an agent that is the user."""
        return (not self.agent_subject or not self.agent_issuer or not self.agent_client
                or (self.agent_issuer, self.agent_subject) == (self.user_issuer, self.user_subject))  # fmt: skip

    @property
    def agent(self) -> tuple[str, str, str]:
        return self.agent_issuer, self.agent_subject, self.agent_client

    @property
    def user(self) -> tuple[str, str]:
        return self.user_issuer, self.user_subject

    def canonical_identity(self) -> CanonicalIdentity:
        return CanonicalIdentity.parse(self.identity)

    def field(self) -> str:
        """The ``Probity-Principals`` field value."""
        try:
            return sf.serialize_dictionary({"id": sf.Item(self.identity), "client": sf.Item(self.agent_client),
                                            "principals": sf.Item(self.principals)})  # fmt: skip
        except sf.SFError as exc:
            raise StampRefused("stamp_malformed", f"a principals member is not an RFC 8941 string: {exc}") from exc

    def document(self) -> dict[str, Any]:
        """The stamp as a record member: what a journal keeps of it."""
        return {"user": {"iss": self.user_issuer, "sub": self.user_subject},
                "agent": {"iss": self.agent_issuer, "sub": self.agent_subject, "client_id": self.agent_client},
                "principals": self.principals, "act": self.act, "grants": self.grants,
                "identity": self.identity}  # fmt: skip

    @classmethod
    def from_field(cls, value: str) -> Stamp:
        """The stamp a ``Probity-Principals`` field value states; StampRefused unless it is exactly the format."""
        try:
            members = sf.parse_dictionary(value)
        except sf.SFError as exc:
            raise StampRefused("stamp_malformed", f"probity-principals is not an RFC 8941 dictionary: {exc}") from exc
        if tuple(members) != PRINCIPALS_MEMBERS:
            raise StampRefused("stamp_malformed", "probity-principals has exactly id, client and principals, in order")
        texts = []
        for name in PRINCIPALS_MEMBERS:
            member = members[name]
            if (not isinstance(member, sf.Item) or member.params or not isinstance(member.value, str)
                    or isinstance(member.value, sf.Token)):  # fmt: skip
                raise StampRefused("stamp_malformed", f"probity-principals {name} is a String with no parameters")
            texts.append(member.value)
        identity, client, principals = texts
        return cls.of(identity, client=client, principals=principals)


@dataclass(frozen=True)
class VerifiedStamp:
    """A stamp that passed every stateless check: the stamp, and the ``nonce`` and ``expires`` a store spends."""

    stamp: Stamp
    nonce: str
    expires: int


def stamp_key_id(public_raw: bytes) -> str:
    """The key id a stamp names: the lowercase hex SHA-256 of the raw Ed25519 public key."""
    return sha256_hex(public_raw)


def _params_member(created: int, expires: int, nonce: str, keyid: str) -> sf.InnerList:
    return params_member(COVERED, {"created": created, "expires": expires, "nonce": nonce, "keyid": keyid, "alg": ALG,
                                   "tag": TAG})  # fmt: skip


def signature_base(*, method: str, target_uri: str, content_digest_value: str, principals_value: str,
                   params: sf.InnerList) -> bytes:  # fmt: skip
    """The RFC 9421 section 2.5 signature base of a stamp over one request (``httpsig.signature_base``)."""

    try:
        return _signature_base(method=method, target_uri=target_uri,
                               fields=((CONTENT_DIGEST_HEADER, content_digest_value),
                                       (PRINCIPALS_HEADER, principals_value)), params=params)  # fmt: skip
    except ValueError as exc:
        if str(exc).startswith("the signature base"):
            raise StampRefused("stamp_malformed", "the signature base is not single-line ASCII per component") from exc
        raise


def sign_stamp(stamp: Stamp, *, seed: bytes, method: str, target_uri: str, body: bytes | None, created: int,
               ttl_seconds: int, nonce: str | None = None) -> dict[str, str]:  # fmt: skip
    """The four stamp fields for one request, signed with the Ed25519 ``seed``; ``created`` is in seconds."""
    if isinstance(ttl_seconds, bool) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"a stamp lifetime is 1 to {MAX_TTL_SECONDS} seconds")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    params = _params_member(created, created + ttl_seconds, secrets.token_hex(16) if nonce is None else nonce,
                            stamp_key_id(key.public_key().public_bytes_raw()))  # fmt: skip
    principals_value, digest_value = stamp.field(), content_digest(body)
    base = signature_base(method=method, target_uri=target_uri, content_digest_value=digest_value,
                          principals_value=principals_value, params=params)  # fmt: skip
    return {PRINCIPALS_HEADER: principals_value, CONTENT_DIGEST_HEADER: digest_value,
            SIGNATURE_INPUT_HEADER: sf.serialize_dictionary({LABEL: params}),
            SIGNATURE_HEADER: sf.serialize_dictionary({LABEL: sf.Item(key.sign(base))})}  # fmt: skip


_pairs = pairs


def stamp_fields(headers: Headers) -> dict[str, str] | None:
    """The stamp fields of a request's header lines (name, value pairs), None when it carries no stamp at all.

    StampRefused ``stamp_repeated`` when a stamp field is given more than once, in any case; ``stamp_malformed`` when
    some but not all of a stamp's fields are present. A ``Signature`` or ``Signature-Input`` with no ``probity``
    member belongs to another signer and is not a stamp."""
    found = field_lines(headers, STAMP_HEADERS)  # A to Z only: a platform's lower-casing also maps other characters
    repeated = sorted(name for name, values in found.items() if len(values) > 1)
    if repeated:
        raise StampRefused("stamp_repeated", "given more than once: " + ", ".join(repeated))
    fields = {name: values[0] for name, values in found.items()}
    labelled = [name for name in (SIGNATURE_INPUT_HEADER, SIGNATURE_HEADER)
                if name in fields and _has_label(fields[name])]  # fmt: skip
    if PRINCIPALS_HEADER not in fields and not labelled:
        return None
    missing = [n for n in STAMP_HEADERS if n not in fields or (n in (SIGNATURE_INPUT_HEADER, SIGNATURE_HEADER)
                                                               and n not in labelled)]  # fmt: skip
    if missing:
        raise StampRefused("stamp_malformed", "the stamp lacks " + ", ".join(missing))
    return fields


def _has_label(value: str) -> bool:
    try:
        return LABEL in sf.parse_dictionary(value)
    except sf.SFError as exc:
        raise StampRefused("stamp_malformed", f"a signature field is not an RFC 8941 dictionary: {exc}") from exc


def _params(member: Any) -> tuple[int, int, str, str]:
    try:
        p = covered_params(member, covered=COVERED, algs=(ALG,), tag=TAG)
    except SignatureInputInvalid as exc:
        raise StampRefused("stamp_header_invalid", str(exc)) from exc
    return p["created"], p["expires"], p["nonce"], p["keyid"]


def _dictionaries(fields: Mapping[str, str]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    try:
        return (sf.parse_dictionary(fields[SIGNATURE_INPUT_HEADER]), sf.parse_dictionary(fields[SIGNATURE_HEADER]),
                sf.parse_dictionary(fields[CONTENT_DIGEST_HEADER]))  # fmt: skip
    except sf.SFError as exc:
        raise StampRefused("stamp_malformed", f"a stamp field is not an RFC 8941 dictionary: {exc}") from exc


def presented_key_id(headers: Headers) -> str:
    """The ``keyid`` a request's stamp names, after the structural checks; a verifier compares it with the keys it
    pins and never uses it to fetch one. StampRefused ``stamp_dropped`` when the request carries no stamp."""
    fields = stamp_fields(headers)
    if fields is None:
        raise StampRefused("stamp_dropped", "the request carries no stamp")
    return _params(_dictionaries(fields)[0][LABEL])[3]


def verify_stamp(headers: Headers, *, method: str, target_uri: str, body: bytes | None, public_raw: bytes,
                 now: int) -> VerifiedStamp:  # fmt: skip
    """The stamp a request's header lines carry, checked under the pinned key ``public_raw``; StampRefused otherwise.

    ``method``, ``target_uri`` and ``body`` are the request the verifier received; ``now`` is its time in nanoseconds
    since the epoch."""
    fields = stamp_fields(headers)
    if fields is None:
        raise StampRefused("stamp_dropped", "the request carries no stamp")
    inputs, signatures, digests = _dictionaries(fields)
    created, expires, nonce, keyid = _params(inputs[LABEL])
    if keyid != stamp_key_id(public_raw):
        raise StampRefused("stamp_key_mismatch", "the stamp names a key other than the pinned one")
    signature = signatures[LABEL]
    if not isinstance(signature, sf.Item) or signature.params or not isinstance(signature.value, bytes):
        raise StampRefused("stamp_malformed", "the probity signature is a Byte Sequence with no parameters")
    sha = digests.get("sha-256")
    if (set(digests) != {"sha-256"} or not isinstance(sha, sf.Item) or sha.params
            or not isinstance(sha.value, bytes)):  # fmt: skip
        raise StampRefused("stamp_malformed", "content-digest is exactly one sha-256 Byte Sequence")
    if sha.value != hashlib.sha256(body or b"").digest():
        raise StampRefused("stamp_request_mismatch", "the content digest is not the digest of the body received")
    base = signature_base(method=method, target_uri=target_uri, content_digest_value=fields[CONTENT_DIGEST_HEADER],
                          principals_value=fields[PRINCIPALS_HEADER], params=inputs[LABEL])  # fmt: skip
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature.value, base)
    except (InvalidSignature, ValueError) as exc:
        raise StampRefused("stamp_forged", "the signature does not verify over this request under the pinned key") from exc
    if expires <= created:
        raise StampRefused("stamp_malformed", "expires is not after created")
    if expires - created > MAX_TTL_SECONDS:
        raise StampRefused("stamp_lifetime_too_long", f"{expires - created} s")
    # Integers against integers: created and expires are whole seconds, ``now`` is nanoseconds.
    if created * NS_PER_S > now:
        raise StampRefused("stamp_not_yet_valid", "created is in the future")
    if now >= expires * NS_PER_S:
        raise StampRefused("stamp_expired", "expires has passed")
    return VerifiedStamp(Stamp.from_field(fields[PRINCIPALS_HEADER]), nonce, expires)



def window_field(certificate: Mapping[str, Any]) -> str:
    """The ``probity-stamp-window`` value: base64 of the certificate's canonical JSON."""
    return base64.b64encode(canonical(dict(certificate))).decode("ascii")


def window_certificate(headers: Headers) -> dict[str, Any]:
    """The window certificate a request's ``probity-stamp-window`` field carries; StampRefused ``stamp_window_missing``
    without the field, ``stamp_window_malformed`` unless it is base64 of the canonical JSON of an object."""
    values = [value for name, value in _pairs(headers) if ascii_lower(name) == WINDOW_FIELD]
    if not values:
        raise StampRefused("stamp_window_missing", "the stamp carries no window certificate")
    if len(values) > 1:
        raise StampRefused("stamp_window_malformed", "the window field is given more than once")
    try:
        raw = unb64(values[0])
        certificate = admitted_loads(raw)  # the one strict reader: deep nesting or a lone surrogate is refused
        if not isinstance(certificate, dict) or canonical(certificate) != raw:
            raise ValueError("not canonical")
    except ValueError as exc:  # binascii.Error, JsonRefused and a value JCS cannot print are all ValueError
        raise StampRefused("stamp_window_malformed", "the window field is base64 of a canonical certificate") from exc
    return certificate


def _instant_text(moment: Callable[[], datetime]) -> str:
    """An instant in the certificate's timestamp grammar, or "" (covered by no window) when it is out of range."""
    try:
        return moment().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (OverflowError, OSError, ValueError):
        return ""


def verify_stamp_in_window(headers: Headers, *, method: str, target_uri: str, body: bytes | None,
                           roots: Sequence[Ed25519PublicKey], now: int) -> VerifiedStamp:  # fmt: skip
    """A stamp signed by a window key: the certificate in ``probity-stamp-window`` must verify under one of the pinned
    ``roots`` (a ``probity-key-delegation/v2`` certificate), both the stamp's ``created`` and the verifier's ``now``
    must fall in the certificate's half-open window [notBefore, notAfter), and the stamp must then verify under the
    certificate's session key: the ``keyid`` a stamp names is compared with that key and never used to find one.

    ``created`` is a time the signer chose, so it bounds nothing: the one time the verifier knows the stamp existed at
    is its own ``now``. A window that ends at notAfter therefore accepts no stamp at or after notAfter, whatever its
    ``created`` and ``expires`` say. ``now`` is in nanoseconds, an ``int``; any other type (a float, a bool) raises
    ``ValueError`` rather than being read as an instant."""
    if type(now) is not int:
        raise ValueError("now is an exact integer number of nanoseconds since the Unix epoch")
    fields = stamp_fields(headers)
    if fields is None:
        raise StampRefused("stamp_dropped", "the request carries no stamp")
    certificate = window_certificate(headers)
    created = _params(_dictionaries(fields)[0][LABEL])[0]
    try:
        window = verify_delegation(certificate, list(roots))
    except ValueError as exc:
        raise StampRefused("stamp_window_refused", str(exc)) from exc
    made, seen = _instant_text(lambda: datetime.fromtimestamp(created, UTC)), _instant_text(lambda: to_datetime(now))
    span = f"[{window.not_before}, {window.not_after})"
    if not window.covers(made):
        raise StampRefused("stamp_window_outside", f"created {created} is outside {span}")
    if not window.covers(seen):  # to_datetime floors to microseconds, the precision of both window bounds
        raise StampRefused("stamp_window_outside", f"the stamp is presented at {seen or now}, outside {span}")
    return verify_stamp(headers, method=method, target_uri=target_uri, body=body,
                        public_raw=window.session.public_bytes_raw(), now=now)  # fmt: skip
