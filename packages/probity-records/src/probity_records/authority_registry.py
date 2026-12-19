"""The conformance registry's proof format, checked offline: which control-receipt emitter keys a registry listed.

A conformance registry is a transparency log of signed statements about emitter keys (the keys that sign control
receipts at a gateway, a tool, an approval system or a stop control). This module reads one proof bundle and answers
one question: was key K, which the reviewer's own trust root already certifies for a component kind and a component,
listed as a conformant implementation over the whole of an interval T, as far as checkpoint N of that registry shows?
It never answers which key a component holds: keys come only from the reviewer's trust root, and nothing here fills
or updates one. A listing is a discovery record; read as authority, it would let whoever runs the registry certify
keys.

The log is c2sp.org/tlog-checkpoint over an RFC 9162 tree, verified by ``witness`` under the reviewer's
c2sp.org/tlog-policy (log key and witness quorum). Each leaf is the RFC 8785 bytes of one DSSE envelope holding one
statement and exactly one Ed25519 signature, held to one spelling by ``_envelope_of``, because DSSE signs the payload
type and payload and not the envelope. A statement has one identity, its ``statement_digest`` (the sha256 of its RFC
8785 bytes): the lifecycle is keyed by it, and ``supersedes`` and a withdrawal's ``target`` name it. The RFC 9162 leaf
hash and index serve only for inclusion.

Statements:

- a **listing** names ``registry`` (the log origin it is meant for), the subject key and component, the
  implementation, the conformance evidence by digest, a half-open window ``[valid_from, valid_until)`` and
  ``supersedes`` (null for the key's first listing, else the statement digest of the key's current listing); the
  subject key signs it.
- a **withdrawal** names ``registry``, the statement digest of the listing it ends, a reason and ``effective_from``;
  the listing's subject key or an operator key the reviewer pins signs it.

A registry statement this reader cannot read (another version of the payload type, another member of the statement
family, another kind) is judged by its signer first: one signed by a pinned operator key makes every lifecycle
indeterminate, one signed by an established key that was not compromised makes that key's lifecycle indeterminate, and
any other has no effect.

The bundle (``authority-registry-proof/0.1``) holds the listing's leaf and its c2sp.org/tlog-proof (grade
``published``: the listing was in the log by checkpoint N), optionally every leaf of the tree (grade ``in_force``:
the lifecycle is replayed in log order), and the RFC 9162 consistency proof from a checkpoint the reviewer pinned. The
caller names the grade it requires. Every refusal is an ``AuthorityRegistryError`` whose ``code`` is registered in
``refusal_codes.json``.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import witness
from .core import JsonRefused, admitted_loads, ascii_lower, canonical, decimal, unb64

BUNDLE_TYPE: Final = "authority-registry-proof/0.1"
STATEMENT_TYPE: Final = "authority-registry-statement/0.1"
TRUST_ROOT_TYPE: Final = "authority-trust-root/0.1"
#: The one payload type this reader reads, compared as exact bytes.
PAYLOAD_TYPE: Final = "application/vnd.authority-registry-statement+json;version=0.1"
#: The payload type's type and subtype, in lower case. Any other payload type that parses and has this type and
#: subtype under ASCII case folding is a statement of a version this reader cannot read.
PAYLOAD_FAMILY: Final = "application/vnd.authority-registry-statement+json"
STATEMENT_FAMILY: Final = "authority-registry-statement/"
COMPONENT_KINDS: Final = frozenset({"tool", "gateway", "approval", "stop"})
TRUST_ROOT_KINDS: Final = frozenset({"issuer", "tool", "gateway", "approval", "stop"})
REASONS: Final = frozenset({"key_compromise", "nonconformant", "retired"})
GRADE_PUBLISHED: Final = "published"
GRADE_IN_FORCE: Final = "in_force"
GRADES: Final = (GRADE_PUBLISHED, GRADE_IN_FORCE)
#: The scope of an unknown statement signed by an operator key: every listing.
SCOPE_ALL: Final = "*"
#: The order of the Ed25519 group: a signature whose S is not below it is a second spelling of the same signature.
ED25519_ORDER: Final = 2**252 + 27742317777372353535851937790883648493

_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:[.]([0-9]{1,6}))?Z")
#: One RFC 9110 token: one or more ``tchar``.
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_INT_MAX = 2**63

_BUNDLE = frozenset({"_type", "inclusion", "log", "consistency"})
_BUNDLE_REQUIRED = frozenset({"_type", "inclusion"})
_INCLUSION = frozenset({"proof", "leaf"})
_CONSISTENCY = frozenset({"proof"})
_ENVELOPE = frozenset({"payloadType", "payload", "signatures"})
_SIGNATURE = frozenset({"keyid", "sig"})
_LISTING = frozenset({"_type", "kind", "registry", "subject", "implementation", "conformance", "valid_from",
                      "valid_until", "supersedes"})
_WITHDRAWAL = frozenset({"_type", "kind", "registry", "target", "reason", "effective_from"})
_SUBJECT = frozenset({"component_kind", "component_id", "key_id", "public_key_b64"})
_IMPLEMENTATION = frozenset({"name", "version", "artifact_digest"})
_CONFORMANCE = frozenset({"suite_id", "suite_digest", "verifier_id", "verifier_sha256", "evidence_digest"})
_TRUSTED = frozenset({"component_id", "key_id", "kind", "public_key_b64", "valid_from", "valid_until"})
_TRUSTED_OPTIONAL = frozenset({"role"})


class AuthorityRegistryError(ValueError):
    """A refused bundle: ``code`` is a registered refusal code, ``detail`` is for the reviewer's log only."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}:{detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class TrustedKey:
    """One entry of the reviewer's trust root: the key bytes it certifies, for one component kind and component, over
    the half-open window ``[valid_from, valid_until)``."""

    key_id: str
    public: bytes
    kind: str
    component_id: str
    valid_from: datetime
    valid_until: datetime


# ---- primitives -----------------------------------------------------------------------------------------------


def _b64(text: Any) -> bytes | None:
    """The bytes of a base64 field read by the package's one base64 rule (``core.unb64``), else None."""
    try:
        return unb64(text)
    except ValueError:
        return None


def _decoded(text: Any, code: str, what: str) -> bytes:
    """The bytes of a base64 field through ``core.unb64``, refused with ``code`` for any other spelling."""
    raw = _b64(text)
    if raw is None:
        raise AuthorityRegistryError(code, f"{what} is not canonical base64")
    return raw


def _time(text: Any) -> datetime | None:
    """An RFC 3339 UTC instant with a Z suffix and at most microsecond precision, read by its grammar, else None."""
    if not isinstance(text, str):
        return None
    m = _TIME.fullmatch(text)
    if m is None:
        return None
    year, month, day, hour, minute, second = (decimal(g) for g in m.groups()[:6])
    frac = m.group(7)
    micro = decimal((frac + "00000")[:6]) if frac else 0
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)
    except ValueError:
        return None


def parse_time(text: Any) -> datetime:
    """An RFC 3339 UTC instant with a Z suffix and at most microsecond precision; ``registry_time_invalid`` else."""
    at = _time(text)
    if at is None:
        raise AuthorityRegistryError("registry_time_invalid", "not an RFC 3339 UTC instant with a Z suffix")
    return at


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < _INT_MAX


def _utc(value: Any, what: str) -> datetime:
    if not isinstance(value, datetime):
        raise AuthorityRegistryError("registry_input_invalid", f"{what} is not a datetime")
    if value.utcoffset() != timedelta(0):
        raise AuthorityRegistryError("registry_time_naive", f"{what} is not a UTC datetime")
    return value


def pae(payload_type: str, body: bytes) -> bytes:
    """The DSSE pre-authentication encoding."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def leaf_hash_hex(leaf: bytes) -> str:
    return witness.leaf_hash(leaf).hex()


def statement_digest(body: bytes) -> str:
    """The identity of a statement: the sha256 of its RFC 8785 bytes."""
    return hashlib.sha256(body).hexdigest()


def envelope(statement: Mapping[str, Any], sign: Any, public: bytes) -> dict[str, Any]:
    """The one spelling of a signed statement: ``sign`` is an Ed25519 private key (or anything with ``sign``)."""
    body = canonical(dict(statement))
    sig = sign.sign(pae(PAYLOAD_TYPE, body))
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(body).decode(),
            "signatures": [{"keyid": hashlib.sha256(public).hexdigest(), "sig": base64.b64encode(sig).decode()}]}


def leaf_bytes(env: Mapping[str, Any]) -> bytes:
    return canonical(dict(env))


def interval(time_value: Any, uncertainty_ms: Any) -> tuple[datetime, datetime]:
    """T of a control receipt: its declared time widened by its declared uncertainty on both sides."""
    at = _time(time_value)
    if at is None or not _int(uncertainty_ms):
        raise AuthorityRegistryError("registry_time_invalid", "the receipt time or its uncertainty")
    try:
        width = timedelta(milliseconds=uncertainty_ms)
        return at - width, at + width
    except OverflowError as exc:
        raise AuthorityRegistryError("registry_time_invalid", "the interval leaves the representable range") from exc


def trust_root_keys(trust_root: Any) -> dict[str, TrustedKey]:
    """The keys of an ``authority-trust-root/0.1`` document, by key id; the document is the reviewer's own input."""
    if not isinstance(trust_root, Mapping) or trust_root.get("_type") != TRUST_ROOT_TYPE \
            or not isinstance(trust_root.get("keys"), list):
        raise AuthorityRegistryError("trust_root_invalid", "not an authority-trust-root/0.1 with a keys list")
    keys: dict[str, TrustedKey] = {}
    for i, entry in enumerate(trust_root["keys"]):
        if not isinstance(entry, Mapping) or not _TRUSTED <= set(entry) <= _TRUSTED | _TRUSTED_OPTIONAL \
                or not all(isinstance(entry[k], str) and entry[k] != "" for k in entry):
            raise AuthorityRegistryError("trust_root_invalid", f"keys[{i}] is not an object of string members")
        raw = _b64(entry["public_key_b64"])
        vf, vu = _time(entry["valid_from"]), _time(entry["valid_until"])
        if raw is None or len(raw) != 32 or entry["key_id"] != hashlib.sha256(raw).hexdigest() \
                or entry["key_id"] in keys or entry["kind"] not in TRUST_ROOT_KINDS or vf is None or vu is None \
                or not vf < vu:
            raise AuthorityRegistryError("trust_root_invalid", f"keys[{i}]")
        keys[entry["key_id"]] = TrustedKey(entry["key_id"], raw, entry["kind"], entry["component_id"], vf, vu)
    return keys


def _operators(operator_keys: Any) -> dict[str, bytes]:
    """The operator keys the reviewer pins, key id to raw Ed25519 bytes, each id the sha256 of its key."""
    if operator_keys is None:
        return {}
    if not isinstance(operator_keys, Mapping):
        raise AuthorityRegistryError("registry_input_invalid", "operator keys are a mapping")
    out: dict[str, bytes] = {}
    for kid, raw in operator_keys.items():
        if not isinstance(kid, str) or not isinstance(raw, bytes) or len(raw) != 32 \
                or hashlib.sha256(raw).hexdigest() != kid:
            raise AuthorityRegistryError("registry_input_invalid", "an operator key id is the sha256 of 32 raw bytes")
        out[kid] = raw
    return out


def _origin(origin: Any) -> str:
    if not isinstance(origin, str) or origin == "":
        raise AuthorityRegistryError("registry_input_invalid", "the origin is a non-empty string")
    return origin


@dataclass(frozen=True)
class Statement:
    """One leaf that passed every check a leaf must pass before it can take effect."""

    index: int
    leaf_hash: str
    signer: str
    body: dict[str, Any]
    statement_digest: str


@dataclass
class _Listing:
    statement: Statement
    valid_from: datetime
    valid_until: datetime
    successor_from: datetime | None = None
    withdrawals: list[tuple[datetime, str, str, int]] = field(default_factory=list)  # (effective_from, reason,
    # signer key id, index)


@dataclass
class _KeyChain:
    head: str
    public: bytes
    closed: bool = False
    compromised: bool = False


@dataclass(frozen=True)
class Verdict:
    """What the bundle re-checked about one listing, and what stays testimony."""

    grade: str
    origin: str
    size: int
    root: str
    cosigned_by: tuple[str, ...]
    listing: dict[str, Any]
    leaf_hash: str
    statement_digest: str
    in_force_until: str | None
    withdrawals: tuple[dict[str, Any], ...]
    ignored: tuple[tuple[int, str], ...]
    rechecked: tuple[str, ...]
    testimony: tuple[str, ...]


# ---- one leaf ---------------------------------------------------------------------------------------------------


def _payload_type_class(text: str) -> Literal["supported", "unknown", "foreign", "malformed"]:
    """``supported`` for exactly ``PAYLOAD_TYPE``; ``unknown`` for another payload type of the family; ``foreign`` for
    one of another type; ``malformed`` for text outside ``type "/" subtype *(";" name "=" value)`` of RFC 9110 tokens
    with no whitespace, no quoting and each parameter name once. Names compare under ASCII case folding."""
    if text == PAYLOAD_TYPE:
        return "supported"
    parts = text.split(";")
    media = parts[0].split("/")
    if len(media) != 2 or not all(_TOKEN.fullmatch(t) for t in media):
        return "malformed"
    names: set[str] = set()
    for param in parts[1:]:
        pair = param.split("=")
        if len(pair) != 2 or not all(_TOKEN.fullmatch(t) for t in pair) or ascii_lower(pair[0]) in names:
            return "malformed"
        names.add(ascii_lower(pair[0]))
    if f"{ascii_lower(media[0])}/{ascii_lower(media[1])}" != PAYLOAD_FAMILY:
        return "foreign"
    return "unknown"


@dataclass(frozen=True)
class _Leaf:
    """One leaf in its one envelope spelling: ``kind`` is ``statement`` (a statement this reader reads, in
    ``statement``), ``unknown`` (a registry statement it cannot read), or ``foreign`` (not a registry statement)."""

    env: dict[str, Any]
    body: bytes
    kind: Literal["statement", "unknown", "foreign"]
    statement: dict[str, Any] | None


def _envelope_of(leaf: bytes) -> _Leaf:
    """The envelope, its payload bytes and, for the supported payload type, the decoded statement. Raises
    ``registry_envelope_noncanonical`` for anything outside the one spelling and ``registry_statement_malformed`` for a
    payload type outside its grammar or a supported payload that is not a statement. A statement of an unknown version
    is returned, never raised, so its signer can be judged first."""
    try:
        env = admitted_loads(leaf)
    except JsonRefused as exc:
        raise AuthorityRegistryError("registry_envelope_noncanonical", str(exc)) from exc
    if not isinstance(env, dict) or canonical(env) != leaf:
        raise AuthorityRegistryError("registry_envelope_noncanonical", "the leaf is not the JCS bytes of an object")
    if set(env) != _ENVELOPE or not isinstance(env["payloadType"], str) or not isinstance(env["signatures"], list):
        raise AuthorityRegistryError("registry_envelope_noncanonical", "the envelope members")
    if len(env["signatures"]) != 1 or not isinstance(env["signatures"][0], dict) \
            or set(env["signatures"][0]) != _SIGNATURE:
        raise AuthorityRegistryError("registry_envelope_noncanonical", "exactly one signature of keyid and sig")
    body = _b64(env["payload"])
    sig = _b64(env["signatures"][0]["sig"])
    if body is None or sig is None or len(sig) != 64:
        raise AuthorityRegistryError("registry_envelope_noncanonical", "payload or sig is not in its one spelling")
    if int.from_bytes(sig[32:], "little") >= ED25519_ORDER:
        raise AuthorityRegistryError("registry_envelope_noncanonical", "the signature's S is not below the order")
    if not isinstance(env["signatures"][0]["keyid"], str) or not _HEX64.fullmatch(env["signatures"][0]["keyid"]):
        raise AuthorityRegistryError("registry_envelope_noncanonical", "keyid is a lowercase sha256 hex")
    ptype = _payload_type_class(env["payloadType"])
    if ptype == "malformed":
        raise AuthorityRegistryError("registry_statement_malformed", "the payload type is outside its grammar")
    if ptype != "supported":
        return _Leaf(env, body, ptype, None)
    try:
        statement = admitted_loads(body)
    except JsonRefused as exc:
        raise AuthorityRegistryError("registry_statement_malformed", str(exc)) from exc
    if not isinstance(statement, dict) or canonical(statement) != body:
        raise AuthorityRegistryError("registry_statement_malformed", "the payload is not the JCS bytes of an object")
    kind_type = statement.get("_type")
    if isinstance(kind_type, str) and kind_type.startswith(STATEMENT_FAMILY) and kind_type != STATEMENT_TYPE:
        return _Leaf(env, body, "unknown", None)
    if kind_type != STATEMENT_TYPE:
        raise AuthorityRegistryError("registry_statement_malformed", "_type")
    if statement.get("kind") not in ("listing", "withdrawal"):
        return _Leaf(env, body, "unknown", None)
    return _Leaf(env, body, "statement", statement)


def _str(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _hex(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _listing_problem(s: Mapping[str, Any]) -> str | None:
    if set(s) != _LISTING:
        return "the listing members"
    sub, imp, conf = s["subject"], s["implementation"], s["conformance"]
    if not isinstance(sub, dict) or set(sub) != _SUBJECT or not _str(sub["component_kind"]) \
            or sub["component_kind"] not in COMPONENT_KINDS \
            or not _str(sub["component_id"]) or not _hex(sub["key_id"]):
        return "subject"
    raw = _b64(sub["public_key_b64"])
    if raw is None or len(raw) != 32 or hashlib.sha256(raw).hexdigest() != sub["key_id"]:
        return "subject key_id is not the sha256 of the raw Ed25519 key"
    if not isinstance(imp, dict) or set(imp) != _IMPLEMENTATION or not _str(imp["name"]) \
            or not _str(imp["version"]) or not _hex(imp["artifact_digest"]):
        return "implementation"
    if not isinstance(conf, dict) or set(conf) != _CONFORMANCE or not _str(conf["suite_id"]) \
            or not _str(conf["verifier_id"]) \
            or not all(_hex(conf[k]) for k in ("suite_digest", "verifier_sha256", "evidence_digest")):
        return "conformance"
    vf, vu = _time(s["valid_from"]), _time(s["valid_until"])
    if vf is None or vu is None or not vf < vu:
        return "the window is two instants, valid_from before valid_until"
    if s["supersedes"] is not None and not _hex(s["supersedes"]):
        return "supersedes is null or a statement digest"
    if not _str(s["registry"]):
        return "registry"
    return None


def _withdrawal_problem(s: Mapping[str, Any]) -> str | None:
    if set(s) != _WITHDRAWAL:
        return "the withdrawal members"
    if not _hex(s["target"]) or not _str(s["reason"]) or s["reason"] not in REASONS \
            or _time(s["effective_from"]) is None or not _str(s["registry"]):
        return "target, reason, effective_from or registry"
    return None


def _subject_key(statement: Mapping[str, Any]) -> bytes:
    """The raw subject key of a listing ``_listing_problem`` passed, through ``core.unb64``."""
    return _decoded(statement["subject"]["public_key_b64"], "registry_statement_malformed", "the subject key")


def _verify_sig(public: bytes, env: Mapping[str, Any], body: bytes) -> bool:
    """Whether ``public`` signed the DSSE PAE of exactly the received payload type and payload."""
    sig = _b64(env["signatures"][0]["sig"])
    if sig is None or env["signatures"][0]["keyid"] != hashlib.sha256(public).hexdigest():
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig, pae(env["payloadType"], body))
    except (InvalidSignature, ValueError):
        return False
    return True


def read_listing(leaf: Any, origin: Any, index: Any) -> Statement:
    """The listing a leaf holds when it passes every check a listing must pass on its own; refused otherwise."""
    if not isinstance(leaf, bytes) or not _int(index):
        raise AuthorityRegistryError("registry_input_invalid", "the leaf is bytes and the index a count")
    _origin(origin)
    rec = _envelope_of(leaf)
    if rec.kind == "unknown":
        raise AuthorityRegistryError("registry_statement_unknown", "the inclusion leaf is a statement this reader "
                                     "cannot read")
    if rec.statement is None:
        raise AuthorityRegistryError("registry_statement_malformed", "the inclusion leaf is not a registry statement")
    statement, env = rec.statement, rec.env
    if statement["kind"] != "listing":
        raise AuthorityRegistryError("listing_not_a_listing", "the inclusion leaf is a withdrawal")
    problem = _listing_problem(statement)
    if problem is not None:
        raise AuthorityRegistryError("registry_statement_malformed", problem)
    if statement["registry"] != origin:
        raise AuthorityRegistryError("registry_origin_mismatch", f"{statement['registry']!r} is not {origin!r}")
    sub = statement["subject"]
    if env["signatures"][0]["keyid"] != sub["key_id"]:
        raise AuthorityRegistryError("registry_envelope_noncanonical", "keyid is not the subject key's id")
    if not _verify_sig(_subject_key(statement), env, rec.body):
        raise AuthorityRegistryError("listing_signature_invalid", "no valid signature by the subject key")
    return Statement(index, leaf_hash_hex(leaf), sub["key_id"], statement, statement_digest(rec.body))


# ---- the lifecycle ----------------------------------------------------------------------------------------------


@dataclass
class Lifecycle:
    """The registry's state after replaying every leaf in log order. ``unknown`` holds ``(index, code, scope)`` for
    each statement this reader cannot read whose signer was eligible at its index: scope ``*`` (an operator key) or
    the key id of the established key that signed it."""

    listings: dict[str, _Listing] = field(default_factory=dict)
    chains: dict[str, _KeyChain] = field(default_factory=dict)
    ignored: list[tuple[int, str]] = field(default_factory=list)
    unknown: list[tuple[int, str, str]] = field(default_factory=list)


def replay(leaves: Any, origin: Any, operator_keys: Any) -> Lifecycle:
    """Apply each leaf in index order; a leaf takes effect only after it passes every check, and one that fails has
    no effect and is listed in ``ignored``. A registry statement this reader cannot read is judged by its signer and,
    when the signer is eligible and the signature verifies, listed in ``unknown`` with its scope."""
    if not isinstance(leaves, list | tuple) or not all(isinstance(x, bytes) for x in leaves):
        raise AuthorityRegistryError("registry_input_invalid", "the leaves are a list of bytes")
    origin = _origin(origin)
    operators = _operators(operator_keys)
    state = Lifecycle()
    for index, leaf in enumerate(leaves):
        try:
            rec = _envelope_of(leaf)
        except AuthorityRegistryError as exc:
            state.ignored.append((index, exc.code))
            continue
        if rec.kind == "foreign":
            outcome: str | None = "registry_statement_malformed"
        elif rec.kind == "unknown":
            outcome = _apply_unknown(state, index, rec, operators)
        else:
            assert rec.statement is not None  # a statement leaf carries its statement
            if rec.statement["kind"] == "listing":
                outcome = _apply_listing(state, index, leaf, rec, origin)
            else:
                outcome = _apply_withdrawal(state, index, rec, origin, operators)
        if outcome is not None:
            state.ignored.append((index, outcome))
    return state


def _apply_unknown(state: Lifecycle, index: int, rec: _Leaf, operators: Mapping[str, bytes]) -> str | None:
    """Signature first, then classification: an operator key scopes it to every listing, an established key that
    was not compromised to its own; any other signer, or no valid signature, leaves it without effect."""
    keyid = rec.env["signatures"][0]["keyid"]
    if keyid in operators:
        public, scope = operators[keyid], SCOPE_ALL
    else:
        chain = state.chains.get(keyid)
        if chain is None or chain.compromised:
            return "statement_signer_ineligible"
        public, scope = chain.public, keyid
    if not _verify_sig(public, rec.env, rec.body):
        return "statement_unsigned"
    state.unknown.append((index, "registry_statement_unknown", scope))
    return None


def _apply_listing(state: Lifecycle, index: int, leaf: bytes, rec: _Leaf, origin: str) -> str | None:
    statement, env = rec.statement, rec.env
    assert statement is not None
    problem = _listing_problem(statement)
    if problem is not None:
        return "registry_statement_malformed"
    if statement["registry"] != origin:
        return "registry_origin_mismatch"
    sub = statement["subject"]
    if env["signatures"][0]["keyid"] != sub["key_id"]:
        return "registry_envelope_noncanonical"
    public = _subject_key(statement)
    if not _verify_sig(public, env, rec.body):
        return "listing_signature_invalid"
    d = statement_digest(rec.body)
    if d in state.listings:
        return "listing_replayed"
    chain = state.chains.get(sub["key_id"])
    vf, vu = _time(statement["valid_from"]), _time(statement["valid_until"])
    assert vf is not None and vu is not None  # _listing_problem checked both
    if chain is None:
        if statement["supersedes"] is not None:
            return "listing_not_established"
        state.chains[sub["key_id"]] = _KeyChain(d, public)
    else:
        head = state.listings[chain.head]
        hsub = head.statement.body["subject"]
        if chain.closed or statement["supersedes"] != chain.head or vf < head.valid_from \
                or (sub["component_kind"], sub["component_id"]) != (hsub["component_kind"], hsub["component_id"]):
            return "listing_not_established"
        head.successor_from = vf
        chain.head = d
    state.listings[d] = _Listing(Statement(index, leaf_hash_hex(leaf), sub["key_id"], statement, d), vf, vu)
    return None


def _apply_withdrawal(state: Lifecycle, index: int, rec: _Leaf, origin: str,
                      operator_keys: Mapping[str, bytes]) -> str | None:
    statement, env = rec.statement, rec.env
    assert statement is not None
    if _withdrawal_problem(statement) is not None:
        return "registry_statement_malformed"
    if statement["registry"] != origin:
        return "registry_origin_mismatch"
    target = state.listings.get(statement["target"])
    if target is None:
        return "withdrawal_target_unknown"
    key_id = target.statement.signer
    chain = state.chains[key_id]
    signer = env["signatures"][0]["keyid"]
    if signer == key_id and not chain.compromised:
        public = chain.public
    elif signer in operator_keys:
        public = operator_keys[signer]
    else:
        return "withdrawal_signer_unauthorized"
    if not _verify_sig(public, env, rec.body):
        return "withdrawal_signer_unauthorized"
    effective = _time(statement["effective_from"])
    assert effective is not None  # _withdrawal_problem checked it
    record = (effective, statement["reason"], signer, index)
    if statement["reason"] == "key_compromise":
        for listing in state.listings.values():
            if listing.statement.signer == key_id:
                listing.withdrawals.append(record)
        chain.compromised = True
        chain.closed = True
    else:
        target.withdrawals.append(record)
    if statement["target"] == chain.head:
        chain.closed = True
    return None


# ---- the bundle -------------------------------------------------------------------------------------------------


def _bundle(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, bytes | str):
        raise AuthorityRegistryError("registry_input_invalid", "the bundle is bytes or text")
    try:
        bundle = admitted_loads(raw)
    except JsonRefused as exc:
        raise AuthorityRegistryError("registry_bundle_malformed", str(exc)) from exc
    if not isinstance(bundle, dict) or not _BUNDLE_REQUIRED <= set(bundle) <= _BUNDLE \
            or bundle["_type"] != BUNDLE_TYPE:
        raise AuthorityRegistryError("registry_bundle_malformed", "members or _type")
    inc = bundle["inclusion"]
    if not isinstance(inc, dict) or set(inc) != _INCLUSION or not isinstance(inc["proof"], str) \
            or _b64(inc["leaf"]) is None:
        raise AuthorityRegistryError("registry_bundle_malformed", "inclusion")
    if "log" in bundle and (not isinstance(bundle["log"], list) or any(_b64(x) is None for x in bundle["log"])):
        raise AuthorityRegistryError("registry_bundle_malformed", "log is a list of base64 leaves")
    if "consistency" in bundle:
        c = bundle["consistency"]
        if not isinstance(c, dict) or set(c) != _CONSISTENCY or not isinstance(c["proof"], list) \
                or any(len(_b64(x) or b"") != 32 for x in c["proof"]):
            raise AuthorityRegistryError("registry_bundle_malformed", "consistency is a list of 32-byte hashes")
    return bundle


def _check_consistency(bundle: Mapping[str, Any], cp: witness.Checkpoint, pinned: witness.Checkpoint) -> None:
    if pinned.origin != cp.origin:
        raise AuthorityRegistryError("registry_origin_mismatch", f"pinned {pinned.origin!r}, bundle {cp.origin!r}")
    if pinned.size > cp.size:
        raise AuthorityRegistryError("registry_checkpoint_stale", f"bundle size {cp.size} < pinned {pinned.size}")
    if "consistency" not in bundle:
        raise AuthorityRegistryError("registry_consistency_missing", f"pinned size {pinned.size}")
    proof = [_decoded(x, "registry_bundle_malformed", "a consistency hash") for x in bundle["consistency"]["proof"]]
    if pinned.size == cp.size:
        if pinned.root != cp.root or proof:
            raise AuthorityRegistryError("registry_checkpoint_fork", f"two roots at size {cp.size}")
        return
    if not witness.verify_consistency(pinned.size, cp.size, pinned.root, cp.root, proof):
        raise AuthorityRegistryError("witness_consistency_invalid", f"{pinned.size} to {cp.size}")


def _subject_check(listing: Statement, trust: Mapping[str, TrustedKey], t_min: datetime, t_max: datetime) -> None:
    sub = listing.body["subject"]
    entry = trust.get(sub["key_id"])
    if entry is None:
        raise AuthorityRegistryError("listing_key_not_in_trust_root", sub["key_id"][:16])
    if entry.public != _subject_key(listing.body) or entry.kind != sub["component_kind"] \
            or entry.component_id != sub["component_id"]:
        raise AuthorityRegistryError("listing_subject_mismatch",
                                     f"listed {sub['component_kind']}/{sub['component_id']}, "
                                     f"trust root {entry.kind}/{entry.component_id}")
    if not (entry.valid_from <= t_min and t_max < entry.valid_until):
        raise AuthorityRegistryError("listing_key_window", "T is not inside the trust root's window for the key")


def _judge_time(t_min: datetime, t_max: datetime, valid_from: datetime, valid_until: datetime,
                withdrawals: Sequence[datetime], successor_from: datetime | None) -> datetime:
    """The end of the in-force interval when it contains the whole of [t_min, t_max]; refused with the first code
    that applies otherwise."""
    if any(t_min >= w for w in withdrawals):
        raise AuthorityRegistryError("listing_withdrawn", "T is at or after a withdrawal's effective_from")
    if successor_from is not None and t_min >= successor_from:
        raise AuthorityRegistryError("listing_superseded", "T is at or after the successor's valid_from")
    if t_max < valid_from or t_min >= valid_until:
        raise AuthorityRegistryError("listing_window", "T is outside [valid_from, valid_until)")
    end = min([valid_until, *withdrawals, *([successor_from] if successor_from else [])])
    if not (valid_from <= t_min and t_max < end):
        raise AuthorityRegistryError("listing_time_ambiguous", "T straddles a boundary of the in-force interval")
    return end


def _stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if at.microsecond else at.strftime("%Y-%m-%dT%H:%M:%SZ")


def _reviewer_inputs(policy: Any, pinned: Any, now: Any, max_age: Any, require: Any) -> None:
    if not isinstance(policy, str | bytes):
        raise AuthorityRegistryError("registry_input_invalid", "the policy is text or bytes")
    if pinned is not None and not (isinstance(pinned, witness.Checkpoint) and _str(pinned.origin)
                                   and _int(pinned.size) and isinstance(pinned.root, bytes)
                                   and len(pinned.root) == 32):
        raise AuthorityRegistryError("registry_input_invalid", "pinned is a checkpoint")
    if any(v is not None and not _int(v) for v in (now, max_age)):
        raise AuthorityRegistryError("registry_input_invalid", "now and max_age are counts of seconds")
    if not isinstance(require, str) or require not in GRADES:
        raise AuthorityRegistryError("registry_input_invalid", f"require is one of {GRADES}")


def verify(bundle_bytes: bytes | str, *, policy: str | bytes, trust_root: Mapping[str, Any],
           t_min: datetime, t_max: datetime, require: Literal["in_force", "published"],
           operator_keys: Mapping[str, bytes] | None = None, pinned: witness.Checkpoint | None = None,
           now: int | None = None, max_age: int | None = None) -> Verdict:
    """Check one proof bundle for the listing it carries, over the interval [t_min, t_max], and return its verdict only
    when its grade meets ``require``: ``in_force`` takes a bundle that carries the log, ``published`` takes either.

    ``policy`` (c2sp.org/tlog-policy), ``trust_root`` (``authority-trust-root/0.1``), ``operator_keys`` (key id to
    raw Ed25519 key) and ``pinned`` (a checkpoint the reviewer verified before) are the reviewer's own inputs; nothing
    in the bundle can supply or widen them."""
    _reviewer_inputs(policy, pinned, now, max_age, require)
    t_min, t_max = _utc(t_min, "t_min"), _utc(t_max, "t_max")
    if not t_min <= t_max:
        raise AuthorityRegistryError("registry_time_invalid", "t_min is after t_max")
    operators = _operators(operator_keys)
    trust = trust_root_keys(trust_root)
    bundle = _bundle(bundle_bytes)
    if require == GRADE_IN_FORCE and "log" not in bundle:
        raise AuthorityRegistryError("registry_grade_short", "in_force needs the log; the bundle carries none")
    leaf = _decoded(bundle["inclusion"]["leaf"], "registry_bundle_malformed", "the inclusion leaf")
    try:
        pol = witness.parse_policy(policy)
        checked = witness.verify_tlog_proof(bundle["inclusion"]["proof"], witness.leaf_hash(leaf), pol, now=now,
                                            max_age=max_age)
        index = witness.parse_tlog_proof(bundle["inclusion"]["proof"]).index
    except witness.NoteError as exc:
        raise AuthorityRegistryError(exc.code, str(exc)) from exc
    cp = checked.checkpoint
    rechecked = [(f"checkpoint {cp.origin} size {cp.size}: log signature and witness quorum {pol.quorum!r} "
                  f"(cosigned by {sorted(checked.cosigned_at)}); one view only if any two quorums share an honest "
                  "witness"), f"leaf {index} is included in that checkpoint"]
    if pinned is not None:
        _check_consistency(bundle, cp, pinned)
        rechecked.append(f"consistent with the pinned checkpoint of size {pinned.size}")
    listing = read_listing(leaf, cp.origin, index)
    _subject_check(listing, trust, t_min, t_max)
    rechecked += ["the listing envelope is in its one spelling and signed by its subject key, for this registry",
                  ("the listing's subject key, kind and component match the reviewer's trust root, whose window for "
                   "the key holds over T")]
    testimony = ["the conformance run the listing names, until its evidence is re-run against pinned digests",
                 "that the deployed component runs the listed implementation",
                 "that the subject key was uncompromised when it signed", f"anything appended after size {cp.size}"]
    vf, vu = _time(listing.body["valid_from"]), _time(listing.body["valid_until"])
    assert vf is not None and vu is not None
    if "log" not in bundle:
        end = _judge_time(t_min, t_max, vf, vu, [], None)
        testimony.insert(0, "withdrawal and supersession: the bundle carries no log")
        return Verdict(GRADE_PUBLISHED, cp.origin, cp.size, cp.root.hex(), tuple(sorted(checked.cosigned_at)),
                       listing.body, listing.leaf_hash, listing.statement_digest, _stamp(end), (), (),
                       tuple(rechecked), tuple(testimony))
    leaves = [_decoded(x, "registry_bundle_malformed", "a log leaf") for x in bundle["log"]]
    if len(leaves) != cp.size or index >= len(leaves) or leaves[index] != leaf:
        raise AuthorityRegistryError("registry_log_root_mismatch", "the log is not the checkpoint's N leaves")
    if witness.root([witness.leaf_hash(x) for x in leaves]) != cp.root:
        raise AuthorityRegistryError("registry_log_root_mismatch", "the log does not hash to the checkpoint root")
    state = replay(leaves, cp.origin, operators)
    blocking = [i for i, _, scope in state.unknown if scope in (SCOPE_ALL, listing.signer)]
    if blocking:
        raise AuthorityRegistryError("registry_statement_unknown", f"leaves {blocking}")
    entry = state.listings.get(listing.statement_digest)
    if entry is None:
        raise AuthorityRegistryError("listing_not_established", f"leaf {index}")
    ends = [w[0] for w in entry.withdrawals]
    end = _judge_time(t_min, t_max, vf, vu, ends, entry.successor_from)
    if (entry.statement.index, entry.statement.leaf_hash) != (index, listing.leaf_hash):
        raise AuthorityRegistryError("listing_not_established", f"leaf {index} is a copy of the listing established "
                                     f"at leaf {entry.statement.index}")
    rechecked.append(f"the lifecycle replayed over all {cp.size} leaves: established, in force over T")
    withdrawals = tuple({"effective_from": _stamp(w[0]), "reason": w[1], "signed_by": w[2], "index": w[3]}
                        for w in entry.withdrawals)
    if withdrawals:
        testimony.insert(0, "the reason and date each withdrawal states (the key that signed it is named)")
    return Verdict(GRADE_IN_FORCE, cp.origin, cp.size, cp.root.hex(), tuple(sorted(checked.cosigned_at)),
                   listing.body, listing.leaf_hash, listing.statement_digest, _stamp(end), withdrawals,
                   tuple(state.ignored), tuple(rechecked), tuple(testimony))
