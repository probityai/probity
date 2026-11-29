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
statement and exactly one Ed25519 signature, held to one spelling (``envelope_problem``), because DSSE signs the
payload type and payload and not the envelope, and the lifecycle names a statement by its leaf hash.

Statements:

- a **listing** names ``registry`` (the log origin it is meant for), the subject key and component, the
  implementation, the conformance evidence by digest, a half-open window ``[valid_from, valid_until)`` and
  ``supersedes`` (null for the key's first listing, else the leaf hash of the key's current listing); the subject key
  signs it.
- a **withdrawal** names ``registry``, the leaf hash of the listing it ends, a reason and ``effective_from``; the
  listing's subject key or an operator key the reviewer pins signs it.

The bundle (``authority-registry-proof/0.1``) holds the listing's leaf and its c2sp.org/tlog-proof (grade
``published``: the listing was in the log by checkpoint N), optionally every leaf of the tree (grade ``in_force``:
the lifecycle is replayed in log order), and the RFC 9162 consistency proof from a checkpoint the reviewer pinned.
Every refusal is an ``AuthorityRegistryError`` whose ``code`` is registered in ``refusal_codes.json``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import witness
from .core import JsonRefused, admitted_loads, canonical

BUNDLE_TYPE: Final = "authority-registry-proof/0.1"
STATEMENT_TYPE: Final = "authority-registry-statement/0.1"
PAYLOAD_TYPE: Final = "application/vnd.authority-registry-statement+json;version=0.1"
#: The payload type without its version: a leaf of this type with another version is a statement this reader cannot
#: read, and makes the lifecycle indeterminate rather than being skipped.
PAYLOAD_FAMILY: Final = "application/vnd.authority-registry-statement+json"
STATEMENT_FAMILY: Final = "authority-registry-statement/"
COMPONENT_KINDS: Final = frozenset({"tool", "gateway", "approval", "stop"})
REASONS: Final = frozenset({"key_compromise", "nonconformant", "retired"})
GRADE_PUBLISHED: Final = "published"
GRADE_IN_FORCE: Final = "in_force"
#: The order of the Ed25519 group: a signature whose S is not below it is a second spelling of the same signature.
ED25519_ORDER: Final = 2**252 + 27742317777372353535851937790883648493

_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")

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


class AuthorityRegistryError(ValueError):
    """A refused bundle: ``code`` is a registered refusal code, ``detail`` is for the reviewer's log only."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}:{detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class TrustedKey:
    """One entry of the reviewer's trust root: the key bytes it certifies, for one component kind and component."""

    key_id: str
    public: bytes
    kind: str
    component_id: str


def trust_root_keys(trust_root: Mapping[str, Any]) -> dict[str, TrustedKey]:
    """The keys of an ``authority-trust-root/0.1`` document, by key id; the document is the reviewer's own input."""
    keys: dict[str, TrustedKey] = {}
    for entry in trust_root.get("keys", []):
        raw = _b64(entry.get("public_key_b64"))
        key_id = entry.get("key_id")
        if raw is None or len(raw) != 32 or key_id != hashlib.sha256(raw).hexdigest() or key_id in keys:
            raise AuthorityRegistryError("listing_trust_root_invalid", f"entry {key_id!r}")
        keys[key_id] = TrustedKey(key_id, raw, str(entry.get("kind")), str(entry.get("component_id")))
    return keys


@dataclass(frozen=True)
class Statement:
    """One leaf that passed every check a leaf must pass before it can take effect."""

    index: int
    leaf_hash: str
    signer: str
    body: dict[str, Any]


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
    in_force_until: str | None
    withdrawals: tuple[dict[str, Any], ...]
    ignored: tuple[tuple[int, str], ...]
    rechecked: tuple[str, ...]
    testimony: tuple[str, ...]


# ---- primitives -----------------------------------------------------------------------------------------------


def _b64(text: Any) -> bytes | None:
    """The bytes of a base64 field in its one spelling: RFC 4648 standard alphabet, padded, re-encoding to itself."""
    if not isinstance(text, str):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if base64.b64encode(raw).decode() == text else None


def parse_time(text: Any) -> datetime | None:
    """An RFC 3339 UTC instant with a Z suffix and at most microsecond precision, else None."""
    if not isinstance(text, str) or not _TIME.fullmatch(text):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in text else "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC)
    except ValueError:
        return None


def pae(payload_type: str, body: bytes) -> bytes:
    """The DSSE pre-authentication encoding."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def leaf_hash_hex(leaf: bytes) -> str:
    return witness.leaf_hash(leaf).hex()


def envelope(statement: Mapping[str, Any], sign: Any, public: bytes) -> dict[str, Any]:
    """The one spelling of a signed statement: ``sign`` is an Ed25519 private key (or anything with ``sign``)."""
    body = canonical(dict(statement))
    sig = sign.sign(pae(PAYLOAD_TYPE, body))
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(body).decode(),
            "signatures": [{"keyid": hashlib.sha256(public).hexdigest(), "sig": base64.b64encode(sig).decode()}]}


def leaf_bytes(env: Mapping[str, Any]) -> bytes:
    return canonical(dict(env))


def interval(time_value: str, uncertainty_ms: int) -> tuple[datetime, datetime]:
    """T of a control receipt: its declared time widened by its declared uncertainty on both sides."""
    at = parse_time(time_value)
    if at is None or not isinstance(uncertainty_ms, int) or isinstance(uncertainty_ms, bool) or uncertainty_ms < 0:
        raise AuthorityRegistryError("listing_time_invalid", "the receipt time or its uncertainty")
    width = timedelta(milliseconds=uncertainty_ms)
    return at - width, at + width


# ---- one leaf ---------------------------------------------------------------------------------------------------


def _envelope_of(leaf: bytes) -> tuple[dict[str, Any], bytes, dict[str, Any] | None]:
    """The envelope, its payload bytes and the decoded statement (None when the payload is not this format's
    statement). Raises ``registry_envelope_noncanonical`` for anything outside the one spelling."""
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
    family = env["payloadType"].split(";")[0]
    if family != PAYLOAD_FAMILY:
        return env, body, None
    if env["payloadType"] != PAYLOAD_TYPE:
        raise AuthorityRegistryError("registry_statement_unknown", env["payloadType"])
    try:
        statement = admitted_loads(body)
    except JsonRefused as exc:
        raise AuthorityRegistryError("registry_statement_malformed", str(exc)) from exc
    if not isinstance(statement, dict) or canonical(statement) != body:
        raise AuthorityRegistryError("registry_statement_malformed", "the payload is not the JCS bytes of an object")
    kind_type = statement.get("_type")
    if isinstance(kind_type, str) and kind_type.startswith(STATEMENT_FAMILY) and kind_type != STATEMENT_TYPE:
        raise AuthorityRegistryError("registry_statement_unknown", kind_type)
    if kind_type != STATEMENT_TYPE:
        raise AuthorityRegistryError("registry_statement_malformed", "_type")
    if statement.get("kind") not in ("listing", "withdrawal"):
        raise AuthorityRegistryError("registry_statement_unknown", f"kind {statement.get('kind')!r}")
    return env, body, statement


def _str(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _hex(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _listing_problem(s: Mapping[str, Any]) -> str | None:
    if set(s) != _LISTING:
        return "the listing members"
    sub, imp, conf = s["subject"], s["implementation"], s["conformance"]
    if not isinstance(sub, dict) or set(sub) != _SUBJECT or sub["component_kind"] not in COMPONENT_KINDS \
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
    vf, vu = parse_time(s["valid_from"]), parse_time(s["valid_until"])
    if vf is None or vu is None or not vf < vu:
        return "the window is two instants, valid_from before valid_until"
    if s["supersedes"] is not None and not _hex(s["supersedes"]):
        return "supersedes is null or a leaf hash"
    if not _str(s["registry"]):
        return "registry"
    return None


def _withdrawal_problem(s: Mapping[str, Any]) -> str | None:
    if set(s) != _WITHDRAWAL:
        return "the withdrawal members"
    if not _hex(s["target"]) or s["reason"] not in REASONS or parse_time(s["effective_from"]) is None \
            or not _str(s["registry"]):
        return "target, reason, effective_from or registry"
    return None


def _verify_sig(public: bytes, env: Mapping[str, Any], body: bytes) -> bool:
    sig = _b64(env["signatures"][0]["sig"])
    if sig is None or env["signatures"][0]["keyid"] != hashlib.sha256(public).hexdigest():
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig, pae(PAYLOAD_TYPE, body))
    except (InvalidSignature, ValueError):
        return False
    return True


def read_listing(leaf: bytes, origin: str, index: int) -> Statement:
    """The listing a leaf holds when it passes every check a listing must pass on its own; refused otherwise."""
    env, body, statement = _envelope_of(leaf)
    if statement is None:
        raise AuthorityRegistryError("registry_statement_malformed", f"payload type {env['payloadType']!r}")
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
    raw = base64.b64decode(sub["public_key_b64"])
    if not _verify_sig(raw, env, body):
        raise AuthorityRegistryError("listing_signature_invalid", "no valid signature by the subject key")
    return Statement(index, leaf_hash_hex(leaf), sub["key_id"], statement)


# ---- the lifecycle ----------------------------------------------------------------------------------------------


@dataclass
class Lifecycle:
    """The registry's state after replaying every leaf in log order."""

    listings: dict[str, _Listing] = field(default_factory=dict)
    chains: dict[str, _KeyChain] = field(default_factory=dict)
    ignored: list[tuple[int, str]] = field(default_factory=list)
    unknown: list[tuple[int, str]] = field(default_factory=list)


def replay(leaves: Sequence[bytes], origin: str, operator_keys: Mapping[str, bytes]) -> Lifecycle:
    """Apply each leaf in index order; a leaf takes effect only after it passes every check, and one that fails has
    no effect and is listed in ``ignored``. A registry statement this reader cannot read is listed in ``unknown``."""
    state = Lifecycle()
    for index, leaf in enumerate(leaves):
        try:
            env, body, statement = _envelope_of(leaf)
        except AuthorityRegistryError as exc:
            (state.unknown if exc.code == "registry_statement_unknown" else state.ignored).append((index, exc.code))
            continue
        if statement is None:
            state.ignored.append((index, "registry_statement_malformed"))
            continue
        h = leaf_hash_hex(leaf)
        if statement["kind"] == "listing":
            outcome = _apply_listing(state, index, h, env, body, statement, origin)
        else:
            outcome = _apply_withdrawal(state, index, h, env, body, statement, origin, operator_keys)
        if outcome is not None:
            state.ignored.append((index, outcome))
    return state


def _apply_listing(state: Lifecycle, index: int, h: str, env: Mapping[str, Any], body: bytes,
                   statement: dict[str, Any], origin: str) -> str | None:
    problem = _listing_problem(statement)
    if problem is not None:
        return "registry_statement_malformed"
    if statement["registry"] != origin:
        return "registry_origin_mismatch"
    sub = statement["subject"]
    if env["signatures"][0]["keyid"] != sub["key_id"]:
        return "registry_envelope_noncanonical"
    if not _verify_sig(base64.b64decode(sub["public_key_b64"]), env, body):
        return "listing_signature_invalid"
    if h in state.listings:
        return "listing_replayed"
    chain = state.chains.get(sub["key_id"])
    vf, vu = parse_time(statement["valid_from"]), parse_time(statement["valid_until"])
    assert vf is not None and vu is not None  # _listing_problem checked both
    if chain is None:
        if statement["supersedes"] is not None:
            return "listing_not_established"
        state.chains[sub["key_id"]] = _KeyChain(h)
    else:
        head = state.listings[chain.head]
        hsub = head.statement.body["subject"]
        if chain.closed or statement["supersedes"] != chain.head or vf < head.valid_from \
                or (sub["component_kind"], sub["component_id"]) != (hsub["component_kind"], hsub["component_id"]):
            return "listing_not_established"
        head.successor_from = vf
        chain.head = h
    state.listings[h] = _Listing(Statement(index, h, sub["key_id"], statement), vf, vu)
    return None


def _apply_withdrawal(state: Lifecycle, index: int, h: str, env: Mapping[str, Any], body: bytes,
                      statement: dict[str, Any], origin: str, operator_keys: Mapping[str, bytes]) -> str | None:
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
        public = base64.b64decode(target.statement.body["subject"]["public_key_b64"])
    elif signer in operator_keys:
        public = operator_keys[signer]
    else:
        return "withdrawal_signer_unauthorized"
    if not _verify_sig(public, env, body):
        return "withdrawal_signer_unauthorized"
    effective = parse_time(statement["effective_from"])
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


def _bundle(raw: bytes | str) -> dict[str, Any]:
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
                or any(_b64(x) is None or len(_b64(x) or b"") != 32 for x in c["proof"]):
            raise AuthorityRegistryError("registry_bundle_malformed", "consistency is a list of 32-byte hashes")
    return bundle


def _check_consistency(bundle: Mapping[str, Any], cp: witness.Checkpoint, pinned: witness.Checkpoint) -> None:
    if pinned.origin != cp.origin:
        raise AuthorityRegistryError("registry_origin_mismatch", f"pinned {pinned.origin!r}, bundle {cp.origin!r}")
    if pinned.size > cp.size:
        raise AuthorityRegistryError("registry_checkpoint_stale", f"bundle size {cp.size} < pinned {pinned.size}")
    if "consistency" not in bundle:
        raise AuthorityRegistryError("registry_consistency_missing", f"pinned size {pinned.size}")
    proof = [base64.b64decode(x) for x in bundle["consistency"]["proof"]]
    if pinned.size == cp.size:
        if pinned.root != cp.root or proof:
            raise AuthorityRegistryError("registry_checkpoint_fork", f"two roots at size {cp.size}")
        return
    if not witness.verify_consistency(pinned.size, cp.size, pinned.root, cp.root, proof):
        raise AuthorityRegistryError("witness_consistency_invalid", f"{pinned.size} to {cp.size}")


def _subject_check(listing: Statement, trust: Mapping[str, TrustedKey]) -> None:
    sub = listing.body["subject"]
    entry = trust.get(sub["key_id"])
    if entry is None:
        raise AuthorityRegistryError("listing_key_not_in_trust_root", sub["key_id"][:16])
    if entry.public != base64.b64decode(sub["public_key_b64"]) or entry.kind != sub["component_kind"] \
            or entry.component_id != sub["component_id"]:
        raise AuthorityRegistryError("listing_subject_mismatch",
                                     f"listed {sub['component_kind']}/{sub['component_id']}, "
                                     f"trust root {entry.kind}/{entry.component_id}")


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


def verify(bundle_bytes: bytes | str, *, policy: str | bytes, trust_root: Mapping[str, Any],
           t_min: datetime, t_max: datetime, operator_keys: Mapping[str, bytes] | None = None,
           pinned: witness.Checkpoint | None = None, now: int | None = None,
           max_age: int | None = None) -> Verdict:
    """Check one proof bundle for the listing it carries, over the interval [t_min, t_max].

    ``policy`` (c2sp.org/tlog-policy), ``trust_root`` (``authority-trust-root/0.1``), ``operator_keys`` (key id to
    raw Ed25519 key) and ``pinned`` (a checkpoint the reviewer verified before) are the reviewer's own inputs; nothing
    in the bundle can supply or widen them."""
    if not t_min <= t_max:
        raise AuthorityRegistryError("listing_time_invalid", "t_min is after t_max")
    operators = dict(operator_keys or {})
    for kid, raw in operators.items():
        if len(raw) != 32 or hashlib.sha256(raw).hexdigest() != kid:
            raise AuthorityRegistryError("listing_trust_root_invalid", f"operator key {kid[:16]}")
    trust = trust_root_keys(trust_root)
    bundle = _bundle(bundle_bytes)
    leaf = base64.b64decode(bundle["inclusion"]["leaf"])
    try:
        pol = witness.parse_policy(policy)
        checked = witness.verify_tlog_proof(bundle["inclusion"]["proof"], witness.leaf_hash(leaf), pol, now=now,
                                            max_age=max_age)
        index = witness.parse_tlog_proof(bundle["inclusion"]["proof"]).index
    except witness.NoteError as exc:
        raise AuthorityRegistryError(exc.code, str(exc)) from exc
    cp = checked.checkpoint
    rechecked = [f"checkpoint {cp.origin} size {cp.size}: log signature and witness quorum {pol.quorum!r} "
                 f"(cosigned by {sorted(checked.cosigned_at)}); one view only if any two quorums share an honest "
                 "witness", f"leaf {index} is included in that checkpoint"]
    if pinned is not None:
        _check_consistency(bundle, cp, pinned)
        rechecked.append(f"consistent with the pinned checkpoint of size {pinned.size}")
    listing = read_listing(leaf, cp.origin, index)
    _subject_check(listing, trust)
    rechecked += ["the listing envelope is in its one spelling and signed by its subject key, for this registry",
                  "the listing's subject key, kind and component match the reviewer's trust root"]
    testimony = ["the conformance run the listing names, until its evidence is re-run against pinned digests",
                 "that the deployed component runs the listed implementation",
                 "that the subject key was uncompromised when it signed", f"anything appended after size {cp.size}"]
    vf, vu = parse_time(listing.body["valid_from"]), parse_time(listing.body["valid_until"])
    assert vf is not None and vu is not None
    if "log" not in bundle:
        end = _judge_time(t_min, t_max, vf, vu, [], None)
        testimony.insert(0, "withdrawal and supersession: the bundle carries no log")
        return Verdict(GRADE_PUBLISHED, cp.origin, cp.size, cp.root.hex(), tuple(sorted(checked.cosigned_at)),
                       listing.body, listing.leaf_hash, _stamp(end), (), (), tuple(rechecked), tuple(testimony))
    leaves = [base64.b64decode(x) for x in bundle["log"]]
    if len(leaves) != cp.size or index >= len(leaves) or leaves[index] != leaf:
        raise AuthorityRegistryError("registry_log_root_mismatch", "the log is not the checkpoint's N leaves")
    if witness.root([witness.leaf_hash(x) for x in leaves]) != cp.root:
        raise AuthorityRegistryError("registry_log_root_mismatch", "the log does not hash to the checkpoint root")
    state = replay(leaves, cp.origin, operators)
    if state.unknown:
        raise AuthorityRegistryError("registry_statement_unknown", f"leaves {[i for i, _ in state.unknown]}")
    entry = state.listings.get(listing.leaf_hash)
    if entry is None:
        raise AuthorityRegistryError("listing_not_established", f"leaf {index}")
    ends = [w[0] for w in entry.withdrawals]
    end = _judge_time(t_min, t_max, vf, vu, ends, entry.successor_from)
    rechecked.append(f"the lifecycle replayed over all {cp.size} leaves: established, in force over T")
    withdrawals = tuple({"effective_from": _stamp(w[0]), "reason": w[1], "signed_by": w[2], "index": w[3]}
                        for w in entry.withdrawals)
    if withdrawals:
        testimony.insert(0, "the reason and date each withdrawal states (the key that signed it is named)")
    return Verdict(GRADE_IN_FORCE, cp.origin, cp.size, cp.root.hex(), tuple(sorted(checked.cosigned_at)),
                   listing.body, listing.leaf_hash, _stamp(end), withdrawals, tuple(state.ignored), tuple(rechecked),
                   tuple(testimony))
