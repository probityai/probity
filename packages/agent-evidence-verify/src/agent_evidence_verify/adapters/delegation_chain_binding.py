"""``delegation_chain_binding/v1``: is the delegation an audit record carries bound, hop by hop, to parents it narrows?

The input is an export of OCSF events (one JSON array of event objects). The audit record is the event whose
``metadata.uid`` the assessment names, and its ``delegation`` object (the OCSF ``delegation`` object of the
``ai_operation`` profile) is the first link. Each link names its parent by ``parent_uid`` and binds the parent's
content by ``parent_fingerprint``, an OCSF ``fingerprint`` object over the parent delegation object. The claim
walks from the record's delegation to a root, a delegation with no ``parent_uid``, and for each hop:

1. recomputes the parent's fingerprint over every parent delegation object in the export with that ``uid`` and
   selects the one whose fingerprint is the value the child names, never the first object with that ``uid``;
2. compares the child's ``scopes`` (a subset of the parent's), ``audience`` (the parent's, when the parent names
   one) and ``expiration_time`` (no later than the parent's) with that bound parent.

At the root, the root's ``issuer_uid`` (and its ``uid``, when the consumer pins one) must be the consumer's pin. When
the record's own delegation names no parent, no hop is walked and nothing binds that delegation, so a record whose
parent link was removed looks the same: it is ``supported`` (``record_delegation_is_pinned_root``) only when the
consumer pins the root's ``uid`` and no other delegation in the export carries that ``uid`` with other content
(``record_delegation_uid_reused``), and ``not_established`` (``record_is_root_unpinned``) when the pin names no
``uid``.

Two parsed values are the same object only when they are the same value of the same type (:func:`identity_key`):
``1``, ``1.0`` and ``true`` are three values, though RFC 8785 writes the first two as the same bytes. One delegation
riding on many events, and one record event exported twice, are found by that key, never by canonical bytes.

The fingerprint is SHA-256 over the RFC 8785 bytes of the parent delegation object as the export carries it, minus
the Date/Time profile's ``created_time_dt`` and ``expiration_time_dt``. Every other attribute is covered, array
order included, and the object must lie in the identity domain: null, booleans, strings of Unicode scalar values,
integers within +-(2**53 - 1), arrays, and objects whose member names are printable ASCII, nested at most 64 deep.
A parent outside it has no fingerprint. ``algorithm_id`` must be 3 (SHA-256) and ``serialization_id`` 2 (JCS); the
value is read in the encoding ``encoding_id`` names: Hex in either case (1, or absent), or Base64 (2) or Base64URL
(3) in the canonical RFC 4648 spelling, padding included. OCSF cites RFC 4648 sections 4 and 5 and states no
exception, so RFC 4648 section 3.2 applies: an encoder MUST pad.

``parent_fingerprint`` is an attribute this claim version reads on the OCSF ``delegation`` object; the OCSF schema
does not define it. A producer that does not write it gets ``parent_unbound`` for every hop. If OCSF defines the
binding under another name or rule, a new claim version reads that, and this one is unchanged.

Decisions: ``supported`` / ``chain_bound_and_narrowing`` when every hop is bound and narrows and the root is pinned.
A bound hop that widens is ``contradicted`` (``scope_widened``, ``audience_outside_parent``, ``expiry_extended``).
Anything that leaves the chain open is ``not_established`` with its own reason (``events_unavailable``,
``record_absent``, ``record_uid_reused``, ``record_without_delegation``, ``parent_unbound``,
``fingerprint_algorithm_unsupported``, ``fingerprint_serialization_unsupported``,
``fingerprint_encoding_unsupported``, ``parent_absent``, ``parent_differs``, ``scopes_not_comparable``,
``audience_not_comparable``, ``expiry_not_comparable``, ``chain_uid_repeated``, ``root_unpinned``,
``record_is_root_unpinned``, ``record_delegation_uid_reused``). The walk stops at the first parent that is not
bound; the first contradicting check is the reason, and when none contradicts, the first check that leaves the claim
open is. A delegation anywhere in the export that is not an OCSF delegation object, a fingerprint that is malformed or
that contradicts its own captions, and a fingerprint without ``parent_uid`` refuse the input with no verdict. A value
with no ``encoding_id`` is not a declaration: one that is not 64 hex digits (a ``sha256:`` prefix, say) leaves the hop
open (``fingerprint_encoding_unsupported``), because OCSF's ``file_hash_t`` is a value in any format; with
``encoding_id`` 1, 2 or 3 the same value is malformed.

The Date/Time siblings must be OCSF ``datetime_t`` strings and are never compared with their integers: the decision
reads only ``created_time`` and ``expiration_time``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import strictb64
from ..common import MAX_ARTIFACT_BYTES, CaseError, _object, _string
from ..json_input import parse_json
from .bound_records import assessment_for, bound, decision
from .jcs_canonical import serialize

CLAIM_TYPE = "delegation_chain_binding/v1"
SUPPORTED_REASON = "chain_bound_and_narrowing"
#: The supported reason when no hop was walked: the record's delegation is the root the consumer pinned by uid.
ROOT_REASON = "record_delegation_is_pinned_root"
LIMIT = ("Recomputes each parent's fingerprint and compares scopes, audience and expiry with the bound parent, up "
         "to a root issued by the pinned issuer. A fingerprint shows which parent content a child named, not who "
         "computed it: whoever can rewrite the events can rewrite a whole chain, so the binding is as strong as "
         "the integrity protection of the events, which this claim does not verify. Nothing binds the record's own "
         "delegation, so a record whose parent_uid was removed reads as a root; it is supported only against a pinned "
         "root uid. parent_fingerprint is not an OCSF "
         "attribute; producers that do not write it leave every hop unbound. The created_time_dt and "
         "expiration_time_dt strings are not compared with the integers the decision reads.")

#: The Date/Time profile's string siblings of the two timestamps; derived from them, so outside the fingerprint.
DATETIME_SIBLINGS = ("created_time_dt", "expiration_time_dt")
#: OCSF ``datetime_t`` (dictionary.json types, schema main 5f58932c), matched whole. OCSF writes ``\d``, a JSON Schema
#: (ECMA-262) digit, which is ``[0-9]``; Python's ``\d`` would also match the digits of other scripts.
_DATETIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
                       r"(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?")
SHA256_ID, JCS_ID = 3, 2
MAX_SAFE_INT = 2**53 - 1
MAX_DEPTH = 64
#: OCSF fingerprint enumerations (objects/fingerprint.json, schema main 5f58932c). A caption must match its id;
#: ``Other`` (99) carries a caption the producer defines.
ALGORITHMS = {0: "Unknown", 1: "MD5", 2: "SHA-1", 3: "SHA-256", 4: "SHA-512", 5: "CTPH", 6: "TLSH",
              7: "quickXorHash", 8: "SHA-224", 9: "SHA-384", 10: "SHA-512/224", 11: "SHA-512/256",
              12: "SHA3-224", 13: "SHA3-256", 14: "SHA3-384", 15: "SHA3-512", 16: "xxHash H3 64-bit",
              17: "xxHash H3 128-bit", 18: "Imphash", 19: "NPF", 20: "HASSH", 99: "Other"}
SERIALIZATIONS = {0: "Unknown", 1: "Flat", 2: "JCS", 3: "JWS", 4: "COSE", 5: "DSSE", 6: "Authenticode",
                  7: "Code Signing", 8: "App Package", 99: "Other"}
ENCODINGS = {0: "Unknown", 1: "Hex", 2: "Base64", 3: "Base64URL", 99: "Other"}
_FINGERPRINT_MEMBERS = {"algorithm", "algorithm_id", "encoding", "encoding_id", "serialization",
                        "serialization_id", "value"}
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})+")


class OutOfDomain(ValueError):
    """A value with no identity-domain fingerprint; ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# -- the fingerprint -------------------------------------------------------------------------------------------


def _admit(value: Any, depth: int) -> None:
    """Refuse a value outside the identity domain, walking in the fixed order: a container's depth, then an
    object's member names, then its values in sorted member order; an array's items in order."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise OutOfDomain("lone_surrogate")
        return
    if isinstance(value, int):
        if not -MAX_SAFE_INT <= value <= MAX_SAFE_INT:
            raise OutOfDomain("integer_out_of_range")
        return
    if isinstance(value, float):
        raise OutOfDomain("float")
    if isinstance(value, Mapping):
        if depth >= MAX_DEPTH:
            raise OutOfDomain("too_deep")
        for name in value:
            if not isinstance(name, str):
                raise OutOfDomain("unsupported_type")
            if not all(" " <= ch <= "~" for ch in name):
                raise OutOfDomain("member_name_not_ascii")
        for name in sorted(value):
            _admit(value[name], depth + 1)
        return
    if isinstance(value, list):
        if depth >= MAX_DEPTH:
            raise OutOfDomain("too_deep")
        for item in value:
            _admit(item, depth + 1)
        return
    raise OutOfDomain("unsupported_type")


def identity_key(value: Any) -> tuple:
    """A key two parsed JSON values share only when they are the same value of the same type.

    RFC 8785 bytes cannot serve: they write ``1`` and ``1.0`` alike, and the identity domain refuses the float, so a
    float twin keyed by those bytes would hide the object it copies. Here a float is its exact binary value
    (``-0.0`` and ``0.0`` differ), ``true`` is not ``1``, and an object's member order is not part of it.
    """
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, float):
        return ("float", value.hex())
    if isinstance(value, str):
        return ("string", value)
    if isinstance(value, list):
        return ("array", tuple(identity_key(item) for item in value))
    if isinstance(value, dict):
        return ("object", tuple(sorted((name, identity_key(item)) for name, item in value.items())))
    raise TypeError(f"not a parsed JSON value: {type(value).__name__}")


def identity_sha256(value: Any) -> bytes:
    """SHA-256 over the RFC 8785 bytes of a value in the identity domain; :class:`OutOfDomain` otherwise."""
    _admit(value, 0)
    return hashlib.sha256(serialize(value)).digest()


def fingerprint_input(delegation: Mapping[str, Any]) -> dict[str, Any]:
    """The parent object a child's fingerprint covers: every attribute but the Date/Time siblings."""
    return {name: item for name, item in delegation.items() if name not in DATETIME_SIBLINGS}


def parent_fingerprint(delegation: Mapping[str, Any]) -> bytes:
    """The 32 bytes a child names when it binds ``delegation`` as its parent."""
    return identity_sha256(fingerprint_input(delegation))


# -- reading the export ----------------------------------------------------------------------------------------


def _integer(value: Any, label: str) -> int:
    if type(value) is not int:
        raise CaseError(f"{label}: expected integer")
    return value


def _caption(record: dict, id_name: str, caption_name: str, table: dict[int, str], label: str) -> None:
    if id_name in record:
        code = _integer(record[id_name], f"{label}.{id_name}")
        if code not in table:
            raise CaseError(f"{label}.{id_name}: not an OCSF value")
        if caption_name in record:
            caption = _string(record[caption_name], f"{label}.{caption_name}")
            if code != 99 and caption != table[code]:
                raise CaseError(f"{label}.{caption_name}: disagrees with {id_name}")
    elif caption_name in record:
        raise CaseError(f"{label}.{caption_name}: present without {id_name}")


def _fingerprint(value: Any, label: str) -> dict:
    record = _object(value, label, {"algorithm_id", "value"}, _FINGERPRINT_MEMBERS - {"algorithm_id", "value"})
    _caption(record, "algorithm_id", "algorithm", ALGORITHMS, label)
    _caption(record, "serialization_id", "serialization", SERIALIZATIONS, label)
    _caption(record, "encoding_id", "encoding", ENCODINGS, label)
    _string(record["value"], f"{label}.value")
    _decoded(record, label)
    return record


def _base64url(text: str) -> bytes:
    """RFC 4648 section 5 with the section 3.2 padding, in its canonical spelling only."""
    out = base64.b64decode(text.encode("ascii"), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(out).decode("ascii") != text:
        raise binascii.Error("non-canonical base64url")
    return out


def _decode(value: str, encoding: int) -> bytes | None:
    """The bytes ``value`` holds in encoding 1, 2 or 3, or None when that encoding cannot hold it."""
    try:
        if encoding == 1:
            return bytes.fromhex(value) if _HEX.fullmatch(value) else None
        return strictb64.std(value) if encoding == 2 else _base64url(value)
    except (ValueError, TypeError):
        return None


def _decoded(record: dict, label: str) -> bytes | None:
    """The bytes a value holds in its declared encoding, or None when it declares none this claim reads."""
    value, encoding = record["value"], record.get("encoding_id")
    if encoding not in (1, 2, 3):
        return None
    named = _decode(value, encoding)
    if named is None:
        if encoding != 1 and len(value) % 4 and _decode(value + "=" * (-len(value) % 4), encoding) is not None:
            raise CaseError(f"{label}.value: {ENCODINGS[encoding]} without the padding RFC 4648 section 3.2 requires "
                            "(OCSF cites RFC 4648 and states no exception)")
        raise CaseError(f"{label}.value: not a value in its declared encoding")
    if record["algorithm_id"] == SHA256_ID and len(named) != 32:
        raise CaseError(f"{label}.value: not a SHA-256 value")
    return named


def _delegation(value: Any, label: str) -> dict:
    """An OCSF delegation object, its known attributes typed; other attributes are carried and covered."""
    if not isinstance(value, dict):
        raise CaseError(f"{label}: expected an OCSF delegation object")
    _string(value.get("uid"), f"{label}.uid")
    for name in ("parent_uid", "issuer_uid", "audience"):
        if name in value:
            _string(value[name], f"{label}.{name}")
    for name in DATETIME_SIBLINGS:
        if name in value and not (isinstance(value[name], str) and _DATETIME.fullmatch(value[name])):
            raise CaseError(f"{label}.{name}: expected an OCSF datetime_t string")
    for name in ("created_time", "expiration_time"):
        if name in value:
            _integer(value[name], f"{label}.{name}")
    if "scopes" in value and not (isinstance(value["scopes"], list)
                                  and all(isinstance(s, str) and s for s in value["scopes"])):
        raise CaseError(f"{label}.scopes: expected an array of nonempty strings")
    if "approvers" in value and not (isinstance(value["approvers"], list)
                                     and all(isinstance(a, dict) for a in value["approvers"])):
        raise CaseError(f"{label}.approvers: expected an array of user objects")
    if "parent_fingerprint" in value:
        if "parent_uid" not in value:
            raise CaseError(f"{label}.parent_fingerprint: present without parent_uid")
        _fingerprint(value["parent_fingerprint"], f"{label}.parent_fingerprint")
    return value


def _events(raw: bytes) -> list[dict]:
    events = parse_json(raw, max_bytes=MAX_ARTIFACT_BYTES, max_depth=128, max_nodes=1 << 22)
    if not isinstance(events, list) or not all(isinstance(event, dict) for event in events):
        raise CaseError("assessment.events: expected a JSON array of OCSF event objects")
    for index, event in enumerate(events):
        if "metadata" in event:
            metadata = event["metadata"]
            if not isinstance(metadata, dict):
                raise CaseError(f"events[{index}].metadata: expected an object")
            if "uid" in metadata:
                _string(metadata["uid"], f"events[{index}].metadata.uid")
        if "delegation" in event:
            _delegation(event["delegation"], f"events[{index}].delegation")
    return events


def _pool(events: list[dict]) -> dict[str, list[dict]]:
    """Every distinct delegation object in the export, by ``uid``; one delegation rides on many events."""
    pool: dict[str, dict[tuple, dict]] = {}
    for event in events:
        if "delegation" in event:
            delegation = event["delegation"]
            pool.setdefault(delegation["uid"], {}).setdefault(identity_key(delegation), delegation)
    return {uid: list(objects.values()) for uid, objects in pool.items()}


def _named_bytes(fingerprint: dict) -> tuple[bytes | None, str | None]:
    """The digest bytes a fingerprint names, or the reason this claim cannot read them."""
    if fingerprint["algorithm_id"] != SHA256_ID:
        return None, "fingerprint_algorithm_unsupported"
    if fingerprint.get("serialization_id") != JCS_ID:
        return None, "fingerprint_serialization_unsupported"
    if "encoding_id" not in fingerprint:
        value = fingerprint["value"]
        return (bytes.fromhex(value), None) if _HEX64.fullmatch(value) else (None, "fingerprint_encoding_unsupported")
    named = _decoded(fingerprint, "parent_fingerprint")
    return (named, None) if named is not None else (None, "fingerprint_encoding_unsupported")


# -- the walk --------------------------------------------------------------------------------------------------


def _binding(child: dict, pool: dict[str, list[dict]], hop: int) -> tuple[dict, dict | None]:
    """The binding check of one hop and the bound parent, if any."""
    parent_uid = child["parent_uid"]
    check: dict[str, Any] = {"id": "parent_binding", "hop": hop, "child_uid": child["uid"],
                             "parent_uid": parent_uid}
    if "parent_fingerprint" not in child:
        return {**check, "status": "unavailable", "reason": "parent_unbound"}, None
    named, unreadable = _named_bytes(child["parent_fingerprint"])
    if named is None:
        return {**check, "status": "unavailable", "reason": unreadable}, None
    check["named_sha256"] = named.hex()
    candidates = pool.get(parent_uid, [])
    check["objects_with_parent_uid"] = len(candidates)
    if not candidates:
        return {**check, "status": "unavailable", "reason": "parent_absent"}, None
    recomputed: list[str] = []
    for candidate in candidates:
        try:
            digest = parent_fingerprint(candidate)
        except OutOfDomain as exc:
            recomputed.append("out_of_domain:" + exc.reason)
            continue
        if digest == named:
            return {**check, "status": "pass"}, candidate
        recomputed.append(digest.hex())
    return {**check, "status": "unavailable", "reason": "parent_differs", "recomputed": recomputed}, None


def _compare(child: dict, parent: dict, hop: int) -> list[dict]:
    """Scopes, audience and expiry of one bound hop."""
    checks = []
    base = {"hop": hop, "child_uid": child["uid"], "parent_uid": parent["uid"]}
    if "scopes" in child and "scopes" in parent:
        extra = sorted(set(child["scopes"]) - set(parent["scopes"]))
        checks.append({"id": "scopes", **base, "status": "fail", "reason": "scope_widened", "extra": extra}
                      if extra else {"id": "scopes", **base, "status": "pass"})
    else:
        checks.append({"id": "scopes", **base, "status": "unavailable", "reason": "scopes_not_comparable"})
    if "audience" not in parent:
        checks.append({"id": "audience", **base, "status": "pass", "parent": "unscoped"})
    elif "audience" not in child:
        checks.append({"id": "audience", **base, "status": "unavailable", "reason": "audience_not_comparable"})
    elif child["audience"] != parent["audience"]:
        checks.append({"id": "audience", **base, "status": "fail", "reason": "audience_outside_parent"})
    else:
        checks.append({"id": "audience", **base, "status": "pass"})
    if "expiration_time" in child and "expiration_time" in parent:
        later = child["expiration_time"] > parent["expiration_time"]
        checks.append({"id": "expiry", **base, "status": "fail", "reason": "expiry_extended"}
                      if later else {"id": "expiry", **base, "status": "pass"})
    else:
        checks.append({"id": "expiry", **base, "status": "unavailable", "reason": "expiry_not_comparable"})
    return checks


def walk(leaf: dict, pool: dict[str, list[dict]], root_pin: dict) -> list[dict]:
    """Every check from the record's delegation up to its root, or to the first parent that is not bound."""
    checks: list[dict] = []
    seen = {leaf["uid"]}
    current = leaf
    hop = 0
    while "parent_uid" in current:
        binding, parent = _binding(current, pool, hop)
        checks.append(binding)
        if parent is None:
            return checks
        checks.extend(_compare(current, parent, hop))
        if parent["uid"] in seen:
            checks.append({"id": "chain", "hop": hop, "status": "unavailable", "reason": "chain_uid_repeated",
                           "uid": parent["uid"]})
            return checks
        seen.add(parent["uid"])
        current = parent
        hop += 1
    root = {"id": "root", "uid": current["uid"], "issuer_uid": current.get("issuer_uid"), "hops": hop}
    if (current.get("issuer_uid") != root_pin["issuer_uid"]
            or root_pin.get("uid", current["uid"]) != current["uid"]):
        checks.append({**root, "status": "unavailable", "reason": "root_unpinned"})
    elif hop == 0 and "uid" not in root_pin:
        # No hop was walked: the record's own delegation names no parent. Nothing binds the record's delegation, so
        # one whose parent link was removed reads the same; only a pinned root uid tells the two apart.
        checks.append({**root, "status": "unavailable", "reason": "record_is_root_unpinned"})
    elif hop == 0 and (others := _others(current, pool)):
        # The pin names the root by uid alone, and the export holds another object under that uid: the uid does not
        # name one delegation here, so the record's is not shown to be the pinned root (a truncated, widened leaf
        # renamed to the root's uid reads like this). Objects equal but for the Date/Time siblings are one delegation.
        checks.append({**root, "status": "unavailable", "reason": "record_delegation_uid_reused",
                       "objects_with_uid": 1 + others})
    else:
        checks.append({**root, "status": "pass"})
    return checks


def _others(delegation: dict, pool: dict[str, list[dict]]) -> int:
    """How many delegations in the export carry ``delegation``'s uid with other content than it."""
    own = identity_key(fingerprint_input(delegation))
    return sum(identity_key(fingerprint_input(other)) != own for other in pool.get(delegation["uid"], []))


def _verdict(checks: list[dict]) -> tuple[str, str]:
    for status, verdict in (("fail", "contradicted"), ("unavailable", "not_established")):
        for check in checks:
            if check["status"] == status:
                return verdict, check["reason"]
    return "supported", SUPPORTED_REASON if checks[-1]["hops"] else ROOT_REASON


def _record(events: list[dict], record_uid: str) -> tuple[dict | None, str | None]:
    matches: dict[tuple, dict] = {}
    for event in events:
        if event.get("metadata", {}).get("uid") == record_uid:
            matches.setdefault(identity_key(event), event)
    if not matches:
        return None, "record_absent"
    if len(matches) > 1:
        return None, "record_uid_reused"
    record = next(iter(matches.values()))
    if "delegation" not in record:
        return None, "record_without_delegation"
    return record, None


def _root_pin(value: Any) -> dict:
    pin = _object(value, "assessment.root", {"issuer_uid"}, {"uid"})
    for name in pin:
        _string(pin[name], f"assessment.root.{name}")
    return pin


def adjudicate(case: Any, policy: Any, artifact_root: Path) -> dict:
    """Walk the record's delegation chain to its root, checking each hop's binding and narrowing."""
    case_id, artifacts, assessment = assessment_for(case, policy, CLAIM_TYPE, {"events", "record_uid", "root"})
    record_uid = _string(assessment["record_uid"], "assessment.record_uid")
    root_pin = _root_pin(assessment["root"])
    raw, export = bound(artifacts, artifact_root, assessment["events"], "assessment.events")
    scope = {"events": export, "record_uid": record_uid, "root": root_pin, "limit": LIMIT}
    if raw is None:
        return decision(case_id, CLAIM_TYPE, scope, "not_established", "events_unavailable")
    events = _events(raw)
    record, missing = _record(events, record_uid)
    if record is None:
        return decision(case_id, CLAIM_TYPE, scope, "not_established", str(missing),
                        [{"id": "record", "status": "unavailable", "reason": missing}])
    checks = walk(record["delegation"], _pool(events), root_pin)
    verdict, reason = _verdict(checks)
    return decision(case_id, CLAIM_TYPE, scope, verdict, reason, checks)
