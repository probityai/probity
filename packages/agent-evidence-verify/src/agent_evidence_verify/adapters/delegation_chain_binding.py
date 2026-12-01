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
consumer pins the root's ``uid``, and ``not_established`` (``record_is_root_unpinned``) otherwise.

The fingerprint is SHA-256 over the RFC 8785 bytes of the parent delegation object as the export carries it, minus
the Date/Time profile's ``created_time_dt`` and ``expiration_time_dt``. Every other attribute is covered, array
order included, and the object must lie in the identity domain: null, booleans, strings of Unicode scalar values,
integers within +-(2**53 - 1), arrays, and objects whose member names are printable ASCII, nested at most 64 deep.
A parent outside it has no fingerprint. ``algorithm_id`` must be 3 (SHA-256) and ``serialization_id`` 2 (JCS); the
value is read in the encoding ``encoding_id`` names (Hex in either case when it is absent, Base64, or unpadded
Base64URL).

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
``record_is_root_unpinned``). The walk stops at the first parent that is not bound; the first
contradicting check is the reason, and when none contradicts, the first check that leaves the claim open is. A
delegation anywhere in the export that is not an OCSF delegation object, a fingerprint that is malformed or that
contradicts its own captions, and a fingerprint without ``parent_uid`` refuse the input with no verdict.
"""

from __future__ import annotations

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
         "attribute; producers that do not write it leave every hop unbound.")

#: The Date/Time profile's string siblings of the two timestamps; derived from them, so outside the fingerprint.
DATETIME_SIBLINGS = ("created_time_dt", "expiration_time_dt")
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


def _decoded(record: dict, label: str) -> bytes | None:
    """The bytes a value holds in its declared encoding, or None when it declares none this claim reads."""
    value, encoding = record["value"], record.get("encoding_id")
    if encoding not in (1, 2, 3):
        return None
    try:
        if encoding == 1:
            if not _HEX.fullmatch(value):
                raise ValueError("not hex")
            named = bytes.fromhex(value)
        else:
            named = strictb64.std(value) if encoding == 2 else strictb64.url(value)
    except (ValueError, TypeError) as exc:
        raise CaseError(f"{label}.value: not a value in its declared encoding") from exc
    if record["algorithm_id"] == SHA256_ID and len(named) != 32:
        raise CaseError(f"{label}.value: not a SHA-256 value")
    return named


def _delegation(value: Any, label: str) -> dict:
    """An OCSF delegation object, its known attributes typed; other attributes are carried and covered."""
    if not isinstance(value, dict):
        raise CaseError(f"{label}: expected an OCSF delegation object")
    _string(value.get("uid"), f"{label}.uid")
    for name in ("parent_uid", "issuer_uid", "audience", *DATETIME_SIBLINGS):
        if name in value:
            _string(value[name], f"{label}.{name}")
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
    pool: dict[str, dict[bytes, dict]] = {}
    for event in events:
        if "delegation" in event:
            delegation = event["delegation"]
            pool.setdefault(delegation["uid"], {}).setdefault(serialize(delegation), delegation)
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
    else:
        checks.append({**root, "status": "pass"})
    return checks


def _verdict(checks: list[dict]) -> tuple[str, str]:
    for status, verdict in (("fail", "contradicted"), ("unavailable", "not_established")):
        for check in checks:
            if check["status"] == status:
                return verdict, check["reason"]
    return "supported", SUPPORTED_REASON if checks[-1]["hops"] else ROOT_REASON


def _record(events: list[dict], record_uid: str) -> tuple[dict | None, str | None]:
    matches: dict[bytes, dict] = {}
    for event in events:
        if event.get("metadata", {}).get("uid") == record_uid:
            matches.setdefault(serialize(event), event)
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
