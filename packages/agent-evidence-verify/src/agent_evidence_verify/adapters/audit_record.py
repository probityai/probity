"""``agent_audit_record/v1``: does this signed agent audit record conform, by a named draft revision?

An agent audit record (draft-gilda-audit-agent-audit-record) is one in-toto Statement in a DSSE
envelope signed by the observer. A retaining party may keep it beside a retention entry whose
anchors date it, and several records may be judged together as a set under one consumption ledger.
The claim: the bound record, read under the consumer's trust document (the observer key, the
predicate type it accepts, and the tree heads and block headers it already holds), reaches the
verdict the reader computes, with its first refusal code, its recomputed tier, its consumption
limit and, for a retained record, the dating check of Section 4.7.1.

The rules are ``_audit_record_reader``, a port of the reference reader of
``corpora/vectors-agent-audit-record`` in probityai/agent-evidence-vectors. Every comparison that
dates a record keeps its own bound: the future side takes the 300 second skew tolerance only, the
past side the entry's ``maxAge``, the late anchor bound ``anchorWithin`` plus the tolerance, and an
OpenTimestamps time the 7200 second allowance on both the ``receivedAt`` and the late bound. Every
integer is read inside the I-JSON range before any arithmetic, so 2^53 and above is refused.

The assessment may name the ``revision`` of the draft it judges under: the published revision
``draft-gilda-audit-agent-audit-record-04`` (the default) or
``draft-gilda-audit-agent-audit-record-05-proposed``, the rules proposed for revision 05 and not
yet published. The two disagree on some records (an input exactly maxAge old, a hold at its
deadline), so the decision always names the revision it applied, and a proposed decision names
the proposed texts by digest. The record never chooses its revision.

The assessment names the ``shape`` the consumer holds (``envelope``, ``retained`` or ``set``), and
the record never chooses it: a reader that took the shape off the bytes would let a presenter strip
a retention entry whose dating fails and be judged as a bare envelope that passes. The trust
document is any JSON object carrying ``keys.observer.publicKey``, ``predicateType`` and, for a
retained record, ``anchorTrust``; the corpus MANIFEST.json is one. Nothing the record carries
chooses its own key, its own trusted heads or the rules it is judged under.

Decisions: a record the reader finds valid, with a well-formed retention entry where it has one and
a valid joint result where it is a set, is ``supported`` / ``record_conforms``; anything else is
``contradicted`` with the first refusal code as the reason. The check carries every field a
corpus member declares, so a caller can compare it member for member. Under the proposed revision
a valid record whose principal declares ``identityProvider`` also carries ``provider``, the value
and its basis, as ``audit_principal/v1`` reports it. No record bytes make the claim raise; only a
consumer input (the case, the assessment, the trust document) is refused as one.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..common import CaseError
from ..ijson import IJSONError, describe, parse_ijson
from . import _audit_record_reader as reader
from .audit_principal import named_revision
from .bound_records import assessment_for, bound, decision

CLAIM_TYPE = "agent_audit_record/v1"
LIMIT = ("Checks the record's signature under the pinned observer key, its JSON profile, members "
         "and recomputes, and, for a retained record, its dating against the tree heads and block "
         "headers the trust document pins. It does not establish that the decision was right, that "
         "the observer saw every write, or that a dated anchor was obtained when it says.")


def _trust(raw: bytes | None) -> tuple[dict[str, Any], reader.AnchorTrust]:
    """The consumer's trust document and the tree heads and block headers it pins. A
    document the reader cannot read is the consumer's error, refused before any record."""
    if raw is None:
        raise CaseError("assessment.trust: the trust document is not available")
    try:
        trust = parse_ijson(raw)
    except IJSONError as error:
        raise CaseError(f"assessment.trust: {describe(error)}") from error
    if not isinstance(trust, dict):
        raise CaseError("assessment.trust: expected a JSON object")
    keys = trust.get("keys")
    observer = keys.get("observer") if isinstance(keys, dict) else None
    if not isinstance(observer, dict) or not isinstance(observer.get("publicKey"), str):
        raise CaseError("assessment.trust: keys.observer.publicKey: expected a string")
    if not isinstance(trust.get("predicateType", ""), str):
        raise CaseError("assessment.trust: predicateType: expected a string")
    try:
        heads = reader.tree_heads(trust)
    except (reader.Malformed, *reader.UNHANDLED) as error:
        raise CaseError(f"assessment.trust: anchorTrust unreadable: {error!r}") from error
    return trust, heads


SHAPES = ("envelope", "retained", "set")


def _within_limit(envelope: bytes) -> bool | None:
    try:
        predicate = reader.parse_statement(reader._envelope_payload(envelope)[1])["predicate"]
        return reader.within_limit(predicate)
    except (reader.Malformed, *reader.UNHANDLED):
        return None


def _retained_envelope(raw: bytes) -> bytes:
    """The envelope a retained record carries, re-serialized; empty when it cannot be read."""
    try:
        return json.dumps(parse_ijson(raw)["envelope"]).encode()
    except (IJSONError, KeyError, TypeError):
        return b""


def _record(report: reader.Report, envelope: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"verdict": report.verdict, "codes": list(report.codes)}
    if report.verdict == "valid":
        out["derivedTier"] = report.derived_tier
    if report.provider is not None:
        out["provider"] = report.provider
    limit = _within_limit(envelope)
    if limit is not None:
        out["withinLimit"] = limit
    return out


def _named_predicate_type(value: Any) -> str:
    """A predicate type URI the consumer names. Null and the empty string name none, so neither
    stands in for the trust document's."""
    if not isinstance(value, str) or not value:
        raise CaseError("assessment.predicate_type: expected a non-empty string")
    return value


def judge(raw: bytes, trust: dict[str, Any], heads: reader.AnchorTrust, shape: str,
          predicate_type: str | None = None,
          revision: str = reader.TEXT_PUBLISHED) -> dict[str, Any]:
    """The reader's result for one record, retained record or set, as one check. ``shape`` is
    what the consumer says it holds; a retained record or set whose bytes cannot be read is
    then refused as that shape, never re-read as a bare envelope. A ``predicate_type`` of None
    is the trust document's."""
    if shape not in SHAPES:
        raise CaseError(f"assessment.shape: expected one of {', '.join(SHAPES)}")
    configured = (None if predicate_type is None
                  else {"predicateType": _named_predicate_type(predicate_type)})
    policy = reader.policy_for(trust, configured, named_revision(revision))
    check: dict[str, Any] = {"id": "agent_audit_record_rules", "shape": shape,
                             "revision": policy.text}
    if shape == "retained":
        report, dated = reader.verify_retained(raw, policy, heads)
        check.update(_record(report, _retained_envelope(raw)))
        check["dating"] = reader.dating_dict(dated)
        ok = report.verdict == "valid" and dated.entry == "well-formed"
        first = report.codes[:1] or dated.codes[:1]
    elif shape == "set":
        reports, joint = reader.verify_set(raw, policy)
        try:
            envelopes = reader.set_records(raw)
        except (reader.Malformed, *reader.UNHANDLED):
            envelopes = []
        check["records"] = [_record(r, e) for r, e in zip(reports, envelopes, strict=True)]
        check["set"] = {"verdict": joint.verdict, "codes": list(joint.codes),
                        "missing": joint.missing}
        if joint.missing_count > len(joint.missing):
            check["set"]["missingCount"] = joint.missing_count
        check["verdict"], check["codes"] = joint.verdict, list(joint.codes)
        ok = joint.verdict == "valid"
        first = list(joint.codes[:1])
    else:
        report = reader.verify(raw, policy)
        check.update(_record(report, raw))
        ok = report.verdict == "valid"
        first = list(report.codes[:1])
    check["status"] = "pass" if ok else "fail"
    check["first_code"] = first[0] if first else ("" if ok else check.get("verdict", "refused"))
    return check


def adjudicate(case: Any, policy: Any, artifact_root: Path) -> dict:
    """Judge one bound agent audit record under the consumer's pinned trust document."""
    case_id, artifacts, assessment = assessment_for(
        case, policy, CLAIM_TYPE, {"record", "trust", "shape"}, {"predicate_type", "revision"})
    raw, binding = bound(artifacts, artifact_root, assessment["record"], "assessment.record")
    trust_raw, trust_binding = bound(artifacts, artifact_root, assessment["trust"],
                                     "assessment.trust")
    predicate_type = (_named_predicate_type(assessment["predicate_type"])
                      if "predicate_type" in assessment else None)
    revision = named_revision(assessment.get("revision", reader.TEXT_PUBLISHED))
    shape = assessment["shape"]
    if shape not in SHAPES:
        raise CaseError(f"assessment.shape: expected one of {', '.join(SHAPES)}")
    scope: dict[str, Any] = {"record": binding, "trust": trust_binding, "limit": LIMIT,
                             "revision": revision}
    if revision == reader.TEXT_PROPOSED_05:
        scope["proposed_texts"] = dict(reader.PROPOSED_05_TEXTS)
    if raw is None:
        return decision(case_id, CLAIM_TYPE, scope, "not_established", "record_unavailable")
    trust, heads = _trust(trust_raw)
    scope["predicate_type"] = (trust.get("predicateType", "") if predicate_type is None
                               else predicate_type)
    scope["shape"] = shape
    check = judge(raw, trust, heads, shape, predicate_type, revision)
    if check["status"] == "pass":
        return decision(case_id, CLAIM_TYPE, scope, "supported", "record_conforms", [check])
    return decision(case_id, CLAIM_TYPE, scope, "contradicted", check["first_code"], [check])
