"""``audit_principal/v1``: does this signed audit record carry a conforming authenticated principal?

An agent audit record may carry an optional ``principal`` member: the identity provider's
authenticated principal that the decision point established before it let the agent act. The claim:
this DSSE envelope is an agent audit record under the observer key the consumer pinned, its
``principal`` member is well formed, and it is bound to the record by hash (``tokenDigest`` equals
``agent.credentialDigest``), to the delegation by subject, to the decision by lifetime, and to the
issuer's key by RFC 7638 thumbprint.

The rule is ``_audit_record_reader.check_principal``, the one implementation that
``agent_audit_record/v1`` runs as well. So a ``principal-*`` reason of either claim is the reason of
the other, unless the full claim refused first on a rule this claim does not run, and where both
pass they report one ``provider``. The rule reads each of its times (``decision.reportedAt``,
``principal.issuedAt``, ``principal.expiresAt``) as an RFC 3339 date-time and nothing else. Vectors PR1 to PR27 of ``corpora/vectors-agent-audit-record`` in
probityai/agent-evidence-vectors test it, and tests/data/audit-principal copies them. The assessment
may name the ``revision`` it judges under, as ``agent_audit_record/v1`` does: the published revision
``draft-gilda-audit-agent-audit-record-04`` by default, or
``draft-gilda-audit-agent-audit-record-05-proposed``, under which a principal may also carry
``identityProvider`` (checked against the provider its issuer names; the issuer must then parse
as an https URI) and ``pinnedThumbprint`` (checked against the key's thumbprint). The record never chooses its revision.

Only the ``principal`` rule and the signature are checked. The rest of the record's rules belong to
the full audit-record reader and are not repeated here. The signature is checked last, after every
rule that reads carried bytes only, as in ``observed_effect/v1``.

Decisions: a record with a conforming principal and a valid signature is ``supported`` /
``principal_conforms``; a record without a ``principal`` member is ``not_established`` /
``principal_absent``; any refusal is ``contradicted`` with its code as the reason. The check keeps
the verdict, ``malformed`` (a defect in the carried bytes) or ``invalid`` (a coherent record whose
signature fails), and, for a declared ``identityProvider``, whether the issuer names that provider
(``derived``) or the value is the producer's word only (``declared``). No envelope bytes make the
claim raise.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..common import CaseError, _digest
from ..identifiers import same_identifier
from ..ijson import IJSONError, parse_ijson
from . import _audit_record_reader as reader
from .bound_records import assessment_for, bound, decision

CLAIM_TYPE = "audit_principal/v1"
PREDICATE_TYPE = reader.PREDICATE_TYPE_V1
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
LIMIT = ("Checks the principal member's shape and bindings and the envelope signature under the "
         "pinned observer key. It does not establish that the identity provider issued the token, "
         "that the issuer's key is the one in the snapshot, that a custom-domain issuer is run by "
         "the provider it declares, or that the rest of the record conforms: the token and the "
         "JWKS are not carried.")

#: The profile refuses a nesting past 128 levels, as the reference reader does.
MAX_DEPTH = 128


class Malformed(Exception):
    """A defect in the carried bytes. Reached before any trust input."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class Report:
    """One verification: the verdict, the single first refusal, and whether a principal was read."""

    verdict: str
    codes: list[str]
    principal_present: bool = field(default=True)
    provider: dict[str, str] | None = None
    #: On a valid report, the member the rule judged. A caller reads it from here and never
    #: parses the envelope again: a second parse can refuse bytes this one admitted.
    principal: dict[str, Any] | None = None


def _pae(payload_type: str, payload: bytes) -> bytes:
    """The DSSE pre-authentication encoding."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %b %d %b" % (len(kind), kind, len(payload), payload)


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


#: The shared reader's refusal codes in this profile's vocabulary; any other is ``not-parseable``,
#: as the reference reader reports undecodable bytes, a lone surrogate and NaN.
_IJSON_CODES = {"duplicate-member": "duplicate-member", "unsafe-integer": "unsafe-integer",
                "value-not-representable": "value-not-representable",
                "nesting-too-deep": "nesting-too-deep"}


def _depth(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + max((_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_depth(v) for v in node), default=0)
    return 0


def _parse(raw: bytes) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
    """The envelope, the payload bytes and the statement, under the JSON profile."""
    try:
        envelope = parse_ijson(raw, max_depth=MAX_DEPTH + 1)
        payload = base64.b64decode(envelope["payload"], validate=True)
        statement = parse_ijson(payload, integers_only=True, max_depth=MAX_DEPTH + 1)
    except IJSONError as error:
        raise Malformed(_IJSON_CODES.get(error.code, "not-parseable")) from error
    except (KeyError, TypeError, ValueError, binascii.Error) as error:
        raise Malformed("not-parseable") from error
    if not isinstance(envelope, dict) or not isinstance(statement, dict):
        raise Malformed("not-parseable")
    if _depth(statement) > MAX_DEPTH:
        raise Malformed("nesting-too-deep")
    return envelope, payload, statement


def _rules(predicate: dict[str, Any], revision: str) -> dict[str, str] | None:
    """The principal rule, and how a declared identity provider stands when it holds."""
    try:
        return reader.check_principal(predicate, revision)
    except reader.Malformed as error:
        raise Malformed(error.code) from error


def named_revision(value: Any) -> str:
    """The text the consumer names, spelled exactly. Anything else, null included, is the
    consumer's error. A consumer that names no text passes the published one as its default, so
    ``assessment.get`` tells a missing key from a null: a key that is there names a text."""
    if not isinstance(value, str) or value not in reader.TEXTS:
        raise CaseError(f"assessment.revision: expected one of {', '.join(reader.TEXTS)}")
    return value


def verify(raw: bytes, observer_public_key: str, revision: str = reader.TEXT_PUBLISHED) -> Report:
    """Judge the principal of one DSSE envelope carrying an agent audit record statement. An
    unknown ``revision`` raises CaseError before a byte of the record is read, so a consumer's
    mistake is never reported as a defect of the record."""
    named_revision(revision)
    try:
        envelope, payload, statement = _parse(raw)
        if statement.get("_type") != STATEMENT_TYPE:
            raise Malformed("statement-type-unexpected")
        if not same_identifier(statement.get("predicateType"), PREDICATE_TYPE):
            raise Malformed("predicate-type-unexpected")
        predicate = statement.get("predicate")
        if not isinstance(predicate, dict):
            raise Malformed("unhandled-shape:predicate")
        if "principal" not in predicate:
            return Report("absent", ["principal-absent"], principal_present=False)
        provider = _rules(predicate, revision)
    except Malformed as error:
        return Report("malformed", [error.code])
    except reader.UNHANDLED as error:
        return Report("malformed", [f"unhandled-shape:{error.__class__.__name__}"])
    try:
        signature = base64.b64decode(envelope["signatures"][0]["sig"], validate=True)
        public_key = bytes.fromhex(observer_public_key)
    except (KeyError, IndexError, TypeError, ValueError, binascii.Error):
        return Report("malformed", ["envelope-signature-unreadable"])
    if len(public_key) != 32 or not isinstance(envelope.get("payloadType"), str):
        return Report("malformed", ["envelope-signature-unreadable"])
    if not _ed25519_verify(public_key, _pae(envelope["payloadType"], payload), signature):
        return Report("invalid", ["envelope-signature-invalid"])
    return Report("valid", [], provider=provider, principal=predicate["principal"])


def report_check(report: Report, revision: str = reader.TEXT_PUBLISHED) -> dict[str, Any]:
    """The verdict and the first refusal a consumer may read from one verification."""
    check: dict[str, Any] = {"id": "audit_principal_rules",
                             "status": "pass" if report.verdict == "valid" else "fail",
                             "verdict": report.verdict, "codes": report.codes, "revision": revision}
    if report.provider is not None:
        check["provider"] = report.provider
    return check


def adjudicate(case: Any, policy: Any, artifact_root: Path) -> dict:
    """Judge the principal of one bound audit record envelope under the consumer's pinned key."""
    case_id, artifacts, assessment = assessment_for(
        case, policy, CLAIM_TYPE, {"envelope", "observer_public_key"}, {"revision"})
    key = _digest(assessment["observer_public_key"], "assessment.observer_public_key")
    revision = named_revision(assessment.get("revision", reader.TEXT_PUBLISHED))
    raw, binding = bound(artifacts, artifact_root, assessment["envelope"], "assessment.envelope")
    scope: dict[str, Any] = {"envelope": binding, "predicate_type": PREDICATE_TYPE,
                             "observer_public_key": key, "limit": LIMIT, "revision": revision}
    if revision == reader.TEXT_PROPOSED_05:
        scope["proposed_texts"] = dict(reader.PROPOSED_05_TEXTS)
    if raw is None:
        return decision(case_id, CLAIM_TYPE, scope, "not_established", "envelope_unavailable")
    report = verify(raw, key, revision)
    check = report_check(report, revision)
    if report.verdict == "absent":
        return decision(case_id, CLAIM_TYPE, scope, "not_established", "principal_absent", [check])
    if report.verdict != "valid":
        return decision(case_id, CLAIM_TYPE, scope, "contradicted", report.codes[0], [check])
    return decision(case_id, CLAIM_TYPE, scope, "supported", "principal_conforms", [check])
