"""``agent_credential/v1``: is this agent credential, presented now, issued by the issuer you pinned and in force?

An agent credential is an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc over RFC 9901) that an issuer signs for an agent's
key, presented by the agent with a Key Binding JWT answering the relying party's own request. The reader checks it
offline from what the relying party holds: the issuer's pinned key set, the credential type it accepts, its request
(nonce, audience, the instant it made the request, and the nonces it already saw) and the issuer's Token Status List.

Checks run in the order of ``CHECKS``; the first that fails names the reason:

1. the presentation is a well-formed SD-JWT+KB (the shared parser, :mod:`..sd_jwt`);
2. the issuer-signed JWT is ``typ`` ``dc+sd-jwt`` and signed by a pinned issuer key (EdDSA on Ed25519 or ES256 on
   P-256, each bound to its key type; a key a JWS header names is never used);
3. the disclosures process (RFC 9901 section 7.1): ``iss``, ``nbf``, ``exp``, ``iat``, ``cnf``, ``vct``,
   ``vct#integrity``, ``aka_vcts``, ``status`` and ``_sd_alg`` are plain claims, never disclosed, nor any subclaim;
4. ``iss`` is the pinned issuer and the accepted type equals ``vct`` or one member of ``aka_vcts``, byte for byte
   (``aka_vcts``, when present, a non-empty array of unique non-empty strings without ``vct``; ``vct#integrity`` a
   string, not read);
5. ``iat`` and ``exp`` are whole seconds (``nbf`` too when present; a JSON null is malformed, never absent), the
   lifetime ``exp - iat`` is at most 24 hours, and the request instant T lies in ``[max(iat, nbf), exp)``;
6. ``cnf`` is present and holds the holder's public key, and the KB-JWT is signed by it, its ``sd_hash`` covers the
   presented bytes, its ``nonce`` and ``aud`` are the request's, the nonce is not one already seen, and its ``iat``
   lies in ``[T - 300, T]``;
7. ``status`` is present and the issuer's status list, judged at T under the same pinned keys and issuer, holds 0 for
   this credential.

Absent inputs are no verdict, decided before any check runs in the order of ``ABSENCE_ORDER``; the first absent one
names the reason: the presentation file, the issuer key set (or an empty one), the verifier request or its ``nonce``
or ``aud``, its instant ``at``, its ``used_nonces`` (without the replay store the reader cannot tell a replay), and the
status list (the member or its file). A present member of the wrong shape, a JSON null included, or a member the
request does not have, is a CaseError with no verdict. A list that is stale, foreign, unreachable or holds a status
value outside 0, 1 and 2 is ``not_established`` too.

The decision's scope names the accepted type (``vct``) and, once the issuer signature and the disclosures have
checked, the type the credential presents (``presented_vct``), so a match through ``aka_vcts`` is visible; text no
check authenticated is never recorded as the credential's type.

The credential carries identity, never authority. The decision reports ``evidence_tier``, one of the ordered set
``scored < declared < verified < credentialed`` (``common.EVIDENCE_TIERS``): ``credentialed`` only when the final
decision, after the kernel's caps, is ``supported``, else ``declared`` (what the agent presented stands on its own
word). A verdict the kernel holds as ``not_established`` reports ``declared``, and its cap check keeps this reader's
tier as ``adapter_evidence_tier``. No claim the holder writes or discloses moves it, and nothing in the
credential satisfies a payment mandate: a spend is judged by a payment reader against a mandate its principal signed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, NamedTuple

from .. import sd_jwt, status_list
from ..common import CaseError
from .bound_records import assessment_for, bound, decision

CLAIM_TYPE = "agent_credential/v1"
SUPPORTED_REASON = "credential_in_force"
CREDENTIAL_TYP = "dc+sd-jwt"
MAX_LIFETIME = 24 * 60 * 60
KB_IAT_WINDOW = 300
CHECKS = (
    "presentation_malformed",
    "credential_typ",
    "issuer_signature",
    "disclosures",
    "issuer_mismatch",
    "vct_mismatch",
    "time_malformed",
    "lifetime_over_24_hours",
    "credential_not_in_force",
    "cnf",
    "key_binding",
    "kb_nonce_mismatch",
    "kb_aud_mismatch",
    "kb_nonce_replayed",
    "kb_iat_outside_window",
    "status_absent",
    "status",
)
LIMIT = ("Checks one presentation against the relying party's pins and request. It does not fetch the issuer's keys, "
         "type metadata or status list (vct#integrity is not checked), and it establishes identity only: the "
         "credential grants no authority to spend or act.")
AUTHORITY = "none: an identity credential satisfies no payment mandate"
REQUIRED = {"presentation", "vct"}
OPTIONAL = {"issuer_key_set", "verifier_request", "status_list"}
ABSENCE_ORDER = (
    "presentation_unavailable",
    "issuer_key_set_unavailable",
    "verifier_request_unavailable",
    "evidence_time_unavailable",
    "used_nonces_unavailable",
    "status_list_unavailable",
)
_REQUEST_MEMBERS = frozenset({"nonce", "aud", "at", "used_nonces"})


class _Stop(Exception):
    def __init__(self, check: str, reason: str, verdict: str = "contradicted") -> None:
        super().__init__(reason)
        self.check, self.reason, self.verdict = check, reason, verdict


def _issuer_keys(value: Any) -> tuple[str, list[tuple[str, Any]]]:
    if not isinstance(value, dict) or set(value) != {"iss", "keys"}:
        raise CaseError("assessment.issuer_key_set: expected exactly iss and keys")
    if not isinstance(value["iss"], str) or not value["iss"] or not isinstance(value["keys"], list):
        raise CaseError("assessment.issuer_key_set: iss a non-empty string and keys a list of JWKs")
    try:
        keys = [sd_jwt.key_from_jwk(jwk) for jwk in value["keys"]]
    except ValueError as exc:
        raise CaseError(f"assessment.issuer_key_set.keys: {exc}") from exc
    return value["iss"], keys


class Request(NamedTuple):
    """The relying party's request; a member it did not give is None."""

    nonce: str | None
    aud: str | None
    at: int | None
    used_nonces: frozenset[str] | None


def _request(value: Any) -> Request:
    """The request's members; a present member of the wrong shape, or any other member, is a CaseError."""
    if not isinstance(value, dict) or not set(value) <= _REQUEST_MEMBERS:
        raise CaseError("assessment.verifier_request: an object of at most nonce, aud, at and used_nonces")
    for name in ("nonce", "aud"):
        if name in value and (not isinstance(value[name], str) or not value[name]):
            raise CaseError(f"assessment.verifier_request.{name}: a non-empty string")
    if "at" in value and sd_jwt.whole_seconds(value["at"]) is None:
        raise CaseError("assessment.verifier_request.at: whole seconds from 0 to 2**53 - 1")
    used = value.get("used_nonces")
    if "used_nonces" in value and (not isinstance(used, list) or not all(isinstance(n, str) and n for n in used)):
        raise CaseError("assessment.verifier_request.used_nonces: a list of non-empty strings")
    return Request(value.get("nonce"), value.get("aud"), value.get("at"),
                   frozenset(used) if isinstance(used, list) else None)


def _types(claims: dict[str, Any], accepted: str) -> None:
    vct = claims.get("vct")
    if not isinstance(vct, str) or not vct:
        raise _Stop("vct_mismatch", "vct_mismatch")
    aka = claims.get("aka_vcts", [])
    if "aka_vcts" in claims and (not isinstance(aka, list) or not aka or vct in aka
                                 or not all(isinstance(t, str) and t for t in aka) or len(set(aka)) != len(aka)):
        raise _Stop("vct_mismatch", "vct_mismatch")
    if accepted != vct and accepted not in aka:
        raise _Stop("vct_mismatch", "vct_mismatch")
    if "vct#integrity" in claims and not isinstance(claims["vct#integrity"], str):
        raise _Stop("vct_mismatch", "vct_mismatch")


def _times(claims: dict[str, Any], at: int) -> None:
    iat, exp = sd_jwt.whole_seconds(claims.get("iat")), sd_jwt.whole_seconds(claims.get("exp"))
    nbf = sd_jwt.whole_seconds(claims["nbf"]) if "nbf" in claims else iat
    if iat is None or exp is None or nbf is None:
        raise _Stop("time_malformed", "time_malformed")
    if exp <= iat or exp - iat > MAX_LIFETIME:
        raise _Stop("lifetime_over_24_hours", "lifetime_over_24_hours")
    if at < max(iat, nbf) or at >= exp:
        raise _Stop("credential_not_in_force", "credential_not_in_force")


def _bind(presentation: sd_jwt.Presentation, claims: dict[str, Any],
          request: tuple[str, str, int, frozenset[str]]) -> None:
    if "cnf" not in claims:
        raise _Stop("cnf", "cnf_absent")
    try:
        holder = sd_jwt.holder_key(claims["cnf"])
        bound_claims = sd_jwt.verify_key_binding(presentation, holder)
    except sd_jwt.SdJwtError as exc:
        raise _Stop("key_binding" if exc.code != "cnf_malformed" else "cnf", exc.code) from exc
    nonce, aud, at, used = request
    if bound_claims.nonce != nonce:
        raise _Stop("kb_nonce_mismatch", "kb_nonce_mismatch")
    if bound_claims.aud != aud:
        raise _Stop("kb_aud_mismatch", "kb_aud_mismatch")
    if bound_claims.nonce in used:
        raise _Stop("kb_nonce_replayed", "kb_nonce_replayed")
    if not at - KB_IAT_WINDOW <= bound_claims.iat <= at:
        raise _Stop("kb_iat_outside_window", "kb_iat_outside_window")


def evaluate(text: Any, accepted_vct: str, issuer: str, keys: list[tuple[str, Any]],
             request: tuple[str, str, int, frozenset[str]],
             status_token: str | None) -> tuple[str, str, str, str | None]:
    """(check, decision, reason, presented vct) for one presentation; the check is the last one that ran.

    The presented vct is the processed claim, read only after the issuer signature and the disclosures checked, and
    only when it is a string; otherwise None.
    """
    presented: str | None = None
    try:
        try:
            presentation = sd_jwt.parse(text)
        except sd_jwt.SdJwtError as exc:
            raise _Stop("presentation_malformed", exc.code) from exc
        if presentation.issuer_jwt.header.get("typ") != CREDENTIAL_TYP:
            raise _Stop("credential_typ", "credential_typ")
        if not sd_jwt.verify_jws(presentation.issuer_jwt, keys):
            raise _Stop("issuer_signature", "issuer_signature")
        try:
            claims = sd_jwt.process(presentation.issuer_jwt.payload, presentation.disclosures,
                                    sd_jwt.PLAIN_VC_CLAIMS)
        except sd_jwt.SdJwtError as exc:
            raise _Stop("disclosures", exc.code) from exc
        if isinstance(claims.get("vct"), str):
            presented = claims["vct"]
        if claims.get("iss") != issuer:
            raise _Stop("issuer_mismatch", "issuer_mismatch")
        _types(claims, accepted_vct)
        _times(claims, request[2])
        _bind(presentation, claims, request)
        if "status" not in claims:
            raise _Stop("status_absent", "status_absent")
        try:
            ref = status_list.reference(claims["status"])
        except (TypeError, ValueError) as exc:
            raise _Stop("status", "status_reference_malformed") from exc
        outcome = status_list.judge(status_token, keys, ref, request[2], issuer=issuer)
        if outcome.state == status_list.REFUSED:
            raise _Stop("status", outcome.reason)
        if outcome.state == status_list.CANNOT_TELL:
            raise _Stop("status", outcome.reason, "not_established")
    except _Stop as stop:
        return stop.check, stop.verdict, stop.reason, presented
    return CHECKS[-1], "supported", SUPPORTED_REASON, presented


def _checks(last: str, verdict: str) -> list[dict[str, str]]:
    ran = CHECKS[:CHECKS.index(last) + 1]
    status = "met" if verdict == "supported" else ("failed" if verdict == "contradicted" else "not_established")
    return [{"id": c, "status": "met" if c != last else status} for c in ran]


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return None


def adjudicate(case: Any, policy: Any, artifact_root: Path) -> dict[str, Any]:
    """Judge one presented agent credential against the relying party's pins and request."""
    case_id, artifacts, assessment = assessment_for(case, policy, CLAIM_TYPE, REQUIRED, OPTIONAL)
    accepted = assessment["vct"]
    if not isinstance(accepted, str) or not accepted:
        raise CaseError("assessment.vct: expected a non-empty string")
    scope: dict[str, Any] = {"vct": accepted, "authority": AUTHORITY, "evidence_tier": "declared", "limit": LIMIT}
    pins = _issuer_keys(assessment["issuer_key_set"]) if "issuer_key_set" in assessment else None
    request = _request(assessment["verifier_request"]) if "verifier_request" in assessment else None
    raw, binding = bound(artifacts, artifact_root, assessment["presentation"], "assessment.presentation")
    scope["presentation"] = binding
    status_raw: bytes | None = None
    if "status_list" in assessment:
        status_raw, status_binding = bound(artifacts, artifact_root, assessment["status_list"],
                                           "assessment.status_list")
        scope["status_list"] = status_binding

    def absent(reason: str) -> dict[str, Any]:
        return decision(case_id, CLAIM_TYPE, scope, "not_established", reason)

    # The order of ABSENCE_ORDER: the first input the relying party did not give names the reason.
    if raw is None:
        return absent("presentation_unavailable")
    if pins is None or not pins[1]:
        return absent("issuer_key_set_unavailable")
    if request is None or request.nonce is None or request.aud is None:
        return absent("verifier_request_unavailable")
    if request.at is None:
        return absent("evidence_time_unavailable")
    if request.used_nonces is None:
        return absent("used_nonces_unavailable")
    if status_raw is None:
        return absent("status_list_unavailable")
    complete = (request.nonce, request.aud, request.at, request.used_nonces)
    scope["issuer"] = pins[0]
    scope["request"] = {"nonce": request.nonce, "aud": request.aud, "at": request.at}
    text, token = _text(raw), _text(status_raw)
    last, verdict, reason, presented = evaluate(text if text is not None else "\x00", accepted, pins[0], pins[1],
                                                complete, token if token is not None else "")
    if presented is not None:
        scope["presented_vct"] = presented
    if verdict == "supported":
        scope["evidence_tier"] = "credentialed"
    return decision(case_id, CLAIM_TYPE, scope, verdict, reason, _checks(last, verdict))
