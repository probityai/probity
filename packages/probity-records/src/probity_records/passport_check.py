"""passport-check/v1: a signed record that an AI Passport revocation check happened, and the rule that decides it.

AI Passport Revocation Check v1 (1.0-draft.1, 22 Oct 2026) tells a caller to ask the issuer's responder before it acts
on a Passport and to deny on anything but a fresh, well-formed, not-revoked answer. The check leaves nothing behind: a
second party cannot tell that it ran, what it saw or whether the caller decided as the rule says. This module defines
the record that fills that gap and the one rule both sides apply.

``decide`` is the caller rule of the specification (sections 3 to 6), over an ``Observation``: what the caller saw (the
network outcome, the raw body bytes, the ``Cache-Control`` and ``Age`` field values as received, when it received the
answer and when it decided), what it holds (the Passport's issuer, subject and revision), what it asked, which issuer's
responder answered, and the earlier answer it applied. It returns ``proceed``, ``deny`` or ``refetch`` and one code.

A receipt is a DSSE envelope over an in-toto Statement whose subject is the gated action and whose predicate records
the observation and the decision (``docs/passport-check.md``). ``verify_receipt`` opens it under the given keys, reads
the predicate in its exact shape, runs ``decide`` over the recorded observation and refuses a receipt whose recorded
decision is not the one the rule gives. The signed decision is never trusted: a gateway that recorded ``proceed`` over
a 503, a stale answer or a body with a duplicate ``revoked`` is caught by anyone holding the receipt.

What a receipt does not prove: the responder's answer is unsigned in v1 (specification section 8, question 2), so the
receipt shows that a check was recorded and that its decision follows from what was recorded, not that the responder
said it. The signer is trusted to record what it saw and nothing more.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .core import (
    JsonRefused,
    admitted_loads,
    ascii_lower,
    canonical,
    decimal,
    exact_int,
    is_utf8_text,
    open_envelope,
    sign_envelope,
    statement,
    unb64,
)
from .grants import micros
from .identifiers import identifier, same_identifier

PASSPORT_CHECK: Final = identifier("agent-evidence-vectors/predicate/v1/passport-check")
STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"

#: Outcomes of the caller rule.
PROCEED: Final = "proceed"
DENY: Final = "deny"
REFETCH: Final = "refetch"
OUTCOMES: Final = (PROCEED, DENY, REFETCH)

#: AI Passport v1 section 14: the clock skew a caller allows, at most five minutes.
SKEW_US: Final = 300 * 1_000_000
#: Revocation Check v1 section 5.3: the reuse limit for an irreversible action where the organisation sets none.
DEFAULT_IRREVERSIBLE_LIMIT_S: Final = 5
#: The largest body a receipt carries, and the most field lines of one header it records.
MAX_BODY_BYTES: Final = 65536
MAX_FIELD_LINES: Final = 16
MAX_FIELD_BYTES: Final = 1024
#: The longest identifier, name or URL a receipt carries.
MAX_TEXT: Final = 2048
MAX_LIMIT_S: Final = 86400

_REQUIRED: Final = ("subject", "revoked", "revoked_scopes", "min_required_revision", "evaluated_at", "state_version")
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_DIGITS: Final = re.compile(r"[0-9]{1,15}")
_OWS: Final = " \t"


class PassportCheckRefused(ValueError):
    """A receipt that is not a passport-check/v1 record this rule supports; ``code`` is the registered reason."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _malformed(detail: str) -> PassportCheckRefused:
    return PassportCheckRefused("passport_receipt_malformed", detail)


@dataclass(frozen=True)
class Held:
    """The Passport the caller holds: its issuer, subject and revision, its content digest (SHA-256 of its JCS bytes,
    signatures excluded, AI Passport v1 section 4), and whether it is already the one refetch section 5.6 allows."""

    issuer: str
    subject: str
    revision: int
    sha256: str
    refetched: bool = False


@dataclass(frozen=True)
class Response:
    """An HTTP response as received: its status, its body bytes, every ``Cache-Control`` and every ``Age`` field line
    value in the order received, and the instant (microseconds since the epoch) the caller received it."""

    status: int
    body: bytes
    cache_control: tuple[str, ...]
    age: tuple[str, ...]
    received_at_us: int


@dataclass(frozen=True)
class Unanswered:
    """No response: ``timeout`` (the caller's bound on waiting ran out) or ``unreachable`` (no HTTP response at all,
    a refused redirect to another origin included)."""

    reason: str


@dataclass(frozen=True)
class Applied:
    """The earlier answer the caller applied for this subject, and whether it is past its directive now."""

    answer: Mapping[str, Any]
    expired: bool


@dataclass(frozen=True)
class Observation:
    """Everything the caller rule reads. ``asked`` is ``{"subject": S}`` or ``{"authority": A, "identifier": I}``;
    ``answered_by`` is the issuer whose configured responder gave the answer; ``decided_at_us`` is the caller's clock
    when it decided; ``reused`` is true when the caller applies an answer again after the request that brought it."""

    asked: Mapping[str, str]
    held: Held | None
    answered_by: str
    received: Response | Unanswered
    applied: Applied | None
    decided_at_us: int
    reused: bool
    irreversible: bool
    irreversible_limit_s: int = DEFAULT_IRREVERSIBLE_LIMIT_S


@dataclass(frozen=True)
class Decision:
    """The caller rule's outcome and the one code that decided it (``ok`` for proceed)."""

    outcome: str
    code: str


def _deny(code: str) -> Decision:
    return Decision(DENY, code=code)


def _count(value: Any) -> bool:
    """A non-negative integer both readers hold exactly; a boolean is not one."""
    return exact_int(value) and value >= 0


def _instant(value: Any) -> int | None:
    try:
        return micros(value)
    except ValueError:
        return None


def valid_answer(body: Any) -> bool:
    """Revocation Check v1 section 5.1: every required member, each of its type. An absent ``revoked`` is not false,
    and ``revoked`` that is not a JSON boolean is not an answer."""
    if not isinstance(body, dict) or any(member not in body for member in _REQUIRED):
        return False
    subject = body["subject"]
    return ((subject is None or (isinstance(subject, str) and is_utf8_text(subject)))
            and isinstance(body["revoked"], bool) and isinstance(body["revoked_scopes"], list)
            and _count(body["min_required_revision"]) and _count(body["state_version"])
            and _instant(body["evaluated_at"]) is not None)  # fmt: skip


def _split_list(value: str) -> list[str]:
    """The members of an RFC 9110 comma-separated list, each without the optional white space around it; empty
    members are dropped, as section 5.6.1 tells a recipient to do."""
    return [part.strip(_OWS) for part in value.split(",") if part.strip(_OWS)]


@dataclass(frozen=True)
class Freshness:
    """What ``Cache-Control`` lets a caller do: ``lifetime_s`` the first ``max-age``, None when there is none that
    parses; ``no_store`` when ``no-store`` or ``no-cache`` is present. An answer with no lifetime, a lifetime of 0,
    or either of those directives, may be applied only to the request it answered (section 5.3)."""

    lifetime_s: int | None
    no_store: bool

    @property
    def once(self) -> bool:
        return self.no_store or not self.lifetime_s


def freshness(cache_control: Sequence[str]) -> Freshness:
    """RFC 9111 section 5.2 as Revocation Check v1 section 5.3 reads it. Field lines join into one list. Directive
    names compare ASCII case-insensitively. The first ``max-age`` counts; its value is 1 to 15 of the digits 0 to 9,
    and any other value (quoted, signed, spaced, empty) leaves the whole field without a lifetime."""
    lifetime: int | None = None
    no_store = False
    seen_max_age = False
    unparseable = False
    for line in cache_control:
        for directive in _split_list(line):
            name, eq, value = directive.partition("=")
            name = ascii_lower(name)
            if name in ("no-store", "no-cache"):
                no_store = True
            elif name == "max-age" and not seen_max_age:
                seen_max_age = True
                if eq and _DIGITS.fullmatch(value):
                    lifetime = decimal(value)
                else:
                    unparseable = True
    return Freshness(None if unparseable else lifetime, no_store)


def _age_s(age: Sequence[str]) -> int | None:
    """The one ``Age`` value; None for anything else (two field lines, a sign, white space, a value that is not 1 to
    15 of the digits 0 to 9). RFC 9111 section 5.1: Age is one delta-seconds."""
    if len(age) != 1 or not _DIGITS.fullmatch(age[0]):
        return None
    return decimal(age[0])


def _stale(response: Response, body: Mapping[str, Any], obs: Observation) -> str | None:
    """The code of the freshness rule the answer breaks at decision time, or None (section 5.3)."""
    fresh = freshness(response.cache_control)
    age = _age_s(response.age) if response.age else 0
    if age is None:
        return "passport_check_age_invalid"
    now = obs.decided_at_us
    resident = now - response.received_at_us
    if resident < 0:
        return "passport_check_clock_order"
    evaluated = micros(body["evaluated_at"])
    # An answer applied more than the skew after it arrived is applied again, whatever the caller calls it.
    reused = obs.reused or resident > SKEW_US
    if reused and fresh.once:
        return "passport_check_not_reusable"
    if (fresh.no_store or fresh.lifetime_s == 0) and response.age:
        return "passport_check_stale"  # an answer no cache may serve, yet it came through one
    if fresh.lifetime_s is None and age != 0:
        return "passport_check_stale"  # applied once only if Age is 0
    lifetime_us = 0 if fresh.once else (fresh.lifetime_s or 0) * 1_000_000
    if not fresh.once and age * 1_000_000 + resident >= lifetime_us:
        return "passport_check_stale"  # RFC 9111 section 4.2: current age reached the lifetime
    if now - evaluated > lifetime_us + SKEW_US:
        return "passport_check_stale"
    if evaluated - now > SKEW_US:
        return "passport_check_evaluated_in_future"
    if reused and obs.irreversible and now - evaluated > obs.irreversible_limit_s * 1_000_000:
        return "passport_check_irreversible_reuse"
    return None


def _merge(body: dict[str, Any], applied: Applied | None) -> dict[str, Any] | str:
    """Section 5.4: the answer to apply given the earlier applied one, or the code that denies."""
    if applied is None or applied.answer.get("subject") != body["subject"]:
        return body
    older = applied.answer
    if body["state_version"] < older["state_version"]:
        return "passport_check_superseded" if applied.expired else dict(older)
    if body["state_version"] == older["state_version"] and not applied.expired:
        return dict(body, revoked=body["revoked"] or older["revoked"],
                    min_required_revision=max(body["min_required_revision"], older["min_required_revision"]),
                    revoked_scopes=[*older["revoked_scopes"], *body["revoked_scopes"]])
    return body


def decide(obs: Observation) -> Decision:
    """The caller rule of Revocation Check v1 over one observation: ``proceed`` only when every condition holds,
    ``refetch`` when only the held revision is below the floor and this is not already the one refetch, otherwise
    ``deny`` with the code of the first condition that fails."""
    received = obs.received
    if isinstance(received, Unanswered):
        return _deny("passport_check_unanswered")
    if received.status != 200:
        return _deny("passport_check_status_not_ok")  # section 5.2: listed or not
    try:
        body = admitted_loads(received.body, max_bytes=MAX_BODY_BYTES)
    except (JsonRefused, ValueError):
        return _deny("passport_check_body_invalid")  # duplicate members, non-finite numbers, not JSON
    if not valid_answer(body):
        return _deny("passport_check_body_invalid")
    stale = _stale(received, body, obs)
    if stale is not None:
        return _deny(stale)
    merged = _merge(body, obs.applied)
    if isinstance(merged, str):
        return _deny(merged)
    subject = merged["subject"]
    if subject is None:
        return _deny("passport_check_identity_unresolved")  # unresolved, ambiguous or withdrawn binding
    if "subject" in obs.asked and subject != obs.asked["subject"]:
        return _deny("passport_check_subject_mismatch")
    held = obs.held
    if held is not None and obs.answered_by != held.issuer:
        return _deny("passport_check_issuer_mismatch")
    if held is not None and subject != held.subject:
        return _deny("passport_check_subject_mismatch")
    if merged["revoked"] is not False:
        return _deny("passport_check_revoked")
    if merged["revoked_scopes"]:
        return _deny("passport_check_scope_entry")  # section 6.2: v1 defines no entry type
    if held is not None and held.revision < merged["min_required_revision"]:
        if held.refetched:
            return _deny("passport_check_revision_withdrawn")
        return Decision(REFETCH, code="passport_check_revision_below_floor")
    return Decision(PROCEED, code="ok")


# --- the record ------------------------------------------------------------------------------------------------------


def _text(value: Any, what: str, *, empty: bool = False) -> str:
    if not isinstance(value, str) or not is_utf8_text(value) or len(value) > MAX_TEXT or (not value and not empty):
        raise _malformed(f"{what} is text of 1 to {MAX_TEXT} characters")
    return value


def _hex64(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise _malformed(f"{what} is 64 lowercase hex digits")
    return value


def _bool(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise _malformed(f"{what} is a boolean")
    return value


def _members(value: Any, what: str, required: frozenset[str], optional: frozenset[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _malformed(f"{what} is an object")
    keys = set(value)
    if not required <= keys or not keys <= required | optional:
        raise _malformed(f"{what} has exactly the members of passport-check/v1")
    return value


def _time(value: Any, what: str) -> int:
    instant = _instant(value)
    if instant is None:
        raise _malformed(f"{what} is an RFC 3339 date-time with an offset")
    return instant


def _lines(value: Any, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_FIELD_LINES:
        raise _malformed(f"{what} is a list of at most {MAX_FIELD_LINES} field values")
    for line in value:
        if not isinstance(line, str) or not is_utf8_text(line) or len(line.encode("utf-8")) > MAX_FIELD_BYTES:
            raise _malformed(f"{what} holds field values of at most {MAX_FIELD_BYTES} bytes")
    return tuple(value)


def _asked(value: Any) -> dict[str, str]:
    if isinstance(value, dict) and set(value) == {"subject"}:
        return {"subject": _text(value["subject"], "asked.subject")}
    asked = _members(value, "asked", frozenset({"authority", "identifier"}))
    return {"authority": _text(asked["authority"], "asked.authority"),
            "identifier": _text(asked["identifier"], "asked.identifier")}


def _held(value: Any) -> Held | None:
    if value is None:
        return None
    held = _members(value, "passport", frozenset({"issuer", "subject", "revision", "sha256", "refetched"}))
    if not _count(held["revision"]):
        raise _malformed("passport.revision is a non-negative integer")
    return Held(_text(held["issuer"], "passport.issuer"), _text(held["subject"], "passport.subject"),
                held["revision"], _hex64(held["sha256"], "passport.sha256"), _bool(held["refetched"], "passport.refetched"))


def _received(value: Any) -> Response | Unanswered:
    if isinstance(value, dict) and set(value) == {"outcome"} and value["outcome"] in ("timeout", "unreachable"):
        return Unanswered(value["outcome"])
    got = _members(value, "received", frozenset({"outcome", "status", "bodyB64", "cacheControl", "age", "receivedAt"}))
    if got["outcome"] != "response":
        raise _malformed("received.outcome is response, timeout or unreachable")
    status = got["status"]
    if not exact_int(status) or not 100 <= status <= 599:
        raise _malformed("received.status is an HTTP status code")
    try:
        body = unb64(got["bodyB64"]) if got["bodyB64"] != "" else b""
    except ValueError as exc:
        raise _malformed("received.bodyB64 is canonical base64") from exc
    if len(body) > MAX_BODY_BYTES:
        raise _malformed(f"received body is at most {MAX_BODY_BYTES} bytes")
    return Response(status, body, _lines(got["cacheControl"], "received.cacheControl"),
                    _lines(got["age"], "received.age"), _time(got["receivedAt"], "received.receivedAt"))


def _applied(value: Any) -> Applied | None:
    if value is None:
        return None
    applied = _members(value, "applied", frozenset({"answer", "expired"}))
    if not valid_answer(applied["answer"]):
        raise _malformed("applied.answer is a revocation answer under section 5.1")
    return Applied(applied["answer"], _bool(applied["expired"], "applied.expired"))


@dataclass(frozen=True)
class Receipt:
    """A verified passport-check/v1 receipt: the gated action, the observation, the decision the rule gives (equal to
    the recorded one), and the id of the key that signed it."""

    action_name: str
    action_sha256: str
    responder_url: str
    observation: Observation
    decision: Decision
    key_id: str


def read_predicate(predicate: Any) -> tuple[str, str, str, Observation, Decision]:
    """The action name and digest, the responder URL, the observation and the recorded decision of a predicate, read
    in its exact shape; ``PassportCheckRefused`` (``passport_receipt_malformed``) for anything else."""
    p = _members(predicate, "predicate", frozenset({"action", "asked", "passport", "responder", "received", "applied",
                                                   "use", "decision"}))
    action = _members(p["action"], "action", frozenset({"name", "sha256"}))
    responder = _members(p["responder"], "responder", frozenset({"issuer", "url"}))
    use = _members(p["use"], "use", frozenset({"decidedAt", "reused", "irreversible", "irreversibleLimitS"}))
    decision = _members(p["decision"], "decision", frozenset({"outcome", "code"}))
    limit = use["irreversibleLimitS"]
    if not _count(limit) or limit > MAX_LIMIT_S:
        raise _malformed(f"use.irreversibleLimitS is an integer from 0 to {MAX_LIMIT_S}")
    if decision["outcome"] not in OUTCOMES:
        raise _malformed("decision.outcome is proceed, deny or refetch")
    received = _received(p["received"])
    decided_at = _time(use["decidedAt"], "use.decidedAt")
    if isinstance(received, Response) and received.received_at_us > decided_at:
        raise _malformed("received.receivedAt is not after use.decidedAt")
    obs = Observation(
        asked=_asked(p["asked"]), held=_held(p["passport"]), answered_by=_text(responder["issuer"], "responder.issuer"),
        received=received, applied=_applied(p["applied"]), decided_at_us=decided_at,
        reused=_bool(use["reused"], "use.reused"), irreversible=_bool(use["irreversible"], "use.irreversible"),
        irreversible_limit_s=limit)
    recorded_code = _text(decision["code"], "decision.code")  # a recorded value, compared with the derived registered code
    recorded = Decision(decision["outcome"], code=recorded_code)
    return (_text(action["name"], "action.name"), _hex64(action["sha256"], "action.sha256"),
            _text(responder["url"], "responder.url"), obs, recorded)


def verify_receipt(envelope: Any, keys: Sequence[Ed25519PublicKey], *, action_sha256: str | None = None) -> Receipt:
    """A passport-check/v1 receipt that verifies under one of ``keys`` and whose recorded decision is the one
    ``decide`` gives over its recorded observation. ``action_sha256``, when given, is the action the reader expects the
    receipt to gate. Every refusal is ``PassportCheckRefused`` with a registered code."""
    try:
        payload, signer = open_envelope(envelope, list(keys))
    except ValueError as exc:
        if str(exc) == "payload_type_unexpected":
            raise PassportCheckRefused("passport_receipt_type_unexpected") from exc
        raise PassportCheckRefused("passport_receipt_signature_unverified") from exc
    try:
        body = admitted_loads(payload)
    except (JsonRefused, ValueError) as exc:
        raise _malformed("the payload is I-JSON") from exc
    stmt = _members(body, "statement", frozenset({"_type", "subject", "predicateType", "predicate"}))
    if stmt["_type"] != STATEMENT_TYPE or not same_identifier(stmt["predicateType"], PASSPORT_CHECK):
        raise PassportCheckRefused("passport_receipt_type_unexpected")
    name, digest, url, obs, recorded = read_predicate(stmt["predicate"])
    if stmt["subject"] != [{"digest": {"sha256": digest}, "name": name}]:
        raise _malformed("the statement's one subject is the gated action")
    if action_sha256 is not None and digest != action_sha256:
        raise PassportCheckRefused("passport_receipt_action_mismatch")
    derived = decide(obs)
    if derived != recorded:
        if recorded.outcome == PROCEED and derived.outcome != PROCEED:
            raise PassportCheckRefused("passport_receipt_proceed_unsupported", derived.code)
        raise PassportCheckRefused("passport_receipt_decision_mismatch", derived.code)
    return Receipt(name, digest, url, obs, derived, signer)


# --- building a receipt ----------------------------------------------------------------------------------------------


def predicate_of(obs: Observation, *, action_name: str, action_sha256: str, responder_url: str,
                 timestamps: Mapping[str, str]) -> dict[str, Any]:
    """The passport-check/v1 predicate for an observation, with the decision ``decide`` gives. ``timestamps`` holds
    the RFC 3339 text of ``decidedAt`` and, for a response, ``receivedAt``: the record carries the caller's own
    spelling, and a reader checks that it names the instants in ``obs``."""
    held = obs.held
    received = obs.received
    decision = decide(obs)
    got: dict[str, Any]
    if isinstance(received, Unanswered):
        got = {"outcome": received.reason}
    else:
        got = {"outcome": "response", "status": received.status,
               "bodyB64": "" if not received.body else _b64(received.body),
               "cacheControl": list(received.cache_control), "age": list(received.age),
               "receivedAt": timestamps["receivedAt"]}
    pred = {
        "action": {"name": action_name, "sha256": action_sha256},
        "asked": dict(obs.asked),
        "passport": None if held is None else {"issuer": held.issuer, "subject": held.subject,
                                               "revision": held.revision, "sha256": held.sha256,
                                               "refetched": held.refetched},
        "responder": {"issuer": obs.answered_by, "url": responder_url},
        "received": got,
        "applied": None if obs.applied is None else {"answer": dict(obs.applied.answer),
                                                      "expired": obs.applied.expired},
        "use": {"decidedAt": timestamps["decidedAt"], "reused": obs.reused, "irreversible": obs.irreversible,
                "irreversibleLimitS": obs.irreversible_limit_s},
        "decision": {"outcome": decision.outcome, "code": decision.code},
    }
    _, _, _, read, _ = read_predicate(pred)
    if read != obs:
        raise _malformed("the timestamps name the observation's instants")
    return pred


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sign_receipt(signer: Any, predicate: Mapping[str, Any]) -> dict[str, Any]:
    """A DSSE envelope over the in-toto Statement of ``predicate``; its subject is the gated action."""
    action = predicate["action"]
    body = statement(action["name"], action["sha256"], PASSPORT_CHECK, dict(predicate))
    return sign_envelope(signer, canonical(body))
