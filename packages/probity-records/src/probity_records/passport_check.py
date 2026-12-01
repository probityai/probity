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

#: Why a caller has no response: its bound on waiting ran out, or nothing answered over HTTP.
UNANSWERED: Final = ("timeout", "unreachable")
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
#: RFC 9110 section 5.6.2 token and 5.6.4 quoted-string, spelled out as ASCII classes (no ``\\w`` or ``\\s``), and the
#: ``token [ "=" ( token / quoted-string ) ]`` form of a cache directive (RFC 9111 section 5.2).
_TOKEN: Final = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_QUOTED: Final = r'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*"'
_DIRECTIVE: Final = re.compile(rf"{_TOKEN}(?:={_TOKEN}|={_QUOTED})?")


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
    """The earlier answer the caller applied for this subject, with what a reader needs to judge its age: the instant
    the caller received it and the ``Cache-Control`` and ``Age`` field values that came with it. Whether it is past its
    directive is derived from these at decision time, never taken from the caller's word."""

    answer: Mapping[str, Any]
    received_at_us: int
    cache_control: tuple[str, ...] = ()
    age: tuple[str, ...] = ()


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


def _list_members(text: str) -> list[str] | None:
    """The members of an RFC 9110 section 5.6.1 comma-separated list, each without the optional white space around
    it. A comma inside a quoted-string is not a separator; empty members are dropped, as the section tells a recipient
    to do. None when a quoted-string is left open."""
    members: list[str] = []
    start = 0
    quoted = False
    escaped = False
    for at, char in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == ",":
            members.append(text[start:at])
            start = at + 1
    if quoted:
        return None
    members.append(text[start:])
    return [member.strip(_OWS) for member in members if member.strip(_OWS)]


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
    """RFC 9111 section 5.2 as Revocation Check v1 section 5.3 reads it. Field lines join into one list (RFC 9110
    section 5.3), read by its grammar: a comma inside a quoted-string does not separate, and one directive outside
    ``token [ "=" ( token / quoted-string ) ]`` makes the field one the caller cannot parse, which has no lifetime.
    Directive names compare ASCII case-insensitively. The first ``max-age`` counts; its value is 1 to 15 of the digits
    0 to 9, and any other value (quoted, signed, spaced, empty) leaves the whole field without a lifetime."""
    members = _list_members(",".join(cache_control))
    if members is None or any(not _DIRECTIVE.fullmatch(member) for member in members):
        return Freshness(None, False)
    lifetime: int | None = None
    no_store = False
    seen_max_age = False
    unparseable = False
    for directive in members:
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


def _too_old(age_us: int, limit_s: int) -> bool:
    """Section 5.3: a reused answer for an irreversible action may be no older than the limit, and with a limit of 0 the
    caller obtains an answer for that action, so no reuse passes."""
    return limit_s == 0 or age_us > limit_s * 1_000_000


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
    # The answer's age is the larger of the responder's clock and the caller's own: a responder clock set ahead, or an
    # Age it reports, never makes an answer younger than the time the caller has held it.
    if reused and obs.irreversible and _too_old(max(now - evaluated, age * 1_000_000 + resident),
                                                obs.irreversible_limit_s):
        return "passport_check_irreversible_reuse"
    return None


def _held_age_us(applied: Applied, now: int) -> int | None:
    """The retained answer's current age by its own headers (RFC 9111 section 4.2.3): ``Age`` plus the time since the
    caller received it; None when its ``Age`` is not one value of 1 to 15 digits."""
    age = _age_s(applied.age) if applied.age else 0
    return None if age is None else age * 1_000_000 + (now - applied.received_at_us)


def _expired(applied: Applied, now: int) -> bool:
    """Whether the retained answer is past its directive: no parseable lifetime, no-store or no-cache, a lifetime of 0
    or an unreadable ``Age`` (each makes it single-use, and a retained answer is a second use), or a current age that
    has reached its lifetime."""
    fresh = freshness(applied.cache_control)
    held = _held_age_us(applied, now)
    return held is None or fresh.once or held >= (fresh.lifetime_s or 0) * 1_000_000


def _merge(body: dict[str, Any], applied: Applied | None, now: int) -> tuple[dict[str, Any], bool] | str:
    """Section 5.4: the answer to apply, and whether it is the retained earlier one, or the code that denies."""
    if applied is None or applied.answer.get("subject") != body["subject"]:
        return body, False
    older = applied.answer
    expired = _expired(applied, now)
    if body["state_version"] < older["state_version"]:
        return "passport_check_superseded" if expired else (dict(older), True)
    if body["state_version"] == older["state_version"] and not expired:
        return dict(body, revoked=body["revoked"] or older["revoked"],
                    min_required_revision=max(body["min_required_revision"], older["min_required_revision"]),
                    revoked_scopes=[*older["revoked_scopes"], *body["revoked_scopes"]]), False
    return body, False


def _retained_stale(applied: Applied, answer: Mapping[str, Any], obs: Observation) -> str | None:
    """The freshness rule a retained answer that decides must meet: applying it is a reuse, so its own age, the larger
    of the responder's clock and its time held, is judged like a reused answer's."""
    now = obs.decided_at_us
    evaluated = micros(answer["evaluated_at"])
    if evaluated - now > SKEW_US:
        return "passport_check_evaluated_in_future"
    held = _held_age_us(applied, now) or 0
    if obs.irreversible and _too_old(max(now - evaluated, held), obs.irreversible_limit_s):
        return "passport_check_irreversible_reuse"
    return None


def _text_ok(value: Any) -> bool:
    return isinstance(value, str) and is_utf8_text(value) and 0 < len(value) <= MAX_TEXT


def _lines_ok(value: Any) -> bool:
    return (isinstance(value, tuple | list) and len(value) <= MAX_FIELD_LINES
            and all(isinstance(line, str) and is_utf8_text(line) and len(line.encode("utf-8")) <= MAX_FIELD_BYTES
                    for line in value))  # fmt: skip


def _asked_ok(asked: Any) -> bool:
    if not isinstance(asked, Mapping):
        return False
    return (set(asked) in ({"subject"}, {"authority", "identifier"})
            and all(_text_ok(member) for member in asked.values()))  # fmt: skip


def _held_ok(held: Any) -> bool:
    return held is None or (isinstance(held, Held) and _text_ok(held.issuer) and _text_ok(held.subject)
                            and _count(held.revision) and isinstance(held.sha256, str)
                            and _HEX64.fullmatch(held.sha256) is not None and isinstance(held.refetched, bool))  # fmt: skip


def _unanswered_ok(why: Any) -> bool:
    return why in UNANSWERED


def _received_ok(received: Any) -> bool:
    if isinstance(received, Unanswered):
        return _unanswered_ok(received.reason)
    return (isinstance(received, Response) and exact_int(received.status) and isinstance(received.body, bytes)
            and _lines_ok(received.cache_control) and _lines_ok(received.age)
            and exact_int(received.received_at_us))  # fmt: skip


def _applied_ok(applied: Any, decided_at_us: int) -> bool:
    return applied is None or (isinstance(applied, Applied) and valid_answer(applied.answer)
                               and exact_int(applied.received_at_us) and applied.received_at_us <= decided_at_us
                               and _lines_ok(applied.cache_control) and _lines_ok(applied.age))  # fmt: skip


def observation_ok(obs: Any) -> bool:
    """Whether every member of an observation is of its type and bound: what ``read_predicate`` enforces on a receipt,
    enforced on one a caller built by hand. A value outside these makes the comparisons of the rule say nothing
    (``nan``), raise, or read as another type, so ``decide`` denies before it reads any of them."""
    return (isinstance(obs, Observation) and _asked_ok(obs.asked) and _held_ok(obs.held) and _text_ok(obs.answered_by)
            and _received_ok(obs.received) and exact_int(obs.decided_at_us)
            and _applied_ok(obs.applied, obs.decided_at_us) and isinstance(obs.reused, bool)
            and isinstance(obs.irreversible, bool) and exact_int(obs.irreversible_limit_s)
            and 0 <= obs.irreversible_limit_s <= MAX_LIMIT_S)  # fmt: skip


def decide(obs: Observation) -> Decision:
    """The caller rule of Revocation Check v1 over one observation: ``proceed`` only when every condition holds,
    ``refetch`` when only the held revision is below the floor and this is not already the one refetch, otherwise
    ``deny`` with the code of the first condition that fails."""
    if not observation_ok(obs):
        return _deny("passport_check_observation_invalid")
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
    merged = _merge(body, obs.applied, obs.decided_at_us)
    if isinstance(merged, str):
        return _deny(merged)
    merged, retained = merged
    if retained and obs.applied is not None:
        stale = _retained_stale(obs.applied, merged, obs)
        if stale is not None:
            return _deny(stale)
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
    if merged["revoked"]:  # a boolean: both answers passed section 5.1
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
    if isinstance(value, dict) and set(value) == {"outcome"} and value["outcome"] in UNANSWERED:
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


def _applied(value: Any, decided_at: int) -> Applied | None:
    if value is None:
        return None
    applied = _members(value, "applied", frozenset({"answer", "receivedAt", "cacheControl", "age"}))
    if not valid_answer(applied["answer"]):
        raise _malformed("applied.answer is a revocation answer under section 5.1")
    received_at = _time(applied["receivedAt"], "applied.receivedAt")
    if received_at > decided_at:
        raise _malformed("applied.receivedAt is not after use.decidedAt")
    return Applied(applied["answer"], received_at, _lines(applied["cacheControl"], "applied.cacheControl"),
                   _lines(applied["age"], "applied.age"))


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
        received=received, applied=_applied(p["applied"], decided_at), decided_at_us=decided_at,
        reused=_bool(use["reused"], "use.reused"), irreversible=_bool(use["irreversible"], "use.irreversible"),
        irreversible_limit_s=limit)
    recorded_code = _text(decision["code"], "decision.code")  # a recorded value, compared with the derived registered code
    recorded = Decision(decision["outcome"], code=recorded_code)
    return (_text(action["name"], "action.name"), _hex64(action["sha256"], "action.sha256"),
            _text(responder["url"], "responder.url"), obs, recorded)


def _envelope_exact(envelope: Any) -> bool:
    """A DSSE envelope with exactly ``payload``, ``payloadType`` and ``signatures``, each signature entry with ``sig``
    and at most ``keyid``. ``keyid`` is unsigned and never read, so a member beyond these is a member nothing signs."""
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "payloadType", "signatures"}:
        return False
    entries = envelope["signatures"]
    return isinstance(entries, list) and all(
        isinstance(entry, dict) and "sig" in entry and set(entry) <= {"sig", "keyid"}
        and ("keyid" not in entry or isinstance(entry["keyid"], str)) for entry in entries)  # fmt: skip


def verify_receipt(envelope: Any, keys: Sequence[Ed25519PublicKey], *, action_sha256: str | None = None) -> Receipt:
    """A passport-check/v1 receipt that verifies under one of ``keys`` and whose recorded decision is the one
    ``decide`` gives over its recorded observation. ``action_sha256``, when given, is the action the reader expects the
    receipt to gate. Every refusal is ``PassportCheckRefused`` with a registered code."""
    if not _envelope_exact(envelope):
        raise PassportCheckRefused("passport_receipt_signature_unverified", "the envelope has exactly its DSSE members")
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
    the RFC 3339 text of ``decidedAt``, of ``receivedAt`` for a response and of ``appliedReceivedAt`` for an applied
    answer: the record carries the caller's own spelling, and a reader checks that it names the instants in ``obs``."""
    held = obs.held
    received = obs.received
    if obs.applied is not None and "appliedReceivedAt" not in timestamps:
        raise _malformed("timestamps hold appliedReceivedAt for an applied answer")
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
                                                      "receivedAt": timestamps["appliedReceivedAt"],
                                                      "cacheControl": list(obs.applied.cache_control),
                                                      "age": list(obs.applied.age)},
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
