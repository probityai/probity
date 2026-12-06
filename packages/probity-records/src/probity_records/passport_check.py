"""passport-check/v2: a signed record that an AI Passport revocation check happened, and the rule that decides it.

AI Passport Revocation Check v1 (1.0-draft.1, 22 Oct 2026) tells a caller to ask the issuer's responder before it acts
on a Passport and to deny on anything but a fresh, well-formed, not-revoked answer. The check leaves nothing behind: a
second party cannot tell that it ran, what it saw or whether the caller decided as the rule says. This module defines
the record that fills that gap and the one rule both sides apply.

``decide`` is the caller rule of the specification (sections 3 to 6), over an ``Observation``: what the caller saw (the
network outcome, the raw body bytes, the ``Cache-Control`` and ``Age`` field values as received, when it sent the
request, when it received the answer and when it decided), what it holds (the Passport's issuer, subject and revision),
what it asked, which issuer's responder answered, and the earlier answer it applied (which issuer gave it, its bytes and
headers as received, and when it was asked for and received). It returns ``proceed``, ``deny`` or ``refetch`` and one
code.

The rule has one owner for each fact. ``_admit`` is the only check of every member's type and bound, for a hand-built
observation and a recorded one alike; ``answer_of`` is the only reader of an answer's bytes, for the new answer and the
retained one alike; ``_judge`` is the whole of section 5.3 for whichever answer is about to be applied, and judges a
retained answer a second time at its own receipt, where the caller applied it first; ``_directives`` is the only reader
of the ``Cache-Control`` grammar.

v2 replaces v1 (never changed in place): the retained answer records its issuer and is ignored when another issuer gave
it, a retained answer the rule could not have applied when it arrived is an impossible observation, and the current age
counts the time from sending the request (RFC 9111 section 4.2.3). A v1 receipt is another type.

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

PASSPORT_CHECK: Final = identifier("agent-evidence-vectors/predicate/v2/passport-check")
STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"

#: Why a caller has no response: its bound on waiting ran out, or nothing answered over HTTP.
UNANSWERED: Final = ("timeout", "unreachable")
#: Outcomes of the caller rule.
PROCEED: Final = "proceed"
DENY: Final = "deny"
REFETCH: Final = "refetch"
OUTCOMES: Final = (PROCEED, DENY, REFETCH)

#: AI Passport v1 section 14: the clock skew a caller allows between its clock and the responder's, at most five minutes.
SKEW_US: Final = 300 * 1_000_000
#: The longest a caller may hold an answer and still apply it as the answer to the request that brought it; held longer,
#: applying it is a reuse whatever the record says. Holding is read on one clock (the caller's receipt and decision), so
#: the two-clock skew is not its bound. One second is the resolution of the irreversible limit (whole seconds) and the
#: smallest limit above 0: within it the caller's own holding never exceeds a limit above 0, and a limit of 0 keeps the
#: allowance its first use needs ("with a limit of 0, it obtains an answer for that action", section 5.3). The Age a
#: cache reports is not holding: a first use is held to the limit by it.
FIRST_USE_US: Final = 1_000_000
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
#: RFC 9110 section 5.6.2 token and 5.6.4 quoted-string, spelled out as ASCII classes (no ``\\w`` or ``\\s``).
_TOKEN: Final = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]++"
_QUOTED: Final = r'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*+"'
#: One member of an RFC 9110 section 5.6.1 list of RFC 9111 section 5.2 cache directives: optional white space, an
#: optional ``token [ "=" ( token / quoted-string ) ]``, optional white space, then a comma or the end of the field line.
#: Every quantifier is possessive, so a match never backtracks.
_MEMBER: Final = re.compile(rf"[ \t]*+(?:({_TOKEN})(?:=({_TOKEN}|{_QUOTED}))?)?[ \t]*+(?:,|\Z)")
_ENVELOPE_MEMBERS: Final = frozenset({"payload", "payloadType", "signatures"})
_ENTRY_MEMBERS: Final = frozenset({"sig", "keyid"})


class PassportCheckRefused(ValueError):
    """A receipt that is not a passport-check/v2 record this rule supports; ``code`` is the registered reason."""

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


@dataclass(frozen=True, kw_only=True)
class Response:
    """An HTTP response as received: its status, its body bytes, every ``Cache-Control`` and every ``Age`` field line
    value in the order received, the instant (microseconds since the epoch) the caller sent the request that brought it,
    and the instant it received it. Keywords only: two instants of one type must never swap places unnoticed."""

    status: int
    body: bytes
    cache_control: tuple[str, ...]
    age: tuple[str, ...]
    requested_at_us: int
    received_at_us: int


@dataclass(frozen=True)
class Unanswered:
    """No response: ``timeout`` (the caller's bound on waiting ran out) or ``unreachable`` (no HTTP response at all,
    a refused redirect to another origin included), the value the record carries as ``received.outcome``."""

    outcome: str


@dataclass(frozen=True, kw_only=True)
class Applied:
    """The earlier answer the caller applied for this subject, as it received it: the issuer whose configured responder
    gave it, the body bytes of that 200, its ``Cache-Control`` and ``Age`` field values, and the instants the caller sent
    the request for it and received it. It is read by the same parser and judged by the same freshness rule as the new
    answer; whether it is past its directive is derived, never taken on trust. Keywords only, as ``Response``."""

    issuer: str
    body: bytes
    cache_control: tuple[str, ...]
    age: tuple[str, ...]
    requested_at_us: int
    received_at_us: int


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


@dataclass(frozen=True)
class Answer:
    """A revocation answer under section 5.1, read from its bytes by ``answer_of``: every member of its type, the
    timestamp as microseconds since the epoch. The rule reads nothing else of an answer."""

    subject: str | None
    revoked: bool
    revoked_scopes: tuple[Any, ...]
    min_required_revision: int
    evaluated_at_us: int
    state_version: int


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


def answer_of(body: bytes) -> Answer | None:
    """Sections 5.1 and 5.2: the answer the bytes of a 200 carry, or None for a body that is not a valid answer (which
    the caller treats as revoked). The body is I-JSON (``admitted_loads``: no duplicate member at any depth, no
    non-finite number, no lone surrogate) and an object with every required member of its type. An absent ``revoked``
    is not false, and a ``revoked`` that is not a JSON boolean is not an answer. The body's size is bounded where the
    observation is admitted, so the parser takes no second bound."""
    try:
        value = admitted_loads(body, max_bytes=None)
    except ValueError:
        return None
    if not isinstance(value, dict) or any(member not in value for member in _REQUIRED):
        return None
    subject, revoked, scopes = value["subject"], value["revoked"], value["revoked_scopes"]
    floor, version, evaluated = value["min_required_revision"], value["state_version"], _instant(value["evaluated_at"])
    if (not (subject is None or isinstance(subject, str)) or not isinstance(revoked, bool)
            or not isinstance(scopes, list) or not _count(floor) or not _count(version) or evaluated is None):  # fmt: skip
        return None
    return Answer(subject, revoked, tuple(scopes), floor, evaluated, version)


def _directives(line: str) -> list[tuple[str, str]] | None:
    """The cache directives of one field line, as (name in ASCII lower case, argument or ''), in order; None when the
    line is not an RFC 9110 section 5.6.1 list of ``token [ "=" ( token / quoted-string ) ]``. Empty members are
    dropped, as the section tells a recipient to do; a comma inside a quoted-string is not a separator."""
    found: list[tuple[str, str]] = []
    at = 0
    while at < len(line):
        member = _MEMBER.match(line, at)
        if member is None:
            return None
        if member[1] is not None:
            found.append((ascii_lower(member[1]), member[2] or ""))
        at = member.end()
    return found


def lifetime_us(cache_control: Sequence[str]) -> int:
    """How long the caller may reuse the answer, in microseconds: the first ``max-age`` (RFC 9111 section 5.2.2.1, its
    value 1 to 15 of the digits 0 to 9 in token form), and 0, an answer applied only to the request it answered
    (section 5.3), when there is none, when the first has any other value, when ``no-store`` or ``no-cache`` is present,
    or when any field line is outside the grammar. Each field line is a list of its own (RFC 9110 section 5.3 joins
    lines only because each is one), so a quoted-string never spans two lines. Names compare ASCII case-insensitively."""
    directives: list[tuple[str, str]] = []
    for line in cache_control:
        found = _directives(line)
        if found is None:
            return 0
        directives += found
    if any(name in ("no-store", "no-cache") for name, _ in directives):
        return 0
    max_ages = [value for name, value in directives if name == "max-age"]
    if not max_ages or not _DIGITS.fullmatch(max_ages[0]):
        return 0
    return decimal(max_ages[0]) * 1_000_000


def _age_us(age: Sequence[str]) -> int | None:
    """The ``Age`` the answer came with, in microseconds: 0 when it came with none, None for anything but one field value
    of 1 to 15 of the digits 0 to 9 (RFC 9111 section 5.1: Age is one delta-seconds)."""
    if not age:
        return 0
    if len(age) != 1 or not _DIGITS.fullmatch(age[0]):
        return None
    return decimal(age[0]) * 1_000_000


def _judge(answer: Answer, got: Response | Applied, reuse: bool, now: int, limit_s: int | None) -> str | None:
    """Section 5.3 for one answer about to be applied at ``now``, received as ``got``: the code of the first rule it
    breaks, or None. ``reuse`` is whether this application is a reuse; ``limit_s`` is the organisation's limit when the
    action is irreversible, else None. The same function judges the new answer and a retained one, so no rule holds for
    one and not the other."""
    upstream = _age_us(got.age)
    if upstream is None:
        return "passport_check_age_invalid"
    # RFC 9111 section 4.2.3: Age is read relative to when the request was sent, so the corrected_age_value (Age plus
    # the response delay) is the corrected_initial_age, and the current age adds the time resident since the receipt.
    # Date and apparent_age are not read: Date is the responder's clock, which on a first use cannot be told from skew.
    delay = got.received_at_us - got.requested_at_us
    initial = upstream + delay
    current = initial + now - got.received_at_us
    lifetime = lifetime_us(got.cache_control)
    if lifetime == 0:
        if reuse:
            return "passport_check_not_reusable"  # applied once, to the request it answered
        if got.age:
            return "passport_check_stale"  # RFC 9111 section 5.1: a cache served an answer no cache may serve
    elif current >= lifetime:
        return "passport_check_stale"  # RFC 9111 section 4.2: the current age reached the lifetime
    if now - answer.evaluated_at_us > lifetime + SKEW_US:
        return "passport_check_stale"
    # Skew is a relation between two clocks, judged where they met: the answer's receipt. Holding it never brings it in.
    if answer.evaluated_at_us - got.received_at_us > SKEW_US:
        return "passport_check_evaluated_in_future"
    # A reused answer for an irreversible action is no older than the limit, and with a limit of 0 none is reused. Its
    # age is the larger of the responder's clock and the caller's own: a responder clock set ahead, an Age, or the time
    # the caller held it never makes the answer younger.
    if reuse and limit_s is not None and (limit_s == 0 or max(now - answer.evaluated_at_us, current) > limit_s * 1_000_000):
        return "passport_check_irreversible_reuse"
    # A first use for an irreversible action is held to the limit by the Age a cache reports: section 5.3 computes
    # freshness per RFC 9111 "including Age", and a cache that served a stored answer reused it. Its own holding, at
    # most FIRST_USE_US, is the one quantity the section excuses, so ``Age: 0`` (under a second) passes a limit of 0.
    # So is the response delay: the caller's own wait to obtain an answer for this action, which a limit of 0 must allow.
    # A missing Age is 0 (RFC 9111 section 4.2.3); a malformed one was refused above, before any limit reads it.
    if not reuse and limit_s is not None and upstream > limit_s * 1_000_000:
        return "passport_check_irreversible_reuse"
    return None


@dataclass(frozen=True)
class _Retained:
    """The earlier answer the caller applied, as admitted: its parsed answer and how it was received."""

    answer: Answer
    got: Applied


@dataclass(frozen=True)
class _Admitted:
    """An observation every member of which is of its type and bound, and its retained answer parsed (None when the
    caller applied none)."""

    retained: _Retained | None


def _text_ok(value: Any) -> bool:
    return is_utf8_text(value) and 0 < len(value) <= MAX_TEXT


def _lines_ok(value: Any) -> bool:
    return (isinstance(value, tuple) and len(value) <= MAX_FIELD_LINES
            and all(is_utf8_text(line) and len(line.encode("utf-8")) <= MAX_FIELD_BYTES for line in value))  # fmt: skip


def _got_ok(got: Response | Applied, decided_at_us: int) -> bool:
    """The members a response and a retained answer share: bytes within the bound, field lines within theirs, an
    instant of receipt that is not after the decision (a caller cannot apply what it has not received), and an instant
    of request that is not after the receipt (a negative response delay would make an answer younger than its Age)."""
    return (isinstance(got.body, bytes) and len(got.body) <= MAX_BODY_BYTES and _lines_ok(got.cache_control)
            and _lines_ok(got.age) and exact_int(got.received_at_us) and got.received_at_us <= decided_at_us
            and exact_int(got.requested_at_us) and got.requested_at_us <= got.received_at_us)  # fmt: skip


def _asked_ok(asked: Any) -> bool:
    return (isinstance(asked, Mapping) and set(asked) in ({"subject"}, {"authority", "identifier"})
            and all(_text_ok(member) for member in asked.values()))  # fmt: skip


def _held_ok(held: Any) -> bool:
    return held is None or (isinstance(held, Held) and _text_ok(held.issuer) and _text_ok(held.subject)
                            and _count(held.revision) and isinstance(held.sha256, str)
                            and _HEX64.fullmatch(held.sha256) is not None and isinstance(held.refetched, bool))  # fmt: skip


def _received_ok(received: Any, decided_at_us: int) -> bool:
    if isinstance(received, Unanswered):
        return received.outcome in UNANSWERED
    return (isinstance(received, Response) and exact_int(received.status) and 100 <= received.status <= 599
            and _got_ok(received, decided_at_us))  # fmt: skip


def _admit(obs: Any) -> _Admitted | None:
    """The one check of an observation's members, for one a caller built by hand and one a receipt recorded: every
    member of its type and bound, and the retained answer a section 5.1 answer that the rule could have applied when it
    arrived. A value outside these makes the rule's comparisons say nothing (``nan``), raise, or read as another type, so
    nothing reads an observation that fails it. The retained answer was applied once, so ``_judge`` passed it as a first
    use at its own receipt; one it fails there (stale, unreadable or beyond the skew on arrival) no caller applied, and
    recording it is an impossible observation. A revoked answer passes: applying it was a deny, which is possible."""
    if not (isinstance(obs, Observation) and exact_int(obs.decided_at_us) and _asked_ok(obs.asked)
            and _held_ok(obs.held) and _text_ok(obs.answered_by) and _received_ok(obs.received, obs.decided_at_us)
            and isinstance(obs.reused, bool) and isinstance(obs.irreversible, bool)
            and exact_int(obs.irreversible_limit_s) and 0 <= obs.irreversible_limit_s <= MAX_LIMIT_S):  # fmt: skip
        return None
    applied = obs.applied
    if applied is None:
        return _Admitted(None)
    if not isinstance(applied, Applied) or not _text_ok(applied.issuer) or not _got_ok(applied, obs.decided_at_us):
        return None
    retained = answer_of(applied.body)
    if retained is None or _judge(retained, applied, False, applied.received_at_us, None) is not None:
        return None
    return _Admitted(_Retained(retained, applied))


def observation_ok(obs: Any) -> bool:
    """Whether ``decide`` reads this observation: every member of its type and bound (``_admit``). A receipt whose
    recorded observation fails this is malformed."""
    return _admit(obs) is not None


def _apply(answer: Answer, retained: _Retained | None, obs: Observation) -> Answer | str:
    """Section 5.4: the answer to apply, given the new one and the retained one, or the code that denies. The retained
    answer counts only for the same subject from the same issuer: section 5.1 makes a subject the issuer's opaque
    identifier and section 5.4 orders state_version per subject at one responder, so another issuer's answer is about
    another subject and is ignored, compared by exact code points as the new answer's issuer is. With no Passport held
    the answering issuer is the only one, so the comparison is with it. The retained answer is within its directive
    when section 5.3 lets it be reused now. A lower
    new answer is discarded: the retained one decides, as a reuse held to the irreversible limit, or the caller denies
    when it is past its directive. Equal versions within the directive merge to the more restrictive; in a merge the
    retained answer can only restrict, so the proceed rests on the new answer, which was judged already."""
    if retained is None or retained.answer.subject != answer.subject:
        return answer
    if retained.got.issuer != obs.answered_by:
        return answer
    older = retained.answer
    now = obs.decided_at_us
    within = _judge(older, retained.got, True, now, None) is None
    if answer.state_version < older.state_version:
        if not within:
            return "passport_check_superseded"
        limit = obs.irreversible_limit_s if obs.irreversible else None
        return _judge(older, retained.got, True, now, limit) or older
    if answer.state_version == older.state_version and within:
        return Answer(answer.subject, answer.revoked or older.revoked, older.revoked_scopes + answer.revoked_scopes,
                      max(answer.min_required_revision, older.min_required_revision), answer.evaluated_at_us,
                      answer.state_version)
    return answer


def decide(obs: Observation) -> Decision:
    """The caller rule of Revocation Check v1 over one observation: ``proceed`` only when every condition holds,
    ``refetch`` when only the held revision is below the floor and this is not already the one refetch, otherwise
    ``deny`` with the code of the first condition that fails."""
    admitted = _admit(obs)
    if admitted is None:
        return _deny("passport_check_observation_invalid")
    received = obs.received
    if isinstance(received, Unanswered):
        return _deny("passport_check_unanswered")
    if received.status != 200:
        return _deny("passport_check_status_not_ok")  # section 5.2: listed or not
    answer = answer_of(received.body)
    if answer is None:
        return _deny("passport_check_body_invalid")  # duplicate members, non-finite numbers, a member of another type
    now = obs.decided_at_us
    reuse = obs.reused or now - received.received_at_us > FIRST_USE_US
    stale = _judge(answer, received, reuse, now, obs.irreversible_limit_s if obs.irreversible else None)
    if stale is not None:
        return _deny(stale)
    if answer.subject is None:
        return _deny("passport_check_identity_unresolved")  # unresolved, ambiguous or withdrawn binding
    if "subject" in obs.asked and answer.subject != obs.asked["subject"]:
        return _deny("passport_check_subject_mismatch")
    held = obs.held
    if held is not None and obs.answered_by != held.issuer:
        return _deny("passport_check_issuer_mismatch")
    if held is not None and answer.subject != held.subject:
        return _deny("passport_check_subject_mismatch")
    applied = _apply(answer, admitted.retained, obs)
    if isinstance(applied, str):
        return _deny(applied)
    if applied.revoked:
        return _deny("passport_check_revoked")
    if applied.revoked_scopes:
        return _deny("passport_check_scope_entry")  # section 6.2: v1 defines no entry type
    if held is not None and held.revision < applied.min_required_revision:
        if held.refetched:
            return _deny("passport_check_revision_withdrawn")
        return Decision(REFETCH, code="passport_check_revision_below_floor")
    return Decision(PROCEED, code="ok")


# --- the record ------------------------------------------------------------------------------------------------------


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _text_ok(value):
        raise _malformed(f"{what} is text of 1 to {MAX_TEXT} characters")
    return value


def _hex64(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise _malformed(f"{what} is 64 lowercase hex digits")
    return value


def _members(value: Any, what: str, members: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != members:
        raise _malformed(f"{what} has exactly the members of passport-check/v2")
    return value


def _time(value: Any, what: str) -> int:
    instant = _instant(value)
    if instant is None:
        raise _malformed(f"{what} is an RFC 3339 date-time with an offset")
    return instant


def _bytes(value: Any, what: str) -> bytes:
    try:
        return unb64(value)
    except ValueError as exc:
        raise _malformed(f"{what} is canonical base64") from exc


def _lines(value: Any) -> Any:
    """A recorded list of field values as the tuple an observation holds; any other value is left for ``_admit``."""
    return tuple(value) if isinstance(value, list) else value


def _held(value: Any) -> Held | None:
    if value is None:
        return None
    return Held(**_members(value, "passport", frozenset({"issuer", "subject", "revision", "sha256", "refetched"})))


def _received(value: Any) -> Response | Unanswered:
    if isinstance(value, dict) and set(value) == {"outcome"}:
        return Unanswered(value["outcome"])
    got = _members(value, "received", frozenset({"outcome", "status", "bodyB64", "cacheControl", "age", "requestedAt",
                                                 "receivedAt"}))
    if got["outcome"] != "response":
        raise _malformed("received.outcome is response, timeout or unreachable")
    return Response(status=got["status"], body=_bytes(got["bodyB64"], "received.bodyB64"),
                    cache_control=_lines(got["cacheControl"]), age=_lines(got["age"]),
                    requested_at_us=_time(got["requestedAt"], "received.requestedAt"),
                    received_at_us=_time(got["receivedAt"], "received.receivedAt"))


def _applied(value: Any) -> Applied | None:
    if value is None:
        return None
    got = _members(value, "applied", frozenset({"issuer", "bodyB64", "cacheControl", "age", "requestedAt",
                                                "receivedAt"}))
    return Applied(issuer=got["issuer"], body=_bytes(got["bodyB64"], "applied.bodyB64"),
                   cache_control=_lines(got["cacheControl"]), age=_lines(got["age"]),
                   requested_at_us=_time(got["requestedAt"], "applied.requestedAt"),
                   received_at_us=_time(got["receivedAt"], "applied.receivedAt"))


@dataclass(frozen=True)
class Receipt:
    """A verified passport-check/v2 receipt: the gated action, the observation, the decision the rule gives (equal to
    the recorded one), and the id of the key that signed it."""

    action_name: str
    action_sha256: str
    responder_url: str
    observation: Observation
    decision: Decision
    key_id: str


def read_predicate(predicate: Any) -> tuple[str, str, str, Observation, Decision]:
    """The action name and digest, the responder URL, the observation and the recorded decision of a predicate;
    ``PassportCheckRefused`` (``passport_receipt_malformed``) for anything else. This reads the record's syntax only
    (exact members, base64, RFC 3339 text, the outcome literals); the observation's types and bounds are ``_admit``'s,
    the one check ``decide`` applies, so a receipt is malformed exactly when ``decide`` would not read its observation."""
    p = _members(predicate, "predicate", frozenset({"action", "asked", "passport", "responder", "received", "applied",
                                                   "use", "decision"}))
    action = _members(p["action"], "action", frozenset({"name", "sha256"}))
    responder = _members(p["responder"], "responder", frozenset({"issuer", "url"}))
    use = _members(p["use"], "use", frozenset({"decidedAt", "reused", "irreversible", "irreversibleLimitS"}))
    decision = _members(p["decision"], "decision", frozenset({"outcome", "code"}))
    if decision["outcome"] not in OUTCOMES:
        raise _malformed("decision.outcome is proceed, deny or refetch")
    obs = Observation(
        asked=p["asked"], held=_held(p["passport"]), answered_by=responder["issuer"], received=_received(p["received"]),
        applied=_applied(p["applied"]), decided_at_us=_time(use["decidedAt"], "use.decidedAt"), reused=use["reused"],
        irreversible=use["irreversible"], irreversible_limit_s=use["irreversibleLimitS"])
    if not observation_ok(obs):
        raise _malformed("the recorded observation is outside the types and bounds of passport-check/v2")
    recorded_code = _text(decision["code"], "decision.code")  # a recorded value, compared with the derived registered code
    recorded = Decision(decision["outcome"], code=recorded_code)
    return (_text(action["name"], "action.name"), _hex64(action["sha256"], "action.sha256"),
            _text(responder["url"], "responder.url"), obs, recorded)


def _only_dsse_members(envelope: Any) -> bool:
    """No member a signature does not cover: the envelope has no member beyond ``payload``, ``payloadType`` and
    ``signatures``, and each signature entry is an object with none beyond ``sig`` and a text ``keyid`` (unsigned and
    never read). The shared DSSE reader checks that the members it needs are present; this, that there are no others."""
    if not isinstance(envelope, dict) or not set(envelope) <= _ENVELOPE_MEMBERS:
        return False
    entries = envelope.get("signatures")
    return not isinstance(entries, list) or all(
        isinstance(entry, dict) and set(entry) <= _ENTRY_MEMBERS and isinstance(entry.get("keyid", ""), str)
        for entry in entries)  # fmt: skip


def verify_receipt(envelope: Any, keys: Sequence[Ed25519PublicKey], *, action_sha256: str | None = None) -> Receipt:
    """A passport-check/v2 receipt that verifies under one of ``keys`` and whose recorded decision is the one
    ``decide`` gives over its recorded observation. ``action_sha256``, when given, is the action the reader expects the
    receipt to gate. Every refusal is ``PassportCheckRefused`` with a registered code."""
    if not _only_dsse_members(envelope):
        raise PassportCheckRefused("passport_receipt_signature_unverified", "a member DSSE does not define")
    try:
        payload, signer = open_envelope(envelope, list(keys))
    except ValueError as exc:
        if str(exc) == "payload_type_unexpected":
            raise PassportCheckRefused("passport_receipt_type_unexpected") from exc
        raise PassportCheckRefused("passport_receipt_signature_unverified") from exc
    try:
        body = admitted_loads(payload)
    except ValueError as exc:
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


def _stamp(timestamps: Mapping[str, str], name: str) -> str:
    if name not in timestamps:
        raise _malformed(f"timestamps hold {name}")
    return timestamps[name]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def predicate_of(obs: Observation, *, action_name: str, action_sha256: str, responder_url: str,
                 timestamps: Mapping[str, str]) -> dict[str, Any]:
    """The passport-check/v2 predicate for an observation, with the decision ``decide`` gives. ``timestamps`` holds
    the RFC 3339 text of ``decidedAt``, of ``requestedAt`` and ``receivedAt`` for a response, and of
    ``appliedRequestedAt`` and ``appliedReceivedAt`` for an applied answer: the record carries the caller's own
    spelling, and a reader checks that it names the instants in ``obs``.
    Only an observation ``decide`` reads is recorded."""
    if not observation_ok(obs):
        raise _malformed("the observation is outside the types and bounds of passport-check/v2")
    received = obs.received
    applied = obs.applied
    got: dict[str, Any]
    if isinstance(received, Unanswered):
        got = {"outcome": received.outcome}
    else:
        got = {"outcome": "response", "status": received.status, "bodyB64": _b64(received.body),
               "cacheControl": list(received.cache_control), "age": list(received.age),
               "requestedAt": _stamp(timestamps, "requestedAt"), "receivedAt": _stamp(timestamps, "receivedAt")}
    held = obs.held
    decision = decide(obs)
    pred = {
        "action": {"name": action_name, "sha256": action_sha256},
        "asked": dict(obs.asked),
        "passport": None if held is None else {"issuer": held.issuer, "subject": held.subject,
                                               "revision": held.revision, "sha256": held.sha256,
                                               "refetched": held.refetched},
        "responder": {"issuer": obs.answered_by, "url": responder_url},
        "received": got,
        "applied": None if applied is None else {"issuer": applied.issuer, "bodyB64": _b64(applied.body),
                                                  "cacheControl": list(applied.cache_control),
                                                  "age": list(applied.age),
                                                  "requestedAt": _stamp(timestamps, "appliedRequestedAt"),
                                                  "receivedAt": _stamp(timestamps, "appliedReceivedAt")},
        "use": {"decidedAt": _stamp(timestamps, "decidedAt"), "reused": obs.reused, "irreversible": obs.irreversible,
                "irreversibleLimitS": obs.irreversible_limit_s},
        "decision": {"outcome": decision.outcome, "code": decision.code},
    }
    _, _, _, read, _ = read_predicate(pred)
    if read != obs:
        raise _malformed("the timestamps name the observation's instants")
    return pred


def sign_receipt(signer: Any, predicate: Mapping[str, Any]) -> dict[str, Any]:
    """A DSSE envelope over the in-toto Statement of ``predicate``; its subject is the gated action."""
    action = predicate["action"]
    body = statement(action["name"], action["sha256"], PASSPORT_CHECK, dict(predicate))
    return sign_envelope(signer, canonical(body))
