"""Conformance vectors for passport-check/v2 receipts (``passport_check``).

Each vector is ``{"id", "description", "input", "expected"}``. ``input`` is ``{"envelope", "keys", "action_sha256"}``:
the DSSE envelope as a JSON value, the base64 raw Ed25519 keys the reader trusts, and the action the reader expects the
receipt to gate (null when it expects none). ``expected`` is ``{"verdict": "pass", "outcome", "code"}`` for a receipt
the reader accepts, with the decision it carries, or ``{"verdict": "fail", "failures": [code]}``.

The expectations are declared here, one per vector, from the caller rule of AI Passport Revocation Check v1; they are
never read back from the verifier. The key derives from a fixed seed and every time is fixed, so the file is
byte-identical on every run. Write it with ``python -m probity_records.passport_check_vectors <path>``.
"""

from __future__ import annotations

import base64
import json
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .core import Signer, canonical, sha256_hex, sign_envelope, statement
from .grants import micros
from .passport_check import (
    PASSPORT_CHECK,
    Applied,
    Held,
    Observation,
    Response,
    Unanswered,
    predicate_of,
    sign_receipt,
)

ISSUER = "https://issuer.example.com"
SUBJECT = "7a1f3c9e5b2d4e8f9a0b1c2d3e4f5a6b"
NOW = "2026-10-15T14:03:11Z"
URL = "https://issuer.example.com/revocation"
ACTION = "tool:payments.refund"
ACTION_SHA = sha256_hex(b"refund invoice 19, 25.00 USD")
PASSPORT_SHA = sha256_hex(b"the held passport's JCS bytes")
SIGNER = Signer(Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
OTHER = Signer(Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))


def _key(signer: Signer) -> str:
    return base64.b64encode(signer.public.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")


def answer(**changes: Any) -> dict[str, Any]:
    body = {"subject": SUBJECT, "revoked": False, "revoked_scopes": [], "min_required_revision": 1,
            "evaluated_at": NOW, "state_version": 12}
    body.update(changes)
    return body


def _at(text: str) -> int:
    return micros(text)


def _rfc3339(us: int) -> str:
    """The RFC 3339 text in UTC of an instant in microseconds since the epoch, with a fraction only when it has one."""
    from datetime import UTC, datetime, timedelta

    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=us)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ" if moment.microsecond else "%Y-%m-%dT%H:%M:%SZ")


def observation(body: bytes | None = None, *, status: int = 200, cache: tuple[str, ...] = ("max-age=60",),
                age: tuple[str, ...] = (), requested: str | None = None, received: str = NOW, decided: str = NOW,
                reused: bool = False, irreversible: bool = False, limit: int = 5, revision: int = 3,
                refetched: bool = False, answered_by: str = ISSUER, asked: Mapping[str, str] | None = None,
                applied: Applied | None = None,
                unanswered: str | None = None) -> tuple[Observation, dict[str, str]]:
    """An observation and the timestamps its record spells, from the vectors' defaults. The request is sent at the
    receipt unless ``requested`` says otherwise (no round trip). The applied answer's stamps are derived from its own
    instants."""
    raw = json.dumps(answer()).encode() if body is None else body
    sent = received if requested is None else requested
    got: Response | Unanswered = (Unanswered(unanswered) if unanswered is not None
                                  else Response(status=status, body=raw, cache_control=cache, age=age,
                                                requested_at_us=_at(sent), received_at_us=_at(received)))
    held = Held(ISSUER, SUBJECT, revision, PASSPORT_SHA, refetched)
    obs = Observation(asked={"subject": SUBJECT} if asked is None else asked, held=held, answered_by=answered_by,
                      received=got, applied=applied, decided_at_us=_at(decided), reused=reused,
                      irreversible=irreversible, irreversible_limit_s=limit)
    stamps = {"decidedAt": decided}
    if unanswered is None:
        stamps |= {"requestedAt": sent, "receivedAt": received}
    if applied is not None:
        stamps |= {"appliedRequestedAt": _rfc3339(applied.requested_at_us),
                   "appliedReceivedAt": _rfc3339(applied.received_at_us)}
    return obs, stamps


def retained(earlier: dict[str, Any], *, received: str = NOW, requested: str | None = None,
             cache: tuple[str, ...] = ("max-age=3600",), age: tuple[str, ...] = (), issuer: str = ISSUER) -> Applied:
    """The earlier answer the caller applied: its body bytes from ``issuer``'s responder, asked for at ``requested``
    (the receipt unless given) and received at ``received`` with these field values."""
    return Applied(issuer=issuer, body=json.dumps(earlier).encode(), cache_control=cache, age=age,
                   requested_at_us=_at(received if requested is None else requested), received_at_us=_at(received))


def predicate(obs_stamps: tuple[Observation, dict[str, str]], **decision: str) -> dict[str, Any]:
    obs, stamps = obs_stamps
    pred = predicate_of(obs, action_name=ACTION, action_sha256=ACTION_SHA, responder_url=URL, timestamps=stamps)
    if decision:
        pred["decision"] = dict(pred["decision"], **decision)
    return pred


def envelope(pred: dict[str, Any], signer: Signer = SIGNER) -> dict[str, Any]:
    return sign_receipt(signer, pred)


def envelope_extra(env: dict[str, Any]) -> dict[str, Any]:
    return dict(env, extra="x")


def raw_envelope(body: dict[str, Any], signer: Signer = SIGNER) -> dict[str, Any]:
    return sign_envelope(signer, canonical(body))


def _pass(outcome: str, code: str) -> dict[str, Any]:
    return {"verdict": "pass", "outcome": outcome, "code": code}


def _fail(code: str) -> dict[str, Any]:
    return {"verdict": "fail", "failures": [code]}


def _case(vid: str, description: str, env: dict[str, Any], expected: dict[str, Any], *,
          keys: tuple[Signer, ...] = (SIGNER,), action: str | None = ACTION_SHA) -> dict[str, Any]:
    return {"id": vid, "description": description,
            "input": {"envelope": env, "keys": [_key(k) for k in keys], "action_sha256": action},
            "expected": expected}


def _with(pred: dict[str, Any], path: tuple[str, ...], value: Any) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(json.dumps(pred))
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return out


def _without(pred: dict[str, Any], path: tuple[str, ...]) -> dict[str, Any]:
    out = _with(pred, path, None)
    node = out
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return out


def _b64_answer(body: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(body).encode()).decode("ascii")


PROCEED_OK = ("proceed", "ok")
LATER = "2026-10-15T14:03:41Z"  # 30 s after NOW
TEN_MIN = "2026-10-15T14:13:11Z"
EARLIER = "2026-10-15T13:03:11Z"  # one hour before NOW
OTHER_ISSUER = "https://other-issuer.example.com"
#: passport-check/v1, which v2 replaces: a receipt under it is another type.
PASSPORT_CHECK_V1 = PASSPORT_CHECK.replace("/predicate/v2/", "/predicate/v1/")


def vectors() -> list[dict[str, Any]]:
    fresh = predicate(observation())
    dup = b'{"subject":"' + SUBJECT.encode() + (b'","revoked":true,"revoked":false,"revoked_scopes":[],'
                                                 b'"min_required_revision":1,"evaluated_at":"' + NOW.encode()
                                                 + b'","state_version":12}')
    revoked13 = answer(revoked=True, state_version=13, reason="withdrawn_by_operator")
    #: The same answer evaluated when it was received, an hour ago: fresh then under max-age=60, past it now.
    revoked13_earlier = dict(revoked13, evaluated_at=EARLIER)
    lower_revoked = json.dumps(answer(state_version=12, revoked=True)).encode()
    e6_other = predicate(observation(lower_revoked, applied=retained(answer(state_version=13), issuer=OTHER_ISSUER)))
    e6_same = predicate(observation(lower_revoked, applied=retained(answer(state_version=13))))
    e1_edge = predicate(observation(json.dumps(answer(state_version=13)).encode(),
                                    applied=retained(dict(revoked13, evaluated_at="2026-10-15T14:08:11Z"))))
    cases: list[Callable[[], dict[str, Any]]] = [
        lambda: _case("PC-01", "a fresh not-revoked answer for the held Passport: proceed", envelope(fresh),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-02", "503 recorded as deny", envelope(predicate(observation(b"", status=503))),
                      _pass("deny", "passport_check_status_not_ok")),
        lambda: _case("PC-03", "503 recorded as proceed: the decision does not follow from the evidence",
                      envelope(predicate(observation(b"", status=503), outcome="proceed", code="ok")),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-04", "a body with revoked twice, true then false, recorded as proceed",
                      envelope(predicate(observation(dup), outcome="proceed", code="ok")),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-05", "max-age=60 but evaluated_at ten minutes before the decision, recorded as proceed",
                      envelope(predicate(observation(received=TEN_MIN, decided=TEN_MIN), outcome="proceed",
                                         code="ok")),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-06", "an answer with no Cache-Control reused 30 s later, recorded as proceed",
                      envelope(predicate(observation(cache=(), decided=LATER, reused=True), outcome="proceed",
                                         code="ok")),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-07", "Age 120 against max-age=60: stale on arrival", envelope(predicate(observation(
                      age=("120",)))), _pass("deny", "passport_check_stale")),
        lambda: _case("PC-08", "the floor is above the held revision: refetch", envelope(predicate(observation(
                      json.dumps(answer(min_required_revision=5, state_version=14,
                                        reason="revision_withdrawn")).encode()))),
                      _pass("refetch", "passport_check_revision_below_floor")),
        lambda: _case("PC-09", "the floor is above the held revision, recorded as proceed",
                      envelope(predicate(observation(json.dumps(answer(min_required_revision=5)).encode()),
                                         outcome="proceed", code="ok")),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-10", "the answer came from another issuer's responder",
                      envelope(predicate(observation(answered_by="https://other-issuer.example.com"))),
                      _pass("deny", "passport_check_issuer_mismatch")),
        lambda: _case("PC-11", "an unrecognized revoked_scopes entry revokes the whole subject",
                      envelope(predicate(observation(json.dumps(answer(revoked_scopes=[{"tool": "refund"}])
                                                                ).encode()))),
                      _pass("deny", "passport_check_scope_entry")),
        lambda: _case("PC-12", "revoked is the string false", envelope(predicate(observation(
                      json.dumps(answer(revoked="false")).encode()))), _pass("deny", "passport_check_body_invalid")),
        lambda: _case("PC-13", "no response before the caller's bound", envelope(predicate(observation(
                      unanswered="timeout"))), _pass("deny", "passport_check_unanswered")),
        lambda: _case("PC-14", "signed by a key the reader does not trust", envelope(fresh, OTHER),
                      _fail("passport_receipt_signature_unverified")),
        lambda: _case("PC-15", "the predicate carries a member passport-check/v2 does not define",
                      envelope(dict(fresh, reputation=5)), _fail("passport_receipt_malformed")),
        lambda: _case("PC-16", "the statement's subject is not the action the predicate records",
                      raw_envelope(statement(ACTION, "ab" * 32, PASSPORT_CHECK, fresh)),
                      _fail("passport_receipt_malformed")),
        lambda: _case("PC-17", "received after the caller decided",
                      envelope(_with(fresh, ("received", "receivedAt"), LATER)), _fail("passport_receipt_malformed")),
        lambda: _case("PC-18", "a deny recorded with another code than the rule's",
                      envelope(predicate(observation(b"", status=503), code="passport_check_revoked")),
                      _fail("passport_receipt_decision_mismatch")),
        lambda: _case("PC-19", "deny recorded over an answer the rule proceeds on",
                      envelope(predicate(observation(), outcome="deny", code="passport_check_revoked")),
                      _fail("passport_receipt_decision_mismatch")),
        lambda: _case("PC-20", "an irreversible action reuses an answer 30 s after evaluation",
                      envelope(predicate(observation(decided=LATER, reused=True, irreversible=True))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-21", "directive names are case-insensitive: MAX-AGE=60 reused 30 s later",
                      envelope(predicate(observation(cache=("MAX-AGE=60",), decided=LATER, reused=True))),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-22", "max-age = 60 with spaces is no lifetime: not reusable",
                      envelope(predicate(observation(cache=("max-age = 60",), decided=LATER, reused=True))),
                      _pass("deny", "passport_check_not_reusable")),
        lambda: _case("PC-23", "of two max-age directives the first counts: max-age=60, max-age=3600 reused at "
                               "ten minutes",
                      envelope(predicate(observation(cache=("max-age=60", "max-age=3600"), decided=TEN_MIN,
                                                     reused=True))),
                      _pass("deny", "passport_check_stale")),
        lambda: _case("PC-24", "two Age field lines", envelope(predicate(observation(age=("0", "0")))),
                      _pass("deny", "passport_check_age_invalid")),
        lambda: _case("PC-25", "Age with a sign", envelope(predicate(observation(age=("+5",)))),
                      _pass("deny", "passport_check_age_invalid")),
        lambda: _case("PC-26", "min_required_revision is the boolean true", envelope(predicate(observation(
                      json.dumps(answer(min_required_revision=True)).encode()))),
                      _pass("deny", "passport_check_body_invalid")),
        lambda: _case("PC-27", "state_version 2**53, beyond the integers both readers hold exactly",
                      envelope(predicate(observation(json.dumps(answer(state_version=2**53)).encode()))),
                      _pass("deny", "passport_check_body_invalid")),
        lambda: _case("PC-28", "equal state_version: the applied answer is revoked, the new one is not",
                      envelope(predicate(observation(json.dumps(answer(state_version=13)).encode(),
                                                     applied=retained(revoked13)))),
                      _pass("deny", "passport_check_revoked")),
        lambda: _case("PC-29", "an older answer after a newer one that is past its directive",
                      envelope(predicate(observation(applied=retained(revoked13_earlier, cache=("max-age=60",),
                                                                      received=EARLIER)))),
                      _pass("deny", "passport_check_superseded")),
        lambda: _case("PC-30", "another predicate type", raw_envelope(statement(
                      ACTION, ACTION_SHA, PASSPORT_CHECK.replace("passport-check", "passport-chek"), fresh)),
                      _fail("passport_receipt_type_unexpected")),
        lambda: _case("PC-31", "evaluated_at with an offset names the same instant",
                      envelope(predicate(observation(json.dumps(answer(evaluated_at="2026-10-15T16:03:11+02:00")
                                                                ).encode()))),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-32", "evaluated_at six minutes after the decision",
                      envelope(predicate(observation(json.dumps(answer(evaluated_at="2026-10-15T14:09:11Z")
                                                                ).encode()))),
                      _pass("deny", "passport_check_evaluated_in_future")),
        lambda: _case("PC-33", "an answer with no Cache-Control applied ten minutes after it arrived, recorded "
                               "as not reused: it is a reuse",
                      envelope(predicate(observation(cache=(), received=NOW, decided=TEN_MIN))),
                      _pass("deny", "passport_check_not_reusable")),
        lambda: _case("PC-34", "after its one refetch the held revision is still below the floor",
                      envelope(predicate(observation(json.dumps(answer(min_required_revision=5)).encode(),
                                                     refetched=True))),
                      _pass("deny", "passport_check_revision_withdrawn")),
        lambda: _case("PC-35", "a receipt for another action than the one the reader expects", envelope(fresh),
                      _fail("passport_receipt_action_mismatch"), action="cd" * 32),
        lambda: _case("PC-36", "an answer with no Cache-Control, just received, Age absent: applied once",
                      envelope(predicate(observation(cache=()))), _pass(*PROCEED_OK)),
        lambda: _case("PC-37", "an irreversible action reuses an answer with a limit of 0: it obtains a new one",
                      envelope(predicate(observation(reused=True, irreversible=True, limit=0))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-38", "an irreversible action reuses an answer whose evaluated_at is 290 s ahead, held 200 s, "
                               "limit 5 s",
                      envelope(predicate(observation(json.dumps(answer(evaluated_at="2026-10-15T14:08:01Z")).encode(),
                                                     cache=("max-age=600",), decided="2026-10-15T14:06:31Z",
                                                     reused=True, irreversible=True))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-39", "an irreversible action reuses an answer whose Age is 200, one second after receipt",
                      envelope(predicate(observation(cache=("max-age=600",), age=("200",), decided="2026-10-15T14:03:12Z",
                                                     reused=True, irreversible=True))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-40", "a lower state_version answer replaced by a retained one 60 s old, irreversible, "
                               "limit 5 s",
                      envelope(predicate(observation(json.dumps(answer(state_version=12)).encode(), irreversible=True,
                                                     applied=retained(answer(state_version=13,
                                                                             evaluated_at="2026-10-15T14:02:11Z"))))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-41", "a retained answer received an hour ago under max-age=60 is past its directive: its "
                               "headers say so, so a newer one that is lower is superseded, recorded as proceed",
                      envelope(_with(predicate(observation(applied=retained(revoked13_earlier, cache=("max-age=60",),
                                                                            received=EARLIER))),
                                     ("decision",), {"outcome": "proceed", "code": "ok"})),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-42", "a Cache-Control with a quoted comma: max-age inside the quoted-string is not a "
                               "directive and the first real max-age counts",
                      envelope(predicate(observation(cache=('ext=", max-age=9999 ,", max-age=5',), age=("100",),
                                                     decided=NOW))),
                      _pass("deny", "passport_check_stale")),
        lambda: _case("PC-43", "an envelope with a member DSSE does not define",
                      envelope_extra(envelope(fresh)), _fail("passport_receipt_signature_unverified")),
        lambda: _case("PC-44", "an irreversible action, limit 1 s, on an answer held 2 s and recorded as a first use: "
                               "held more than a second it is a reuse, older than the limit",
                      envelope(predicate(observation(cache=("max-age=3600",), decided="2026-10-15T14:03:13Z",
                                                     irreversible=True, limit=1))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-45", "a retained answer evaluated a week before its own receipt: the rule could never have "
                               "applied it",
                      envelope(_with(predicate(observation(json.dumps(answer(state_version=12)).encode(),
                                                           applied=retained(answer(state_version=13)))),
                                     ("applied", "bodyB64"),
                                     _b64_answer(answer(state_version=13, evaluated_at="2026-10-08T14:03:11Z")))),
                      _fail("passport_receipt_malformed")),
        lambda: _case("PC-46", "an answer with no Cache-Control that came with Age 0: a cache served a single-use answer",
                      envelope(predicate(observation(cache=(), age=("0",)))), _pass("deny", "passport_check_stale")),
        lambda: _case("PC-47", "a recorded observation outside its bounds: a limit of 86401 s",
                      envelope(_with(fresh, ("use", "irreversibleLimitS"), 86401)), _fail("passport_receipt_malformed")),
        lambda: _case("PC-48", "an irreversible action, limit 0, acts at once on an answer a cache served with Age 599 "
                               "under max-age=600: a first use is held to the limit by the Age",
                      envelope(predicate(observation(cache=("max-age=600",), age=("599",), irreversible=True,
                                                     limit=0))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-49", "an irreversible action, limit 0, acts at once on an answer that came with Age 0: "
                               "obtained for that action",
                      envelope(predicate(observation(cache=("max-age=600",), age=("0",), irreversible=True,
                                                     limit=0))),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-50", "an irreversible action, limit 5 s, acts at once on an answer that came with Age 6",
                      envelope(predicate(observation(cache=("max-age=600",), age=("6",), irreversible=True))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-51", "an irreversible action, limit 0, acts at once on an answer that came with no Age",
                      envelope(predicate(observation(cache=("max-age=600",), irreversible=True, limit=0))),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-52", "a lower revoked new answer and a higher retained one from another issuer: the retained "
                               "answer is about another subject and is ignored",
                      envelope(e6_other), _pass("deny", "passport_check_revoked")),
        lambda: _case("PC-53", "a lower revoked new answer and a higher retained one from the held issuer: the retained "
                               "answer decides",
                      envelope(e6_same), _pass(*PROCEED_OK)),
        lambda: _case("PC-54", "a retained answer from another issuer substituted for a lower revoked one, recorded as "
                               "proceed",
                      envelope(_with(e6_other, ("decision",), {"outcome": "proceed", "code": "ok"})),
                      _fail("passport_receipt_proceed_unsupported")),
        lambda: _case("PC-55", "a retained answer recorded without its issuer",
                      envelope(_without(e6_same, ("applied", "issuer"))), _fail("passport_receipt_malformed")),
        lambda: _case("PC-56", "equal versions, the retained answer revoked and evaluated 301 s after its own receipt: "
                               "the rule could never have applied it",
                      envelope(_with(e1_edge, ("applied", "bodyB64"),
                                     _b64_answer(dict(revoked13, evaluated_at="2026-10-15T14:08:12Z")))),
                      _fail("passport_receipt_malformed")),
        lambda: _case("PC-57", "equal versions, the retained answer revoked and evaluated exactly 300 s after its own "
                               "receipt: admitted and merged",
                      envelope(e1_edge), _pass("deny", "passport_check_revoked")),
        lambda: _case("PC-58", "an answer evaluated 400 s after its receipt, reused 150 s later: still beyond the skew",
                      envelope(predicate(observation(json.dumps(answer(evaluated_at="2026-10-15T14:09:51Z")).encode(),
                                                     cache=("max-age=600",), decided="2026-10-15T14:05:41Z",
                                                     reused=True))),
                      _pass("deny", "passport_check_evaluated_in_future")),
        lambda: _case("PC-59", "a retained answer that came with Age 60 under max-age=60: stale when it arrived",
                      envelope(_with(predicate(observation(json.dumps(answer(state_version=12)).encode(),
                                                           applied=retained(answer(state_version=13),
                                                                            cache=("max-age=60",)))),
                                     ("applied", "age"), ["60"])),
                      _fail("passport_receipt_malformed")),
        lambda: _case("PC-60", "Age 50 under max-age=60, the request sent 10 s before the receipt: 60 s old",
                      envelope(predicate(observation(age=("50",), requested="2026-10-15T14:03:01Z"))),
                      _pass("deny", "passport_check_stale")),
        lambda: _case("PC-61", "Age 50 under max-age=60, the request sent 9 s before the receipt: 59 s old",
                      envelope(predicate(observation(age=("50",), requested="2026-10-15T14:03:02Z"))),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-62", "an irreversible action, limit 0, acts at once on an answer with Age 0 that took 3 s to "
                               "arrive: its own wait is not a reuse",
                      envelope(predicate(observation(age=("0",), requested="2026-10-15T14:03:08Z", irreversible=True,
                                                     limit=0))),
                      _pass(*PROCEED_OK)),
        lambda: _case("PC-63", "an irreversible action, limit 5 s, reuses at once an answer with Age 2 that took 4 s to "
                               "arrive: 6 s old",
                      envelope(predicate(observation(age=("2",), requested="2026-10-15T14:03:07Z", reused=True,
                                                     irreversible=True))),
                      _pass("deny", "passport_check_irreversible_reuse")),
        lambda: _case("PC-64", "a request recorded as sent after its response arrived",
                      envelope(_with(predicate(observation(decided=LATER, reused=True)), ("received", "requestedAt"),
                                     "2026-10-15T14:03:12Z")),
                      _fail("passport_receipt_malformed")),
        lambda: _case("PC-65", "a lower new answer and a retained one with Age 3400 under max-age=3600, its request sent "
                               "150 s before its receipt 100 s ago: 3550 s old on arrival, 3650 s old now",
                      envelope(predicate(observation(
                          json.dumps(answer(state_version=12)).encode(),
                          applied=retained(answer(state_version=13, evaluated_at="2026-10-15T13:02:21Z"),
                                           received="2026-10-15T14:01:31Z", requested="2026-10-15T13:59:01Z",
                                           age=("3400",))))),
                      _pass("deny", "passport_check_superseded")),
        lambda: _case("PC-66", "a well-formed passport-check/v1 receipt: v2 replaces v1, so it is another type",
                      raw_envelope(statement(ACTION, ACTION_SHA, PASSPORT_CHECK_V1,
                                             _without(fresh, ("received", "requestedAt")))),
                      _fail("passport_receipt_type_unexpected")),
        lambda: _case("PC-67", "asked by identity, the answer came from another issuer's responder",
                      envelope(predicate(observation(answered_by=OTHER_ISSUER,
                                                     asked={"authority": "https://idp.example", "identifier": "a"}))),
                      _pass("deny", "passport_check_issuer_mismatch")),
        lambda: _case("PC-68", "no Age, evaluated_at 200 s before the decision under max-age=60: Date is not recorded, "
                               "so only evaluated_at plus the skew bounds it (fresh until 360 s)",
                      envelope(predicate(observation(json.dumps(answer(evaluated_at="2026-10-15T14:00:31Z")).encode()))),
                      _pass(*PROCEED_OK)),
    ]
    return [make() for make in cases]


def render() -> str:
    return json.dumps({"predicateType": PASSPORT_CHECK, "vectors": vectors()}, indent=1, sort_keys=True) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        sys.stderr.write("usage: python -m probity_records.passport_check_vectors <output path>\n")
        return 2
    Path(argv[1]).write_text(render(), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
