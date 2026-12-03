"""AI Passport Revocation Check v1: the responder's answer, decided from the issuer's records.

The responder tells a caller whether the subject of a Passport may act (sections 3 to 5): an answer for every subject it
is asked about, ``revoked: true`` for one it has no record of (never a 404), the subject's revision floor, and a
``state_version`` that never decreases. A responder that answers by identity (section 3.1) resolves the caller's
authenticated pair against the bindings the issuer holds, and answers revoked for a pair that resolves to no subject,
to several, or to a binding the issuer withdrew.

``answer`` is a pure function of the records, the request's query and the clock; it does no I/O. Records are the
issuer's own store, read in one consistent snapshot (section 3.1, last rule): ``Subject`` holds what this rule reads
and nothing else.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from .ai_passport import percent_decoded
from .grants import micros

#: A parent the issuer's records name but this responder cannot resolve (section 3.2): revoked.
UNRESOLVABLE: Final = object()
#: The directive the responder sends with every 200 (section 5.3); a deployment may choose another within 30 to 300 s.
DEFAULT_MAX_AGE_S: Final = 60
#: The reason values of section 5.5 this responder writes.
REASONS: Final = frozenset({"no_passport_issued", "no_active_passport", "withdrawn_by_operator", "accountability_lapsed",
                            "governance_withdrawn", "revision_withdrawn", "unresolved_identity", "ambiguous_identity",
                            "binding_revoked", "parent_revoked"})  # fmt: skip
_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[^\s]+")
#: RFC 3986 section 3.4: the characters a query component holds. ``#`` ends it and ``[``, ``]`` belong to the host, so a
#: query holding any of them, or any character outside the URI set, is not one this responder reads.
_QUERY: Final = re.compile(r"[A-Za-z0-9\-._~!$&'()*+,;=:@/?%]+")
_BY_SUBJECT: Final = frozenset({"subject"})
_BY_IDENTITY: Final = frozenset({"authority", "identifier"})


@dataclass(frozen=True)
class Issued:
    """One Passport the issuer signed for the subject: its revision, its ``valid_to`` (microseconds) and whether a
    successor superseded it."""

    revision: int
    valid_to_us: int | None = None
    superseded: bool = False


@dataclass(frozen=True)
class Revocation:
    """One revocation row: its reason (section 5.5), when it was written, and when an authority lifted it, if it did."""

    reason: str
    created_at_us: int
    lifted_at_us: int | None = None


@dataclass(frozen=True)
class Binding:
    """One identity the issuer holds for the subject (AI Passport v1 section 3.3); ``withdrawn`` no longer resolves."""

    authority_id: str | None
    identifier: str
    withdrawn: bool = False


@dataclass(frozen=True)
class Subject:
    """What the responder reads of one subject: the Passports issued, its ``state_version``, its revocation rows, its
    revision floor (1 until a major revision raises it), its bindings, and its parent's subject identifier under this
    issuer (None for none, ``UNRESOLVABLE`` for one that cannot be resolved)."""

    issued: tuple[Issued, ...]
    state_version: int
    revocations: tuple[Revocation, ...] = ()
    floor: int = 1
    bindings: tuple[Binding, ...] = ()
    parent: Any = None


@dataclass(frozen=True)
class Reply:
    """The HTTP answer: status, headers and the body bytes (empty for a 400)."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body) if self.body else None


def parameters(query: str) -> dict[str, str] | None:
    """The query component of the request as sent (after ``?``, before any ``#``) as decoded name to decoded value, or
    None when it is not one: an empty member, a member without ``=``, an empty value, a name or value that does not
    percent-decode (``percent_decoded``), or a name that appears twice. Reading the wire form here, rather than a
    mapping a framework built, is what makes a repeated parameter a 400: a mapping has already kept one of the two."""
    if not isinstance(query, str) or not _QUERY.fullmatch(query):
        return None
    found: dict[str, str] = {}
    for member in query.split("&"):
        name, equals, value = member.partition("=")
        key, text = percent_decoded(name), percent_decoded(value)
        if not equals or not key or not text or key in found:
            return None
        found[key] = text
    return found


def _bad() -> Reply:
    return Reply(400, (), b"")


def _ok(body: dict[str, Any], max_age_s: int) -> Reply:
    data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return Reply(200, (("Cache-Control", f"max-age={max_age_s}"), ("Content-Type", "application/json")), data)


@dataclass(frozen=True)
class _State:
    revoked: bool
    floor: int
    version: int
    reason: str | None


def _own(record: Subject, now_us: int) -> _State:
    """Sections 5.2, 5.5 to 5.7 for the subject alone."""
    if not record.issued:
        return _State(True, 0, 0, "no_passport_issued")
    # A row counts from the moment it is written, whatever its own clock says: a row dated after ``now`` still revokes
    # (a skewed writer never delays a revocation). A lift counts only once its instant has passed.
    active = [row for row in record.revocations if row.lifted_at_us is None or row.lifted_at_us > now_us]
    if active:
        latest = max(active, key=lambda row: row.created_at_us)
        return _State(True, record.floor, record.state_version, latest.reason)
    current = [p for p in record.issued if not p.superseded]
    if not current or all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):
        return _State(True, record.floor, record.state_version, "no_active_passport")
    return _State(False, record.floor, record.state_version, "revision_withdrawn" if record.floor > 1 else None)


def _state(records: Mapping[str, Subject], name: str, now_us: int) -> _State:
    """Section 3.2: a deployment's answer folds in its parent's, computed by this same rule in the same request. The
    parent chain is walked to its top, at any length and without recursion; a parent the records cannot resolve, one
    that is not a subject identifier, or one already on the chain (a cycle) ends it as revoked. The answers are then
    folded from the top down: each subject's own floor, the sum of the state versions, and its own reason when it is
    revoked itself, else ``parent_revoked`` when an ancestor is."""
    chain = [name]
    broken = False
    while (parent := records[chain[-1]].parent) is not None:
        if parent is UNRESOLVABLE or not isinstance(parent, str) or parent not in records or parent in chain:
            broken = True
            break
        chain.append(parent)
    above: _State | None = _State(True, 0, 0, "parent_revoked") if broken else None
    for subject in reversed(chain):
        own = _own(records[subject], now_us)
        if above is None:
            above = own
            continue
        reason = own.reason if own.revoked else "parent_revoked" if above.revoked else own.reason
        above = _State(own.revoked or above.revoked, own.floor, own.version + above.version, reason)
    assert above is not None
    return above


def _body(subject: str | None, state: _State, now: str) -> dict[str, Any]:
    body: dict[str, Any] = {"subject": subject, "revoked": state.revoked, "revoked_scopes": [],
                            "min_required_revision": state.floor, "evaluated_at": now,
                            "state_version": state.version}  # fmt: skip
    if state.reason is not None:
        body["reason"] = state.reason
    return body


def _identity(records: Mapping[str, Subject], authority: str, identifier: str) -> str | _State:
    """Section 3.1: the one subject an active binding with exactly this ``authority.id`` and ``identifier`` names, or
    the identity answer (state_version 0) when it names none, several, or only a withdrawn binding."""
    if not _ABSOLUTE_URI.fullmatch(authority):
        return _State(True, 0, 0, "unresolved_identity")
    active = {name for name, record in records.items() for b in record.bindings
              if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}  # fmt: skip
    if len(active) == 1:
        return next(iter(active))
    if len(active) > 1:
        return _State(True, 0, 0, "ambiguous_identity")
    withdrawn = any(b.withdrawn and b.authority_id == authority and b.identifier == identifier
                    for record in records.values() for b in record.bindings)  # fmt: skip
    return _State(True, 0, 0, "binding_revoked" if withdrawn else "unresolved_identity")


def answer(records: Mapping[str, Subject], query: str, now: str, *, by_identity: bool = True,
           max_age_s: int = DEFAULT_MAX_AGE_S) -> Reply:  # fmt: skip
    """The responder's reply to ``GET /revocation?<query>`` at ``now`` (RFC 3339), ``query`` the query component as
    sent. Section 4: exactly ``subject``, or exactly ``authority`` and ``identifier`` where the responder answers by
    identity; any other combination, a repeated parameter, an empty or malformed value, is 400."""
    now_us = micros(now)
    values = parameters(query)
    if values is None:
        return _bad()
    names = frozenset(values)
    if names == _BY_SUBJECT:
        subject = values["subject"]
        if subject not in records:
            return _ok(_body(subject, _State(True, 0, 0, "no_passport_issued"), now), max_age_s)
        return _ok(_body(subject, _state(records, subject, now_us), now), max_age_s)
    if names == _BY_IDENTITY and by_identity:
        authority, identifier = values["authority"], values["identifier"]
        resolved = _identity(records, authority, identifier)
        if isinstance(resolved, _State):
            return _ok(_body(None, resolved, now), max_age_s)
        return _ok(_body(resolved, _state(records, resolved, now_us), now), max_age_s)
    return _bad()
