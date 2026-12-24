"""``idp_log_witness/v1``: does the identity provider's own log back every principal the records name?

An agent audit record names the principal a decision point established from a token it validated:
the issuer, the subject, the client and when the token was issued. That is the record producer's
account. The identity provider keeps a second account of the same issuance in its tenant log, which
it writes on its own side and exports through a log stream or its log API. This claim reconciles
the two. For every signed record the consumer pins, the provider's export must hold a successful
token issuance to the same client, for the same subject, within the skew tolerance of the record's
``principal.issuedAt``. A mismatch is a finding with its own code. The first contradicting finding
in record order is the decision's reason; when nothing contradicts, the first finding that leaves
the claim open is.

Three exports are read, each in its published shape:

* ``auth0``: tenant log events, as a JSON array, as newline-delimited JSON, or as log-stream
  webhook batches (each element ``{"log_id": ..., "data": {...}}``). An issuance is an event whose
  ``type`` is a token-exchange success code; a refusal is the matching failure code. The subject
  of an event is any of ``user_id``, ``agent_id``, ``external_agent_id`` and every ``sub`` in the
  on-behalf-of ``details.actor`` chain.
* ``okta``: System Log ``LogEvent`` objects, as a JSON array. An issuance is the event type
  ``app.oauth2.as.token.grant.access_token`` (or ``.id_token``) with ``outcome.result`` ``SUCCESS``;
  any other result is a refusal. The client and subject of an event are read from the ids and
  alternate ids of its ``actor`` and ``target`` entries.
* ``entra``: Microsoft Graph beta ``signIn`` objects, as a JSON array or as one response object
  with exactly ``@odata.context`` and ``value``, whose context is
  ``https://<host>/beta/$metadata#auditLogs/signIns``. A response that still carries
  ``@odata.nextLink`` is one page of several and is refused. Only the beta resource is read: an entry without the
  ``signInEventTypes`` member, which every v1.0 entry lacks, refuses the export, and so does a
  ``signInEventTypes`` that is not a nonempty array of distinct values the beta resource defines.
  An issuance is an entry whose ``status.errorCode`` is the integer 0;
  any other code, an interrupted sign-in's included, is a refusal. Every id member is a GUID, read
  in lower case, or absent: missing, null, empty or the nil GUID. Any other value refuses the
  export, and so does an absent ``id`` or ``appId``. The client is ``appId`` and
  nothing else. The subject of a user sign-in is ``userId``. The subject of a service principal or
  managed identity sign-in is ``servicePrincipalId`` and nothing else: a token's ``oid`` and
  ``sub`` name the service principal object, never the application id, so ``appId`` is never a
  subject. An entry of both kinds at once, or one whose types include ``unknownFutureValue``,
  names no subject. An entry is tied to the pinned issuer's tenant when its ``resourceTenantId``
  names that tenant. Any other entry, one whose
  ``resourceTenantId`` names another tenant or that leaves it out, is never evidence for or
  against a record: no captured definition says that tenant issued the token, so it can neither
  back a record nor rule one out. When such an entry could be the record's own issuance, the
  record is left open.

Entra differs from the other two in what its log can say, so its assessment also takes
``export_sign_in_types``, the ``signInEventTypes`` the consumer queried. The log never carries a
token's ``sub`` claim, which for a user is a pairwise value per application, and a list request
returns interactive sign-ins only unless it filters on the types. So, for Entra, a missing entry
is a finding only when the export could have held it, and a record subject that is not an object
id is never called a mismatch.

Findings, in the order they are tested for each record:

``principal-issuer-unpinned``
    the record's issuer is not the issuer the consumer pinned for this export;
``issuance-outside-window``
    the record's issuance time is outside the window the consumer says the export covers, so the
    export cannot speak to it (``not_established``, never a contradiction);
``issuance-refused``
    the provider logged only refusals for that client and subject near that time;
``issuance-principal-mismatch``
    the provider logged a successful issuance to that client near that time, for another subject;
``issuance-unlogged``
    the provider logged nothing for that client near that time.

For ``entra``, an entry that backs the record ends the search. Without one:

``sign-in-types-uncovered``
    the consumer's export does not hold all four sign-in event types, so the backing entry may be
    of a type it lacks (``not_established``);
``issuance-outside-window``
    the window does not reach 300 seconds on each side of the issuance, so the backing entry may
    lie outside the export (``not_established``);
``subject-not-comparable``
    a successful sign-in by that client is near, and either the record's subject is not an object
    id or that entry names no subject, so the log cannot say whose it was (``not_established``);
``tenant-not-comparable``
    a successful sign-in by that client is near in an entry not tied to the pinned tenant, and it
    names the record's subject, or names none, or the record's subject is not an object id, so the
    log cannot say whether that tenant issued the token (``not_established``);
``issuance-refused``
    a refusal of that client and subject is near. Where the record's subject is not an object id,
    no success is near here, and any refusal of that client counts;
``issuance-principal-mismatch``
    successful sign-ins by that client are near, each naming another subject than the record's
    object id;
``issuance-unlogged``
    none of these: no successful sign-in by that client is near.

Issuances to an agent principal inside the window that no record accounts for are reported in the
``unobserved_issuances`` check. They do not contradict the claim, which is about the records, but a
consumer who holds a complete set of records reads them as tokens used outside the sandbox.

Each record is first judged by ``audit_principal/v1``, and the principal reconciled is the one that
rule judged, its ``issuedAt`` read as that rule reads it. A record whose principal does not conform
contradicts the claim with that rule's code; a record without a principal leaves it
``not_established``. The export is bound by length and SHA-256 like every other artifact, and a
malformed export refuses with no verdict.
"""

from __future__ import annotations

import datetime
import re
import urllib.parse
from pathlib import Path
from typing import Any, cast

from ..common import CaseError, _digest, _string
from ..ijson import (
    JSON_WHITESPACE,
    IJSONError,
    decode_utf8,
    describe,
    parse_ijson,
    parse_lines,
)
from ..key_authority import parse_instant
from . import _audit_record_reader as reader
from . import audit_principal
from .bound_records import assessment_for, bound, decision

CLAIM_TYPE = "idp_log_witness/v1"
LIMIT = ("Reconciles each record's principal with the issuance events in the pinned export. It "
         "does not establish that the export is complete or unaltered: the consumer pins its "
         "bytes and declares the window it covers, and the provider's log is the provider's word.")

ENTRA_LIMIT = (
    "A Microsoft Entra signIn entry records an authentication request. It carries no claim that "
    "the record can be matched to one token by, so a backing entry shows a successful sign-in by "
    "that client and subject near the issuance time, not that it issued this token. A record "
    "subject in GUID form is read as an object id. createdDateTime is when the sign-in was "
    "initiated. An entry is read as the pinned tenant's when its resourceTenantId names that "
    "tenant; Microsoft documents it as the tenant of the resource, and the issuer as the tenant "
    "signed in to. export_sign_in_types is the consumer's word for the query behind the export, "
    "and a bare array's version and coverage are the consumer's word too."
)

PROVIDERS = frozenset({"auth0", "entra", "okta"})
SKEW = datetime.timedelta(seconds=300)

#: Auth0 tenant log codes for a successful token issuance, from the "Token Exchange - Success"
#: event filter and the per-type reference pages.
AUTH0_ISSUED = frozenset({
    "seacft", "seccft", "sede", "seoobft", "seotpft", "sepft", "sercft", "sertft", "secte",
    "success_on_behalf_of_token_exchange", "ciba_exchange_succeeded", "idjag_exchange_succeeded",
})
#: The matching failure codes.
AUTH0_REFUSED = frozenset({
    "feacft", "feccft", "fede", "feoobft", "feotpft", "fepft", "fercft", "fertft", "fecte",
    "failed_on_behalf_of_token_exchange", "ciba_exchange_failed", "idjag_exchange_failed",
})
OKTA_GRANTS = frozenset({
    "app.oauth2.as.token.grant.access_token", "app.oauth2.as.token.grant.id_token",
})
#: The values of ``signInEventTypes`` the Graph signIn resource defines.
ENTRA_SIGN_IN_TYPES = frozenset({
    "interactiveUser", "nonInteractiveUser", "servicePrincipal", "managedIdentity",
})
#: Every value of ``signInEventTypes`` the beta resource defines: the four and the evolvable
#: enum's sentinel, which names no kind.
ENTRA_EVENT_TYPES = ENTRA_SIGN_IN_TYPES | {"unknownFutureValue"}
ENTRA_USER_TYPES = frozenset({"interactiveUser", "nonInteractiveUser"})
ENTRA_APP_TYPES = frozenset({"servicePrincipal", "managedIdentity"})
#: ``agent.agentType`` and ``agent.agentSubjectType`` values that mark an agent. The last is what
#: Graph returns for the two before it when the request did not ask for evolvable enum members.
ENTRA_AGENT_TYPES = frozenset({
    "agenticApp", "agenticAppInstance", "agentIdentityBlueprintPrincipal", "agentIDuser",
    "unknownFutureValue",
})
_GUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_NIL_GUID = "00000000-0000-0000-0000-000000000000"
#: The path of a v1.0 issuer (``/{tenant}/``) or of a v2.0 issuer (``/{tenant}/v2.0``).
_ENTRA_ISSUER_PATH = re.compile(rf"/(?P<tenant>{_GUID.pattern})(?:/v2\.0)?/?")

#: The findings that leave the claim open; every other finding contradicts it.
OPEN_FINDINGS = frozenset({
    "issuance-outside-window", "sign-in-types-uncovered", "subject-not-comparable",
    "tenant-not-comparable",
})

#: Auth0 ``sub_profile`` and Okta actor types that mark an agent principal.
AGENT_MARKERS = frozenset({"ai_agent", "AIAgent", "WorkloadPrincipal"})


class _Event:
    """One normalized issuance or refusal from the provider's export."""

    __slots__ = ("agent", "at", "classified", "clients", "event_id", "foreign", "issued",
                 "subjects")

    def __init__(self, event_id: str, at: datetime.datetime, clients: set[str],
                 subjects: set[str], issued: bool, agent: bool, *,
                 classified: bool = True, foreign: bool = False) -> None:
        #: Whether the entry says what kind of identity it is for. Only Entra can leave it out.
        self.classified = classified
        #: Whether the entry is not tied to the pinned tenant, so it is never evidence for or
        #: against a record. Only Entra entries name a tenant.
        self.foreign = foreign
        self.event_id = event_id
        self.at = at
        self.clients = clients
        self.subjects = subjects
        self.issued = issued
        self.agent = agent


def _instant(value: Any, label: str) -> datetime.datetime:
    text = _string(value, label)
    parse_instant(text, label)  # fromisoformat alone also reads ISO 8601 week dates and other forms
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError as error:
        raise CaseError(f"{label}: expected an RFC 3339 timestamp") from error
    if moment.tzinfo is None:
        raise CaseError(f"{label}: expected a timestamp with an offset")
    return moment


def _optional(value: Any, label: str) -> str | None:
    """A string, or ``None`` for an absent or null member. A list or an object is refused: it
    cannot be looked up in a set, and the export is malformed."""
    if value is not None and not isinstance(value, str):
        raise CaseError(f"{label}: expected a string or null")
    return value


def _ids(*values: Any) -> set[str]:
    return {v for v in values if isinstance(v, str) and v}


def _actor_subjects(actor: Any) -> set[str]:
    found: set[str] = set()
    depth = 0
    while isinstance(actor, dict):
        depth += 1
        if depth > 32:
            raise CaseError("idp export: actor chain deeper than 32")
        found |= _ids(actor.get("sub"))
        actor = actor.get("act")
    return found


def _auth0_events(raw: bytes) -> list[_Event]:
    try:
        stripped = decode_utf8(raw).strip(JSON_WHITESPACE)
        items = parse_ijson(stripped) if stripped.startswith("[") else parse_lines(stripped)
    except IJSONError as error:
        raise CaseError(f"idp export: not JSON or newline-delimited JSON ({describe(error)})") from error
    events: list[_Event] = []
    for index, item in enumerate(items):
        label = f"idp export[{index}]"
        if not isinstance(item, dict):
            raise CaseError(f"{label}: expected an object")
        nested = item.get("data")
        data = nested if isinstance(nested, dict) else item
        kind = data.get("type")
        if not isinstance(kind, str):
            raise CaseError(f"{label}.type: expected a string")
        if kind not in AUTH0_ISSUED and kind not in AUTH0_REFUSED:
            continue
        event_id = _string(data.get("log_id", item.get("log_id")), f"{label}.log_id")
        found = data.get("details")
        details = found if isinstance(found, dict) else {}
        subjects = _ids(data.get("user_id"), data.get("agent_id"), data.get("external_agent_id"))
        subjects |= _actor_subjects(details.get("actor"))
        agent = bool(_ids(data.get("agent_id"), data.get("external_agent_id")))
        events.append(_Event(event_id, _instant(data.get("date"), f"{label}.date"),
                             _ids(data.get("client_id")), subjects, kind in AUTH0_ISSUED, agent))
    return events


def _okta_events(raw: bytes) -> list[_Event]:
    try:
        items = parse_ijson(raw)
    except IJSONError as error:
        raise CaseError(f"idp export: not JSON ({describe(error)})") from error
    if not isinstance(items, list):
        raise CaseError("idp export: expected a JSON array of System Log events")
    events: list[_Event] = []
    for index, item in enumerate(items):
        label = f"idp export[{index}]"
        if not isinstance(item, dict):
            raise CaseError(f"{label}: expected an object")
        if _optional(item.get("eventType"), f"{label}.eventType") not in OKTA_GRANTS:
            continue
        actor = item.get("actor")
        targets = item.get("target") or []
        if not isinstance(actor, dict) or not isinstance(targets, list):
            raise CaseError(f"{label}: expected an actor object and a target array")
        entities = [actor, *targets]
        if not all(isinstance(e, dict) for e in entities):
            raise CaseError(f"{label}.target: expected objects")
        ids: set[str] = set()
        for entity in entities:
            ids |= _ids(entity.get("id"), entity.get("alternateId"))
        outcome = item.get("outcome")
        result = outcome.get("result") if isinstance(outcome, dict) else None
        agent = any(_optional(e.get("type"), f"{label}: entity type") in AGENT_MARKERS
                    for e in entities)
        events.append(_Event(_string(item.get("uuid"), f"{label}.uuid"),
                             _instant(item.get("published"), f"{label}.published"),
                             ids, ids, result == "SUCCESS", agent))
    return events


def _canonical_id(value: str) -> str:
    """A GUID in lower case, since its case carries nothing; any other text unchanged."""
    return value.lower() if _GUID.fullmatch(value) else value


#: The forms in which Graph writes an id that is not there: a missing member (read here as null),
#: null, the empty string and the nil GUID.
_ABSENT = (None, "", _NIL_GUID)


def _entra_guid(item: dict[str, Any], name: str, label: str, *, required: bool) -> str | None:
    """An id member: a GUID in lower case, or ``None`` for an absent one. Every Graph object and
    application id is a GUID, so any other text is refused, never compared as written. A required
    id that is absent is refused: an entry that names no client or no sign-in can back no record,
    and dropping it would read the gap it leaves as the provider's word."""
    value = item.get(name)
    if not (value is None or isinstance(value, str)):
        raise CaseError(f"{label}.{name}: expected a GUID or null")
    if value and not _GUID.fullmatch(value):
        raise CaseError(f"{label}.{name}: expected a GUID")
    canonical = value.lower() if value else None
    if canonical in _ABSENT:
        if required:
            raise CaseError(f"{label}.{name}: expected an id, not an absent one")
        return None
    return canonical


def _entra_context(value: Any) -> None:
    """The response names the beta signIn collection. Any host is read, since national clouds
    use other hosts; the context names the API version, not who wrote the bytes, which the
    consumer pins. The URL must also be written as it splits, so that no character the split
    drops or folds (a tab, a leading space, an upper-case scheme) passes unseen."""
    label = "idp export.@odata.context"
    if not isinstance(value, str):
        raise CaseError(f"{label}: expected the beta signIns context URL")
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError as error:
        raise CaseError(f"{label}: not a URL") from error
    if (parts.scheme != "https" or not parts.netloc or parts.path != "/beta/$metadata"
            or parts.query or parts.fragment != "auditLogs/signIns"
            or urllib.parse.urlunsplit(parts) != value):
        raise CaseError(f"{label}: names no beta signIns collection; the reader reads the beta "
                        "resource only")


def _entra_items(raw: bytes) -> list[Any]:
    """The signIn objects of a bare array, or of one response that is the whole result."""
    try:
        document = parse_ijson(raw)
    except IJSONError as error:
        raise CaseError(f"idp export: not JSON ({describe(error)})") from error
    if isinstance(document, dict):
        if "@odata.nextLink" in document:
            raise CaseError("idp export: carries @odata.nextLink, so it is one page of a longer "
                            "result; export every page into one array")
        if set(document) != {"@odata.context", "value"}:
            raise CaseError("idp export: a response object has exactly the members "
                            f"@odata.context and value, not {sorted(document)}")
        _entra_context(document["@odata.context"])
        document = document["value"]
    if not isinstance(document, list):
        raise CaseError("idp export: expected a JSON array of signIn objects, or one response "
                        "object with a value array")
    return document


def _entra_kind(item: dict[str, Any], label: str) -> str | None:
    """Whose sign-in a beta entry is: ``"user"``, ``"app"``, or ``None`` when its types are of
    both kinds or include ``unknownFutureValue``, so that it names no subject.

    An entry without the ``signInEventTypes`` member is a v1.0 entry, or one a ``$select`` cut
    down; it names no tenant and no kind, and is refused. So is a value that is not a nonempty
    array of distinct values the resource defines: the empty array is refused before the subset
    tests below, to which it would be a subset of every kind."""
    if "signInEventTypes" not in item:
        raise CaseError(f"{label}: has no signInEventTypes, so it is not a beta signIn entry; "
                        "export the beta resource with the three documented queries")
    value = item["signInEventTypes"]
    if not (isinstance(value, list) and value and len(set(map(repr, value))) == len(value)
            and all(isinstance(v, str) and v in ENTRA_EVENT_TYPES for v in value)):
        raise CaseError(f"{label}.signInEventTypes: expected distinct values of "
                        f"{sorted(ENTRA_EVENT_TYPES)}")
    types = frozenset(value)
    if types <= ENTRA_USER_TYPES:
        return "user"
    if types <= ENTRA_APP_TYPES:
        return "app"
    return None


def _entra_agent(value: Any, label: str) -> tuple[bool, bool]:
    """Whether the entry marks an agent, and whether it says either way.

    Either member alone can mark an agent: ``agentType`` is the identity's kind and
    ``agentSubjectType`` the kind of the subject that requested the token. So an entry says it is
    not an agent's only when both members are present and both are ``notAgentic``. An absent
    member, or a value the enum does not define, leaves the entry unclassified unless the other
    member marks an agent."""
    if value is None:
        return False, False
    if not isinstance(value, dict):
        raise CaseError(f"{label}: expected an object or null")
    kinds = [_optional(value.get(name), f"{label}.{name}")
             for name in ("agentType", "agentSubjectType")]
    agent = any(k in ENTRA_AGENT_TYPES for k in kinds)
    return agent, agent or all(k == "notAgentic" for k in kinds)


def _entra_event(item: Any, label: str, tenant: str) -> _Event:
    if not isinstance(item, dict):
        raise CaseError(f"{label}: expected an object")
    event_id = cast("str", _entra_guid(item, "id", label, required=True))
    client = cast("str", _entra_guid(item, "appId", label, required=True))
    status = item.get("status")
    code = status.get("errorCode") if isinstance(status, dict) else None
    # bool is a subclass of int: ``false`` must not read as the success code 0.
    if type(code) is not int:
        raise CaseError(f"{label}.status.errorCode: expected an integer")
    kind = _entra_kind(item, label)
    user = _entra_guid(item, "userId", label, required=False)
    service = _entra_guid(item, "servicePrincipalId", label, required=False)
    # The member that names the token's principal, by the kind of sign-in. An entry of mixed or
    # future kind names none, so it can neither back a record nor name another subject.
    subjects: set[str] = set()
    if kind == "app":
        subjects = _ids(service)
    elif kind == "user":
        subjects = _ids(user)
    agent, classified = _entra_agent(item.get("agent"), f"{label}.agent")
    # An entry that leaves resourceTenantId out names no tenant, and its absence is not read as
    # the pinned one.
    own = _entra_guid(item, "resourceTenantId", label, required=False)
    foreign = own is None or own != tenant
    return _Event(event_id, _instant(item.get("createdDateTime"), f"{label}.createdDateTime"),
                  {client}, subjects, code == 0, agent, classified=classified, foreign=foreign)


def _entra_events(raw: bytes, tenant: str) -> list[_Event]:
    events: list[_Event] = []
    seen: set[str] = set()
    for index, item in enumerate(_entra_items(raw)):
        label = f"idp export[{index}]"
        event = _entra_event(item, label, tenant)
        if event.event_id in seen:
            raise CaseError(f"{label}.id: the export holds this sign-in twice")
        seen.add(event.event_id)
        events.append(event)
    return events


def _declared_types(value: Any) -> frozenset[str]:
    label = "assessment.export_sign_in_types"
    if (not isinstance(value, list) or not value
            or not all(isinstance(v, str) and v in ENTRA_SIGN_IN_TYPES for v in value)
            or len(set(value)) != len(value)):
        raise CaseError(f"{label}: expected distinct values of {sorted(ENTRA_SIGN_IN_TYPES)}")
    return frozenset(value)


def _entra_tenant(issuer: str) -> str:
    """The tenant id the pinned Entra issuer names."""
    try:
        if reader.derived_identity_provider(issuer) == "entra":
            path = _ENTRA_ISSUER_PATH.fullmatch(reader._issuer_parts(issuer)["path"])
            if path:
                return path["tenant"].lower()
    except reader.Malformed:
        pass
    raise CaseError("assessment.issuer: expected a Microsoft Entra issuer that names a tenant id")


def _entra_finding(principal: dict[str, Any], issued_at: datetime.datetime,
                   events: list[_Event], covered: bool,
                   window: tuple[datetime.datetime, datetime.datetime],
                   ) -> tuple[str | None, set[str]]:
    """As ``_finding``, but a finding drawn from a missing entry needs an export that could have
    held it, and a subject the log cannot carry is never called another subject."""
    client = _canonical_id(principal["clientId"])
    subject = _canonical_id(principal["subject"])
    near = [e for e in events if abs(e.at - issued_at) <= SKEW and client in e.clients]
    # An entry not tied to the pinned tenant is evidence of nothing below but the last open case.
    elsewhere = [e for e in near if e.foreign and e.issued]
    near = [e for e in near if not e.foreign]
    successes = [e for e in near if e.issued]
    backing = {e.event_id for e in successes if subject in e.subjects}
    if backing:
        return None, backing
    if not covered:
        return "sign-in-types-uncovered", set()
    # Differences, so that no time near the ends of the calendar overflows.
    if issued_at - window[0] < SKEW or window[1] - issued_at < SKEW:
        return "issuance-outside-window", set()
    comparable = bool(_GUID.fullmatch(subject))
    # First, because a success that cannot be told apart from the record's own rules out both
    # contradictions below.
    if successes and (not comparable or any(not e.subjects for e in successes)):
        return "subject-not-comparable", set()
    # A success in another tenant's name, or in none, may be the record's own issuance. A refusal
    # there cannot be, and a success naming another object id is not this subject's.
    if any(subject in e.subjects or not e.subjects or not comparable for e in elsewhere):
        return "tenant-not-comparable", set()
    # A subject the log cannot carry cannot narrow the refusals, and no success is near.
    if any(not e.issued and (subject in e.subjects or not comparable) for e in near):
        return "issuance-refused", set()
    return ("issuance-principal-mismatch" if successes else "issuance-unlogged"), set()


READERS = {"auth0": _auth0_events, "okta": _okta_events}


def _finding(principal: dict[str, Any], issued_at: datetime.datetime,
             events: list[_Event]) -> tuple[str | None, set[str]]:
    """The first finding for one principal, or ``None``, and the event ids that back it."""
    client, subject = principal["clientId"], principal["subject"]
    near = [e for e in events if abs(e.at - issued_at) <= SKEW and client in e.clients]
    backing = {e.event_id for e in near if e.issued and subject in e.subjects}
    if backing:
        return None, backing
    if any(not e.issued and subject in e.subjects for e in near):
        return "issuance-refused", set()
    if any(e.issued for e in near):
        return "issuance-principal-mismatch", set()
    return "issuance-unlogged", set()


def _window(value: Any) -> tuple[datetime.datetime, datetime.datetime]:
    if not isinstance(value, dict) or set(value) != {"start", "end"}:
        raise CaseError("assessment.export_window: expected {start, end}")
    start = _instant(value["start"], "assessment.export_window.start")
    end = _instant(value["end"], "assessment.export_window.end")
    if end <= start:
        raise CaseError("assessment.export_window: end must follow start")
    return start, end


def adjudicate(case: Any, policy: Any, artifact_root: Path) -> dict:
    """Reconcile every pinned record's principal with the provider's pinned log export."""
    case_id, artifacts, assessment = assessment_for(
        case, policy, CLAIM_TYPE,
        {"envelopes", "observer_public_key", "idp_export", "provider", "issuer", "export_window"},
        {"export_sign_in_types"})
    provider = assessment["provider"]
    if not isinstance(provider, str) or provider not in PROVIDERS:
        raise CaseError(f"assessment.provider: expected one of {sorted(PROVIDERS)}")
    issuer = _string(assessment["issuer"], "assessment.issuer")
    entra = provider == "entra"
    if entra != ("export_sign_in_types" in assessment):
        raise CaseError("assessment.export_sign_in_types: required for entra, and read for no "
                        "other provider")
    tenant = _entra_tenant(issuer) if entra else ""
    declared = _declared_types(assessment["export_sign_in_types"]) if entra else frozenset()
    covered = declared == ENTRA_SIGN_IN_TYPES
    key = _digest(assessment["observer_public_key"], "assessment.observer_public_key")
    start, end = _window(assessment["export_window"])
    names = assessment["envelopes"]
    if not isinstance(names, list) or not names:
        raise CaseError("assessment.envelopes: expected a nonempty list of artifact names")
    export_raw, export_binding = bound(artifacts, artifact_root, assessment["idp_export"],
                                       "assessment.idp_export")
    scope: dict[str, Any] = {"provider": provider, "issuer": issuer, "observer_public_key": key,
                             "export": export_binding,
                             "export_window": {"start": assessment["export_window"]["start"],
                                               "end": assessment["export_window"]["end"]},
                             "envelopes": [], "limit": LIMIT}
    if entra:
        scope.update(tenant=tenant, export_sign_in_types=sorted(declared),
                     limit=f"{LIMIT} {ENTRA_LIMIT}")
    records = []
    for index, name in enumerate(names):
        raw, binding = bound(artifacts, artifact_root, name, f"assessment.envelopes[{index}]")
        scope["envelopes"].append(binding)
        records.append((name, raw))
    if export_raw is None:
        return decision(case_id, CLAIM_TYPE, scope, "not_established", "export_unavailable")
    try:
        events = (_entra_events(export_raw, tenant) if entra
                  else READERS[provider](export_raw))
    except UnicodeDecodeError as error:
        raise CaseError("idp export: not UTF-8") from error

    checks: list[dict[str, Any]] = []
    found_by: dict[str, str] = {}
    accounted: set[str] = set()
    for name, raw in records:
        if raw is None:
            found_by.setdefault("not_established", "envelope_unavailable")
            checks.append({"id": f"record:{name}", "status": "unknown", "finding": "envelope-unavailable"})
            continue
        report = audit_principal.verify(raw, key)
        if report.verdict == "absent":
            found_by.setdefault("not_established", "principal_absent")
            checks.append({"id": f"record:{name}", "status": "unknown", "finding": "principal-absent"})
            continue
        if report.verdict != "valid":
            found_by.setdefault("contradicted", report.codes[0])
            checks.append({"id": f"record:{name}", "status": "fail", "finding": report.codes[0]})
            continue
        # A valid report always carries the member the rule judged.
        principal = cast("dict[str, Any]", report.principal)
        issued_at = reader._instant(principal["issuedAt"])
        code: str | None
        if principal["issuer"] != issuer:
            code, status, verdict = "principal-issuer-unpinned", "fail", "contradicted"
            backing: set[str] = set()
        elif not start <= issued_at <= end:
            code, status, verdict, backing = "issuance-outside-window", "unknown", "not_established", set()
        else:
            code, backing = (_entra_finding(principal, issued_at, events, covered, (start, end))
                             if entra else _finding(principal, issued_at, events))
            if code is None:
                status, verdict = "pass", ""  # nothing is filed under it without a code
            elif code in OPEN_FINDINGS:
                status, verdict = "unknown", "not_established"
            else:
                status, verdict = "fail", "contradicted"
        accounted |= backing
        check: dict[str, Any] = {"id": f"record:{name}", "status": status,
                                 "client": principal["clientId"], "subject": principal["subject"],
                                 "issued_at": principal["issuedAt"],
                                 "backing_events": sorted(backing)}
        if code:
            check["finding"] = code
            found_by.setdefault(verdict, code)
        checks.append(check)
    unobserved = sorted(e.event_id for e in events
                        if e.issued and e.agent and start <= e.at <= end and e.event_id not in accounted)
    # An empty list reads as "none" only where the export could have shown one: for Entra, all
    # four sign-in types, and every success in the window saying what kind of identity it is.
    blind = entra and (not covered or any(
        e.issued and not e.classified and start <= e.at <= end and e.event_id not in accounted
        for e in events))
    checks.append({"id": "unobserved_issuances",
                   "status": "unknown" if unobserved or blind else "pass", "events": unobserved})
    for verdict in ("contradicted", "not_established"):
        if verdict in found_by:
            return decision(case_id, CLAIM_TYPE, scope, verdict, found_by[verdict], checks)
    return decision(case_id, CLAIM_TYPE, scope, "supported", "issuances_reconciled", checks)

