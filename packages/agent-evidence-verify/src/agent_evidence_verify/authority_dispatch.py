"""Judge delegated authority at the moment an agent dispatched an action (``authority-at-dispatch/v1``).

A record states one attempted dispatch: the approved action and the SHA-256 of the approved bytes,
the dispatch and the file holding the dispatched bytes, the delegation chain, the authority
evidence the deciding service read (when, how old, its freshness limit, the revocations it listed)
and the decision time. :func:`decide` checks it in the contract's fixed order and names the first
check that fails:

1. the record carries ``contractId`` (``contract_id_missing``);
2. ``contractId`` is the authority-at-dispatch contract (``contract_id_unknown``);
3. ``observedAt`` is not after ``decisionTime``, and ``evidenceAgeSeconds`` equals
   ``decisionTime`` minus ``observedAt`` (``evidence_age_inconsistent``);
4. when the consumer selects a freshness limit, the record's limit is that one
   (``freshness_limit_not_selected``; the check runs only with a selected limit);
5. the age does not exceed the limit (``authority_evidence_stale``);
6. no grant in the chain was revoked at or before ``decisionTime`` (``grant_revoked``);
7. ``decisionTime`` is inside every grant's validity window (``grant_expired``);
8. each hop's scope is a subset of the hop before it (``scope_amplified``);
9. the dispatched tool, target and bytes are the approved ones, and the tool is in the last hop's
   scope (``dispatch_not_approved``).

A record that passes every check is ``allow`` with reason ``authorized``. Without a selected limit
the order and the codes are those of the agent-evidence-vectors corpus
``vectors-authority-at-dispatch``. The contract names the limit ``freshnessLimitSeconds`` and the
corpus ``maxAgeSeconds``; a record may carry either, and one carrying both must give one value.

A record that cannot be judged (not a JSON object, a repeated member, a member of the wrong type,
a time without a zone, a payload path outside the record's directory, a file that cannot be read)
raises :class:`RecordError` naming the member. It is never read as allow or deny. From check 3 on,
every member any later check reads is shape-checked first, so a record with a malformed member is
refused even where an earlier check would already deny it.

When the record carries the outcome an implementation signed (``proofable.signedDecision``: the
qHash of a portable proof envelope and its outcome), :func:`tie` checks that envelope's signature
under the consumer's pinned signers (:mod:`.portable_proof`) and binds the record to the signed
statement field by field: the signed time, the request time, the payload digest (against the
record and against the dispatched bytes), the status read time, the status age limit, the
delegation the decision names, the principal, the agent wallet and, when the decision carries the
grant, its identifier, controller, agent, actions (less the denied ones) and expiry. The result
lists which record members are bound to signed values and which are not. :func:`compare` runs many
records against one envelope set, refuses a signed message published twice (under one qHash or
several) or named by two records, and reports every record on its own row. :func:`read_envelopes`
judges every envelope of the set, so an envelope that fails its checks fails the run whether or not
a record names it, and the summary counts the envelopes checked and failed. :func:`read_suite` adds
the checks of a published suite directory (``SHA256SUMS``, ``manifest.json``, ``trace.jsonl``).
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import portable_proof
from .common import CaseError
from .identifiers import identifier, same_identifier
from .json_input import parse_json

SUITE = "authority-at-dispatch/v1"
CONTRACT_ID = identifier("agent-evidence-observer/contract/authority-at-dispatch/v1")
ALLOW, DENY = "allow", "deny"
AUTHORIZED = "authorized"
EXIT_FOR = {ALLOW: 0, DENY: 1}
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "evidence_age_inconsistent",
    "freshness_limit_not_selected",
    "authority_evidence_stale",
    "grant_revoked",
    "grant_expired",
    "scope_amplified",
    "dispatch_not_approved",
)
SELECTED_LIMIT = "freshness_limit_not_selected"
DECISION_KIND = "agent-job-authority-decision"
SIGNED_OUTCOMES = {"ALLOW": ALLOW, "DENY": DENY}
MAX_RECORD_BYTES = 1 << 20
MAX_PAYLOAD_BYTES = 16 << 20
MAX_SUITE_FILE_BYTES = 16 << 20
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class RecordError(ValueError):
    """The record cannot be judged; the message names the member or file."""


class SuiteError(ValueError):
    """An input shared by every record (the envelope set, a suite file) cannot be read."""


@dataclass(frozen=True)
class Record:
    """One record, read and shape-checked, with the bytes it dispatched."""

    path: Path
    data: dict[str, Any]
    payload: bytes | None
    payload_path: Path | None


# --- reading -------------------------------------------------------------------------------------

def _json(raw: bytes, what: str) -> Any:
    try:
        return parse_json(raw, max_bytes=len(raw), max_depth=32, max_nodes=1 << 20)
    except CaseError as exc:
        raise RecordError(f"{what} is not strict JSON: {exc}") from exc


def _read_file(path: Path, limit: int, what: str) -> bytes:
    """At most ``limit`` bytes of a regular file; any failure to read it is a :class:`RecordError`."""
    try:
        if not path.is_file():
            raise RecordError(f"{what} is not a regular file")
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        raise RecordError(f"{what} cannot be read ({type(exc).__name__})") from exc
    if len(raw) > limit:
        raise RecordError(f"{what} is larger than {limit} bytes")
    return raw


def _resolve(path: Path, what: str) -> Path:
    """``path`` with every link followed; a loop or an unreadable link is a :class:`RecordError`."""
    try:
        return path.resolve()
    except (OSError, RuntimeError) as exc:  # RuntimeError: a symlink loop on Python 3.11 and 3.12
        raise RecordError(f"{what} cannot be resolved ({type(exc).__name__})") from exc


def _payload_path(record_path: Path, name: object) -> Path:
    if not isinstance(name, str) or not name:
        raise RecordError("dispatch.payloadFile is not a non-empty string")
    if Path(name).is_absolute() or "\\" in name or "\x00" in name:
        raise RecordError(f"dispatch.payloadFile {name!r} is not a path relative to the record")
    case = _resolve(record_path.parent, "the record's directory")
    target = _resolve(record_path.parent / name, f"dispatch.payloadFile {name!r}")
    if target == case or not target.is_relative_to(case):
        raise RecordError(f"dispatch.payloadFile {name!r} is outside the record's directory")
    return target


def load(record_path: Path, root: Path | None = None) -> Record:
    """Read ``record.json`` and its dispatched bytes; raise :class:`RecordError` if either fails.

    With ``root`` (a resolved directory), a record or record directory that resolves outside it,
    through a symbolic link, is refused.
    """
    if root is not None:
        for path, what in ((record_path.parent, "the record's directory"), (record_path, "record.json")):
            if not _resolve(path, what).is_relative_to(root):
                raise RecordError(f"{what} resolves outside the suite directory")
    data = _json(_read_file(record_path, MAX_RECORD_BYTES, "record.json"), "record.json")
    if not isinstance(data, dict):
        raise RecordError(f"record.json holds a JSON {type(data).__name__}, not an object")
    dispatch = data.get("dispatch")
    if not isinstance(dispatch, dict):
        raise RecordError("dispatch is not an object")
    payload_path = _payload_path(record_path, dispatch.get("payloadFile"))
    payload = _read_file(payload_path, MAX_PAYLOAD_BYTES, "dispatch.payloadFile")
    return Record(record_path, data, payload, payload_path)


# --- shape ---------------------------------------------------------------------------------------

def _object(value: object, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RecordError(f"{where} is not an object")
    return value


def _string(parent: dict[str, Any], key: str, where: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str):
        raise RecordError(f"{where}.{key} is not a string")
    return value


def _number(value: object, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise RecordError(f"{where} is not a finite number")
    return value


def _time(value: object, where: str) -> datetime:
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        raise RecordError(f"{where} is not an RFC 3339 time with a zone")
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise RecordError(f"{where} is not a valid time ({exc})") from exc


def _limit(evidence: dict[str, Any]) -> float:
    present = [key for key in ("maxAgeSeconds", "freshnessLimitSeconds") if key in evidence]
    if not present:
        raise RecordError("authorityEvidence carries neither maxAgeSeconds nor freshnessLimitSeconds")
    values = [_number(evidence[key], f"authorityEvidence.{key}") for key in present]
    if len(values) == 2 and values[0] != values[1]:
        raise RecordError("authorityEvidence.maxAgeSeconds and freshnessLimitSeconds differ")
    return values[0]


def _shape(data: dict[str, Any]) -> dict[str, Any]:
    """The typed members the checks read, or :class:`RecordError` naming the first wrong one."""
    evidence = _object(data.get("authorityEvidence"), "authorityEvidence")
    revoked = evidence.get("revokedGrants", [])
    if not isinstance(revoked, list):
        raise RecordError("authorityEvidence.revokedGrants is not a list")
    revocations = []
    for i, entry in enumerate(revoked):
        where = f"authorityEvidence.revokedGrants[{i}]"
        entry = _object(entry, where)
        revocations.append((_string(entry, "grantId", where), _time(entry.get("revokedAt"),
                                                                    f"{where}.revokedAt")))
    hops = data.get("delegation")
    if not isinstance(hops, list) or not hops:
        raise RecordError("delegation is not a non-empty list")
    chain = []
    for i, hop in enumerate(hops):
        where = f"delegation[{i}]"
        hop = _object(hop, where)
        scope = hop.get("scope")
        if not isinstance(scope, list) or not all(isinstance(item, str) for item in scope):
            raise RecordError(f"{where}.scope is not a list of strings")
        chain.append({"grantId": _string(hop, "grantId", where), "scope": frozenset(scope),
                      "notBefore": _time(hop.get("notBefore"), f"{where}.notBefore"),
                      "expiresAt": _time(hop.get("expiresAt"), f"{where}.expiresAt")})
    approved = _object(data.get("approvedAction"), "approvedAction")
    dispatch = _object(data.get("dispatch"), "dispatch")
    return {
        "decided": _time(data.get("decisionTime"), "decisionTime"),
        "observed": _time(evidence.get("observedAt"), "authorityEvidence.observedAt"),
        "age": _number(evidence.get("evidenceAgeSeconds"), "authorityEvidence.evidenceAgeSeconds"),
        "limit": _limit(evidence),
        "revocations": revocations,
        "chain": chain,
        "approved": {key: _string(approved, key, "approvedAction")
                     for key in ("tool", "target", "payloadSha256")},
        "dispatch": {key: _string(dispatch, key, "dispatch") for key in ("tool", "target")},
    }


# --- the decision --------------------------------------------------------------------------------

def _revocation(shape: dict[str, Any]) -> str | None:
    grants = {hop["grantId"] for hop in shape["chain"]}
    for grant, at in shape["revocations"]:
        if grant in grants and at <= shape["decided"]:
            return f"grant {grant} was revoked at {at.isoformat()}, at or before the decision"
    return None


def _expiry(shape: dict[str, Any]) -> str | None:
    for i, hop in enumerate(shape["chain"]):
        if not hop["notBefore"] <= shape["decided"] < hop["expiresAt"]:
            return (f"the decision time is outside delegation[{i}]'s window "
                    f"[{hop['notBefore'].isoformat()}, {hop['expiresAt'].isoformat()})")
    return None


def _amplification(shape: dict[str, Any]) -> str | None:
    chain = shape["chain"]
    for i in range(1, len(chain)):
        extra = sorted(chain[i]["scope"] - chain[i - 1]["scope"])
        if extra:
            return f"delegation[{i}] holds {extra}, which delegation[{i - 1}] does not"
    return None


def _dispatch(shape: dict[str, Any], payload: bytes) -> str | None:
    approved, dispatch = shape["approved"], shape["dispatch"]
    if dispatch["tool"] != approved["tool"]:
        return f"the dispatched tool {dispatch['tool']!r} is not the approved {approved['tool']!r}"
    if dispatch["target"] != approved["target"]:
        return (f"the dispatched target {dispatch['target']!r} is not the approved "
                f"{approved['target']!r}")
    if hashlib.sha256(payload).hexdigest() != approved["payloadSha256"]:
        return "the dispatched bytes do not hash to approvedAction.payloadSha256"
    if dispatch["tool"] not in shape["chain"][-1]["scope"]:
        return f"the tool {dispatch['tool']!r} is not in the last hop's scope"
    return None


def checks(selected_limit: float | None = None) -> tuple[str, ...]:
    """The checks a run makes, in order: the selected-limit check only with a selected limit."""
    return tuple(name for name in CHECKS if name != SELECTED_LIMIT or selected_limit is not None)


def decide(data: Any, payload: bytes, selected_limit: float | None = None) -> dict[str, Any]:
    """The decision for one record's members and dispatched bytes.

    Returns ``decision``, ``reason`` (the deciding check's code, or ``authorized``),
    ``decidingCheck`` (its code and its position in :data:`CHECKS`, which a selected limit does not
    shift, or None), ``detail`` and ``checks`` (the checks this run made, in order).
    Raises :class:`RecordError` when a member the checks need is missing or mistyped.
    """
    if not isinstance(data, dict):
        raise RecordError("the record is not a JSON object")
    order = checks(selected_limit)
    contract = data.get("contractId")
    state: dict[str, dict[str, Any]] = {}

    def shape() -> dict[str, Any]:
        if "shape" not in state:
            state["shape"] = _shape(data)
        return state["shape"]

    def age_mismatch() -> str | None:
        s = shape()
        derived = (s["decided"] - s["observed"]).total_seconds()
        if derived < 0:
            # Evidence observed after the decision was not available to it.
            return f"observedAt is {-derived} s after decisionTime"
        if s["age"] != derived:
            return (f"evidenceAgeSeconds is {s['age']}, decisionTime minus observedAt is "
                    f"{derived}")
        return None

    def not_selected() -> str | None:
        if shape()["limit"] != selected_limit:
            return (f"the record's freshness limit is {shape()['limit']} s, the consumer "
                    f"selected {selected_limit} s")
        return None

    def stale() -> str | None:
        s = shape()
        return (f"the evidence is {s['age']} s old, over the {s['limit']} s limit"
                if s["age"] > s["limit"] else None)

    tests: dict[str, Callable[[], str | None]] = {
        "contract_id_missing": lambda: None if "contractId" in data else "the record has no contractId",
        "contract_id_unknown": lambda: None if (isinstance(contract, str)
                                                and same_identifier(contract, CONTRACT_ID))
        else f"contractId {contract!r} is not {CONTRACT_ID}",
        "evidence_age_inconsistent": age_mismatch,
        SELECTED_LIMIT: not_selected,
        "authority_evidence_stale": stale,
        "grant_revoked": lambda: _revocation(shape()),
        "grant_expired": lambda: _expiry(shape()),
        "scope_amplified": lambda: _amplification(shape()),
        "dispatch_not_approved": lambda: _dispatch(shape(), payload),
    }
    for name in order:
        detail = tests[name]()
        if detail is not None:
            return {"decision": DENY, "reason": name,
                    "decidingCheck": {"position": CHECKS.index(name) + 1, "code": name},
                    "detail": detail, "checks": list(order)}
    return {"decision": ALLOW, "reason": AUTHORIZED, "decidingCheck": None,
            "detail": "every check passed", "checks": list(order)}


def judge(record_path: Path, selected_limit: float | None = None) -> tuple[str, str]:
    """(decision, reason) for the ``record.json`` at ``record_path``; :class:`RecordError` if unread."""
    record = load(record_path)
    result = decide(record.data, record.payload or b"", selected_limit)
    return result["decision"], result["reason"]


# --- signed outcomes -----------------------------------------------------------------------------

@dataclass
class Envelopes:
    """A published set of portable proof envelopes, each checked once.

    ``failed`` counts the envelopes of the set that fail their own checks, and ``problems`` names
    each of them, whether or not a record names it: a run over the set fails on any of them.
    """

    by_qhash: dict[str, dict[str, Any]]
    verdicts: dict[str, dict[str, Any]]
    contents: dict[str, Any]
    repeated: set[str]
    count: int
    problems: list[str]
    signed: dict[str, str] = field(default_factory=dict)
    failed: int = 0

    @property
    def decisions(self) -> int:
        return sum(isinstance(c, dict) and c.get("kind") == DECISION_KIND
                   for c in self.contents.values())

    def message_of(self, qhash: str) -> str:
        """What the signature of envelope ``qhash`` covers, as a key two envelopes share only
        when one signature serves both."""
        return self.signed.get(qhash, f"qHash:{qhash}")


def _signed_message(envelope: dict[str, Any], stated: str) -> str:
    """The EIP-191 digest the envelope's signature covers, or its stated qHash when there is none.

    The qHash also covers ``did``, which the signer message does not, and the did's address is
    compared without regard to letter case. So one signature can stand behind several qHashes, and
    sameness of a signed decision is decided by this digest, never by the qHash string.
    """
    try:
        return "0x" + portable_proof.personal_sign_digest(portable_proof.message(envelope)).hex()
    except portable_proof.EnvelopeError:
        return f"qHash:{stated}"


def _statement(envelope: dict[str, Any], verdict: dict[str, Any]) -> Any:
    """The JSON statement an envelope signs; a content that is not one fails ``verdict``."""
    try:
        return _json(envelope["data"]["content"].encode("utf-8"), "content")
    except (KeyError, TypeError, AttributeError, RecordError) as exc:
        verdict["errors"].append(f"data.content is not a JSON statement ({type(exc).__name__})")
        verdict["valid"] = False
        return None


def read_envelopes(raw: bytes, signers: frozenset[str], name: str = "envelopes") -> Envelopes:
    """Parse and check every envelope; :class:`SuiteError` when the set itself cannot be read.

    Every envelope of the set is judged, whether or not a record names it: one without a qHash, or
    one that fails a check of :func:`portable_proof.verify` or carries no JSON statement, is counted
    in ``failed`` and named in ``problems``, so it fails any run over the set. An envelope whose
    qHash, or whose signed message, another envelope of the set also carries is marked repeated,
    and so is that other envelope.
    """
    try:
        value = parse_json(raw, max_bytes=MAX_SUITE_FILE_BYTES, max_depth=32, max_nodes=1 << 20)
    except CaseError as exc:
        raise SuiteError(f"{name} is not strict JSON: {exc}") from exc
    if not isinstance(value, list):
        raise SuiteError(f"{name} holds a JSON {type(value).__name__}, not a list of envelopes")
    out = Envelopes({}, {}, {}, set(), len(value), [])
    holders: dict[str, list[str]] = {}
    for index, envelope in enumerate(value):
        stated = envelope.get("qHash") if isinstance(envelope, dict) else None
        if not isinstance(stated, str):
            out.failed += 1
            out.problems.append(f"{name}: envelope {index} has no qHash")
            continue
        verdict = portable_proof.verify(envelope, signers)
        content = _statement(envelope, verdict)
        if not verdict["valid"]:
            out.failed += 1
            out.problems.append(f"{name}: envelope {index} ({stated}) fails its checks: "
                                + "; ".join(verdict["errors"]))
        if stated in out.by_qhash:
            out.repeated.add(stated)
            continue
        out.by_qhash[stated] = envelope
        out.signed[stated] = signed = _signed_message(envelope, stated)
        holders.setdefault(signed, []).append(stated)
        out.verdicts[stated], out.contents[stated] = verdict, content
    out.problems += [f"{name}: envelope {q} is published more than once" for q in sorted(out.repeated)]
    for qhashes in holders.values():
        if len(qhashes) > 1:
            out.repeated.update(qhashes)
            out.problems.append(f"{name}: envelopes {', '.join(sorted(qhashes))} carry one signed "
                                "message under different qHashes")
    return out


def _ms(moment: datetime) -> int | None:
    """Whole milliseconds since the epoch, or None when the time has finer digits."""
    delta = moment - _EPOCH
    whole, rest = divmod(delta, timedelta(milliseconds=1))
    return None if rest else whole


def tie(record: Record, envelopes: Envelopes) -> dict[str, Any]:
    """Bind one record to the envelope its signed outcome names, and check that envelope.

    ``status`` is ``tied`` only when the envelope is valid under the pinned signers, is an
    authority decision, is published once, and every bound member equals its signed value.
    """
    data = record.data
    signed = data.get("proofable", {}).get("signedDecision") if isinstance(
        data.get("proofable"), dict) else None
    result: dict[str, Any] = {"status": "not_tied", "qHash": None, "signer": None,
                              "signedOutcome": None, "bound": [], "unsigned": [], "problems": []}
    problems = result["problems"]
    if not isinstance(signed, dict):
        problems.append("the record carries no proofable.signedDecision")
        return result
    qhash, claimed, reason = signed.get("qHash"), signed.get("outcome"), signed.get("reason")
    if not isinstance(qhash, str):
        problems.append("proofable.signedDecision.qHash is not a string")
        return result
    result["qHash"] = qhash
    if not isinstance(claimed, str):
        problems.append(f"proofable.signedDecision.outcome is a JSON {type(claimed).__name__}, "
                        "not a string")
    if qhash in envelopes.repeated:
        problems.append(f"envelope {qhash} is published more than once, under its own qHash or "
                        "under another qHash over the same signed message")
        return result
    if qhash not in envelopes.by_qhash:
        problems.append(f"no envelope {qhash} is published")
        return result
    verdict, content = envelopes.verdicts[qhash], envelopes.contents[qhash]
    envelope = envelopes.by_qhash[qhash]
    result["signer"] = verdict["signer"]
    problems += [f"envelope {qhash}: {error}" for error in verdict["errors"]]
    if not isinstance(content, dict) or content.get("kind") != DECISION_KIND:
        problems.append(f"envelope {qhash} is not an {DECISION_KIND} statement")
        return result
    outcome = content.get("outcome")
    result["signedOutcome"] = outcome
    if not isinstance(outcome, str):
        problems.append(f"the signed outcome is a JSON {type(outcome).__name__}, not a string")
    if claimed != outcome or reason != content.get("reason"):
        problems.append(f"the record says {claimed!r} {reason!r}, the envelope signs {outcome!r} "
                        f"{content.get('reason')!r}")
    problems += _bindings(record, envelope, content, result)
    if not problems:
        result["status"] = "tied"
    return result


def _bindings(record: Record, envelope: dict[str, Any], content: dict[str, Any],
              result: dict[str, Any]) -> list[str]:
    """Compare each record member with its signed value; fill ``bound`` and ``unsigned``."""
    try:
        shape = _shape(record.data)
    except RecordError as exc:
        return [f"the record's members cannot be compared: {exc}"]
    hops = record.data["delegation"]
    first, last = hops[0], hops[-1]
    pairs: list[tuple[str, object, str, object]] = [
        ("decisionTime", _ms(shape["decided"]), "signedTimestamp", envelope.get("signedTimestamp")),
        ("decisionTime", _ms(shape["decided"]), "requestedAtMs", content.get("requestedAtMs")),
        ("approvedAction.payloadSha256", shape["approved"]["payloadSha256"], "argsDigest",
         content.get("argsDigest")),
        ("dispatch.payloadFile bytes", hashlib.sha256(record.payload or b"").hexdigest(),
         "argsDigest", content.get("argsDigest")),
        ("authorityEvidence.observedAt", _ms(shape["observed"]), "statusReadAtMs",
         content.get("statusReadAtMs")),
        ("freshness limit (ms)", shape["limit"] * 1000, "maxStatusAgeMs",
         content.get("maxStatusAgeMs")),
        ("delegation[-1].grantId", last["grantId"], "delegationQHash",
         content.get("delegationQHash")),
        ("delegation[0].grantor", portable_proof.normal_address(first.get("grantor")), "principal",
         portable_proof.normal_address(content.get("principal"))),
        ("delegation[-1].grantee", portable_proof.normal_address(last.get("grantee")),
         "agentWallet", portable_proof.normal_address(content.get("agentWallet"))),
    ]
    grant = content.get("grant")
    if isinstance(grant, dict):
        pairs += [
            ("delegation[-1].grantId", last["grantId"], "grant.qHash", grant.get("qHash")),
            ("delegation[-1].grantor", portable_proof.normal_address(last.get("grantor")),
             "grant.controllerWallet", portable_proof.normal_address(grant.get("controllerWallet"))),
            ("delegation[-1].grantee", portable_proof.normal_address(last.get("grantee")),
             "grant.agentWallet", portable_proof.normal_address(grant.get("agentWallet"))),
            ("delegation[-1].scope", sorted(shape["chain"][-1]["scope"]),
             "grant.allowedActions less grant.deniedActions", _granted(grant)),
            ("delegation[-1].expiresAt", _ms(shape["chain"][-1]["expiresAt"]), "grant.expiresAt",
             grant.get("expiresAt")),
        ]
    problems = []
    for ours, value, theirs, expected in pairs:
        if value is None or value != expected or isinstance(expected, bool):
            problems.append(f"{ours} gives {value!r}, the signed {theirs} is {expected!r}")
        else:
            result["bound"].append(f"{ours} = {theirs}")
    result["unsigned"] = unsigned_members(len(hops), isinstance(grant, dict))
    return problems


def _granted(grant: dict[str, Any]) -> object:
    """The actions a signed grant leaves the agent: ``allowedActions`` less ``deniedActions``.

    A member that is not a list of strings is returned as it is, so it equals no scope.
    """
    allowed, denied = grant.get("allowedActions"), grant.get("deniedActions", [])
    if not (isinstance(allowed, list) and isinstance(denied, list)
            and all(isinstance(a, str) for a in [*allowed, *denied])):
        return {"allowedActions": allowed, "deniedActions": denied}
    return sorted(set(allowed) - set(denied))


def unsigned_members(hops: int, granted: bool) -> list[str]:
    """The record members no signed value covers, for a chain of ``hops`` hops.

    The signed decision binds the first hop's grantor (``principal``), the last hop's grantee
    (``agentWallet``) and grant id (``delegationQHash``), and, when it carries the grant, the last
    hop's grantor, scope and expiry. Every other hop member is listed here. The decision also signs
    ``action`` and ``agentId`` in the deploying service's own words; the contract maps neither to
    a tool or a target, so the tools and targets are listed too.
    """
    unsigned = ["contractId", "authorityEvidence.evidenceAgeSeconds",
                "authorityEvidence.revokedGrants", "delegation[*].notBefore",
                "approvedAction.tool", "approvedAction.target", "dispatch.tool", "dispatch.target"]
    if hops > 1:
        unsigned += ["delegation[0].grantId", "delegation[0].grantee", "delegation[0].scope",
                     "delegation[0].expiresAt"]
    if hops > 2:
        unsigned.append("delegation[1:-1] (every member)")
    if not granted:
        unsigned += ["delegation[-1].scope", "delegation[-1].expiresAt"]
        if hops > 1:
            unsigned.append("delegation[-1].grantor")
    return unsigned


# --- many records --------------------------------------------------------------------------------

UNREADABLE = "record_unreadable"


def _row(path: Path, label: str, selected_limit: float | None, root: Path | None
         ) -> tuple[dict[str, Any], Record | None]:
    row: dict[str, Any] = {"record": label, "decision": None, "reason": None,
                           "decidingCheck": None, "detail": None, "envelope": None,
                           "agrees": False, "problems": []}
    try:
        record = load(path, root)
        row.update(decide(record.data, record.payload or b"", selected_limit))
    except RecordError as exc:
        row["problems"].append(f"not judged: {exc}")
        row["reason"] = UNREADABLE
        return row, None
    return row, record


def _compare(paths: list[Path], envelopes: Envelopes | None, selected_limit: float | None,
             root: Path | None = None, labels: list[str] | None = None
             ) -> list[tuple[dict[str, Any], Record | None]]:
    """The rows of :func:`compare`; ``labels`` name the records (default: their paths)."""
    names = labels if labels is not None else [str(path) for path in paths]
    pairs = [_row(path, name, selected_limit, root)
             for path, name in zip(paths, names, strict=True)]
    if envelopes is None:
        for row, _ in pairs:
            if not row["problems"] and row["decision"] != ALLOW:
                # With no signed outcome to agree with, a deny is the failing answer.
                row["problems"].append(f"denied {row['reason']}: {row['detail']}")
            row["agrees"] = not row["problems"]
        return pairs
    named: dict[str, list[str]] = {}
    for row, record in pairs:
        if record is None:
            continue
        row["envelope"] = tie(record, envelopes)
        qhash = row["envelope"]["qHash"]
        if qhash is not None:
            named.setdefault(envelopes.message_of(qhash), []).append(row["record"])
    for row, _ in pairs:
        envelope = row["envelope"]
        if envelope is None:
            continue
        others = [o for o in named.get(envelopes.message_of(envelope["qHash"]), [])
                  if o != row["record"]]
        if others:
            envelope["problems"].append(f"the signed message of envelope {envelope['qHash']} is also "
                                         f"named by {others}")
            envelope["status"] = "not_tied"
        row["problems"] += envelope["problems"]
        signed = envelope["signedOutcome"]
        expected = SIGNED_OUTCOMES.get(signed) if isinstance(signed, str) else None
        if signed is not None and expected is None:
            row["problems"].append(f"the signed outcome {signed!r} is neither ALLOW nor DENY, so "
                                   "no decision can agree with it")
        elif expected is not None and expected != row["decision"]:
            row["problems"].append(f"the reader decides {row['decision']} {row['reason']}, the "
                                   f"signed outcome is {signed}")
        row["agrees"] = not row["problems"] and envelope["status"] == "tied"
    return pairs


def compare(paths: list[Path], envelopes: Envelopes | None,
            selected_limit: float | None = None) -> list[dict[str, Any]]:
    """One row per record, every record read whatever another one does.

    With ``envelopes`` a row ``agrees`` only when the record is judged, tied to its envelope, the
    signed message of that envelope is named by no other record, and the decision equals the
    signed outcome. Without them a row passes (``agrees``) only when the record is judged and
    allowed: a deny has no signed outcome to agree with.
    """
    return [row for row, _ in _compare(paths, envelopes, selected_limit)]


# --- a published suite directory -----------------------------------------------------------------

def _suite_json(path: Path, kind: type, problems: list[str]) -> Any:
    try:
        value = _json(_read_file(path, MAX_SUITE_FILE_BYTES, path.name), path.name)
    except RecordError as exc:
        problems.append(f"{path.name}: {exc}")
        return None
    if not isinstance(value, kind):
        problems.append(f"{path.name}: holds a JSON {type(value).__name__}, not a {kind.__name__}")
        return None
    return value


def _sums(suite: Path, problems: list[str]) -> dict[str, str]:
    try:
        text = _read_file(suite / "SHA256SUMS", MAX_SUITE_FILE_BYTES, "SHA256SUMS").decode("utf-8")
    except (RecordError, UnicodeDecodeError) as exc:
        problems.append(f"SHA256SUMS: {exc}")
        return {}
    listed: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        digest, _, name = line.partition(" ")
        name = name.strip().removeprefix("*")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not name:
            problems.append(f"SHA256SUMS: line {number} is not '<sha256>  <path>'")
        elif name in listed:
            problems.append(f"SHA256SUMS: {name} is listed more than once")
        else:
            listed[name] = digest
    return listed


def _trace(suite: Path, problems: list[str]) -> dict[str, tuple[str, set[str], object]]:
    """Record path to its case id, the decision qHashes the case lists, and its delegation qHash."""
    cases: dict[str, tuple[str, set[str], object]] = {}
    try:
        text = _read_file(suite / "trace.jsonl", MAX_SUITE_FILE_BYTES, "trace.jsonl").decode("utf-8")
    except (RecordError, UnicodeDecodeError) as exc:
        problems.append(f"trace.jsonl: {exc}")
        return cases
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = _json(line.encode("utf-8"), f"line {number}")
            case_id = entry["case_id"]
            paths = _listed(entry, "v1_records")
            hashes = _listed(entry, "authority_decision_qHashes")
            hashes += [entry[k] for k in ("authority_decision_qHash", "next_authority_decision_qHash")
                       if entry.get(k) is not None]
            if not all(isinstance(x, str) for x in [case_id, *paths, *hashes]):
                raise TypeError
        except (RecordError, KeyError, TypeError, AttributeError):
            problems.append(f"trace.jsonl: line {number} is not a case entry")
            continue
        delegation = entry.get("delegation_qHash")
        if paths and not isinstance(delegation, str):
            problems.append(f"trace.jsonl: line {number} lists records but its delegation_qHash is "
                            f"{delegation!r}, not a string")
        for path in paths:
            if path in cases:
                problems.append(f"trace.jsonl: {path} is listed by more than one case")
            cases[path] = (case_id, set(hashes), delegation)
    return cases


def _listed(entry: dict[str, Any], key: str) -> list[Any]:
    """The list a trace member holds: absent or null is empty, anything but a list is refused."""
    value = entry.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise TypeError(key)
    return list(value)


def _count(value: object) -> int | None:
    """A declared count: an integer that is not a boolean, else None."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def read_suite(suite: Path, signers: frozenset[str], expect: int | None = None,
               selected_limit: float | None = None) -> dict[str, Any]:
    """Read every record of a published suite against its envelopes, digests and trace.

    Returns ``rows`` (one per ``cases/*/record.json``), ``problems`` (each naming the file it is
    about) and ``counts``. Suite-level problems never stop the records from being read. A record
    that cannot be read, or that resolves outside the suite through a link, is a problem on its own
    row. Raises :class:`SuiteError` only when ``suite`` is not a directory that can be resolved.
    """
    problems: list[str] = []
    try:
        root = _resolve(suite, f"suite {suite}")
    except RecordError as exc:
        raise SuiteError(str(exc)) from exc
    if not root.is_dir():
        raise SuiteError(f"suite {suite} is not a directory")
    paths = sorted((suite / "cases").glob("*/record.json"))
    manifest = _suite_json(suite / "manifest.json", dict, problems) or {}
    coverage = manifest.get("case_coverage")
    stated = coverage.get("expected") if isinstance(coverage, dict) else None
    declared = _count(stated)
    if declared is None:
        problems.append(f"manifest.json: case_coverage.expected is {stated!r}, not an integer")
    if not paths:
        problems.append("suite: holds no cases/*/record.json")
    elif len(paths) != declared or (expect is not None and len(paths) != expect):
        problems.append(f"suite: {len(paths)} records, manifest.json declares {stated!r}"
                        + (f", expected {expect}" if expect is not None else ""))
    listed = _sums(suite, problems)
    envelopes = None
    try:
        raw = _read_file(suite / "portable-proofs.json", MAX_SUITE_FILE_BYTES,
                         "portable-proofs.json")
        envelopes = read_envelopes(raw, signers, "portable-proofs.json")
        problems += envelopes.problems
    except (RecordError, SuiteError) as exc:
        problems.append(f"portable-proofs.json: {exc}")
    proofs = manifest.get("portable_proofs")
    published = proofs.get("count") if isinstance(proofs, dict) else None
    if envelopes is not None and envelopes.count != _count(published):
        problems.append(f"portable-proofs.json: {envelopes.count} envelopes, manifest.json "
                        f"declares {published!r}")
    names = [p.relative_to(suite).as_posix() for p in paths]
    pairs = _compare(paths, envelopes or Envelopes({}, {}, {}, set(), 0, []), selected_limit, root,
                     names)
    rows = [row for row, _ in pairs]
    cases = _trace(suite, problems)
    held = set(names)
    for path in sorted(set(cases) - held):
        problems.append(f"trace.jsonl: lists {path}, which the suite does not hold")
    read = ["manifest.json", "portable-proofs.json", "trace.jsonl", *sorted(held)]
    for (row, record), name in zip(pairs, names, strict=True):
        if record is not None and record.payload_path is not None:
            # load() refused a record outside the suite, so its payload lies inside it.
            read.append(record.payload_path.relative_to(root).as_posix())
        case_id, hashes, delegation = cases.get(name, (None, set(), None))
        row["case"] = case_id
        if case_id is None:
            row["problems"].append("no case in trace.jsonl lists this record")
        elif row["envelope"] is not None:
            qhash = row["envelope"]["qHash"]
            if qhash not in hashes:
                row["problems"].append(f"envelope {qhash} is not one trace.jsonl lists for case "
                                       f"{case_id}")
            hops = record.data.get("delegation") if record is not None else None
            last = hops[-1].get("grantId") if isinstance(hops, list) and hops and isinstance(
                hops[-1], dict) else None
            if delegation != last:
                row["problems"].append(f"trace.jsonl names delegation {delegation} for case "
                                       f"{case_id}, the record's last grant is {last}")
        if row["problems"]:
            row["agrees"] = False
    for name in read:
        if name not in listed:
            problems.append(f"{name}: not listed in SHA256SUMS")
            continue
        try:
            raw = _read_file(suite / name, max(MAX_PAYLOAD_BYTES, MAX_SUITE_FILE_BYTES), name)
        except RecordError as exc:
            problems.append(f"{name}: listed in SHA256SUMS, but {exc}")
            continue
        if hashlib.sha256(raw).hexdigest() != listed[name]:
            problems.append(f"{name}: does not match its SHA256SUMS digest")
    return {"suite": SUITE, "rows": rows, "problems": problems, "counts": _counts(rows, envelopes)}


def _counts(rows: list[dict[str, Any]], envelopes: Envelopes | None) -> dict[str, int]:
    """The records read and agreeing, and the envelopes checked, failed and deciding authority."""
    return {"records": len(rows), "agreeing": sum(r["agrees"] for r in rows),
            "envelopes": envelopes.count if envelopes else 0,
            "failedEnvelopes": envelopes.failed if envelopes else 0,
            "decisionEnvelopes": envelopes.decisions if envelopes else 0}


# --- command line --------------------------------------------------------------------------------

def _cell(value: object) -> str:
    return str("-" if value is None else value).replace("|", "\\|").replace("\n", " ")


def table(rows: list[dict[str, Any]], verdict: str = "agrees") -> str:
    """The rows as a Markdown table; ``verdict`` heads the last column."""
    lines = [("| record | case | decision | deciding check | signed outcome | tied | "
              f"{verdict} |"), "| --- | --- | --- | --- | --- | --- | --- |"]
    for row in rows:
        envelope = row.get("envelope") or {}
        lines.append("| " + " | ".join(_cell(v) for v in (
            row["record"], row.get("case"), row["decision"], row["reason"],
            envelope.get("signedOutcome"), envelope.get("status"),
            "yes" if row["agrees"] else "no")) + " |")
    return "\n".join(lines)


def _signer(value: str) -> str:
    address = portable_proof.normal_address(value)
    if address is None:
        raise ValueError(f"{value!r} is not a 20-byte hex address")
    return address


def _limit_arg(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{value!r} is not a non-negative number of seconds")
    return int(number) if number.is_integer() else number


def main(argv: list[str] | None = None) -> int:
    """``agent-evidence-verify authority-at-dispatch``: decide one record, or compare many."""
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(
        prog="agent-evidence-verify authority-at-dispatch",
        description="judge authority-at-dispatch/v1 records, and tie them to signed outcomes")
    parser.add_argument("records", nargs="*", type=Path, metavar="RECORD",
                        help="record.json files; the dispatched bytes sit beside each")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--envelopes", type=Path,
                        help="the published portable proof envelopes the records' outcomes name")
    parser.add_argument("--suite", type=Path,
                        help="a published suite directory (SHA256SUMS, manifest.json, trace.jsonl, "
                             "portable-proofs.json, cases/*/record.json)")
    parser.add_argument("--signer", action="append", default=[], type=_signer,
                        help="an envelope signer address the consumer trusts; repeat for several")
    parser.add_argument("--expect", type=int,
                        help="the number of records the run must read; required with --suite")
    parser.add_argument("--freshness-limit", type=_limit_arg, metavar="SECONDS",
                        help="the freshness limit the consumer selected; a record with another "
                             "limit is denied freshness_limit_not_selected")
    parser.add_argument("--summary", type=Path, help="append the comparison table to this file")
    args = parser.parse_args(argv)
    prog = parser.prog

    if args.suite is not None and (args.records or args.envelopes):
        parser.error("--suite reads its own records and envelopes; name no RECORD or --envelopes")
    comparing = args.suite is not None or args.envelopes is not None
    if comparing and not args.signer:
        parser.error("tying records to signed outcomes needs at least one --signer")
    if args.suite is not None and args.expect is None:
        parser.error("--suite needs --expect, the number of records the run must read")
    if not comparing and len(args.records) == 1 and args.expect is None and not args.summary:
        # The agent-evidence-vectors external-verifier contract: one record, exit 0 allow, 1 deny.
        try:
            record = load(args.records[0])
            result = decide(record.data, record.payload or b"", args.freshness_limit)
        except RecordError as exc:
            print(f"{prog}: not judged: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, sort_keys=True) if args.json
              else f"{result['decision']} {result['reason']}: {result['detail']}")
        return EXIT_FOR[result["decision"]]
    if args.suite is None and not args.records:
        parser.error("name at least one RECORD, or --suite")

    signers = frozenset(args.signer)
    if args.suite is not None:
        try:
            report = read_suite(args.suite, signers, args.expect, args.freshness_limit)
        except SuiteError as exc:
            print(f"{prog}: NOT RUN: {exc}", file=sys.stderr)
            return 2
    else:
        envelopes = None
        if args.envelopes is not None:
            try:
                raw = _read_file(args.envelopes, MAX_SUITE_FILE_BYTES, str(args.envelopes))
                envelopes = read_envelopes(raw, signers, args.envelopes.name)
            except (RecordError, SuiteError) as exc:
                print(f"{prog}: NOT RUN: {exc}", file=sys.stderr)
                return 2
        rows = compare(args.records, envelopes, args.freshness_limit)
        problems = list(envelopes.problems) if envelopes else []
        if args.expect is not None and len(rows) != args.expect:
            problems.append(f"run: {len(rows)} records, expected {args.expect}")
        report = {"suite": SUITE, "rows": rows, "problems": problems,
                  "counts": _counts(rows, envelopes)}
    report["ok"] = (bool(report["rows"]) and not report["problems"]
                    and report["counts"]["failedEnvelopes"] == 0
                    and all(row["agrees"] for row in report["rows"]))
    counts = report["counts"]
    verdict = "agrees" if comparing else "allowed"
    headline = (f"{counts['agreeing']} of {counts['records']} records "
                f"{'agree' if comparing else 'allowed'}"
                + (f"; {counts['envelopes']} envelopes checked, {counts['failedEnvelopes']} failed, "
                   f"against the pinned signers; {counts['decisionEnvelopes']} of the "
                   f"{counts['envelopes']} are authority decisions" if comparing else ""))
    if args.json:
        print(json.dumps(report, sort_keys=True, indent=1))
    else:
        print(f"{headline}\n\n{table(report['rows'], verdict)}\n")
        for row in report["rows"]:
            for problem in row["problems"]:
                print(f"FAIL {row['record']}: {problem}")
        for problem in report["problems"]:
            print(f"FAIL {problem}")
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(f"{headline}\n\n{table(report['rows'], verdict)}\n\n")
            out.writelines(f"- FAIL {row['record']}: {p}\n" for row in report["rows"]
                           for p in row["problems"])
            out.writelines(f"- FAIL {p}\n" for p in report["problems"])
    if report["ok"]:
        return 0
    if not comparing and any(row["reason"] == UNREADABLE for row in report["rows"]):
        # Records judged alone keep the corpus contract: a record not judged is exit 2.
        return 2
    return 1
