"""Offline re-check of the authority a tool-call ``authorize`` record rests on.

An ``authorize`` record whose ``reason`` is one of the authority reasons below carries an
``authority`` object, and the verifier re-runs the matching check from the record alone plus the
trust the auditor pins (``Trust``): grant issuers, approver keys and quorum policies, revocations.

``check_signed_record`` judges one record as the journal holds it, a DSSE envelope line, with no journal around it:
the envelope under a pinned record signer (or a session key a supplied certificate binds to one), the signer checks
``journal`` runs on every line, then the authority check. Its verdict is ``allow``, ``allow_revocation_waived``,
``deny`` or ``not_established``; a deny always beats not_established.

Revocation is never skipped in silence. With no chain pinned and no waiver (``Trust.waive_revocation``) the revocation
status is ``not_pinned`` and nothing that rests on it is established. A pinned chain whose head was issued before the
record's ``at`` cannot hold a revocation in force at ``at`` (every entry has ``revokedAt <= issuedAt``), so that record
is ``revocation_not_current``. A head issued at or after ``at`` is necessary, not sufficient: a later list may still
revoke with a ``revokedAt`` before ``at``. So an allow claims "as of" the head, and the verdict names it
(``revocationHead``).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from . import governance, grants, quorum
from .core import admitted_loads, call_args_of, load_public, open_envelope
from .grants import micros, ts
from .identifiers import same_identifier
from .possession import (
    DEFAULT_SKEW,
    SPENT_METHODS,
    admit_window,
    possession_record_problem,
    skew_problem,
)
from .records import TOOL_CALL_RECORD
from .revocation import RevocationState
from .signing import Delegation, verify_session_key

GRANT_ALLOW = "grant"
QUORUM_ALLOW = "quorum"
#: The identity profiles a trust may pin (the TypeScript twin's ``PROFILES``).
IDENTITY_PROFILES = ("basic", "strict")


@dataclass(frozen=True)
class Trust:
    """What an auditor pins before verifying: nothing here is read from the records themselves."""

    grant_root_key_ids: frozenset[str] = frozenset()
    quorum_policies: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    revocations: RevocationState | None = None
    #: issuer URL -> the RFC 7638 thumbprints the auditor pins for that issuer's signing keys
    identity_issuers: Mapping[str, frozenset[str]] = field(default_factory=dict)
    #: "basic" accepts a principals block without an act chain (graded); "strict" refuses it (and accepts an
    #: "autonomous" block, which is strict-equivalent)
    identity_profile: str = "basic"
    #: agent client id -> the (issuer, subject) pairs registered as its sponsors: the registry an autonomous
    #: block's sponsor must be in. Unset, no autonomous block verifies.
    agent_sponsors: Mapping[str, frozenset[tuple[str, str]]] = field(default_factory=dict)
    #: Grant chains (root to leaf) the auditor pins, beside the ones a record's own authority carries: the standing
    #: grants an autonomous block may name. Each is verified against ``grant_root_key_ids`` before it counts.
    standing_grants: tuple[tuple[Mapping[str, Any], ...], ...] = ()
    #: Signing key id -> the custody backend its checkpoint must name ("aws-kms", "vault-transit", ...).
    key_custody: Mapping[str, str] = field(default_factory=dict)
    #: A c2sp.org/tlog-policy (text): when set, a journal verifies only with a checkpoint its quorum
    #: of witnesses (keys the customer holds) cosigned.
    witness_policy: str | None = None
    #: The DPoP freshness skew (seconds) the verifier at the call site applied: a DPoP record's ``checked`` must lie
    #: within it of the proof's ``iat``, and the replay memory spans it plus ``possession.REPLAY_GRACE`` on each spend. A
    #: ``pop`` signature's window is fixed by its profile (``possession.admit_window``) and ignores this skew.
    possession_skew_seconds: int = DEFAULT_SKEW
    #: The auditor's explicit statement that no revocation chain is checked. Without a chain and without it, every
    #: revocation check is unestablished (``revocation_not_pinned``), never skipped in silence.
    waive_revocation: bool = False
    #: The auditor's explicit statement that sealed values are not opened (no key store is given): without a key store
    #: and without it, a journal holding sealed values is unestablished (``sealed_not_opened``), never PASS.
    waive_sealed_opening: bool = False

    def __post_init__(self) -> None:
        # What the auditor pins is typed, never coerced: a text "false" or a 0 is not a waiver and a True is not a
        # skew, so a pin that is not what it says is refused at construction, never read as its truthiness.
        if type(self.waive_revocation) is not bool:
            raise TypeError("waive_revocation is a bool: the auditor's explicit statement, never a truthy value")
        if type(self.waive_sealed_opening) is not bool:
            raise TypeError("waive_sealed_opening is a bool: the auditor's explicit statement, never a truthy value")
        skew_problem(self.possession_skew_seconds)  # 0 to 2**53 - 1, as both readers hold it exactly
        if self.identity_profile not in IDENTITY_PROFILES:
            raise ValueError(f"identity_profile_unknown: {IDENTITY_PROFILES}")
        if self.waive_revocation and self.revocations is not None:
            raise ValueError("revocation_waived_and_pinned: a trust either pins a revocation chain or waives it")

    @property
    def revocation_status(self) -> str:
        """``checked`` (a chain is pinned), ``waived`` (the auditor waived it) or ``not_pinned``."""
        if self.revocations is not None:
            return "checked"
        return "waived" if self.waive_revocation else "not_pinned"

    def revocation_head(self) -> dict[str, Any] | None:
        """The head the revocation verdicts are relative to: ``{seq, issuedAt, digest}``, None when no list is folded."""
        state = self.revocations
        if state is None or state.seq == 0:
            return None
        return {"digest": state.head, "issuedAt": state.issued_at, "seq": state.seq}

    def revocation_current(self, at: Any) -> bool:
        """Whether the pinned chain's head was issued at or after ``at``: the floor below which a revocation in force at
        ``at`` cannot be in the chain. False with no list folded, and for an ``at`` outside the timestamp grammar."""
        state = self.revocations
        if state is None or state.issued_at is None:
            return False
        try:
            return micros(state.issued_at) >= micros(at)
        except ValueError:
            return False

    def key_revoked(self, kid: str, at: str) -> bool:
        return self.revocations is not None and self.revocations.key_revoked(kid, at)

    def permit_revoked(self, pid: str, at: str) -> bool:
        return self.revocations is not None and self.revocations.permit_revoked(pid, at)

    def revoked_grants(self) -> frozenset[str]:
        return self.revocations.revoked_grants() if self.revocations else frozenset()


def _args(evidence: Mapping[str, Any], pred: Mapping[str, Any], problems: list[str], where: str) -> Any:
    try:
        raw, args = call_args_of(evidence)  # canonical base64 and admitted JSON, as the TypeScript reader reads them
    except ValueError:  # bytes the strict readers refuse are not arguments a call carried
        problems.append(f"{where}:authority_args_are_not_the_call_arguments")
        return None
    if hashlib.sha256(raw).hexdigest() != pred.get("argsSha256"):
        problems.append(f"{where}:authority_args_are_not_the_call_arguments")
    return args


def _iat_problem(record: Mapping[str, Any], at: str, skew: int) -> str | None:
    """Whether a DPoP or ``pop`` signature record shows a proof its online check could have admitted.

    A record that names its profile carries ``checked``, the whole second of the verifier's clock its online check
    compared the proof with. It is admitted iff ``lo <= checked <= hi`` for ``(lo, hi) = possession.admit_window(method,
    iat, skew)``, exactly the online bounds: ``created - 5`` to ``created + 14`` for a ``pop`` signature (fixed by the
    profile, whatever the auditor's skew), ``iat - skew`` to ``iat + skew`` for DPoP. The journal's ``at`` is not read:
    it orders the chain and dates nothing about a proof, so a write held by the lock, a second writer whose clock runs
    ahead or a wall-clock step back never refuses an honest record. An honest record is inside by construction; a
    record no online check could have written is refused, whatever the journal did. The replay memory
    (``duplicate_proofs``) finds every second spend of one proof by itself; this window audits each record.

    The earlier DPoP form ``{iat, jkt, jti, method}`` carries no ``checked``, so only the record's own ``at`` is left,
    and it bounds the check from one side: the journal stamps a line at ``max(now, latest at in the file)``, so a held
    write or a second writer whose clock runs ahead puts ``at`` at or after the check. A check at or before ``at``
    admits only ``iat <= at + skew``, so that form is refused iff ``iat - at > skew``. How far ``at`` lies past ``iat``
    is no evidence (an honest write held an hour looks like an hour-old proof), so it refuses nothing; a captured proof
    spent again is found by ``duplicate_proofs``, which reads no clock. One false refusal remains, and it fails closed:
    a wall clock stepped back between the check and the write past every ``at`` in the file (or a journal clock that
    lags the check's) puts ``at`` before the check, and an honest proof whose ``iat`` the check admitted ahead of it is
    refused once ``iat - at > skew``.

    Called only once ``verify_grant_allow`` returned a ``grantDigest``, which it never does for an ``at`` outside the
    timestamp grammar (``grant_use_time_invalid``), and once ``possession_record_problem`` accepted the record, so
    ``at`` parses and ``iat`` and ``checked`` are integers: nothing here is read that could refuse."""
    method = record.get("method")
    if method not in SPENT_METHODS:
        return None
    if "checked" in record:
        lo, hi = admit_window(method, record["iat"], skew)
        return None if lo <= record["checked"] <= hi else "possession_iat_outside_skew"
    ahead = record["iat"] * 1_000_000 - micros(at)
    return "possession_iat_outside_skew" if ahead > skew * 1_000_000 else None


def _check_grant(pred: Mapping[str, Any], evidence: Mapping[str, Any], trust: Trust, at: str,
                 problems: list[str], where: str) -> None:
    chain, ctx = evidence.get("chain", []), evidence.get("ctx")
    if not isinstance(chain, list):  # a chain is a list of signed grants; any other value is no chain of that shape
        problems.append(f"{where}:grant_deny:grant_shape:chain")
        return
    if ctx is not None and not isinstance(ctx, dict):  # the call context is an object or absent
        problems.append(f"{where}:authority_evidence_missing:{GRANT_ALLOW}:ctx")
        return
    args = _args(evidence, pred, problems, where)
    verdict = grants.verify_grant_allow(list(chain), str(pred.get("tool")), args, at,
                               set(trust.grant_root_key_ids), set(trust.revoked_grants()), trust.key_revoked,
                               ctx or {})
    if verdict["decision"] == "needs_approval" and isinstance(evidence.get("quorum"), Mapping):
        leaf = evidence["chain"][-1]["body"]
        carried = leaf["tools"][str(pred.get("tool"))].get("quorum")
        outcome = _quorum_outcome(pred, evidence["quorum"], trust, at, carried)
        if outcome != "ok":
            problems.append(f"{where}:grant_approval_failed:{outcome}")
    elif verdict["decision"] == "deny":
        problems.append(f"{where}:grant_deny:{verdict['reason']}")
    elif verdict["decision"] != "allow":
        problems.append(f"{where}:grant_needs_approval:{verdict['reason']}")
    if verdict["grantDigest"] and verdict["grantDigest"] != pred.get("grantDigest"):
        problems.append(f"{where}:grant_digest_differs_from_record")
    if verdict["grantDigest"]:
        # Every grant names a cnf key, so an allow under it rests on a proof by that key: a record that leaves the
        # proof out is a bearer presentation, never a clean one (grants module docstring).
        if "possession" not in evidence:
            problems.append(f"{where}:possession_record_missing")
        else:
            problem = possession_record_problem(evidence["possession"], evidence["chain"][-1]["body"].get("cnf"))
            if problem is None:
                problem = _iat_problem(evidence["possession"], at, trust.possession_skew_seconds)
            if problem:
                problems.append(f"{where}:{problem}")


def _quorum_outcome(pred: Mapping[str, Any], evidence: Mapping[str, Any], trust: Trust, at: str,
                    carried: Mapping[str, Any] | None = None) -> str:
    """A grant that carries its own approval policy under an id the auditor did not pin is trusted through the
    verified chain (rooted in a pinned issuer). Under an id the auditor pinned, the carried policy must be the pinned
    one, compared by digest: a grant never replaces a policy the auditor pinned. Otherwise the policy must be the one
    the auditor pinned under its id."""
    request = quorum.request_hash(str(pred.get("tool")), str(pred.get("argsSha256")), str(pred.get("permitId")),
                                  proposer=evidence.get("proposer"), history=evidence.get("historyDigest"))
    pinned = dict(trust.quorum_policies)
    if carried is not None:
        policy_id = str(carried.get("policyId"))
        held = pinned.get(policy_id)
        if held is None:
            pinned[policy_id] = carried
        elif quorum.policy_digest(held) != quorum.policy_digest(carried):
            return "quorum_policy_differs_from_pinned"
    return quorum.verify_evidence(evidence, pinned, request, at, trust.key_revoked)


def _check_quorum(pred: Mapping[str, Any], evidence: Mapping[str, Any], trust: Trust, at: str,
                  problems: list[str], where: str) -> None:
    outcome = _quorum_outcome(pred, evidence, trust, at)
    if outcome != "ok":
        problems.append(f"{where}:{outcome}")


def _check_exception(pred: Mapping[str, Any], evidence: Mapping[str, Any], trust: Trust, at: str,
                     problems: list[str], where: str) -> None:
    for problem in governance.verify_exception_evidence(pred, evidence, trust.quorum_policies, at, trust.key_revoked):
        problems.append(f"{where}:{problem}")


CHECKS: dict[str, Callable[..., None]] = {GRANT_ALLOW: _check_grant, QUORUM_ALLOW: _check_quorum,
                                          governance.EXCEPTION_ALLOW: _check_exception}

#: The members of a tool-call record that a reader looks up or matches against another record's: each is text, null
#: or absent. Any other value has no comparison both readers make alike (Python cannot hash a list or an object, and
#: TypeScript compares one by identity), so the record is refused before any check reads it.
TEXT_MEMBERS = ("permitId", "reason")


def member_problem(statement: Mapping[str, Any]) -> str | None:
    """Why a tool-call statement is refused before any check reads it: ``record_member_invalid:<member>`` for the
    first of ``TEXT_MEMBERS`` that is neither text nor null. ``journal`` and ``check_signed_record`` both run this, at
    the point where each first takes the predicate from the signed JSON, so the two never read such a record apart."""
    pred = statement.get("predicate", {})
    if not same_identifier(statement.get("predicateType"), TOOL_CALL_RECORD) or not isinstance(pred, Mapping):
        return None
    return next((f"record_member_invalid:{member}" for member in TEXT_MEMBERS
                 if pred.get(member) is not None and not isinstance(pred[member], str)), None)


def check_authority(pred: Mapping[str, Any], trust: Trust | None, problems: list[str], where: str) -> bool:
    """Run the authority check an allow record names. Returns True when the reason was handled."""
    reason = pred.get("reason")
    if reason not in CHECKS:
        return False
    evidence = pred.get("authority")
    if not isinstance(evidence, Mapping) or evidence.get("kind") != reason:
        problems.append(f"{where}:authority_evidence_missing:{reason}")
        return True
    if trust is None:
        problems.append(f"{where}:authority_trust_not_pinned:{reason}")
        return True
    CHECKS[reason](pred, evidence, trust, str(pred.get("at")), problems, where)
    return True


def signer_problems(pred: Mapping[str, Any], signer_id: str, delegation: Delegation | None,
                    trust: Trust | None) -> list[str]:
    """The checks every journal line's signer gets, in this order: a session key used outside the window its
    certificate states, the signing key revoked at or before the record's ``at``, the record's permit revoked by then,
    and the root that certified the session key revoked by then. ``journal`` and ``check_signed_record`` both run
    exactly this, so the journal and the per-record verdict never judge a signer apart."""
    problems: list[str] = []
    at = str(pred.get("at"))
    if delegation is not None and not delegation.covers(at):
        problems.append("session_key_used_outside_its_certified_window")
    if trust is None:
        return problems
    if trust.key_revoked(signer_id, at):
        problems.append("signer_key_revoked")
    if pred.get("permitId") and trust.permit_revoked(str(pred["permitId"]), at):
        problems.append("permit_revoked")
    if delegation is not None and trust.key_revoked(delegation.root_key_id, at):
        problems.append("signer_root_key_revoked")
    return problems


def signer_report(signer_id: str, delegation: Delegation | None) -> dict[str, Any]:
    """The key that signed a record, as ``verify_journal`` and ``check_signed_record`` both report it.

    ``keyId`` is the key whose signature verified: the id ``open_envelope`` returns after trying every accepted key,
    never the envelope's unsigned ``keyid``. ``rootKeyId`` is the pinned key the signature rests on: ``keyId`` itself
    when a pinned key signed, the certifying root when a session key did. ``delegation`` is that session key's
    certificate as the reader accepted it (the root, the scope and the half-open window), None for a pinned key. A
    signer is reported whether or not the record holds: a revoked key or a session key outside its window still signed,
    and the record's problems say why it is refused."""
    if delegation is None:
        return {"delegation": None, "keyId": signer_id, "rootKeyId": signer_id}
    certified = {**delegation.scope.members(), "notAfter": delegation.not_after, "notBefore": delegation.not_before,
                 "rootKeyId": delegation.root_key_id, "sessionKeyId": delegation.session_key_id}
    return {"delegation": certified, "keyId": signer_id, "rootKeyId": delegation.root_key_id}


class SessionKeys:
    """The session keys a pinned record signer certified to sign records, which ``journal`` and ``check_signed_record``
    both read through, so the two never accept a signer apart.

    A certificate is accepted when a pinned root signed it and it names the ``record`` hierarchy: the three hierarchies
    are disjoint (docs/key-delegation.md), so a key certified for ``identity`` or ``authority`` signs no record, whatever
    its custody. Two certificates that differ for one session key make that key ambiguous: neither is accepted, in
    whatever order they are given (two identical ones are one). ``add`` raises ``ValueError`` naming why a certificate
    is refused; ``found`` holds the keys accepted so far."""

    def __init__(self, roots: list[Any]) -> None:
        self._roots = roots
        self._ambiguous: set[str] = set()
        self.found: dict[str, Delegation] = {}

    def add(self, certificate: Any) -> None:
        delegation = verify_session_key(certificate, self._roots, "record")
        key = delegation.session_key_id
        if key in self._ambiguous:
            raise ValueError("delegation_session_key_ambiguous")
        held = self.found.get(key)
        if held is not None and held != delegation:
            del self.found[key]
            self._ambiguous.add(key)
            raise ValueError("delegation_session_key_ambiguous")
        self.found[key] = delegation


#: What ``check_signed_record`` decides: an allow, an allow with revocation waived by the auditor, a deny, or a verdict
#: the pinned inputs cannot establish.
ALLOW, ALLOW_WAIVED, DENY, NOT_ESTABLISHED = "allow", "allow_revocation_waived", "deny", "not_established"
_WHERE = "record"


def _scope_problem(statement: Mapping[str, Any], pred: Mapping[str, Any]) -> str | None:
    """Why a statement is outside the per-record authority check: only an ``authorize`` allow of a tool-call record
    whose ``reason`` names an authority check is judged; for anything else no check runs, so nothing is allowed."""
    if not same_identifier(statement.get("predicateType"), TOOL_CALL_RECORD) or pred.get("phase") != "authorize":
        return "phase_out_of_scope"
    if pred.get("decision") != "allow":
        return "decision_out_of_scope"
    if pred.get("reason") not in CHECKS:
        return f"reason_out_of_scope:{pred.get('reason')}"
    return None


def check_signed_record(line: Any, keys: Iterable[bytes], delegations: Iterable[Any], trust: Trust) -> dict[str, Any]:
    """Judge one tool-call record as the journal holds it: a DSSE envelope (its JSON text, bytes or object).

    ``keys`` are the public keys (PEM or raw) of the record signers the auditor pins. ``delegations`` are session key
    certificates (``signing.delegate``) the auditor supplies; each must be signed by a pinned record signer
    and name the ``record`` hierarchy, with no second certificate for the same session key that differs
    (``record_delegation_invalid`` otherwise); the session keys they certify may sign the record. ``trust`` is
    mandatory. Returns ``{"decision", "reason", "problems", "revocation", "revocationHead", "signer"}``: ``problems`` are
    the deny codes in the order the checks append them (the journal's own order), ``reason`` is the first, or the reason
    the verdict is not established. ``signer`` is the key whose signature verified (``signer_report``: its key id, the
    pinned root it rests on and the certificate that chains a session key to that root), None when no accepted key
    verified the envelope; a caller compares it with the actor the record claims. Once a key verified the envelope it
    is named on every verdict, as ``verify_journal`` names it for the line: a payload that is not admitted JSON
    (``jcs_refused:<defect>``), a refused certificate beside the record (``record_delegation_invalid``) and a check that
    raised all keep it. Never raises on any record: a check that raises fails the record closed
    (``record_check_raised``)."""
    if not isinstance(trust, Trust):
        raise TypeError("check_signed_record needs the Trust the auditor pins")
    roots = [load_public(pem) for pem in keys]
    status, head = trust.revocation_status, trust.revocation_head()

    def verdict(decision: str, reason: str | None, problems: list[str],
                signer: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"decision": decision, "problems": problems, "reason": reason, "revocation": status,
                "revocationHead": head, "signer": signer}

    def deny(problems: list[str], signer: dict[str, Any] | None = None) -> dict[str, Any]:
        return verdict(DENY, problems[0], problems, signer)

    try:
        return _judge_signed(line, roots, delegations, trust, verdict, deny)
    except Exception as exc:  # noqa: BLE001 - the verdict of a check that raised is a refusal, never a traceback
        return deny([f"record_check_raised:{type(exc).__name__}"])


def _judge_signed(line: Any, roots: list[Any], delegations: Iterable[Any], trust: Trust,
                  verdict: Callable[..., dict[str, Any]], deny: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    # Every certificate is read before any is judged: whether a session key is ambiguous depends on the whole list, and
    # a refused certificate adds no key but hides no signer another accepted key verifies (the journal reads keys.jsonl
    # the same way).
    keys = SessionKeys(roots)
    refused = False
    for certificate in delegations:
        try:
            keys.add(certificate)
        except (ValueError, TypeError):
            refused = True
    certified = keys.found
    try:
        envelope = admitted_loads(line) if isinstance(line, (str, bytes)) else line
        payload, signer_id = open_envelope(envelope, [*roots, *(d.session for d in certified.values())])
    except (ValueError, KeyError, TypeError):
        return deny(["record_delegation_invalid" if refused else "record_signature_unverified"])
    # From here an accepted key verified the envelope, so every verdict names it, whatever the payload holds.
    signer = signer_report(signer_id, certified.get(signer_id))
    if refused:
        return deny(["record_delegation_invalid"], signer)
    try:
        return _judge_statement(payload, signer_id, signer, certified, trust, verdict, deny)
    except Exception as exc:  # noqa: BLE001 - a check that raised refuses the record, and the signer stays named
        return deny([f"record_check_raised:{type(exc).__name__}"], signer)


def _judge_statement(payload: bytes, signer_id: str, signer: dict[str, Any], certified: Mapping[str, Delegation],
                     trust: Trust, verdict: Callable[..., dict[str, Any]],
                     deny: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    """The verdict on a statement whose envelope an accepted key verified: each refusal names that key."""
    try:
        statement = admitted_loads(payload)
    except ValueError as exc:  # JsonRefused: the journal reports the same ``jcs_refused:<defect>`` for the line
        return deny([str(exc)], signer)
    pred = statement.get("predicate") if isinstance(statement, dict) else None
    if not isinstance(pred, dict):
        return deny(["record_statement_malformed"], signer)
    member = member_problem(statement)
    if member is not None:
        return deny([member], signer)
    try:
        ts(pred.get("at"))
    except ValueError:
        return deny(["grant_use_time_invalid"], signer)
    problems = signer_problems(pred, signer_id, certified.get(signer_id), trust)
    out_of_scope = _scope_problem(statement, pred)
    if out_of_scope is None:
        located: list[str] = []
        check_authority(pred, trust, located, _WHERE)
        problems.extend(p.split(":", 1)[1] for p in located)
    if problems:
        return deny(problems, signer)
    if out_of_scope is not None:
        return verdict(NOT_ESTABLISHED, out_of_scope, [], signer)
    if trust.revocation_status == "not_pinned":
        return verdict(NOT_ESTABLISHED, "revocation_not_pinned", [], signer)
    if trust.revocation_status == "checked" and not trust.revocation_current(pred["at"]):
        return verdict(NOT_ESTABLISHED, "revocation_not_current", [], signer)
    return verdict(ALLOW if trust.revocation_status == "checked" else ALLOW_WAIVED, None, [], signer)
