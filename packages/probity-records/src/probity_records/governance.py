"""Governance workflow as signed records: intake, risk routing, approvals, attestations, sign-off and
exceptions with an owner, a rationale and an expiry bound to the permit.

An exception lets calls outside standing policy run for a bounded time. Its body names the owner,
the rationale, the scope (a tool and closed-world argument constraints, as in a grant), the window
and the quorum policy that must approve it. The approving votes sign the exception digest; the
permit and the tool-call record carry the exception digest, so an outsider re-checks scope, window
and quorum offline, and a call after expiry fails.

Each workflow step is a journal statement of type ``GOVERNANCE_STEP`` with a kind from ``STEPS``.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from typing import Any

from . import constraints, quorum
from .core import call_args_of, canonical, sha256_hex
from .grants import ts
from .identifiers import identifier

GOVERNANCE_EXCEPTION = identifier("agent-evidence-vectors/predicate/v1/governance-exception")
GOVERNANCE_STEP = identifier("agent-evidence-vectors/predicate/v1/governance-step")
EXCEPTION_ALLOW = "exception"
STEPS = ("intake", "risk_route", "approval", "attestation", "signoff", "exception")
STEP_FIELDS = ("actor", "kind", "subjectDigest")


def exception_body(*, exception_id: str, owner: str, rationale: str, tool: str, args: Mapping[str, Any],
                   not_before: str, expires_at: str, policy_id: str, requested_by: str) -> dict[str, Any]:
    if not owner or not rationale.strip():
        raise ValueError("exception_needs_owner_and_rationale")
    if ts(expires_at) <= ts(not_before):
        raise ValueError("exception_window_empty")
    for c in args.values():
        constraints.validate(c)
    return {"exceptionId": exception_id, "expiresAt": expires_at, "notBefore": not_before, "owner": owner,
            "policyId": policy_id, "rationale": rationale, "requestedBy": requested_by,
            "scope": {"args": dict(args), "tool": tool}}


def exception_digest(body: Mapping[str, Any]) -> str:
    return sha256_hex(canonical(dict(body)))


def exception_evidence(body: Mapping[str, Any], votes: quorum.QuorumResult, policy: Mapping[str, Any],
                       args: Any) -> dict[str, Any]:
    """What the permit names (``exceptionDigest``) and the tool-call record carries."""
    return {"argsB64": base64.b64encode(canonical(args)).decode("ascii"), "exception": dict(body),
            "exceptionDigest": exception_digest(body), "kind": EXCEPTION_ALLOW,
            "quorum": votes.evidence(policy, exception_digest(body))}


def check_exception_call(body: Mapping[str, Any], tool: str, args: Any, at: str) -> str:
    """``ok`` or why this call is outside the exception."""
    if not ts(body["notBefore"]) <= ts(at) <= ts(body["expiresAt"]):
        return "exception_expired" if ts(at) > ts(body["expiresAt"]) else "exception_not_yet_valid"
    scope = body["scope"]
    if scope["tool"] != tool:
        return "exception_tool_mismatch"
    if not isinstance(args, dict):
        return "arguments_not_an_object"
    extra = sorted(set(args) - set(scope["args"]))
    if extra:
        return f"argument_outside_exception:{extra[0]}"
    for name, c in scope["args"].items():
        if not constraints.check(c, args.get(name)):
            return f"exception_constraint_violation:{name}"
    return "ok"


#: The members of an exception body, exactly: ``exception_body`` writes these and nothing else.
EXCEPTION_MEMBERS = frozenset({"exceptionId", "expiresAt", "notBefore", "owner", "policyId", "rationale",
                               "requestedBy", "scope"})
_TEXT_MEMBERS = ("exceptionId", "owner", "policyId", "rationale", "requestedBy")


def exception_shape_problem(body: Any, quorum_evidence: Any) -> str | None:
    """None when ``body`` is an exception body of the format and ``quorum_evidence`` is an object; otherwise the
    ``exception_malformed`` refusal naming the first member that is absent or not of its type.

    Every member is type-checked here, before any check reads it, so a malformed body is a refusal and never an
    exception raised out of the verifier: the record is written by whoever holds the signing key, and they may put any
    JSON value there."""
    if not isinstance(body, dict):
        return "exception_malformed:body"
    if set(body) != EXCEPTION_MEMBERS:
        return "exception_malformed:members"
    for member in _TEXT_MEMBERS:
        if not isinstance(body[member], str):
            return f"exception_malformed:{member}"
    if not body["owner"] or not body["rationale"].strip():
        return "exception_malformed:owner_or_rationale"
    for member in ("notBefore", "expiresAt"):
        try:
            ts(body[member])
        except ValueError:
            return f"exception_malformed:{member}"
    scope = body["scope"]
    if not isinstance(scope, dict) or set(scope) != {"args", "tool"}:
        return "exception_malformed:scope"
    if not isinstance(scope["tool"], str):
        return "exception_malformed:scope.tool"
    if not isinstance(scope["args"], dict):
        return "exception_malformed:scope.args"
    for name in sorted(scope["args"]):
        if constraints.problem(scope["args"][name]) is not None:
            return f"exception_malformed:scope.args.{name}"
    try:
        exception_digest(body)
    except ValueError:  # a value canonical JSON refuses (an inexact integer) has no digest anyone could have signed
        return "exception_malformed:canonical"
    if not isinstance(quorum_evidence, dict):
        return "exception_malformed:quorum"
    return None


def verify_exception_evidence(pred: Mapping[str, Any], evidence: Mapping[str, Any],
                              policies: Mapping[str, Mapping[str, Any]], at: str,
                              key_revoked: Any = None) -> list[str]:
    """Offline re-check of an exception allow: shape, digest, scope, window and quorum. Never raises: a body, scope,
    time or quorum that is not of its type is ``exception_malformed`` and ends the check."""
    problems: list[str] = []
    body = evidence.get("exception")
    if body is None:
        return ["exception_missing"]
    shape = exception_shape_problem(body, evidence.get("quorum"))
    if shape is not None:
        return [shape]
    digest = exception_digest(body)
    if digest != evidence.get("exceptionDigest") or digest != pred.get("exceptionDigest"):
        problems.append("exception_digest_differs_from_record")
    try:
        raw, args = call_args_of(evidence)
    except ValueError:  # bytes the strict reader refuses are not arguments a call carried
        raw, args = b"", None
        problems.append("authority_args_are_not_the_call_arguments")
    if hashlib.sha256(raw).hexdigest() != pred.get("argsSha256") \
            and "authority_args_are_not_the_call_arguments" not in problems:
        problems.append("authority_args_are_not_the_call_arguments")
    verdict = check_exception_call(body, str(pred.get("tool")), args, at)
    if verdict != "ok":
        problems.append(verdict)
    q = evidence["quorum"]  # an object: the shape check refused any other value
    policy = q.get("policy")
    if not isinstance(policy, dict) or policy.get("policyId") != body["policyId"]:
        problems.append("exception_approved_under_another_policy")
    outcome = quorum.verify_evidence(q, policies, digest, at, key_revoked)
    if outcome != "ok":
        problems.append(f"exception_quorum_failed:{outcome}")
    return problems


def route_by_risk(tier: str, routes: Mapping[str, str]) -> str:
    """The quorum policy id for a risk tier; an unknown tier is refused, never defaulted."""
    if tier not in routes:
        raise ValueError(f"no_route_for_risk_tier:{tier}")
    return routes[tier]


def step_predicate(*, kind: str, subject_digest: str, actor: str, decision: str | None = None,
                   rationale: str | None = None, risk_tier: str | None = None, policy_id: str | None = None,
                   owner: str | None = None, expires_at: str | None = None,
                   refs: Mapping[str, str] | None = None, quorum_evidence: Mapping[str, Any] | None = None) -> dict:
    """One workflow step. ``subject_digest`` is the digest of what the step is about (an intake form, a
    system card, an exception); ``refs`` link earlier steps by journal sequence or digest."""
    if kind not in STEPS:
        raise ValueError(f"step kind must be one of {STEPS}")
    return {"actor": actor, "decision": decision, "expiresAt": expires_at, "kind": kind, "owner": owner,
            "policyId": policy_id, "quorum": dict(quorum_evidence) if quorum_evidence else None,
            "rationale": rationale, "refs": dict(refs or {}), "riskTier": risk_tier,
            "subjectDigest": subject_digest}


def check_step(pred: Mapping[str, Any], policies: Mapping[str, Mapping[str, Any]] | None, at: str,
               key_revoked: Any = None) -> list[str]:
    """Shape of a workflow step, and its quorum when it carries one."""
    problems = [f"step_field_missing:{f}" for f in STEP_FIELDS if not pred.get(f)]
    if pred.get("kind") not in STEPS:
        problems.append("step_kind_unknown")
    if pred.get("kind") == "exception" and not (pred.get("owner") and pred.get("rationale") and pred.get("expiresAt")):
        problems.append("exception_step_needs_owner_rationale_expiry")
    if pred.get("quorum"):
        outcome = quorum.verify_evidence(pred["quorum"], policies or {}, str(pred.get("subjectDigest")), at,
                                         key_revoked)
        if outcome != "ok":
            problems.append(f"step_quorum_failed:{outcome}")
    return problems
