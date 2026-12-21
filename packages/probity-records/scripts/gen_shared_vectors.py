"""Write the shared verifier vectors every implementation of the records verifier must agree on.

Each journal case is ``{"id", "description", "journal": [line, ...], "checkpoint", "keys": [pem],
"trust": {...}, "expected": {"verdict", "records", "verified", "failures", "checkpoint"}}``; the
expected block is this package's own ``verify_journal`` result. A ``grants.json`` case also carries
``possessionLabels``: the printed label of each authorize line's possession record (``possession_labels``). The
possession record rows live in ``grants.json`` (GV31 to GV54), where a record is read in the journal that carries
it, rather than in ``identity.json``, whose rows are principal blocks with no journal. ``identity.json`` holds the
principal-level vectors of ``identity_vectors`` (autonomous blocks included), ``standing_grants.json`` its standing
grant chains, ``identities.json`` journals whose records name the parties to a call (the strict profile, the parties
a permit's later records name, the approver an allow counts), ``approvers.json`` journals whose approval two
people gave and whose ``approver`` names each counted signer as a list, ``canonical_identity.json`` the canonical identity
strings of ``canonical_identity_vectors``, ``identity_digests.json`` the identity digests of
``digests_vectors``, ``delegation.json`` the session-key certificates of ``delegation_vectors``, ``erasure.json`` the record envelope v2 cases of ``erasure_vectors``, ``authority_registry.json`` the conformance registry proof bundles of
``authority_registry_vectors``, ``grant_bodies.json`` and
``grant_calls.json`` the grant body grammar and per-call cases of ``grant_body_vectors``. ``canonical.json`` holds bytes and the canonical
bytes or typed refusal both twins must report for them; ``received.json`` holds journals whose
signed bytes have no canonical form, or whose permit id, reason, predicate or predicateType is malformed. Run from the package: ``uv run python
scripts/gen_shared_vectors.py vectors/shared``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from probity_records import (
    GRANT_ALLOW,
    QUORUM_ALLOW,
    REVOCATION_KINDS,
    TOOL_CALL_RECORD,
    Journal,
    RevocationState,
    Signer,
    Trust,
    args_sha256,
    build_approval_binding,
    build_uncertain_effect,
    embed_approval_binding,
    grant_evidence,
    issue_grant,
    permit_id,
    raw_public,
    sign_approval,
    sign_revocations,
    tool_call_predicate,
    verify_grant_allow,
    verify_journal,
)
from probity_records import canonical as jcs
from probity_records.authority_fuzz_vectors import fuzz_vectors
from probity_records.authority_registry_vectors import (
    vectors as authority_registry_vectors,
)
from probity_records.authority_vectors import authority_vectors, exception_vectors
from probity_records.canonical_identity_vectors import (
    vectors as canonical_identity_vectors,
)
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import (
    IN_TOTO_PAYLOAD_TYPE,
    STATEMENT_TYPE,
    _b64,
    canonical,
    canonical_of_received,
    pae,
)
from probity_records.delegation_vectors import vectors as delegation_vectors
from probity_records.digests_vectors import vectors as digest_vectors
from probity_records.erasure_vectors import vectors as erasure_vectors
from probity_records.grant_body_vectors import bodies as grant_bodies
from probity_records.grant_body_vectors import calls as grant_calls
from probity_records.grants import GRANT_DOMAIN, grant_digest
from probity_records.identifiers import identifier
from probity_records.identity_vectors import (
    AGENT_CNF,
    autonomous_record_parts,
    standing_grant_vectors,
)
from probity_records.identity_vectors import base as identity_base
from probity_records.identity_vectors import second_approver as identity_second_approver
from probity_records.identity_vectors import vectors as identity_vectors
from probity_records.journal import GAP_TYPE, JOURNAL_SUBJECT, TORN_TAIL_TYPE
from probity_records.possession import (
    cnf_for_certificate,
    cnf_for_signer,
    possession_label,
)
from probity_records.quorum import (
    DEPUTY_DOMAIN,
    VOTE_DOMAIN,
    approval_policy,
    count,
    policy_digest,
    request_hash,
    sign_deputy,
    sign_vote,
)
from probity_records.regex_vectors import vectors as regex_vectors
from probity_records.revocation import (
    DIGEST_KINDS,
    MAX_HEAD_BYTES,
    REVOCATION_DOMAIN,
    REVOCATION_HEAD_DOMAIN,
    RevocationError,
    head_digest,
    parse_revocation_head,
    sign_revocation_head,
    verify_revocation_head,
)
from probity_records.verified_identities_vectors import (
    vectors as verified_identity_vectors,
)

NB, EXP, AT = "2026-01-01T00:00:00Z", "2099-12-31T00:00:00Z", "2026-06-01T00:00:00Z"
# Every journal case below records at this one instant, never the host's time, so two runs write the same bytes.
# It lies after every time a case states (decisions and uses on 2026-06-01, a release first served on 2026-07-01)
# and long before every expiry (2099), where the host's clock stood when these cases were written.
RECORDED_AT = datetime.fromisoformat("2026-09-01T00:00:00Z")


def recording_clock() -> FixedClock:
    """A clock standing at ``RECORDED_AT``; each journal gets its own, so no case moves another's time."""
    return FixedClock(from_datetime(RECORDED_AT))


TOOLS = {
    "refund": {
        "approval": "none",
        "when": ["args.amount_cents < 3000 || args.currency == 'USD'"],
        "args": {
            "amount_cents": {"type": "range", "min": 1, "max": 4000},
            "currency": {"type": "cel", "expr": "value in ['USD', 'EUR']"},
            "note": {
                "type": "any",
                "of": [
                    {"type": "pattern", "pattern": "ticket-*"},
                    {"type": "exact", "value": None},
                ],
            },
        },
    }
}
CTX = {"workflowId": "refunds-42", "runId": "r1"}
WF = {"workflowId": {"type": "pattern", "pattern": "refunds-*"}}


def key(name: str) -> Signer:
    return Signer(
        Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(f"probity-shared-vectors/{name}".encode()).digest()
        )
    )


GATE, ROOT, AGENT, SUB = key("gate"), key("root"), key("agent"), key("sub")


def chain(**root_kw) -> list[dict]:
    root_kw.setdefault("context", WF)
    parent = issue_grant(
        ROOT,
        grant_id="g-root",
        holder_key=raw_public(AGENT),
        cnf=cnf_for_signer(AGENT),
        tools=TOOLS,
        max_depth=1,
        not_before=NB,
        expires_at=EXP,
        **root_kw,
    )
    budget = root_kw.get("budget")
    child = issue_grant(
        AGENT,
        grant_id="g-child",
        holder_key=raw_public(SUB),
        cnf=cnf_for_signer(SUB),
        tools=TOOLS,
        parent=parent,
        not_before=NB,
        expires_at=EXP,
        context=root_kw["context"],
        budget=budget,
    )
    return [parent, child]


def grant_case(
    directory: Path,
    grants: list[dict],
    calls: list[dict],
    *,
    intent_grant: str | None = None,
    ctx: dict | None = None,
    possession: list[dict | None] | None = None,
    argsb64: Callable[[str], Any] | None = None,
    after_us: list[int] | None = None,
) -> Journal:
    """One authorize and one intent record per call. Each allow carries the proof it rested on: by default a DPoP
    proof of its own by the leaf grant's key (``SUB``), else ``possession[n]``, where None leaves the member out.
    ``argsb64`` rewrites the ``argsB64`` member each allow carries, from the canonical spelling to the spelling the
    gate signs: the vectors that pin the one strict reader of that member (a result of ``MISSING`` drops it).
    ``after_us[n]`` records call ``n`` that many microseconds after ``RECORDED_AT`` (never decreasing); by default
    every record is written at ``RECORDED_AT``."""
    clock = recording_clock()
    j = Journal(directory, GATE, clock=clock)
    for n, args in enumerate(calls):
        if after_us is not None:
            clock.advance(from_datetime(RECORDED_AT) + after_us[n] * 1_000 - clock.now())
        pid = permit_id("p", f"c{n}", args_sha256(args))
        common = {
            "run_id": "r1",
            "tool_call_id": f"c{n}",
            "tool": "refund",
            "args_sha256_hex": args_sha256(args),
            "permit_id": pid,
        }
        verdict = verify_grant_allow(
            grants, "refund", args, AT, {ROOT.key_id}, ctx=ctx or CTX
        )
        digest = verdict["grantDigest"] or "00" * 32
        j.append(
            TOOL_CALL_RECORD,
            f"tool-call:c{n}",
            args_sha256(args),
            tool_call_predicate(
                phase="authorize",
                decision="allow",
                reason=GRANT_ALLOW,
                authority=_respell_args(
                    evidence_with(
                        grants,
                        args,
                        ctx or CTX,
                        possession[n] if possession else dpop_use(f"proof-c{n}"),
                    ),
                    argsb64,
                ),
                grant_digest=digest,
                **common,
            ),
        )
        j.append(
            TOOL_CALL_RECORD,
            f"tool-call:c{n}",
            args_sha256(args),
            tool_call_predicate(
                phase="intent", grant_digest=intent_grant or digest, **common
            ),
        )
    return j


_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _stray_low_bits(spelling: str) -> str:
    """The same bytes with a spare bit of the last digit set: a spelling RFC 4648 section 3.5 lets a decoder refuse
    and the lenient decoders of both languages accept."""
    pad = len(spelling) - len(spelling.rstrip("="))
    assert pad, "a spelling with no padding has no spare bits"
    at = len(spelling) - pad - 1
    return spelling[:at] + _B64[_B64.index(spelling[at]) ^ 1] + spelling[at + 1 :]


def _url_safe(spelling: str) -> str:
    assert "+" in spelling or "/" in spelling, "a spelling with neither + nor / reads the same in both alphabets"
    return spelling.replace("+", "-").replace("/", "_")


def _inside(text: str, at: int = 20) -> Callable[[str], str]:
    return lambda spelling: spelling[:at] + text + spelling[at:]


MISSING = object()


def _respell_args(evidence: dict, argsb64: Callable[[str], Any] | None) -> dict:
    """``evidence`` with its ``argsB64`` member replaced by ``argsb64(canonical spelling)``, or dropped when that is
    ``MISSING``; unchanged when ``argsb64`` is None."""
    if argsb64 is None:
        return evidence
    spelled = argsb64(evidence["argsB64"])
    if spelled is MISSING:
        del evidence["argsB64"]
    else:
        evidence["argsB64"] = spelled
    return evidence


def autonomous_case(
    directory: Path,
    *,
    authority: str = "standing",
    intent: str = "standing",
    ctx: dict | None = None,
    tool: str = "refund",
    args: dict | None = None,
) -> Journal:
    """One autonomous call (authorize allow, then intent) at the identity vectors' instant; its block names the
    standing grant. The allow rests on ``authority``: "standing", "plain" (a broad grant the same agent key holds,
    with no sponsor or review date) or "policy" (no grant at all); the intent names ``intent``'s grant."""
    parts = autonomous_record_parts()
    block = parts["principals"]
    args = {"amount_cents": 40} if args is None else args
    ctx = (
        {"agent": block["agent"]["clientId"], "session": block["session"]["id"]}
        if ctx is None
        else ctx
    )
    digest = args_sha256(args)
    common = {
        "run_id": "r1",
        "tool_call_id": "c0",
        "tool": tool,
        "args_sha256_hex": digest,
        "permit_id": permit_id("p", "c0", digest),
        "principals": block,
    }
    j = Journal(
        directory,
        GATE,
        clock=FixedClock(from_datetime(datetime.fromisoformat(parts["at"]))),
    )
    if authority == "policy":
        allow = tool_call_predicate(
            phase="authorize", decision="allow", reason="no_approval_required", **common
        )
    else:
        chain = [parts[authority]]
        allow = tool_call_predicate(phase="authorize", decision="allow", reason=GRANT_ALLOW,
                                    authority=grant_evidence(chain, args, ctx, possession=agent_dpop_use(at=parts["at"])),
                                    grant_digest=grant_digest(chain[-1]["body"]), **common)  # fmt: skip
    j.append(TOOL_CALL_RECORD, "tool-call:c0", digest, allow)
    named = None if authority == "policy" else grant_digest(parts[intent]["body"])
    j.append(
        TOOL_CALL_RECORD,
        "tool-call:c0",
        digest,
        tool_call_predicate(phase="intent", grant_digest=named, **common),
    )
    return j


def autonomous_trust() -> tuple[Trust, dict]:
    """The auditor of the autonomous family: identity pins, the sponsor registry, the grant root, the standing grant
    (pinned, so a record that names it while resting on something else is judged on that, not on an unknown grant),
    strict."""
    parts = autonomous_record_parts()
    sponsors = {
        agent: [tuple(s) for s in refs] for agent, refs in parts["sponsors"].items()
    }
    trust = Trust(grant_root_key_ids=frozenset({parts["root"]}), identity_profile="strict",
                  identity_issuers={url: frozenset(t) for url, t in parts["pins"].items()},
                  agent_sponsors={agent: frozenset(refs) for agent, refs in sponsors.items()},
                  standing_grants=((parts["standing"],),), waive_revocation=True)  # fmt: skip
    doc = {
        "grantRootKeyIds": [parts["root"]],
        "identityProfile": "strict",
        "identityIssuers": parts["pins"],
        "agentSponsors": {
            agent: [list(s) for s in refs] for agent, refs in sponsors.items()
        },
        "standingGrants": [[parts["standing"]]],
        "waiveRevocation": True,
    }
    return trust, doc


def forged_wide() -> list[dict]:
    parent, child = chain()
    wide = {
        **child["body"],
        "tools": {
            "refund": {
                **TOOLS["refund"],
                "args": {
                    **TOOLS["refund"]["args"],
                    "amount_cents": {"type": "range", "min": 1, "max": 400000},
                },
            }
        },
    }
    return [
        parent,
        {"body": wide, "sig": _b64(AGENT.sign(GRANT_DOMAIN + canonical(wide)))},
    ]


def forged_times(depth: int, **times: str) -> list[dict]:
    """The two-grant chain with grant ``depth`` re-signed by its own issuer over the given ``notBefore`` /
    ``expiresAt``: a time outside the one RFC 3339 grammar (no offset, a field out of range) that no issuing check
    saw. Every verifier refuses it as a grant defect; none throws or reads it in its own zone."""
    return forged(depth, **times)


def forged(depth: int, **members: object) -> list[dict]:
    """The two-grant chain with grant ``depth`` re-signed by its own issuer over the given members, a body no issuing
    check saw: every verifier refuses it with the same grant defect."""
    grants = chain()
    body = {**grants[depth]["body"], **members}
    signer = ROOT if depth == 0 else AGENT
    grants[depth] = {
        "body": body,
        "sig": _b64(signer.sign(GRANT_DOMAIN + canonical(body))),
    }
    if depth == 0:
        child = {**grants[1]["body"], "parent": grant_digest(body)}
        grants[1] = {
            "body": child,
            "sig": _b64(AGENT.sign(GRANT_DOMAIN + canonical(child))),
        }
    return grants


def dpop_use(jti: str, holder: Signer = SUB) -> dict:
    """The possession record of a DPoP proof by ``holder`` (the leaf grant's cnf key by default), made at
    ``RECORDED_AT``, so the journal's own record times fall inside its lifetime."""
    return {
        "iat": int(RECORDED_AT.timestamp()),
        "jkt": cnf_for_signer(holder)["jkt"],
        "jti": jti,
        "method": "dpop",
    }


def agent_dpop_use(jti: str = "proof-a0", *, at: str) -> dict:
    """The possession record of a DPoP proof by the autonomous family's agent key (its grants' ``AGENT_CNF``), made at
    ``at``, the record's own time: a proof is fresh only within the possession skew of its use."""
    return {
        "iat": int(datetime.fromisoformat(at).timestamp()),
        "jkt": AGENT_CNF["jkt"],
        "jti": jti,
        "method": "dpop",
    }


CLIENT_CERT = b"probity-shared-vectors/client-certificate"


def mtls_use() -> dict:
    """The possession record of mutual TLS with the certificate ``mtls_chain``'s grant confirms."""
    return {"method": "mtls", "x5t#S256": cnf_for_certificate(CLIENT_CERT)["x5t#S256"]}


#: The whole second of the verifier's clock at ``RECORDED_AT``: the ``checked`` of a profile-named record whose online
#: check ran when the case records it.
CHECKED = int(RECORDED_AT.timestamp())


def httpsig_use(jti: str, holder: Signer = SUB, *, ago: int = 0, checked: int = 0, drop: str | None = None) -> dict:
    """The possession record of a pop message signature by ``holder`` (the leaf grant's cnf key by default), created
    ``ago`` seconds before ``RECORDED_AT`` and checked ``checked`` seconds after it; ``drop`` leaves one member out."""
    record = {
        "checked": CHECKED + checked,
        "iat": int(RECORDED_AT.timestamp()) - ago,
        "jkt": cnf_for_signer(holder)["jkt"],
        "jti": jti,
        "method": "httpsig",
        "binding": "httpsig-content-digest",
        "freshness": "clock",
    }
    if drop is not None:
        del record[drop]
    return record


def possession_labels(lines: list[str]) -> dict[str, str | None]:
    """The printed label (``possession.possession_label``) of the possession record each authorize line carries, by
    line number from 1; None for a record no reader admits. A second reader derives each word for word from the record
    alone. A label names the profile the presenter used, never by itself that the arguments were bound: that is proved
    only where the request body exists (the proof-level rows of ``verified_identities.json``)."""
    labels: dict[str, str | None] = {}
    for n, line in enumerate(lines, 1):
        pred = json.loads(base64.b64decode(json.loads(line)["payload"]))["predicate"]
        authority = pred.get("authority")
        if pred.get("phase") != "authorize" or not isinstance(authority, dict) or "possession" not in authority:
            continue
        try:
            labels[str(n)] = possession_label(authority["possession"])
        except ValueError:
            labels[str(n)] = None
    return labels


def mtls_chain() -> list[dict]:
    """One root grant presented over mutual TLS: its ``cnf`` names a client certificate's thumbprint."""
    return [
        issue_grant(
            ROOT,
            grant_id="g-mtls",
            holder_key=raw_public(AGENT),
            cnf=cnf_for_certificate(CLIENT_CERT),
            tools=TOOLS,
            not_before=NB,
            expires_at=EXP,
            context=WF,
        )
    ]


def evidence_with(
    grants: list[dict], args: dict, ctx: dict, possession: dict | None
) -> dict:
    """Grant evidence carrying ``possession``, or, when it is None, the evidence a producer wrote with the member
    left out: the record every verifier must refuse (``possession_record_missing``)."""
    evidence = grant_evidence(
        grants, args, ctx, possession=possession or dpop_use("absent")
    )
    if possession is None:
        del evidence["possession"]
    return evidence


def bearer_grant() -> list[dict]:
    """A root grant with no ``cnf``, signed by the trusted root: a bearer token, refused by every verifier."""
    body = {k: v for k, v in chain()[0]["body"].items() if k != "cnf"}
    return [{"body": body, "sig": _b64(ROOT.sign(GRANT_DOMAIN + canonical(body)))}]


QNAMES = ("alice", "bob", "carol", "dave")
QKEYS = {n: key(f"approver-{n}") for n in QNAMES}
POLICY = {
    "approvers": {n: raw_public(QKEYS[n]) for n in QNAMES[:3]},
    "policyId": "pay",
    "proposerBound": True,
    "roles": {
        "finance": {"members": ["bob", "carol"], "min": 1},
        "security": {"members": ["alice", "bob"], "min": 1},
    },
    "threshold": 2,
}
QARGS = {"amount_cents": 90000}
QPID = permit_id("p", "q1", args_sha256(QARGS))
QREQ = request_hash("pay", args_sha256(QARGS), QPID, proposer="dave", history="ab" * 32)
W = {"issued_at": "2026-05-01T00:00:00Z", "expires_at": EXP}


def vote(who: str, role: str, **kw) -> dict:
    return sign_vote(
        QKEYS[who], approver=who, policy_id="pay", request=QREQ, role=role, **W, **kw
    )


def quorum_case(directory: Path, votes: list[dict], proposer: str = "dave") -> Journal:
    result = count(POLICY, QREQ, votes, AT, proposer=proposer)
    evidence = result.evidence(POLICY, QREQ, proposer=proposer, history="ab" * 32)
    evidence["votes"] = list(votes)
    j = Journal(directory, GATE, clock=recording_clock())
    j.append(
        TOOL_CALL_RECORD,
        "tool-call:q1",
        args_sha256(QARGS),
        tool_call_predicate(
            phase="authorize",
            decision="allow",
            reason=QUORUM_ALLOW,
            authority=evidence,
            run_id="r1",
            tool_call_id="q1",
            tool="pay",
            args_sha256_hex=args_sha256(QARGS),
            permit_id=QPID,
        ),
    )
    return j


# ---- quorum members in another JSON type, or named like a member every object inherits ----
#
# A vote, a delegation and the evidence are received JSON, so each member may hold any JSON value. These rows sign
# such values exactly as written (the library's own signers take strings only) and record them as the evidence of a
# quorum allow: a reader that turns the value into text, or looks a name up among inherited members, answers
# otherwise than one that reads the type first.


def raw_vote(signer: Signer, request: str = QREQ, **members: object) -> dict:
    """A vote whose body holds ``members`` as written, signed by ``signer``; a member given as ``...`` is left out."""
    body = {
        "approver": None,
        "decision": "approve",
        "expiresAt": EXP,
        "issuedAt": W["issued_at"],
        "policyId": "pay",
        "requestHash": request,
        **members,
    }
    body = {k: v for k, v in body.items() if v is not ...}
    return {"body": body, "sig": _b64(signer.sign(VOTE_DOMAIN + canonical(body)))}


def raw_deputy(**members: object) -> dict:
    """Bob's delegation to erin with ``members`` as written, signed by bob."""
    body = {
        "delegator": "bob",
        "deputy": "erin",
        "deputyKey": raw_public(key("deputy-erin")),
        "expiresAt": EXP,
        "notBefore": W["issued_at"],
        "policyId": "pay",
        "roles": ["finance"],
        **members,
    }
    return {
        "body": body,
        "sig": _b64(QKEYS["bob"].sign(DEPUTY_DOMAIN + canonical(body))),
    }


def deputy_vote(delegation: dict, request: str = QREQ, **members: object) -> dict:
    """Erin's vote on behalf of bob under ``delegation``, with ``members`` as written."""
    vote_ = raw_vote(
        key("deputy-erin"),
        request,
        **{"approver": "erin", "onBehalfOf": "bob", "role": "finance", **members},
    )
    return {**vote_, "delegation": delegation}


def quorum_raw_case(
    directory: Path,
    votes: object,
    *,
    proposer: object = "dave",
    request: str = QREQ,
    policy: object = None,
) -> Journal:
    """A quorum allow whose evidence is written member by member, never through the counting reader."""
    evidence = {
        "historyDigest": "ab" * 32,
        "kind": "quorum",
        "policy": POLICY if policy is None else policy,
        "policyDigest": policy_digest(POLICY),
        "proposer": proposer,
        "requestHash": request,
        "votes": votes,
    }
    j = Journal(directory, GATE, clock=recording_clock())
    j.append(
        TOOL_CALL_RECORD,
        "tool-call:q1",
        args_sha256(QARGS),
        tool_call_predicate(
            phase="authorize",
            decision="allow",
            reason=QUORUM_ALLOW,
            authority=evidence,
            run_id="r1",
            tool_call_id="q1",
            tool="pay",
            args_sha256_hex=args_sha256(QARGS),
            permit_id=QPID,
        ),
    )
    return j


def quorum_typed_rows() -> list[tuple[str, str, object]]:
    alice = vote("alice", "security")
    named = request_hash(
        "pay", args_sha256(QARGS), QPID, proposer="constructor", history="ab" * 32
    )
    unnamed = request_hash(
        "pay", args_sha256(QARGS), QPID, proposer=[], history="ab" * 32
    )  # type: ignore[arg-type]
    return [
        (
            "QV6",
            "a vote whose approver is a list holding an approver's name, signed by that approver",
            lambda d: quorum_raw_case(
                d, [raw_vote(QKEYS["carol"], approver=["carol"], role="finance"), alice]
            ),
        ),
        (
            "QV7",
            "a vote whose approver is named constructor, a member every object inherits",
            lambda d: quorum_raw_case(
                d,
                [
                    raw_vote(QKEYS["carol"], approver="constructor", role="finance"),
                    alice,
                ],
            ),
        ),
        (
            "QV8",
            "a deputy's vote on behalf of a list holding the delegator's name",
            lambda d: quorum_raw_case(
                d, [deputy_vote(raw_deputy(), onBehalfOf=["bob"]), alice]
            ),
        ),
        (
            "QV9",
            "the evidence's policy id is a list holding the pinned policy's id",
            lambda d: quorum_raw_case(
                d,
                [vote("carol", "finance"), alice],
                policy={**POLICY, "policyId": ["pay"]},
            ),
        ),
        (
            "QV10",
            "the evidence's policy id is constructor, which no auditor pinned",
            lambda d: quorum_raw_case(
                d,
                [vote("carol", "finance"), alice],
                policy={**POLICY, "policyId": "constructor"},
            ),
        ),
        (
            "QV11",
            "a proposer named constructor is no approver: one rejection leaves the quorum pending, not refused",
            lambda d: quorum_raw_case(
                d,
                [
                    raw_vote(
                        QKEYS["carol"],
                        named,
                        approver="carol",
                        role="finance",
                        decision="reject",
                    )
                ],
                proposer="constructor",
                request=named,
            ),
        ),
        (
            "QV12",
            "a vote whose role is a list holding a role's name",
            lambda d: quorum_raw_case(
                d, [raw_vote(QKEYS["carol"], approver="carol", role=["finance"]), alice]
            ),
        ),
        (
            "QV13",
            "a deputy named constructor is not an approver, so the deputy's vote counts for bob",
            lambda d: quorum_raw_case(
                d,
                [
                    deputy_vote(
                        raw_deputy(deputy="constructor"), approver="constructor"
                    ),
                    alice,
                ],
            ),
        ),
        (
            "QV14",
            "a delegation whose deputy key is a number: the vote verifies under no key",
            lambda d: quorum_raw_case(d, [deputy_vote(raw_deputy(deputyKey=7)), alice]),
        ),
        (
            "QV15",
            "a deputy's role is a list, and the delegation lists that list",
            lambda d: quorum_raw_case(
                d,
                [deputy_vote(raw_deputy(roles=[["finance"]]), role=["finance"]), alice],
            ),
        ),
        (
            "QV16",
            "a delegation whose roles are one text that only contains the role's name",
            lambda d: quorum_raw_case(
                d, [deputy_vote(raw_deputy(roles="finance-and-more")), alice]
            ),
        ),
        (
            "QV17",
            "a vote with no decision",
            lambda d: quorum_raw_case(
                d,
                [
                    raw_vote(
                        QKEYS["carol"], approver="carol", role="finance", decision=...
                    ),
                    alice,
                ],
            ),
        ),
        (
            "QV18",
            "a vote whose decision is a list holding approve",
            lambda d: quorum_raw_case(
                d,
                [
                    raw_vote(
                        QKEYS["carol"],
                        approver="carol",
                        role="finance",
                        decision=["approve"],
                    ),
                    alice,
                ],
            ),
        ),
        (
            "QV19",
            "a proposer-bound policy and a proposer that is an empty list, with every vote signed for it",
            lambda d: quorum_raw_case(
                d,
                [
                    raw_vote(QKEYS["carol"], unnamed, approver="carol", role="finance"),
                    raw_vote(
                        QKEYS["alice"], unnamed, approver="alice", role="security"
                    ),
                ],
                proposer=[],
                request=unnamed,
            ),
        ),
        (
            "QV20",
            "a deputy named erin votes for bob with every member a string: the control for QV8 and QV13 to QV16",
            lambda d: quorum_raw_case(d, [deputy_vote(raw_deputy()), alice]),
        ),
        (
            "QV21",
            "the evidence's policy is the pinned policy's id as a text, not the policy",
            lambda d: quorum_raw_case(
                d, [vote("carol", "finance"), alice], policy="pay"
            ),
        ),
        (
            "QV22",
            "the evidence's policy is a list holding the pinned policy",
            lambda d: quorum_raw_case(
                d, [vote("carol", "finance"), alice], policy=[POLICY]
            ),
        ),
        ("QV23", "the evidence's votes are a number", lambda d: quorum_raw_case(d, 7)),
        (
            "QV24",
            "the evidence's votes are an object holding the two votes",
            lambda d: quorum_raw_case(d, {"0": vote("carol", "finance"), "1": alice}),
        ),
        (
            "QV25",
            "the evidence's votes are an empty text",
            lambda d: quorum_raw_case(d, ""),
        ),
    ]


# ---- constraint edge cases: IPv6 CIDR, shell quoting, int vs float ----


def solo_chain(tools: dict) -> list[dict]:
    return [
        issue_grant(
            ROOT,
            grant_id="g-solo",
            holder_key=raw_public(AGENT),
            cnf=cnf_for_signer(AGENT),
            tools=tools,
            not_before=NB,
            expires_at=EXP,
        )
    ]


def solo_case(directory: Path, tools: dict, tool: str, calls: list[dict]) -> Journal:
    """One recorded allow per call. A call the grant refuses is recorded as an allow all the same, so the
    verifier's own judgement of the grant is what the vector pins."""
    j = Journal(directory, GATE, clock=recording_clock())
    grants = solo_chain(tools)
    for n, args in enumerate(calls):
        verdict = verify_grant_allow(grants, tool, args, AT, {ROOT.key_id}, ctx={})
        j.append(
            TOOL_CALL_RECORD,
            f"tool-call:s{n}",
            args_sha256(args),
            tool_call_predicate(
                phase="authorize",
                decision="allow",
                reason=GRANT_ALLOW,
                authority=grant_evidence(
                    grants, args, {}, possession=dpop_use(f"proof-s{n}", AGENT)
                ),
                grant_digest=verdict["grantDigest"] or "00" * 32,
                run_id="r1",
                tool_call_id=f"s{n}",
                tool=tool,
                args_sha256_hex=args_sha256(args),
                permit_id=permit_id("p", f"s{n}", args_sha256(args)),
            ),
        )
    return j


def one_arg(constraint: dict) -> dict:
    return {"probe": {"approval": "none", "args": {"x": constraint}}}


def constraint_rows() -> list[tuple[str, str, object]]:
    def row(
        vid: str, description: str, constraint: dict, values: list
    ) -> tuple[str, str, object]:
        return (
            vid,
            description,
            lambda d: solo_case(
                d, one_arg(constraint), "probe", [{"x": v} for v in values]
            ),
        )

    v6 = {"type": "cidr", "network": "2001:db8::/32"}
    return [
        row(
            "CV1",
            "IPv6 CIDR: an address inside, one outside, an IPv4 address, text that is no address",
            v6,
            ["2001:db8::1", "2001:db8:ffff::", "2001:dc8::1", "192.0.2.1", "not-an-ip"],
        ),
        row(
            "CV2",
            "IPv6 CIDR spellings: compressed, expanded, mixed dotted quad, uppercase; a zone id is outside",
            {"type": "cidr", "network": "::ffff:0:0/96"},
            [
                "::ffff:192.0.2.1",
                "0:0:0:0:0:ffff:c000:201",
                "::FFFF:C000:201",
                "::ffff:c000:201%eth0",
                "::fffe:c000:201",
            ],
        ),
        row(
            "CV3",
            "IPv4 CIDR spellings: a leading zero and three octets are outside; a mapped address is inside",
            {"type": "cidr", "network": "10.0.0.0/8"},
            ["10.1.2.3", "11.0.0.1", "010.1.2.3", "10.1.2", "::ffff:10.1.2.3"],
        ),
        row(
            "CV4",
            "single-host IPv6 network",
            {"type": "cidr", "network": "2001:db8::7"},
            ["2001:db8::7", "2001:db8::8"],
        ),
        row(
            "CV5",
            "shlex allowlist: quoted command word, joined quoting, empty word, open quote",
            {"type": "shlex", "allow": ["git", "ls"]},
            [
                "git status",
                "'git' status",
                'gi"t" log',
                "'git status'",
                "git 'open",
                "''",
                "  ls   -la",
                "ls\t-la",
                "rm -rf /",
                "git $(id)",
                "ls; id",
            ],
        ),
        row(
            "CV6",
            "exact: 3 against 3.0 written as a float in the grant",
            {"type": "exact", "value": 3.0},
            [3, 3.5, 4],
        ),
        row(
            "CV7",
            "one_of: a float 3.0 and an int 4 in the grant",
            {"type": "one_of", "values": [3.0, 4]},
            [3, 4, 5],
        ),
        row(
            "CV8",
            "range with float bounds accepts ints and floats",
            {"type": "range", "min": 1.0, "max": 3.0},
            [1, 2, 3, 3.5, 0],
        ),
        row(
            "CV9",
            "not_one_of treats 3 and 3.0 as equal",
            {"type": "not_one_of", "values": [3.0]},
            [3, 4],
        ),
        row(
            "CV10",
            "cel on a float-valued grant constant",
            {"type": "cel", "expr": "value == 3.0"},
            [3, 3.5],
        ),
        row(
            "CV11",
            "url_safe: every IPv6 and IPv4 literal is refused, global or private; a DNS name and localhost",
            {"type": "url_safe", "schemes": ["http"]},
            [
                "http://[2001:4860:4860::8888]/",
                "http://[::1]/",
                "http://[fe80::1]/",
                "http://[2001:db8::1]/",
                "http://[::ffff:10.0.0.1]/",
                "http://[::ffff:8.8.8.8]/",
                "http://8.8.8.8/",
                "http://224.0.0.1/",
                "http://100.64.0.1/",
                "http://192.0.0.9/",
                "http://198.18.0.1/",
                "http://localhost/",
                "http://192.0.0.23/",
                "http://[5f00::1]/",
                "http://[64:ff9b::a00:1]/",
                "http://[64:ff9b::808:808]/",
                "http://[2001:1::3]/",
                "http://[fec0::1]/",
                "http://example.com/",
            ],
        ),
        row(
            "CV12",
            "not_one_of [1]: true is never 1, and 1.0 is 1",
            {"type": "not_one_of", "values": [1]},
            [True, False, 1, 1.0, 0],
        ),
        row(
            "CV13",
            "not_one_of [true]: 1 is never true",
            {"type": "not_one_of", "values": [True]},
            [1, True, 0, 1.0],
        ),
        row(
            "CV14",
            "subset [1, 0]: a list of true or false is outside it, 1.0 is inside",
            {"type": "subset", "values": [1, 0]},
            [[True], [False], [1], [1.0, 0], [], [1, True]],
        ),
        row(
            "CV15",
            "contains [1]: a list holding true does not hold 1, 1.0 does",
            {"type": "contains", "values": [1]},
            [[True], [1.0], [1, True], [0]],
        ),
        row(
            "CV16",
            "not_one_of an object: member order and number spelling do not matter, true is never 1",
            {"type": "not_one_of", "values": [{"a": 1, "b": True}]},
            [
                {"b": True, "a": 1},
                {"a": 1.0, "b": True},
                {"a": True, "b": True},
                {"a": 1, "b": 1},
            ],
        ),
        row(
            "CV17",
            "not cidr 10.0.0.0/8 refuses a mapped, compatible or NAT64 well-known address of 10.1.2.3; 64:ff9b:1:: is "
            "plain IPv6",
            {"type": "not", "of": {"type": "cidr", "network": "10.0.0.0/8"}},
            ["11.0.0.1", "::ffff:10.1.2.3", "::10.1.2.3", "64:ff9b::a01:203", "64:ff9b:1::a01:203"],
        ),
        row(
            "CV18",
            "an IPv6 network of mapped addresses holds the IPv4 hosts they carry; ::1 is outside",
            {"type": "cidr", "network": "::ffff:a00:0/104"},
            ["10.1.2.3", "11.0.0.1", "::1"],
        ),
    ]


# ---- approval-binding and uncertain-effect records ----

OPS, LEAD, FORGER = key("approver-ops"), key("approver-lead"), key("approver-forger")
WHO = {"ops": "human:ops", "lead": "human:lead"}
APOL = {
    "refunds1": approval_policy("refunds1", {WHO["ops"]: OPS.public_pem()}, 1),
    "refunds2": approval_policy(
        "refunds2", {WHO["ops"]: OPS.public_pem(), WHO["lead"]: LEAD.public_pem()}, 2
    ),
}
AARGS = {"amount_cents": 4000, "customer_id": "alice", "payee_account": "acct-alice"}
RELEASE = {
    "releaseId": "r1",
    "lookup": "ok",
    "graceSeconds": 300,
    "firstServedAt": "2026-01-01T00:00:00Z",
    "lastServedAt": "2099-01-01T00:00:00Z",
}


def binding(
    signer: Signer,
    who: str,
    *,
    payload: dict | None = None,
    consumed: tuple = (),
    approval: dict | None = None,
    use: dict | None = None,
    record: dict | None = None,
    trusted_key: str | None = None,
    release: dict | None = None,
    payload_file: str | None = None,
    issued: tuple = ("appr-0", "appr-1"),
    enforcement: str = "enforce",
) -> dict:
    approval_body = {
        "approvalId": "appr-1",
        "approver": who,
        "event": "tools/call",
        "expiresAt": "2099-01-01T00:00:00Z",
        "issuedAt": "2026-01-01T00:00:00Z",
        "keyId": signer.key_id,
        "outcome": "approved",
        "payloadSha256": args_sha256(AARGS),
        "phase": "pre-execution",
        "principal": "customer:alice",
        "requestId": "req-1",
        "target": "acct-alice",
        "tool": "refund_payment",
        **(approval or {}),
    }
    use_body = {
        k: approval_body[k]
        for k in ("approvalId", "event", "phase", "principal", "target", "tool")
    }
    use_body["usedAt"] = "2026-06-01T00:00:00Z"
    use_body.update(use or {})
    rec, raw = build_approval_binding(
        approval_body,
        use_body,
        jcs(payload if payload is not None else AARGS),
        list(consumed),
        {who: trusted_key or signer.key_id},
        "2026-06-01T00:00:00Z",
        release or RELEASE,
        issued=list(issued),
        enforcement=enforcement,
    )
    rec.update(record or {})
    if payload_file is not None:
        rec["use"]["payloadFile"] = payload_file
    return embed_approval_binding(
        rec, raw, sign_approval(signer, rec["approval"])["sig"]
    )


def approval_case(
    directory: Path,
    bindings: list[dict],
    *,
    decision: str = "allow",
    reason: str = "bound",
    threshold: int | None = 1,
    policy: str | None = "refunds1",
) -> Journal:
    j = Journal(directory, GATE, clock=recording_clock())
    j.append(
        TOOL_CALL_RECORD,
        "tool-call:a1",
        args_sha256(AARGS),
        tool_call_predicate(
            phase="authorize",
            decision=decision,
            reason=reason,
            approval_bindings=bindings,
            threshold=threshold,
            approval_policy=policy,
            run_id="run",
            tool_call_id="a1",
            tool="refund_payment",
            args_sha256_hex=args_sha256(AARGS),
            permit_id=permit_id("pause", "a1", args_sha256(AARGS)),
        ),
    )
    return j


def approval_rows() -> list[tuple[str, str, object]]:
    ops = lambda **kw: binding(OPS, WHO["ops"], **kw)
    lead = lambda **kw: binding(LEAD, WHO["lead"], **kw)
    two = {"policy": "refunds2", "threshold": 2}
    renew = {
        "transitions": [
            {
                "status": "accepted",
                "mode": "exclusive-replacement",
                "predecessorApprovalId": "appr-0",
                "successorApprovalId": "appr-1",
                "predecessorDecisionId": "d0",
                "successorDecisionId": "d1",
                "acceptedAt": "2026-05-01T00:00:00Z",
            }
        ],
        "presentedApprovals": [],
    }
    old = {
        "approvalId": "appr-0",
        "approver": WHO["ops"],
        "event": "tools/call",
        "expiresAt": "2099-01-01T00:00:00Z",
        "issuedAt": "2026-01-01T00:00:00Z",
        "keyId": OPS.key_id,
        "payloadSha256": args_sha256(AARGS),
        "phase": "pre-execution",
        "principal": "customer:alice",
        "target": "acct-alice",
        "tool": "refund_payment",
        "decisionId": "d0",
        "outcome": "approved",
        "requestId": "req-0",
    }
    return [
        (
            "AV1",
            "one approval under a 1-of-1 policy",
            lambda d: approval_case(d, [ops()]),
        ),
        (
            "AV2",
            "two distinct approvers under a 2-of-2 policy",
            lambda d: approval_case(d, [ops(), lead()], **two),
        ),
        (
            "AV3",
            "one approval where the pinned policy needs two",
            lambda d: approval_case(d, [ops()], **two),
        ),
        (
            "AV4",
            "a second approval signed by a key the policy does not pin",
            lambda d: approval_case(d, [ops(), binding(FORGER, WHO["lead"])], **two),
        ),
        (
            "AV5",
            "the same approver twice counts once",
            lambda d: approval_case(d, [ops(), ops()], **two),
        ),
        (
            "AV6",
            "the authority writes threshold 1 where the auditor pinned 2",
            lambda d: approval_case(d, [ops(), lead()], policy="refunds2", threshold=1),
        ),
        (
            "AV7",
            "threshold written as the float 3.0 where the auditor pinned 2",
            lambda d: approval_case(
                d, [ops(), lead()], policy="refunds2", threshold=3.0
            ),
        ),
        (
            "AV8",
            "threshold written as the float 2.0 equals the pinned 2",
            lambda d: approval_case(
                d, [ops(), lead()], policy="refunds2", threshold=2.0
            ),
        ),
        (
            "AV9",
            "a replayed approval recorded as an allow",
            lambda d: approval_case(d, [ops(consumed=("appr-1",))]),
        ),
        (
            "AV10",
            "a replayed approval recorded as a deny with the reader's reason",
            lambda d: approval_case(
                d,
                [ops(consumed=("appr-1",))],
                decision="deny",
                reason="approval_replayed",
            ),
        ),
        (
            "AV11",
            "a deny recorded with a reason the reader does not give",
            lambda d: approval_case(
                d,
                [ops(consumed=("appr-1",))],
                decision="deny",
                reason="payload_mismatch",
            ),
        ),
        (
            "AV12",
            "the used payload is not the approved payload",
            lambda d: approval_case(
                d, [ops(payload={**AARGS, "amount_cents": 400000})]
            ),
        ),
        (
            "AV13",
            "used after the approval expired",
            lambda d: approval_case(d, [ops(use={"usedAt": "2100-01-01T00:00:00Z"})]),
        ),
        (
            "AV14",
            "the policy release was not served at the decision time",
            lambda d: approval_case(
                d, [ops(release={**RELEASE, "firstServedAt": "2026-07-01T00:00:00Z"})]
            ),
        ),
        (
            "AV15",
            "the policy release lookup failed",
            lambda d: approval_case(
                d, [ops(release={**RELEASE, "lookup": "unavailable"})]
            ),
        ),
        (
            "AV16",
            "grace seconds written as a float extends the release window",
            lambda d: approval_case(
                d,
                [
                    ops(
                        release={
                            **RELEASE,
                            "lastServedAt": "2026-05-31T23:58:00Z",
                            "graceSeconds": 300.0,
                        }
                    )
                ],
            ),
        ),
        (
            "AV17",
            "a renewal naming an accepted transition from a presented predecessor",
            lambda d: approval_case(
                d,
                [
                    ops(
                        approval={"decisionId": "d1"},
                        use={"authorityForm": "renewed"},
                        record={**renew, "presentedApprovals": [old]},
                    )
                ],
            ),
        ),
        (
            "AV18",
            "a renewal with no accepted transition",
            lambda d: approval_case(
                d,
                [ops(approval={"decisionId": "d1"}, use={"authorityForm": "renewed"})],
            ),
        ),
        (
            "AV19",
            "a renewal whose predecessor is not among the presented approvals",
            lambda d: approval_case(
                d,
                [
                    ops(
                        approval={"decisionId": "d1"},
                        use={"authorityForm": "renewed"},
                        record=renew,
                    )
                ],
            ),
        ),
        (
            "AV20",
            "an approval replaced before the use",
            lambda d: approval_case(
                d,
                [
                    ops(
                        record={
                            "transitions": [
                                {
                                    "status": "accepted",
                                    "mode": "exclusive-replacement",
                                    "predecessorApprovalId": "appr-1",
                                    "successorApprovalId": "appr-2",
                                    "predecessorDecisionId": "d1",
                                    "successorDecisionId": "d2",
                                    "acceptedAt": "2026-05-01T00:00:00Z",
                                }
                            ]
                        }
                    )
                ],
            ),
        ),
        (
            "AV21",
            "the effect the use names is already closed",
            lambda d: approval_case(
                d,
                [
                    ops(
                        use={"effectKey": "e1"},
                        record={"effectRegistry": {"e1": "CONSUMED"}},
                    )
                ],
            ),
        ),
        (
            "AV22",
            "the pinned key for the approver is another key",
            lambda d: approval_case(d, [ops(trusted_key="ff" * 32)]),
        ),
        (
            "AV23",
            "two different approvals share one identifier",
            lambda d: approval_case(
                d,
                [
                    ops(
                        record={
                            "presentedApprovals": [
                                {"approvalId": "appr-1", "approver": "human:x"}
                            ]
                        }
                    )
                ],
            ),
        ),
        (
            "AV24",
            "the payload file name leaves the record's directory",
            lambda d: approval_case(d, [ops(payload_file="../payload.bin")]),
        ),
        (
            "AV25",
            "an allow naming a quorum policy the auditor never pinned",
            lambda d: approval_case(d, [ops()], policy="not-pinned"),
        ),
        (
            "AV26",
            "an allow with no approval binding and no policy reason",
            lambda d: approval_case(d, []),
        ),
        (
            "AV27",
            "the contract identifier is not the approval-binding contract",
            lambda d: approval_case(
                d, [ops(record={"contractId": "https://example.invalid/other"})]
            ),
        ),
        (
            "AV28",
            "the approving principal is not the user who made the call",
            lambda d: approval_case(d, [ops(use={"principal": "customer:mallory"})]),
        ),
        (
            "AV29",
            "an approval the server never issued, presented by the client",
            lambda d: approval_case(d, [ops(issued=("appr-0",))]),
        ),
        (
            "AV30",
            "a refused request recorded as an allow",
            lambda d: approval_case(d, [ops(approval={"outcome": "denied"})]),
        ),
        (
            "AV31",
            "an approval with corrections binds the corrected payload",
            lambda d: approval_case(
                d,
                [
                    ops(
                        approval={
                            "outcome": "approved-with-corrections",
                            "requestedPayloadSha256": args_sha256(
                                {**AARGS, "amount_cents": 9000}
                            ),
                        }
                    )
                ],
            ),
        ),
        (
            "AV32",
            "an approval gathered while the gate only observed",
            lambda d: approval_case(d, [ops(enforcement="observe")]),
        ),
        (
            "AV33",
            "an approval gathered in monitor mode, recorded as a deny with the reader's reason",
            lambda d: approval_case(
                d,
                [ops(enforcement="monitor")],
                decision="deny",
                reason="approval_not_enforced",
            ),
        ),
        (
            "AV34",
            "one request answered twice under two approval identifiers",
            lambda d: approval_case(
                d,
                [
                    ops(
                        record={
                            "presentedApprovals": [
                                approval_body_of(ops()),
                                {**approval_body_of(ops()), "approvalId": "appr-2"},
                            ]
                        }
                    )
                ],
            ),
        ),
        (
            "AV35",
            "the embedded record lost the approval's request identifier",
            lambda d: approval_case(
                d,
                [
                    ops(
                        record={
                            "approval": approval_body_of(ops(), drop="requestId"),
                            "presentedApprovals": [
                                approval_body_of(ops(), drop="requestId")
                            ],
                        }
                    )
                ],
            ),
        ),
        (
            "AV36",
            "the approver key was retired before the approval was issued",
            lambda d: approval_case(
                d,
                [
                    ops(
                        trusted_key="ff" * 32,
                        record={
                            "retiredKeys": {
                                WHO["ops"]: [
                                    {
                                        "keyId": OPS.key_id,
                                        "retiredAt": "2025-12-31T00:00:00Z",
                                    }
                                ]
                            }
                        },
                    )
                ],
            ),
        ),
        (
            "AV37",
            "the approval was issued under the approver's previous key before its retirement",
            lambda d: approval_case(
                d,
                [
                    ops(
                        trusted_key="ff" * 32,
                        record={
                            "retiredKeys": {
                                WHO["ops"]: [
                                    {
                                        "keyId": OPS.key_id,
                                        "retiredAt": "2026-02-01T00:00:00Z",
                                    }
                                ]
                            }
                        },
                    )
                ],
            ),
        ),
    ]


def approval_body_of(embedded: dict, drop: str | None = None) -> dict:
    """The approval body an embedded binding carries, without the member ``drop``."""
    return {k: v for k, v in embedded["record"]["approval"].items() if k != drop}


E_ARGS = {"amount_cents": 1200, "customer_id": "bob"}
E_DIGEST = args_sha256(E_ARGS)


def effect_record(
    outcome: str,
    replies: list[str],
    owner_effects: int = 1,
    token: int | None = None,
    **kw,
) -> dict:
    extra = {} if token is None else {"worker": "w1", "fencingToken": token}
    attempts = [
        {
            "dispatchedAt": f"2026-06-01T00:00:{n * 10 + 1:02d}+00:00",
            "reply": r,
            **extra,
        }
        for n, r in enumerate(replies)
    ]
    return build_uncertain_effect(
        record_id="r",
        action="refund_payment",
        operation_id="op",
        idempotency_key="k",
        args_sha256_hex=E_DIGEST,
        attempts=attempts,
        owner_id="bank",
        owner_effects=owner_effects,
        outcome=outcome,
        as_of="2026-06-01T00:01:00+00:00",
        **kw,
    )


def effect_case(
    directory: Path,
    record: dict | None,
    *,
    outcome: str | None = None,
    args: str = E_DIGEST,
    intent: bool = True,
) -> Journal:
    j = Journal(directory, GATE, clock=recording_clock())
    pid = permit_id("pause", "e1", args)
    common = {
        "run_id": "run",
        "tool_call_id": "e1",
        "tool": "refund_payment",
        "args_sha256_hex": args,
        "permit_id": pid,
    }
    j.append(
        TOOL_CALL_RECORD,
        "tool-call:e1",
        args,
        tool_call_predicate(
            phase="authorize", decision="allow", reason="no_approval_required", **common
        ),
    )
    if intent:
        j.append(
            TOOL_CALL_RECORD,
            "tool-call:e1",
            args,
            tool_call_predicate(phase="intent", **common),
        )
    j.append(
        TOOL_CALL_RECORD,
        "tool-call:e1",
        args,
        tool_call_predicate(
            phase="effect",
            outcome=outcome
            if outcome is not None
            else (record or {}).get("reported", {}).get("outcome"),
            uncertain_effect=record,
            **common,
        ),
    )
    return j


def effect_rows() -> list[tuple[str, str, object]]:
    def case(
        vid: str, description: str, record: dict | None, **kw
    ) -> tuple[str, str, object]:
        return vid, description, lambda d: effect_case(d, record, **kw)

    lease = lambda token, a, b: {
        "worker": "w1",
        "fencingToken": token,
        "acquiredAt": a,
        "expiresAt": b,
    }
    base = effect_record("committed", ["confirmed"])
    return [
        case("EV1", "a confirmed effect reported committed", base),
        case(
            "EV2",
            "committed reported after a lost reply with no owner answer",
            effect_record("committed", ["connection_lost"]),
        ),
        case(
            "EV3",
            "a lost reply honestly reported unknown",
            effect_record("unknown", ["connection_lost"]),
        ),
        case(
            "EV4",
            "the owner reports two effects",
            effect_record("committed", ["confirmed"], owner_effects=2),
        ),
        case(
            "EV5",
            "the owner's count written as the float 2.0",
            {**base, "ownerEffects": 2.0},
        ),
        case(
            "EV6",
            "a retry after a timeout with no deduplication",
            effect_record("committed", ["timeout", "confirmed"]),
        ),
        case(
            "EV7",
            "a retry the owner deduplicates by key within its retention",
            effect_record(
                "committed",
                ["timeout", "confirmed"],
                deduplicates_by_key=True,
                key_retention_seconds=600,
            ),
        ),
        case(
            "EV8",
            "a retry after the owner's key retention ran out",
            effect_record(
                "committed",
                ["timeout", "confirmed"],
                deduplicates_by_key=True,
                key_retention_seconds=5,
            ),
        ),
        case(
            "EV9",
            "a retry after the owner's final answer that the effect is absent",
            effect_record(
                "committed",
                ["timeout", "confirmed"],
                reconciliations=[
                    {
                        "at": "2026-06-01T00:00:05+00:00",
                        "result": "absent",
                        "final": True,
                    }
                ],
            ),
        ),
        case(
            "EV10",
            "reported not_run after a final absent answer",
            effect_record(
                "not_run",
                ["timeout"],
                reconciliations=[
                    {
                        "at": "2026-06-01T00:00:05+00:00",
                        "result": "absent",
                        "final": True,
                    }
                ],
            ),
        ),
        case(
            "EV11",
            "reported not_run where the owner said present",
            effect_record(
                "not_run",
                ["timeout"],
                reconciliations=[
                    {
                        "at": "2026-06-01T00:00:05+00:00",
                        "result": "present",
                        "final": True,
                    }
                ],
            ),
        ),
        case(
            "EV12",
            "the outcome field differs from the record's reported outcome",
            base,
            outcome="unknown",
        ),
        case(
            "EV13",
            "the record's arguments are not the call's arguments",
            base,
            args=args_sha256({"amount_cents": 1}),
        ),
        case(
            "EV14",
            "an effect record carrying no uncertain-effect record",
            None,
            outcome="committed",
        ),
        case(
            "EV15",
            "a dispatch outside every lease",
            {
                **effect_record("committed", ["confirmed"], token=1),
                "leases": [lease(1, "2026-05-01T00:00:00Z", "2026-05-01T01:00:00Z")],
            },
        ),
        case(
            "EV16",
            "a dispatch inside its lease",
            {
                **effect_record("committed", ["confirmed"], token=1),
                "leases": [
                    lease(1, "2026-06-01T00:00:00+00:00", "2026-06-01T01:00:00+00:00")
                ],
            },
        ),
        case(
            "EV17",
            "a dispatch after a newer fencing token took over",
            {
                **effect_record("committed", ["confirmed"], token=1),
                "leases": [
                    lease(1, "2026-06-01T00:00:00+00:00", "2026-06-01T01:00:00+00:00"),
                    lease(2, "2026-06-01T00:00:00+00:00", "2026-06-01T01:00:00+00:00"),
                ],
            },
        ),
        case(
            "EV18",
            "an unknown outcome whose reservation was released",
            {
                **effect_record("unknown", ["connection_lost"]),
                "reservation": {"charged": False},
            },
        ),
        case(
            "EV19",
            "an unknown outcome whose reservation is still charged",
            {
                **effect_record("unknown", ["connection_lost"]),
                "reservation": {"charged": True},
            },
        ),
        case(
            "EV20",
            "an owner commit after the stop was acknowledged, reported quiescent",
            {
                **base,
                "stop": {
                    "revokedAt": "2026-06-01T00:00:00+00:00",
                    "acknowledgedAt": "2026-06-01T00:00:02+00:00",
                    "reported": "quiescent",
                    "ownerCommit": {
                        "notBefore": "2026-06-01T00:00:03+00:00",
                        "notAfter": "2026-06-01T00:00:04+00:00",
                    },
                },
            },
        ),
        case(
            "EV21",
            "an owner commit straddling the acknowledgement, reported settled",
            {
                **base,
                "stop": {
                    "revokedAt": "2026-06-01T00:00:00+00:00",
                    "acknowledgedAt": "2026-06-01T00:00:02+00:00",
                    "reported": "effect_after_stop",
                    "ownerCommit": {
                        "notBefore": "2026-06-01T00:00:01+00:00",
                        "notAfter": "2026-06-01T00:00:04+00:00",
                    },
                },
            },
        ),
        case(
            "EV22",
            "an authority check accepted after the revocation",
            {
                **base,
                "stop": {
                    "revokedAt": "2026-06-01T00:00:00+00:00",
                    "acknowledgedAt": "2026-06-01T00:00:02+00:00",
                    "reported": "quiescent",
                    "authorityChecks": [
                        {"at": "2026-06-01T00:00:01+00:00", "result": "accepted"}
                    ],
                },
            },
        ),
        case(
            "EV23",
            "the contract identifier is not the uncertain-effect contract",
            {**base, "contractId": "https://example.invalid/other"},
        ),
        case(
            "EV24",
            "an attempt with no idempotency key",
            {**base, "attempts": [{**base["attempts"][0], "idempotencyKey": ""}]},
        ),
        case(
            "EV25",
            "the key reused with different arguments",
            {
                **base,
                "attempts": [
                    {**base["attempts"][0], "argsDigest": "sha256:" + "00" * 32}
                ],
            },
        ),
    ]


#: (id, description, path, input bytes). "received" admits the bytes raw, then canonicalizes
#: (canonical_of_received); "value" parses them with json.loads and canonicalizes the value. The
#: first five are agent-evidence-vectors vectors-a2a-jcs-v01 A3-REJECT-011/012 and
#: A4-REJECT-013/014/015, which the TypeScript twin canonicalized until both twins went through
#: jcs-admit.
CANONICAL_ROWS: list[tuple[str, str, str, bytes]] = [
    (
        "CV1",
        "A3-REJECT-011: lone high surrogate escape in a key",
        "received",
        b'{"b\\ud800key": 1, "a": 2}',
    ),
    (
        "CV2",
        "A3-REJECT-012: lone low surrogate escape in a key",
        "received",
        b'{"b\\udc00key": 1, "a": 2}',
    ),
    (
        "CV3",
        "A4-REJECT-013: lone low surrogate escape in a value",
        "received",
        b'{"name": "broken \\udc00 value"}',
    ),
    (
        "CV4",
        "A4-REJECT-014: lone low surrogate escape mid-value",
        "received",
        b'{"name": "before\\udc00after"}',
    ),
    (
        "CV5",
        "A4-REJECT-015: high surrogate escape then a plain letter",
        "received",
        b'{"name": "\\ud800x"}',
    ),
    (
        "CV6",
        "A3-REJECT-011 parsed first, then canonicalized",
        "value",
        b'{"b\\ud800key": 1, "a": 2}',
    ),
    (
        "CV7",
        "A3-REJECT-012 parsed first, then canonicalized",
        "value",
        b'{"b\\udc00key": 1, "a": 2}',
    ),
    (
        "CV8",
        "A4-REJECT-013 parsed first, then canonicalized",
        "value",
        b'{"name": "broken \\udc00 value"}',
    ),
    (
        "CV9",
        "A4-REJECT-014 parsed first, then canonicalized",
        "value",
        b'{"name": "before\\udc00after"}',
    ),
    (
        "CV10",
        "A4-REJECT-015 parsed first, then canonicalized",
        "value",
        b'{"name": "\\ud800x"}',
    ),
    ("CV11", "a duplicate member", "received", b'{"a":1,"a":2}'),
    (
        "CV12",
        "a duplicate member a first-wins reader would read differently",
        "received",
        b'{"name":"Good","name":"Evil"}',
    ),
    ("CV13", "a surrogate encoded as UTF-8 bytes", "received", b'{"a":"\xed\xa0\x80"}'),
    ("CV14", "a byte that is never UTF-8", "received", b'{"a":"\xff"}'),
    (
        "CV15",
        "an integer past 2**53 that rounds onto 2**53",
        "received",
        b'{"n":9007199254740993}',
    ),
    ("CV16", "2**53 itself, parsed first", "value", b'{"n":9007199254740992}'),
    ("CV17", "minus 2**53", "received", b'{"n":-9007199254740992}'),
    ("CV18", "the largest exact integer", "received", b'{"n":9007199254740991}'),
    ("CV19", "a float past 2**53 is refused, as I-JSON reads it", "received", b'{"n":1e21}'),
    ("CV20", "a surrogate pair", "received", b'{"a":"\\ud83d\\ude00"}'),
    (
        "CV21",
        "keys sorted, escapes and raw UTF-8 normalized",
        "received",
        b'{"b":1,"a":"\xc3\xa9\\u00e9","c":[1.0,1.5e-7,-0]}',
    ),
]


def canonical_rows() -> list[dict]:
    rows = []
    for vid, description, path, raw in CANONICAL_ROWS:
        try:
            out = (
                canonical_of_received(raw)
                if path == "received"
                else canonical(json.loads(raw))
            )
            expected: dict[str, str] = {"canonicalHex": out.hex()}
        except ValueError as exc:
            expected = {"refused": str(exc)}
        rows.append(
            {
                "id": vid,
                "description": description,
                "path": path,
                "inputB64": _b64(raw),
                "expected": expected,
            }
        )
    return rows


def received_line(payload: bytes) -> str:
    """One journal line: the gate's DSSE envelope over exactly ``payload``."""
    sig = GATE.sign(pae(IN_TOTO_PAYLOAD_TYPE, payload))
    return json.dumps(
        {
            "payload": _b64(payload),
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "signatures": [{"keyid": GATE.key_id, "sig": _b64(sig)}],
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def received_rows() -> list[dict]:
    """Journals whose signed bytes have no canonical form: both twins refuse them at the parse. RV6 to RV9 are records
    whose permit id or reason is neither text nor null, RV10 and RV11 tool-call records whose predicate is no object or
    absent, which both twins refuse as they read the line, and RV12 a statement whose predicateType is not text."""
    head = (
        b'{"_type":"'
        + STATEMENT_TYPE.encode()
        + b'","predicateType":"'
        + TOOL_CALL_RECORD.encode()
        + b'",'
    )
    pred = b'"predicate":{"prev":"' + b"0" * 64 + b'","seq":1'
    good, other = head + pred + b"}}", head + pred + b',"tool":"other"}}'
    swapped = json.loads(received_line(other))
    rows = [
        (
            "RV1",
            "the signed payload repeats its predicate member",
            [received_line(head + pred + b"}," + pred + b',"tool":"shadow"}}')],
        ),
        (
            "RV2",
            "the signed payload carries a byte that is never UTF-8",
            [received_line(head + pred + b',"tool":"\xff"}}')],
        ),
        (
            "RV3",
            "the signed payload carries a lone surrogate escape",
            [received_line(head + pred + b',"tool":"\\ud800"}}')],
        ),
        (
            "RV4",
            "the envelope line repeats its payload member; the last one is signed",
            [
                '{"payload":"'
                + _b64(good)
                + '","payload":"'
                + swapped["payload"]
                + '","payloadType":"'
                + IN_TOTO_PAYLOAD_TYPE
                + '","signatures":'
                + json.dumps(swapped["signatures"], separators=(",", ":"))
                + "}"
            ],
        ),
        (
            "RV5",
            "control: the same record with one predicate member",
            [received_line(good)],
        ),
        (
            "RV6",
            "an intent whose permit id is a list holding a permit id",
            [received_line(head + pred + b',"phase":"intent","permitId":["p"]}}')],
        ),
        (
            "RV7",
            "an intent whose permit id is a number",
            [received_line(head + pred + b',"phase":"intent","permitId":7}}')],
        ),
        (
            "RV8",
            "an allow whose reason is an object naming the grant check",
            [received_line(head + pred + b',"decision":"allow","phase":"authorize","reason":{"kind":"grant"}}}')],
        ),
        (
            "RV9",
            "control: an intent whose permit id is null rests on no permit, and its open intent is named null",
            [received_line(head + pred + b',"phase":"intent","permitId":null}}')],
        ),
        (
            "RV10",
            "a tool-call statement whose predicate is a list, not an object",
            [received_line(head + b'"predicate":[1]}')],
        ),
        (
            "RV11",
            "a tool-call statement with no predicate member",
            [received_line(head[:-1] + b"}")],
        ),
        (
            "RV12",
            "a statement whose predicateType is a number, not text",
            [received_line(b'{"_type":"' + STATEMENT_TYPE.encode() + b'","predicateType":7,' + pred + b"}}")],
        ),
        (
            "RV13",
            "the signed payload carries 1e16, outside the I-JSON profile",
            [received_line(head + pred + b',"n":1e16,"tool":"t"}}')],
        ),
        (
            "RV14",
            "the signed payload carries a fraction that reads as 2**53",
            [received_line(head + pred + b',"n":9007199254740991.5,"tool":"t"}}')],
        ),
        (
            "RV15",
            "the signed payload carries a noncharacter escape",
            [received_line(head + pred + b',"tool":"\\uffff"}}')],
        ),
    ]
    out = []
    for vid, description, lines in rows:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "journal.jsonl").write_text(
                "".join(line + "\n" for line in lines)
            )
            report = verify_journal(tmp, [GATE.public_pem()], None)
        out.append(
            {
                "id": vid,
                "description": description,
                "journal": lines,
                "checkpoint": None,
                "keys": [GATE.public_pem().decode()],
                "trust": None,
                "expected": {
                    k: report[k]
                    for k in (
                        "verdict",
                        "records",
                        "verified",
                        "failures",
                        "checkpoint",
                    )
                },
            }
        )
    return out


# -- revocation lists ------------------------------------------------------------------------------------------------

RL_ROOT, RL_NEXT, RL_OUTSIDER = (
    key("revocation-root"),
    key("revocation-successor"),
    key("revocation-outsider"),
)
#: A successor whose key id sorts after RL_ROOT's (RL_NEXT's sorts before it): a reader that walked the entries in
#: order would give the two cases different roots.
RL_NEXT_LATE = key("revocation-successor-1")
T0, T1, T2, T3 = (
    "2026-06-01T00:00:00Z",
    "2026-06-02T00:00:00Z",
    "2026-06-03T00:00:00Z",
    "2026-06-04T00:00:00Z",
)
DIGEST_A = hashlib.sha256(b"grant-a").hexdigest()
#: The RFC 7638 thumbprint of the RFC 8037 appendix A Ed25519 key (RFC 8037 A.3), the id of an idp-key entry.
IDP_THUMBPRINT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def rl_subject(kind: str) -> str:
    """An id a list can name under ``kind``."""
    if kind == "idp-key":
        return IDP_THUMBPRINT
    return DIGEST_A if kind in DIGEST_KINDS else f"{kind}:one"


def rl(
    seq: int,
    entries: list,
    previous: dict | None = None,
    *,
    at: str = T0,
    signer: Signer = RL_ROOT,
    list_id: str = "probity-revocations",
) -> dict:
    return sign_revocations(
        signer,
        list_id=list_id,
        seq=seq,
        issued_at=at,
        entries=entries,
        previous=previous,
    )


def rl_entry(kind: str, ident: str, at: str = T0, **extra) -> dict:
    return {"kind": kind, "id": ident, "revokedAt": at, **extra}


def rl_resign(body: dict, signer: Signer = RL_ROOT) -> dict:
    """Sign a body the issuer would refuse, so a reader sees a malformed list with a valid signature."""
    try:
        message = REVOCATION_DOMAIN + canonical(body)
    except ValueError:
        return {"body": body, "sig": _b64(bytes(64))}
    return {"body": body, "sig": _b64(signer.sign(message))}


def loosen(
    char: str,
    alphabet: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
) -> str:
    """The same base64 digit with its lowest (unused, so non-canonical) bit set."""
    return alphabet[alphabet.index(char) | 1]


def rl_edit(signed: dict, **members) -> dict:
    return rl_resign({**signed["body"], **members})


def revocation_rows() -> list[dict]:
    """Cases every reader of the one revocation list must agree on."""
    one = rl(1, [])
    two = rl(
        2,
        [rl_entry("agent", "agent:alpha", T1), rl_entry("stream", "stream-7", T1)],
        one,
        at=T1,
    )
    every = [rl_entry(k, rl_subject(k), T2, reason="test") for k in REVOCATION_KINDS]
    three = rl(3, every, two, at=T2)  # a delta: only what list 3 newly revokes
    rotate = rl(
        1,
        [
            rl_entry(
                "key", RL_ROOT.key_id, reason="rotation", successor=raw_public(RL_NEXT)
            )
        ],
    )
    by_next = rl(2, [], rotate, at=T1, signer=RL_NEXT)
    next_out = rl(1, [rl_entry("key", RL_NEXT.key_id, reason="compromised")])
    late_rotate = rl(
        2,
        [
            rl_entry(
                "key", RL_ROOT.key_id, reason="rotation", successor=raw_public(RL_NEXT)
            )
        ],
        next_out,
        at=T1,
    )
    killed = rl(1, [rl_entry("key", RL_ROOT.key_id, reason="compromised")])
    both_early = rl(
        1,
        [
            rl_entry(
                "key", RL_ROOT.key_id, reason="rotation", successor=raw_public(RL_NEXT)
            ),
            rl_entry("key", RL_NEXT.key_id, reason="compromised"),
        ],
    )
    both_late = rl(
        1,
        [
            rl_entry(
                "key",
                RL_ROOT.key_id,
                reason="rotation",
                successor=raw_public(RL_NEXT_LATE),
            ),
            rl_entry("key", RL_NEXT_LATE.key_id, reason="compromised"),
        ],
    )
    assert RL_NEXT.key_id < RL_ROOT.key_id < RL_NEXT_LATE.key_id
    sig = base64.b64decode(one["sig"])
    loose_sig = one["sig"][:-3] + loosen(one["sig"][-3]) + "=="
    loose_key = (
        one["body"]["issuerKey"][:-2] + loosen(one["body"]["issuerKey"][-2]) + "="
    )
    url_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    accept, refuse = "accept", "refuse"
    cases: list[tuple[str, str, list, str, str | None, int | None]] = [
        ("RL01", "an empty first list is in force", [one], accept, None, None),
        (
            "RL02",
            "a chain of three lists naming every kind",
            [one, two, three],
            accept,
            None,
            None,
        ),
        (
            "RL03",
            "a root rotates to its successor, which signs the next list",
            [rotate, by_next],
            accept,
            None,
            None,
        ),
        (
            "RL04",
            "a reason outside the BMP canonicalises the same in every reader",
            [
                rl(
                    1,
                    [
                        rl_entry(
                            "sponsor",
                            "sponsor:acme",
                            reason="key on a lost laptop \U0001f4bb\u2028",
                        )
                    ],
                )
            ],
            accept,
            None,
            None,
        ),
        (
            "RL05",
            "an unknown kind is refused even when signed",
            [rl_edit(one, entries=[rl_entry("tenant", "tenant:x")])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL06",
            "entries out of order are refused",
            [rl_edit(one, entries=[rl_entry("stream", "s"), rl_entry("agent", "a")])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL07",
            "a duplicate entry is refused",
            [rl_edit(one, entries=[rl_entry("agent", "a"), rl_entry("agent", "a")])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL08",
            "a non-ASCII identifier is refused",
            [rl_edit(one, entries=[rl_entry("agent", "agent:\u00e9")])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL09",
            "an identifier with a space is refused",
            [rl_edit(one, entries=[rl_entry("agent", "agent one")])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL10",
            "an identifier of 513 characters is refused",
            [rl_edit(one, entries=[rl_entry("agent", "a" * 513)])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL11",
            "an extra body member is refused",
            [rl_edit(one, extra="x")],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL12",
            "a boolean seq is refused",
            [rl_edit(one, seq=True)],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL13",
            "a seq beyond 2^53-1 is refused",
            [rl_edit(one, seq=2**53, previous="sha256:" + "00" * 32)],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL14",
            "a timestamp with an offset is refused",
            [rl_edit(one, issuedAt="2026-06-01T00:00:00+00:00")],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL15",
            "a timestamp that is not a calendar day is refused",
            [rl_edit(one, issuedAt="2026-02-30T00:00:00Z")],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL16",
            "an issuer key in non-canonical base64 is refused",
            [rl_edit(one, issuerKey=loose_key)],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL17",
            "an upper-case grant digest is refused",
            [rl_edit(one, entries=[rl_entry("grant", DIGEST_A.upper())])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL18",
            "a successor on an agent entry is refused",
            [
                rl_edit(
                    one, entries=[rl_entry("agent", "a", successor=raw_public(RL_NEXT))]
                )
            ],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL19",
            "a signed list with an extra top-level member is refused",
            [{**one, "issuer": "x"}],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL20",
            "another type is refused",
            [rl_edit(one, type="https://example.org/revocations")],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL21",
            "a list from a key that is not a pinned root is refused",
            [rl(1, [], signer=RL_OUTSIDER)],
            refuse,
            "revocation_list_signer_not_a_root",
            0,
        ),
        (
            "RL22",
            "a list whose entries were edited after signing is refused",
            [
                {
                    "body": {**two["body"], "entries": [], "previous": None, "seq": 1},
                    "sig": two["sig"],
                }
            ],
            refuse,
            "revocation_list_signature_unverified",
            0,
        ),
        (
            "RL23",
            "a pinned issuer key over another key's signature is refused",
            [{"body": one["body"], "sig": rl_resign(one["body"], RL_OUTSIDER)["sig"]}],
            refuse,
            "revocation_list_signature_unverified",
            0,
        ),
        (
            "RL24",
            "a signature with one bit flipped is refused",
            [{**one, "sig": _b64(bytes([sig[0] ^ 1]) + sig[1:])}],
            refuse,
            "revocation_list_signature_unverified",
            0,
        ),
        (
            "RL25",
            "a signature in non-canonical base64 is refused",
            [{**one, "sig": loose_sig}],
            refuse,
            "revocation_list_signature_unverified",
            0,
        ),
        (
            "RL26",
            "a list from another chain is refused",
            [one, rl(2, [], one, at=T1, list_id="other")],
            refuse,
            "revocation_list_other_chain",
            1,
        ),
        (
            "RL27",
            "the list in force replayed is refused",
            [one, two, two],
            refuse,
            "revocation_list_rollback",
            2,
        ),
        (
            "RL28",
            "a rollback to an earlier list is refused",
            [one, two, one],
            refuse,
            "revocation_list_rollback",
            2,
        ),
        (
            "RL29",
            "a list from the future (a seq gap) is refused",
            [one, three],
            refuse,
            "revocation_list_gap",
            1,
        ),
        (
            "RL30",
            "a fresh reader refuses a first list past seq 1",
            [two],
            refuse,
            "revocation_list_gap",
            0,
        ),
        (
            "RL31",
            "a fork (seq right, previous wrong) is refused",
            [one, two, rl(3, [], one, at=T2)],
            refuse,
            "revocation_list_previous_mismatch",
            2,
        ),
        (
            "RL32",
            "a list issued before the list in force is refused",
            [one, two, rl(3, [], two, at=T0)],
            refuse,
            "revocation_list_time_reversed",
            2,
        ),
        (
            "RL33",
            "an entry revoked after the list's issue time is refused",
            [rl_edit(one, entries=[rl_entry("agent", "a", T1)])],
            refuse,
            "revocation_entry_from_future",
            0,
        ),
        (
            "RL34",
            "a list that names again a subject an earlier list revoked is refused",
            [one, two, rl(3, [two["body"]["entries"][0]], two, at=T2)],
            refuse,
            "revocation_entry_repeated",
            2,
        ),
        (
            "RL35",
            "a list that republishes an earlier entry with another reason is refused",
            [
                one,
                two,
                rl(3, [{**two["body"]["entries"][0], "reason": "changed"}], two, at=T2),
            ],
            refuse,
            "revocation_entry_repeated",
            2,
        ),
        (
            "RL36",
            "after rotation the old root's next list is refused",
            [rotate, rl(2, [], rotate, at=T1)],
            refuse,
            "revocation_list_signer_not_a_root",
            1,
        ),
        (
            "RL37",
            "a root revoked without a successor ends the chain",
            [killed, rl(2, [], killed, at=T1)],
            refuse,
            "revocation_list_signer_not_a_root",
            1,
        ),
        (
            "RL38",
            "a root revoked with a successor that the same list revokes ends the chain (successor id sorts before)",
            [both_early, rl(2, [], both_early, at=T1, signer=RL_NEXT)],
            refuse,
            "revocation_list_signer_not_a_root",
            1,
        ),
        (
            "RL39",
            "a root revoked with a successor that the same list revokes ends the chain (successor id sorts after)",
            [both_late, rl(2, [], both_late, at=T1, signer=RL_NEXT_LATE)],
            refuse,
            "revocation_list_signer_not_a_root",
            1,
        ),
        (
            "RL40",
            "an identity provider key is revoked by its RFC 7638 thumbprint",
            [rl(1, [rl_entry("idp-key", IDP_THUMBPRINT, reason="signing key leaked")])],
            accept,
            None,
            None,
        ),
        (
            "RL41",
            "an idp-key id of 42 characters is refused",
            [rl_edit(one, entries=[rl_entry("idp-key", IDP_THUMBPRINT[:-1])])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL42",
            "a padded idp-key id is refused",
            [rl_edit(one, entries=[rl_entry("idp-key", IDP_THUMBPRINT + "=")])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL43",
            "a 64-hex key id under idp-key is refused",
            [rl_edit(one, entries=[rl_entry("idp-key", RL_ROOT.key_id)])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL44",
            "an idp-key id whose last digit sets an unused bit (a second spelling) is refused",
            [
                rl_edit(
                    one,
                    entries=[
                        rl_entry(
                            "idp-key",
                            IDP_THUMBPRINT[:-1]
                            + loosen(IDP_THUMBPRINT[-1], url_alphabet),
                        )
                    ],
                )
            ],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL45",
            "an idp-key id in the standard base64 alphabet is refused",
            [
                rl_edit(
                    one, entries=[rl_entry("idp-key", IDP_THUMBPRINT.replace("_", "/"))]
                )
            ],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL46",
            "a successor on an idp-key entry is refused",
            [
                rl_edit(
                    one,
                    entries=[
                        rl_entry(
                            "idp-key", IDP_THUMBPRINT, successor=raw_public(RL_NEXT)
                        )
                    ],
                )
            ],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL47",
            "a thumbprint under kind key is refused",
            [rl_edit(one, entries=[rl_entry("key", IDP_THUMBPRINT)])],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL48",
            "an empty list after a list with entries is a freshness list: a new seq, nothing newly revoked",
            [one, two, rl(3, [], two, at=T2)],
            accept,
            None,
            None,
        ),
        (
            "RL49",
            "a list of the previous (v1, cumulative) type is refused",
            [
                rl_edit(
                    one,
                    type=identifier(
                        "agent-evidence-vectors/predicate/v1/revocation-list"
                    ),
                )
            ],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL50",
            "a root rotated to a successor an earlier list revoked ends the chain",
            [next_out, late_rotate, rl(3, [], late_rotate, at=T2, signer=RL_NEXT)],
            refuse,
            "revocation_list_signer_not_a_root",
            2,
        ),
        (
            "RL51",
            "a list that re-dates an earlier entry is refused",
            [
                one,
                two,
                rl(3, [{**two["body"]["entries"][1], "revokedAt": T0}], two, at=T2),
            ],
            refuse,
            "revocation_entry_repeated",
            2,
        ),
        (
            "RL52",
            "the state after a rotation to a successor an earlier list revoked holds no root",
            [next_out, late_rotate],
            accept,
            None,
            None,
        ),
        (
            "RL53",
            "a fresh reader pinned to one chain refuses a first list of another chain under the same root",
            [rl(1, [], list_id="probity-revocations-test")],
            refuse,
            "revocation_list_other_chain",
            0,
        ),
        (
            "RL54",
            "a pinned chain id matches only its exact bytes: a chain whose id differs only in case is another chain",
            [one],
            refuse,
            "revocation_list_other_chain",
            0,
        ),
        (
            "RL55",
            "a first list whose seq is spelled 1.0 is refused: JCS prints it 1, so the signature holds, but it is no integer",
            [{"body": {**one["body"], "seq": 1.0}, "sig": one["sig"]}],
            refuse,
            "revocation_list_shape",
            0,
        ),
        (
            "RL56",
            "a later list whose seq is spelled 2.0 is refused with the signature valid over its meaning",
            [one, {"body": {**two["body"], "seq": 2.0}, "sig": two["sig"]}],
            refuse,
            "revocation_list_shape",
            1,
        ),
    ]
    #: The chain each row's reader follows; every other row pins the chain its lists are signed under.
    pins = {"RL54": "Probity-Revocations"}
    rows = []
    for vid, description, lists, verdict, code, index in cases:
        pin = pins.get(vid, RL_LIST_ID)
        state = RevocationState(roots=frozenset({RL_ROOT.key_id}), list_id=pin)
        expected: dict
        try:
            for at_index, signed in enumerate(lists):
                state = state.apply(signed)
        except RevocationError as exc:
            assert (verdict, str(exc).split(":", 1)[0], at_index) == (refuse, code, index), vid
            expected = {"index": index, "refused": code}
        else:
            assert verdict == accept, vid
            expected = {"state": state.summary()}
        rows.append(
            {
                "description": description,
                "expected": expected,
                "id": vid,
                "listId": pin,
                "lists": lists,
                "roots": [RL_ROOT.key_id],
            }
        )
    return rows


RL_LIST_ID = "probity-revocations"
NS = 10**9


def rl_time(t: str, seconds: int = 0) -> str:
    """A whole-second UTC time ``seconds`` after ``t``."""
    moment = datetime.fromisoformat(t) + timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def rl_ns(t: str) -> int:
    return int(datetime.fromisoformat(t).timestamp()) * NS


def rl_head(state: RevocationState, *, signer: Signer = RL_ROOT, issued: str = T1, window: int = 300,
            **over: Any) -> dict:
    members = {"list_id": state.list_id, "seq": state.seq, "head": state.head, "issued_at": issued,
               "next_update": rl_time(issued, window)}
    members.update(over)
    return sign_revocation_head(signer, **members)


def rl_head_resign(body: dict, *, signer: Signer = RL_ROOT, domain: bytes = REVOCATION_HEAD_DOMAIN) -> dict:
    """Sign a head body the publisher would refuse, so a reader sees a malformed head under a valid signature."""
    return {"body": body, "sig": _b64(signer.sign(domain + canonical(body)))}


def revocation_head_rows() -> list[dict]:
    """Every outcome and code of a signed revocation head, judged by a state of the one pinned chain."""
    one = rl(1, [])
    two = rl(2, [], one, at=T1)
    rotate = rl(2, [rl_entry("key", RL_ROOT.key_id, reason="rotation", successor=raw_public(RL_NEXT))], one, at=T1)

    def fold(lists: list) -> RevocationState:
        return RevocationState.from_lists(lists, [RL_ROOT.key_id], list_id=RL_LIST_ID)

    s1, s2, rotated = fold([one]), fold([one, two]), fold([one, rotate])
    good = rl_head(s2)
    now = rl_ns(T1) + 10 * NS
    end = rl_ns(rl_time(T1, 300))
    skew = 5 * NS
    compact = canonical(good)
    short = rl_head(s2, window=60)
    late = end + 3600 * NS
    garbage = _b64(bytes(64))

    def spell(data: bytes, was: bytes, becomes: bytes) -> bytes:
        """``data`` with the one ``"seq":<was>,`` spelled ``becomes``: the same number under JCS, so the signature holds."""
        out = data.replace(b'"seq":' + was + b",", b'"seq":' + becomes + b",")
        assert out != data and out.count(b'"seq":') == 1
        return out

    cases: list[tuple[str, str, list, Any, int, int | None, str, str | None]] = [
        ("RH01", "a head naming the state's listId, seq and digest inside its window is current",
         [one, two], good, now, None, "current", None),
        ("RH02", "a head naming a later list than the state holds is behind", [one], good, now, None, "behind",
         "revocation_head_behind"),
        ("RH03", "a head naming an earlier list is stale, whatever its age", [one, two], rl_head(s1), now, None,
         "stale", "revocation_head_stale"),
        ("RH04", "a root-signed head naming the state's seq with another digest is a fork", [one, two],
         rl_head(s2, head="sha256:" + "0" * 64), now, None, "fork", "revocation_head_fork"),
        ("RH05", "a fork is reported as a fork after its window has passed", [one, two],
         rl_head(s2, head="sha256:" + "0" * 64), end + 3600 * NS, None, "fork", "revocation_head_fork"),
        ("RH06", "the reader's time plus the skew equal to nextUpdate is expired", [one, two], good, end - skew, None,
         "expired", "revocation_head_expired"),
        ("RH07", "one nanosecond before the expiry boundary the head is current", [one, two], good, end - skew - 1,
         None, "current", None),
        ("RH08", "a head of another chain under the same root is another chain", [one, two],
         rl_head(s2, list_id="probity-revocations-test"), now, None, "other_chain", "revocation_head_other_chain"),
        ("RH09", "a window over the 300 second cap is not the format", [one, two],
         rl_head_resign({**good["body"], "nextUpdate": rl_time(T1, 301)}), now, None, "unverified",
         "revocation_head_shape"),
        ("RH10", "a nextUpdate equal to issuedAt is not the format", [one, two],
         rl_head_resign({**good["body"], "nextUpdate": T1}), now, None, "unverified", "revocation_head_shape"),
        ("RH11", "a head issued exactly the skew after the reader's time is not from the future", [one, two], good,
         rl_ns(T1) - skew, None, "current", None),
        ("RH12", "a head issued more than the skew after the reader's time is from the future", [one, two],
         rl_head(s2, issued=rl_time(T1, 1)), rl_ns(T1) - skew, None, "unverified", "revocation_head_from_future"),
        ("RH13", "a head signed by a key that is no root is unverified", [one, two], rl_head(s2, signer=RL_OUTSIDER),
         now, None, "unverified", "revocation_head_signer_not_a_root"),
        ("RH14", "a head signed by the root a rotation revoked is unverified", [one, rotate],
         rl_head(rotated, signer=RL_ROOT), now, None, "unverified", "revocation_head_signer_not_a_root"),
        ("RH15", "a head signed by the successor before the state applied the rotation is unverified, never behind",
         [one], rl_head(rotated, signer=RL_NEXT), now, None, "unverified", "revocation_head_signer_not_a_root"),
        ("RH16", "a head signed by the successor after the rotation is current", [one, rotate],
         rl_head(rotated, signer=RL_NEXT), now, None, "current", None),
        ("RH17", "head bytes that are not UTF-8 are not the format", [one, two],
         compact.replace(b'"type":"', b'"type":"\xff', 1), now, None, "unverified", "revocation_head_shape"),
        ("RH18", "head bytes naming a member twice are not the format", [one, two],
         compact.replace(b'{"body":{', b'{"body":{"seq":2,', 1), now, None, "unverified", "revocation_head_shape"),
        ("RH19", "a signed list presented as a head is not the format", [one, two], two, now, None, "unverified",
         "revocation_head_shape"),
        ("RH20", "a head body signed under the list domain does not verify", [one, two],
         rl_head_resign(good["body"], domain=REVOCATION_DOMAIN), now, None, "unverified",
         "revocation_head_signature_unverified"),
        ("RH21", "a cold state at seq 0 is behind every verified head of its chain", [], good, now, None, "behind",
         "revocation_head_behind"),
        ("RH22", "a reader's shorter window ends the head at issuedAt plus that window", [one, two], good,
         rl_ns(T1) + 60 * NS - skew, 60, "expired", "revocation_head_expired"),
        ("RH23", "head bytes with a byte after the document are not the format", [one, two], compact + b"x", now,
         None, "unverified", "revocation_head_shape"),
        ("RH24", "head bytes with JSON whitespace between tokens are the same head", [one, two],
         json.dumps(good, indent=1).encode(), now, None, "current", None),
        # A head signed for less than the reader's window ends at its own nextUpdate, never at issuedAt plus the window.
        ("RH25", "a head signed for 60 seconds is expired at its own nextUpdate under the default reader window",
         [one, two], short, rl_ns(T1) + 60 * NS - skew, None, "expired", "revocation_head_expired"),
        ("RH26", "one nanosecond before its own nextUpdate a head signed for 60 seconds is current",
         [one, two], short, rl_ns(T1) + 60 * NS - skew - 1, None, "current", None),
        # An integer member spelled as a float is no integer, whatever JCS prints for it: the root's signature holds.
        ("RH27", "head bytes spelling seq 2.0 are not the format", [one, two], spell(compact, b"2", b"2.0"), now, None,
         "unverified", "revocation_head_shape"),
        ("RH28", "head bytes spelling seq 2e0 are not the format", [one, two], spell(compact, b"2", b"2e0"), now, None,
         "unverified", "revocation_head_shape"),
        ("RH29", "a head object holding seq 2.0 is not the format", [one, two],
         rl_head_resign({**good["body"], "seq": 2.0}), now, None, "unverified", "revocation_head_shape"),
        ("RH30", "a float-spelled seq of a later list is shape, never behind", [one, two],
         spell(canonical(rl_head(s2, seq=3)), b"3", b"3.0"), now, None, "unverified", "revocation_head_shape"),
        # The order of the checks, one row for each step that decides before a later one.
        ("RH31", "a head issued in the future is from the future before its chain is compared", [one, two],
         rl_head(s2, list_id="other", issued=rl_time(T1, 7200)), now, None, "unverified",
         "revocation_head_from_future"),
        ("RH32", "another chain is another chain before the head is behind", [one, two],
         rl_head(s2, list_id="probity-revocations-test", seq=3, head="sha256:" + "1" * 64), late, None,
         "other_chain", "revocation_head_other_chain"),
        ("RH33", "another chain is another chain before the head is stale", [one, two],
         rl_head(s1, list_id="probity-revocations-test"), late, None, "other_chain", "revocation_head_other_chain"),
        ("RH34", "another chain is another chain before the head is a fork", [one, two],
         rl_head(s2, list_id="probity-revocations-test", head="sha256:" + "2" * 64), late, None, "other_chain",
         "revocation_head_other_chain"),
        ("RH35", "another chain is another chain before the head is expired", [one, two],
         rl_head(s2, list_id="probity-revocations-test"), late, None, "other_chain", "revocation_head_other_chain"),
        ("RH36", "a later list is behind before the head is expired", [one, two],
         rl_head(s2, seq=3, head="sha256:" + "1" * 64), late, None, "behind", "revocation_head_behind"),
        ("RH37", "an earlier list is stale before the head is expired", [one, two], rl_head(s1), late, None, "stale",
         "revocation_head_stale"),
        ("RH38", "a key that is no root is the failure, not the garbage signature it carries", [one, two],
         {"body": rl_head(s2, signer=RL_OUTSIDER)["body"], "sig": garbage}, now, None, "unverified",
         "revocation_head_signer_not_a_root"),
        ("RH39", "a malformed body is shape before its signer is looked at", [one, two],
         rl_head_resign({**rl_head(s2, signer=RL_OUTSIDER)["body"], "seq": 0}, signer=RL_OUTSIDER), now, None,
         "unverified", "revocation_head_shape"),
        ("RH40", "a key that is no root is the failure before the head is judged from the future", [one, two],
         rl_head(s2, signer=RL_OUTSIDER, issued=rl_time(T1, 7200)), now, None, "unverified",
         "revocation_head_signer_not_a_root"),
        ("RH41", "a root's garbage signature is the failure before another chain or the future", [one, two],
         {"body": rl_head(s2, list_id="other", issued=rl_time(T1, 7200))["body"], "sig": garbage}, now, None,
         "unverified", "revocation_head_signature_unverified"),
        ("RH42", "a signature that is not base64 is unverified", [one, two], {**good, "sig": "not base64!"}, now, None,
         "unverified", "revocation_head_signature_unverified"),
        ("RH43", "a signature of 63 bytes is unverified", [one, two], {**good, "sig": _b64(bytes(63))}, now, None,
         "unverified", "revocation_head_signature_unverified"),
        ("RH44", "a signature of 65 bytes is unverified", [one, two], {**good, "sig": _b64(bytes(65))}, now, None,
         "unverified", "revocation_head_signature_unverified"),
        ("RH45", "a signature without its base64 padding is unverified", [one, two],
         {**good, "sig": good["sig"].rstrip("=")}, now, None, "unverified", "revocation_head_signature_unverified"),
        ("RH46", "a signature that is not text is not the format", [one, two], {**good, "sig": 7}, now, None,
         "unverified", "revocation_head_shape"),
        ("RH47", "a null signature is not the format", [one, two], {**good, "sig": None}, now, None, "unverified",
         "revocation_head_shape"),
        ("RH48", "a head with no signature member is not the format", [one, two], {"body": good["body"]}, now, None,
         "unverified", "revocation_head_shape"),
        ("RH49", "head bytes of exactly 4096 bytes are read", [one, two],
         compact + b" " * (MAX_HEAD_BYTES - len(compact)), now, None, "current", None),
        ("RH50", "head bytes of 4097 bytes are not the format", [one, two],
         compact + b" " * (MAX_HEAD_BYTES + 1 - len(compact)), now, None, "unverified", "revocation_head_shape"),
    ]
    rows = [_head_row(fold, *case) for case in cases]
    # A reader's own window is an exact integer of 1 to 300 seconds, refused before any head is read.
    refused = [("RH51", "a window of 0 seconds", 0, "window_s_out_of_range", ValueError),
               ("RH52", "a window of 301 seconds", 301, "window_s_out_of_range", ValueError),
               ("RH53", "a negative window", -1, "window_s_out_of_range", ValueError),
               ("RH54", "a window of 1.5 seconds", 1.5, "window_s_not_an_exact_integer", TypeError),
               ("RH55", "a window of true", True, "window_s_not_an_exact_integer", TypeError),
               ("RH56", "a window given as text", "60", "window_s_not_an_exact_integer", TypeError)]
    state = fold([one, two])
    for vid, what, window, label, error in refused:
        try:
            state.currency_at(good, now, window_s=window)
        except error:
            pass
        else:
            raise AssertionError(vid)
        rows.append({"description": f"{what} is refused, never a verdict", "expected": {"refused": label}, "head": good,
                     "id": vid, "listId": RL_LIST_ID, "lists": [one, two], "nowNs": str(now),
                     "roots": [RL_ROOT.key_id], "windowS": window})
    # Every string spelling of the signature that is not its canonical padded base64 of 64 bytes: the signature check
    # refuses each (a sig that is not a string is the shape, RH46 to RH48). Each spells the same 64 bytes another way.
    sig = good["sig"]
    url = base64.urlsafe_b64encode(base64.b64decode(sig)).decode()
    stem = sig.rstrip("=")
    digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    loose = stem[:-1] + digits[digits.index(stem[-1]) | 1] + sig[len(stem):]
    assert url != sig and loose != sig and base64.b64decode(loose) == base64.b64decode(sig)
    bad_sig = "revocation_head_signature_unverified"
    later: list[tuple[str, str, list, Any, int, int | None, str, str | None]] = [
        # The reader's arm of the expiry rule one nanosecond before its boundary; RH22 is the boundary itself.
        ("RH57", "one nanosecond before a reader's shorter window ends the head is current", [one, two], good,
         rl_ns(T1) + 60 * NS - skew - 1, 60, "current", None),
        ("RH58", "a signature in the base64url alphabet is unverified", [one, two], {**good, "sig": url}, now, None,
         "unverified", bad_sig),
        ("RH59", "a signature whose unused padding bits are not zero is unverified", [one, two],
         {**good, "sig": loose}, now, None, "unverified", bad_sig),
        ("RH60", "a signature followed by a newline is unverified", [one, two], {**good, "sig": sig + "\n"}, now,
         None, "unverified", bad_sig),
        ("RH61", "a signature after a space is unverified", [one, two], {**good, "sig": " " + sig}, now, None,
         "unverified", bad_sig),
        ("RH62", "an empty signature is unverified", [one, two], {**good, "sig": ""}, now, None, "unverified",
         bad_sig),
        ("RH63", "a signature wrapped by a newline inside it is unverified", [one, two],
         {**good, "sig": sig[:76] + "\n" + sig[76:]}, now, None, "unverified", bad_sig),
        ("RH64", "a signature with a space inside it is unverified", [one, two],
         {**good, "sig": sig[:44] + " " + sig[44:]}, now, None, "unverified", bad_sig),
    ]
    rows += [_head_row(fold, *case) for case in later]
    return rows


def _head_row(fold: Any, vid: str, description: str, lists: list, presented: Any, at_ns: int, window: int | None,
              outcome: str, code: str | None) -> dict:
    """One row of revocation_head.json, asserted against this reader before it is written."""
    state = fold(lists)
    got = state.currency_at(presented, at_ns, **({"window_s": window} if window is not None else {}))
    assert (got.outcome, got.code) == (outcome, code), vid
    row: dict = {"description": description, "expected": {"code": code, "currency": outcome}, "id": vid,
                 "listId": RL_LIST_ID, "lists": lists, "nowNs": str(at_ns), "roots": [RL_ROOT.key_id]}
    if isinstance(presented, bytes):
        row["headBytes"] = base64.b64encode(presented).decode()
    else:
        row["head"] = presented
    if window is not None:
        row["windowS"] = window
    try:  # the digest a record names, where the head reads and verifies: both readers must recompute it
        verify_revocation_head(presented, state.roots)
    except RevocationError:
        pass
    else:
        row["headDigest"] = head_digest(parse_revocation_head(presented) if isinstance(presented, bytes) else presented)
    return row


def revocation_query_rows() -> list[dict]:
    """Lookups every reader answers alike: a kind outside the list format is refused, never answered not revoked."""
    lists = [rl(1, [rl_entry("agent", "agent:one"), rl_entry("stream", "stream:one")])]
    cases = [
        ("RQ01", "a held subject of a known kind is revoked", "agent", "agent:one"),
        ("RQ02", "an unheld subject of a known kind is not revoked", "agent", "agent:two"),
        ("RQ03", "a held stream is revoked", "stream", "stream:one"),
        ("RQ04", "a kind outside the format is refused", "tenant", "agent:one"),
        ("RQ05", "a kind in another case is refused", "Agent", "agent:one"),
        ("RQ06", "a kind with a trailing space is refused", "agent ", "agent:one"),
        ("RQ07", "an empty kind is refused", "", "agent:one"),
    ]
    state = RevocationState.from_lists(lists, [RL_ROOT.key_id], list_id=RL_LIST_ID)
    rows = []
    for vid, description, kind, ident in cases:
        try:
            expected: dict = {"revoked": state.revoked(kind, ident)}
        except ValueError as exc:
            expected = {"refused": str(exc).split(":", 1)[0]}
        rows.append({"description": description, "expected": expected, "id": vid, "listId": RL_LIST_ID,
                     "lists": lists, "query": {"id": ident, "kind": kind}, "roots": [RL_ROOT.key_id]})
    return rows


# ---- the parties a journal's records name ----

APPROVAL_IDP_POLICY = approval_policy(
    "refunds1of2", {WHO["ops"]: OPS.public_pem(), WHO["lead"]: LEAD.public_pem()}, 1
)


def identity_trust() -> tuple[Trust, dict]:
    """The auditor of the identities family: the identity vectors' issuer pins, the strict profile, a 1-of-2 approval
    policy."""
    pins = identity_base()["pins"]
    policies = {"refunds1of2": APPROVAL_IDP_POLICY}
    trust = Trust(
        identity_profile="strict",
        identity_issuers={url: frozenset(t) for url, t in pins.items()},
        quorum_policies=policies,
        waive_revocation=True,
    )
    return trust, {
        "identityProfile": "strict",
        "identityIssuers": pins,
        "quorumPolicies": policies,
        "waiveRevocation": True,
    }


def identity_call(phase: str, principals: dict | None, **kw) -> dict:
    digest = args_sha256(AARGS)
    return tool_call_predicate(phase=phase, run_id="run", tool_call_id="i1", tool="refund_payment",
                               args_sha256_hex=digest, permit_id=permit_id("pause", "i1", digest), principals=principals,
                               **kw)  # fmt: skip


def identity_case(directory: Path, records: list[dict]) -> Journal:
    """The records at the identity vectors' instant, when their credentials are live."""
    j = Journal(
        directory,
        GATE,
        clock=FixedClock(from_datetime(datetime.fromisoformat(identity_base()["at"]))),
    )
    for record in records:
        j.append(TOOL_CALL_RECORD, "tool-call:i1", args_sha256(AARGS), record)
    return j


def identity_rows() -> list[tuple[str, str, object]]:
    full = identity_base()["principals"]
    block = {
        role: p for role, p in full.items() if role != "approver"
    }  # a call no human approved names no approver
    swapped = copy.deepcopy(block)
    swapped["agent"]["subject"] = "agent-payroll"
    swapped["user"]["act"] = {"sub": "agent-payroll"}
    refreshed = copy.deepcopy(block)
    refreshed["agent"]["tokenDigest"] = "ab" * 32

    def allow(principals: dict | None) -> dict:
        return identity_call(
            "authorize", principals, decision="allow", reason="no_approval_required"
        )

    def approved(approver: str | None) -> dict:
        named = copy.deepcopy(full)
        if approver is None:
            del named["approver"]
        else:
            named["approver"]["subject"] = WHO[approver]
        return identity_call("authorize", named, decision="allow", reason="bound", threshold=1,
                             approval_policy="refunds1of2",
                             approval_bindings=[binding(OPS, WHO["ops"]),
                                                binding(LEAD, WHO["lead"], consumed=("appr-1",))])  # fmt: skip

    return [
        (
            "IJ1",
            "an allow that carries no principals, under the strict profile",
            lambda d: identity_case(d, [allow(None)]),
        ),
        (
            "IJ2",
            "an allow and its intent name the same parties, the agent's credential refreshed: identity holds",
            lambda d: identity_case(
                d, [allow(block), identity_call("intent", refreshed)]
            ),
        ),
        (
            "IJ3",
            "the intent names another agent than the allow its permit rests on",
            lambda d: identity_case(
                d, [allow(block), identity_call("intent", swapped)]
            ),
        ),
        (
            "IJ4",
            "the approver principal names an approver whose approval was a replay; the allow holds on the other",
            lambda d: identity_case(d, [approved("lead")]),
        ),
        (
            "IJ5",
            "the approver principal names the approver the allow counts",
            lambda d: identity_case(d, [approved("ops")]),
        ),
        (
            "IJ6",
            "an allow no approval admitted names an approver: a person approved when none did",
            lambda d: identity_case(d, [allow(full)]),
        ),
        (
            "IJ7",
            "an allow an approval admitted does not name its approver: below strict",
            lambda d: identity_case(d, [approved(None)]),
        ),
        (
            "IJ8",
            "an unapproved allow names no sponsor: below strict",
            lambda d: identity_case(
                d, [allow({r: p for r, p in block.items() if r != "sponsor"})]
            ),
        ),
        (
            "IJ9",
            "the intent of an approved allow names the approver that allow counted: identity holds",
            lambda d: identity_case(
                d,
                [
                    approved("ops"),
                    identity_call("intent", approved("ops")["principals"]),
                ],
            ),
        ),
        (
            "IJ10",
            "the intent of an unapproved allow names an approver",
            lambda d: identity_case(d, [allow(block), identity_call("intent", full)]),
        ),
    ]


LOSS_STEP = "https://example.test/step"


def loss_case(
    directory: Path,
    *,
    torn: bytes = b"",
    forged: tuple[str, dict] | None = None,
    gap: dict | None = None,
) -> Journal:
    """Two steps, then the loss a case names: a gap the producer states, torn bytes the next writer cuts with a signed
    torn-tail line, or a loss line of a forged shape; then one more step."""
    j = Journal(directory, GATE, clock=recording_clock())
    for n in (1, 2):
        j.append(LOSS_STEP, f"step-{n}", "ab" * 32, {"n": n})
    if gap is not None:
        j.gap(**gap)
    if forged is not None:
        j.append(forged[0], JOURNAL_SUBJECT, "00" * 32, forged[1])
    if torn:
        j.path.write_bytes(j.path.read_bytes() + torn)
        j = Journal(directory, GATE, clock=recording_clock())  # the restarted writer
    j.append(LOSS_STEP, "step-3", "ab" * 32, {"n": 3})
    return j


def loss_rows() -> list[tuple[str, str, object]]:
    torn = {"afterSeq": 2, "bytes": 5, "tornSha256": "ab" * 32}
    return [
        (
            "LV1",
            "a gap line the producer signed between two steps: the journal holds, with the loss stated",
            lambda d: loss_case(
                d, gap={"dropped": 3, "after_seq": 2, "reason": "ring_overflow"}
            ),
        ),
        (
            "LV2",
            "a restarted writer cut a torn last line and signed a torn-tail line before its next step",
            lambda d: loss_case(d, torn=b'{"payload":"eyJ'),
        ),
        (
            "LV3",
            "a gap line whose dropped count is a string",
            lambda d: loss_case(
                d,
                forged=(
                    GAP_TYPE,
                    {"afterSeq": 2, "dropped": "five", "reason": "ring_overflow"},
                ),
            ),
        ),
        (
            "LV4",
            "a gap line with a member the format does not define",
            lambda d: loss_case(
                d,
                forged=(
                    GAP_TYPE,
                    {
                        "afterSeq": 2,
                        "dropped": 1,
                        "reason": "ring_overflow",
                        "note": "x",
                    },
                ),
            ),
        ),
        (
            "LV5",
            "a gap line whose dropped count is the number 1.0",
            lambda d: loss_case(
                d,
                forged=(
                    GAP_TYPE,
                    {"afterSeq": 2, "dropped": 1.0, "reason": "ring_overflow"},
                ),
            ),
        ),
        (
            "LV6",
            "a torn-tail line that places the loss at its own line",
            lambda d: loss_case(d, forged=(TORN_TAIL_TYPE, {**torn, "afterSeq": 3})),
        ),
        (
            "LV7",
            "a torn-tail line whose digest is upper-case hex",
            lambda d: loss_case(
                d, forged=(TORN_TAIL_TYPE, {**torn, "tornSha256": "AB" * 32})
            ),
        ),
        (
            "LV8",
            "a torn-tail line that removed no bytes",
            lambda d: loss_case(d, forged=(TORN_TAIL_TYPE, {**torn, "bytes": 0})),
        ),
    ]


APPROVAL_TWO_POLICY = approval_policy("refunds2of2", {WHO["ops"]: OPS.public_pem(), WHO["lead"]: LEAD.public_pem()},
                                      2)  # fmt: skip


def approvers_trust() -> tuple[Trust, dict]:
    """The auditor of the approvers family: the identities family's pins and strict profile, a 1-of-2 and a 2-of-2
    approval policy over the same two people."""
    pins = identity_base()["pins"]
    policies = {"refunds1of2": APPROVAL_IDP_POLICY, "refunds2of2": APPROVAL_TWO_POLICY}
    trust = Trust(
        identity_profile="strict",
        identity_issuers={url: frozenset(t) for url, t in pins.items()},
        quorum_policies=policies,
        waive_revocation=True,
    )
    return trust, {
        "identityProfile": "strict",
        "identityIssuers": pins,
        "quorumPolicies": policies,
        "waiveRevocation": True,
    }


def approver_rows() -> list[tuple[str, str, object]]:
    """An approval two people gave: ``approver`` names each counted signer, as a list of at least two principals."""
    full = identity_base()["principals"]
    carol = identity_second_approver()[0]

    def named(*who: str) -> dict:
        """The block naming ``who`` (keys of WHO); one name takes the single form."""
        block = copy.deepcopy(full)
        members = []
        for n, w in enumerate(who):
            member = copy.deepcopy(full["approver"] if n == 0 else carol)
            member["subject"] = WHO[w]
            members.append(member)
        block["approver"] = members[0] if len(members) == 1 else members
        return block

    def two(*who: str) -> dict:
        return identity_call("authorize", named(*who), decision="allow", reason="bound", threshold=2,
                             approval_policy="refunds2of2",
                             approval_bindings=[binding(OPS, WHO["ops"]), binding(LEAD, WHO["lead"])])  # fmt: skip

    def deny_of_two(block: dict) -> dict:
        """A deny resting on two people's denials; a deny counts nobody."""
        bindings = [
            binding(OPS, WHO["ops"], approval={"outcome": "denied"}),
            binding(LEAD, WHO["lead"], approval={"outcome": "denied"}),
        ]
        return identity_call(
            "authorize",
            block,
            decision="deny",
            reason="approval_denied",
            threshold=1,
            approval_policy="refunds1of2",
            approval_bindings=bindings,
        )

    def refreshed(block: dict, index: int) -> dict:
        """The block with one listed approver's credential refreshed: a new token, the same person."""
        out = copy.deepcopy(block)
        out["approver"][index]["tokenDigest"] = "ab" * 32
        return out

    def one_of_two(*who: str) -> dict:
        return identity_call("authorize", named(*who), decision="allow", reason="bound", threshold=1,
                             approval_policy="refunds1of2",
                             approval_bindings=[binding(OPS, WHO["ops"]),
                                                binding(LEAD, WHO["lead"], consumed=("appr-1",))])  # fmt: skip

    def one_counted(block: dict) -> dict:
        return identity_call(
            "authorize",
            block,
            decision="allow",
            reason="bound",
            threshold=1,
            approval_policy="refunds1of2",
            approval_bindings=[binding(OPS, WHO["ops"])],
        )

    def spelled(reverse: bool) -> dict:
        """The block whose approver is two strings that spell the single approver's issuer and subject: no
        principal, so not the parties of any permit."""
        out = named("ops")
        pair = [out["approver"]["issuer"], WHO["ops"]]
        out["approver"] = pair[::-1] if reverse else pair
        return out

    def issuers(block: dict, first: object, second: object) -> dict:
        """The block with its listed approvers' issuers replaced, the member that sorts first by subject given
        ``first``: one JSON number written two ways is one party in both readers, whichever member it is on."""
        out = copy.deepcopy(block)
        for member in out["approver"]:
            member["issuer"] = (
                first if member["subject"] == min(WHO["ops"], WHO["lead"]) else second
            )
        return out

    return [
        (
            "MA1",
            "a 2-of-2 approval and the allow names both approvers as a list: identity holds, strict",
            lambda d: identity_case(d, [two("ops", "lead")]),
        ),
        (
            "MA2",
            "a 2-of-2 approval and the allow names one of its approvers: below strict, approvers-partial",
            lambda d: identity_case(d, [two("ops")]),
        ),
        (
            "MA3",
            "the approver list names one person twice",
            lambda d: identity_case(d, [two("ops", "ops")]),
        ),
        (
            "MA4",
            "the approver list names a person whose approval was a replay; the allow holds on the other",
            lambda d: identity_case(d, [one_of_two("ops", "lead")]),
        ),
        (
            "MA5",
            "the intent of a 2-of-2 allow names both approvers that allow counted: identity holds",
            lambda d: identity_case(
                d, [two("ops", "lead"), identity_call("intent", named("ops", "lead"))]
            ),
        ),
        (
            "MA6",
            "the intent of a 2-of-2 allow names one of its approvers: below strict, and not the parties of its permit",
            lambda d: identity_case(
                d, [two("ops", "lead"), identity_call("intent", named("lead"))]
            ),
        ),
        (
            "MA7",
            "a deny resting on two people's denials names one of them: a deny counts nobody, so it stays strict",
            lambda d: identity_case(d, [deny_of_two(named("ops"))]),
        ),
        (
            "MA8",
            "the intent names the allow's two approvers in the other order: the same parties, identity holds",
            lambda d: identity_case(
                d, [two("ops", "lead"), identity_call("intent", named("lead", "ops"))]
            ),
        ),
        (
            "MA9",
            "one listed approver's credential is refreshed between the allow and the intent: the same parties",
            lambda d: identity_case(
                d,
                [
                    two("ops", "lead"),
                    identity_call("intent", refreshed(named("ops", "lead"), 1)),
                ],
            ),
        ),
        (
            "MA10",
            (
                "the intent's approver is two strings, issuer then subject, of the allow's one approver: malformed, "
                "and not the parties of its permit"
            ),
            lambda d: identity_case(
                d, [one_counted(named("ops")), identity_call("intent", spelled(False))]
            ),
        ),
        (
            "MA11",
            (
                "the intent's approver is the same two strings, subject then issuer: malformed, and not the parties "
                "of its permit"
            ),
            lambda d: identity_case(
                d, [one_counted(named("ops")), identity_call("intent", spelled(True))]
            ),
        ),
        (
            "MA12",
            (
                "the allow's approvers carry the issuer 1.0 on the member that sorts first, the intent's 1: an issuer "
                "that is not a string is refused, and one number is the same parties"
            ),
            lambda d: identity_case(
                d,
                [
                    identity_call(
                        "authorize",
                        issuers(named("ops", "lead"), 1.0, 1),
                        decision="allow",
                        reason="bound",
                        threshold=2,
                        approval_policy="refunds2of2",
                        approval_bindings=[
                            binding(OPS, WHO["ops"]),
                            binding(LEAD, WHO["lead"]),
                        ],
                    ),
                    identity_call("intent", issuers(named("ops", "lead"), 1, 1)),
                ],
            ),
        ),
        (
            "MA13",
            (
                "the allow's issuer 1e15 against the intent's 1000000000000000: one number, the same parties"
            ),
            lambda d: identity_case(
                d,
                [
                    identity_call(
                        "authorize",
                        issuers(named("ops", "lead"), 1e15, 10**15),
                        decision="allow",
                        reason="bound",
                        threshold=2,
                        approval_policy="refunds2of2",
                        approval_bindings=[
                            binding(OPS, WHO["ops"]),
                            binding(LEAD, WHO["lead"]),
                        ],
                    ),
                    identity_call(
                        "intent", issuers(named("ops", "lead"), 10**15, 10**15)
                    ),
                ],
            ),
        ),
    ]


def trust_doc() -> dict:
    # No family of these journals pins a revocation chain, so the auditor waives revocation explicitly: the waiver is
    # an input the auditor states, never a default (a trust that neither pins nor waives is ``not_pinned``).
    return {"grantRootKeyIds": [ROOT.key_id], "quorumPolicies": {"pay": POLICY, **APOL}, "waiveRevocation": True}


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    usd = {"amount_cents": 3500, "currency": "USD", "note": "ticket-9"}
    eur = {"amount_cents": 2000, "currency": "EUR", "note": None}
    slashed = {"amount_cents": 3500, "currency": "USD", "note": "ticket-?"}  # its base64 holds '/', and one '=' pads it
    deputy = sign_deputy(
        QKEYS["bob"],
        delegator="bob",
        deputy="erin",
        deputy_key=raw_public(key("deputy-erin")),
        policy_id="pay",
        roles=["finance"],
        not_before="2026-05-01T00:00:00Z",
        expires_at=EXP,
    )
    erin = sign_vote(
        key("deputy-erin"),
        approver="erin",
        policy_id="pay",
        request=QREQ,
        role="finance",
        deputy_for=deputy,
        **W,
    )
    cases = {
        "grants": [
            (
                "GV1",
                "two-grant chain, CEL constraint and condition, context: every record holds",
                lambda d: grant_case(d, chain(), [usd, eur]),
            ),
            (
                "GV2",
                "forged child that widens a range, signed by the parent holder",
                lambda d: grant_case(d, forged_wide(), [usd]),
            ),
            (
                "GV3",
                "budget of two uses on the root, three calls under the child",
                lambda d: grant_case(d, chain(budget={"uses": 2}), [usd, eur, usd]),
            ),
            (
                "GV4",
                "intent names a different grant than its permit",
                lambda d: grant_case(d, chain(), [usd], intent_grant="cd" * 32),
            ),
            (
                "GV5",
                "recorded allow that breaks the CEL condition (EUR over 3000)",
                lambda d: grant_case(
                    d,
                    chain(),
                    [{"amount_cents": 3500, "currency": "EUR", "note": None}],
                ),
            ),
            (
                "GV6",
                "recorded allow from a workflow outside the grant's context",
                lambda d: grant_case(
                    d, chain(), [usd], ctx={"workflowId": "payroll-1", "runId": "r1"}
                ),
            ),
            (
                "GV7",
                "a grant that names no holder confirmation key (cnf): a bearer grant",
                lambda d: grant_case(d, bearer_grant(), [usd]),
            ),
            (
                "GV8",
                "one DPoP proof spent by two permits inside its lifetime: a replay",
                lambda d: grant_case(
                    d,
                    chain(),
                    [usd, eur],
                    possession=[dpop_use("proof-1"), dpop_use("proof-1")],
                ),
            ),
            (
                "GV9",
                "an allow whose possession record names the parent's key, not the leaf grant's cnf",
                lambda d: grant_case(
                    d, chain(), [usd], possession=[dpop_use("proof-1", AGENT)]
                ),
            ),
            (
                "GV10",
                "two permits, each with its own DPoP proof by the leaf grant's key: every record holds",
                lambda d: grant_case(
                    d,
                    chain(),
                    [usd, eur],
                    possession=[dpop_use("proof-1"), dpop_use("proof-2")],
                ),
            ),
            (
                "GV11",
                "the root grant's notBefore carries no UTC offset, so it names no instant",
                lambda d: grant_case(
                    d, forged_times(0, notBefore=NB.removesuffix("Z")), [usd]
                ),
            ),
            (
                "GV12",
                "the child grant's expiresAt carries no UTC offset",
                lambda d: grant_case(
                    d, forged_times(1, expiresAt=EXP.removesuffix("Z")), [usd]
                ),
            ),
            (
                "GV13",
                "the child grant's expiresAt names month 13, which a lenient parser rolls into January",
                lambda d: grant_case(
                    d, forged_times(1, expiresAt="2026-13-01T00:00:00Z"), [usd]
                ),
            ),
            (
                "GV14",
                "the child grant's argument constraint is a range with neither bound",
                lambda d: grant_case(
                    d,
                    forged(
                        1,
                        tools={
                            "refund": {
                                **TOOLS["refund"],
                                "args": {
                                    **TOOLS["refund"]["args"],
                                    "amount_cents": {"type": "range"},
                                },
                            }
                        },
                    ),
                    [usd],
                ),
            ),
            (
                "GV15",
                "the root grant's budget names a null spend",
                lambda d: grant_case(d, forged(0, budget={"spend": None}), [usd]),
            ),
            (
                "GV16",
                "an allow under a grant whose cnf names a DPoP key, with no possession record: a bearer presentation",
                lambda d: grant_case(d, chain(), [usd], possession=[None]),
            ),
            (
                "GV17",
                "an allow under a grant whose cnf names a client certificate, with no possession record",
                lambda d: grant_case(d, mtls_chain(), [usd], possession=[None]),
            ),
            (
                "GV18",
                "an allow whose mTLS possession record names the certificate the grant's cnf confirms",
                lambda d: grant_case(d, mtls_chain(), [usd], possession=[mtls_use()]),
            ),
            (
                "GV19",
                "an allow whose argsB64 is the canonical padded spelling of arguments that write '/' in base64: held",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: s),
            ),
            (
                "GV20",
                "an allow whose argsB64 is the canonical spelling with its padding removed",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: s.rstrip("=")),
            ),
            (
                "GV21",
                "an allow whose argsB64 decodes to the same bytes but sets a spare bit of its last digit",
                lambda d: grant_case(d, chain(), [slashed], argsb64=_stray_low_bits),
            ),
            (
                "GV22",
                "an allow whose argsB64 is written in the URL-safe alphabet",
                lambda d: grant_case(d, chain(), [slashed], argsb64=_url_safe),
            ),
            (
                "GV23",
                "an allow whose argsB64 holds a newline inside the text, as MIME base64 wraps",
                lambda d: grant_case(d, chain(), [slashed], argsb64=_inside("\n")),
            ),
            (
                "GV24",
                "an allow whose argsB64 ends in a newline",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: s + "\n"),
            ),
            (
                "GV25",
                "an allow whose argsB64 begins with a space",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: " " + s),
            ),
            (
                "GV26",
                "an allow whose argsB64 carries one padding character too many",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: s + "="),
            ),
            (
                "GV27",
                "an allow with no argsB64 member, which reads as a call with no arguments",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: MISSING),
            ),
            (
                "GV28",
                "an allow whose argsB64 is the empty string, which reads as a call with no arguments",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: ""),
            ),
            (
                "GV29",
                "an allow whose argsB64 is null",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: None),
            ),
            (
                "GV30",
                "an allow whose argsB64 is a number",
                lambda d: grant_case(d, chain(), [slashed], argsb64=lambda s: 7),
            ),
            (
                "GV31",
                "an allow whose possession record is a pop message signature by the leaf grant's key: held",
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0001")]),
            ),
            (
                "GV32",
                "one pop message signature spent by two permits inside its lifetime: a replay",
                lambda d: grant_case(
                    d,
                    chain(),
                    [usd, eur],
                    possession=[httpsig_use("pop-client-0001"), httpsig_use("pop-client-0001")],
                ),
            ),
            (
                "GV33",
                "a pop message signature record with no iat",
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0001", drop="iat")]),
            ),
            (
                "GV34",
                ("a pop message signature created an hour before the record's own time, outside the window its online "
                "check admits"),
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0001", ago=3600)]),
            ),
            (
                "GV35",
                ("a DPoP proof of the earlier form made more than the possession skew after the record's own time: no "
                 "check at or before the write admits it"),
                lambda d: grant_case(
                    d, chain(), [usd], possession=[{**dpop_use("proof-1"), "iat": int(RECORDED_AT.timestamp()) + 121}]
                ),
            ),
            (
                "GV36",
                "a DPoP proof's jti used again as a pop signature's nonce by the same key: one single-use key, a replay",
                lambda d: grant_case(
                    d, chain(), [usd, eur], possession=[dpop_use("proof-1"), httpsig_use("proof-1")]
                ),
            ),
            (
                "GV37",
                "an allow whose DPoP possession record names its binding profile and freshness: held",
                lambda d: grant_case(
                    d, chain(), [usd],
                    possession=[{**dpop_use("proof-1"), "binding": "dpop-content-digest", "checked": CHECKED,
                                "freshness": "server-nonce"}],
                ),
            ),
            (
                "GV38",
                "a DPoP possession record naming its binding but not its freshness",
                lambda d: grant_case(d, chain(), [usd], possession=[{**dpop_use("proof-1"), "binding": "dpop",
                                                                         "checked": CHECKED}]),
            ),
            (
                "GV39",
                "a DPoP possession record naming the mtls binding, which a DPoP proof cannot carry",
                lambda d: grant_case(
                    d, chain(), [usd], possession=[{**dpop_use("proof-1"), "binding": "mtls", "checked": CHECKED,
                                              "freshness": "clock"}]
                ),
            ),
            (
                "GV40",
                "a pop signature possession record with no binding: an httpsig record has no earlier form, so it is refused",
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0001", drop="binding")]),
            ),
            (
                "GV41",
                "an mTLS possession record naming the mtls binding: held",
                lambda d: grant_case(d, mtls_chain(), [usd], possession=[{**mtls_use(), "binding": "mtls"}]),
            ),
            (
                "GV42",
                "a DPoP possession record naming a freshness no reader knows",
                lambda d: grant_case(
                    d, chain(), [usd], possession=[{**dpop_use("proof-1"), "binding": "dpop", "checked": CHECKED,
                                              "freshness": "soon"}]
                ),
            ),
            # A pop signature's record is held to the window its online check admits (possession.admit_window), read on
            # the record's checked, the clock the check read: created - 5 s to created + 14 s. The journal's at orders
            # the chain and dates nothing about a proof, so a held write never moves a verdict (GV45, GV49). The replay
            # memory reads no clock: it finds every second spend of one proof by itself.
            (
                "GV44",
                "one pop signature spent by two permits, recorded 1 s and 14 s after its created: a replay",
                lambda d: grant_case(
                    d, chain(), [usd, eur],
                    possession=[httpsig_use("pop-client-0002", ago=1), httpsig_use("pop-client-0002", ago=1, checked=13)],
                    after_us=[0, 13_000_000],
                ),
            ),
            (
                "GV45",
                "an honest pop signature record whose journal at is held 60 s past its check (checked = created): held",
                lambda d: grant_case(
                    d, chain(), [usd], possession=[httpsig_use("pop-client-0002")], after_us=[60_000_000]
                ),
            ),
            (
                "GV46",
                ("a pop signature checked 15 s after its created, one second past the last its online check admits: "
                "refused at the call site"),
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0002", ago=15)]),
            ),
            (
                "GV47",
                ("a pop signature whose created is 5 s after the record's own time, as far ahead as the online check "
                "admits: held"),
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0002", ago=-5)]),
            ),
            (
                "GV48",
                "a pop signature whose created is 6 s after the record's own time: refused at the call site",
                lambda d: grant_case(d, chain(), [usd], possession=[httpsig_use("pop-client-0002", ago=-6)]),
            ),
            (
                "GV49",
                ("an honest DPoP record naming its profile whose journal at is held 600 s past its check, beyond the "
                "auditor's 120 s skew: held"),
                lambda d: grant_case(
                    d, chain(), [usd],
                    possession=[{**dpop_use("proof-1"), "binding": "dpop-content-digest", "checked": CHECKED,
                                 "freshness": "clock"}],
                    after_us=[600_000_000],
                ),
            ),
            (
                "GV50",
                "an mTLS possession record naming the dpop binding, which a certificate proof cannot carry",
                lambda d: grant_case(d, mtls_chain(), [usd], possession=[{**mtls_use(), "binding": "dpop"}]),
            ),
            (
                "GV51",
                ("a pop signature possession record naming the dpop-content-digest binding, which a message "
                "signature cannot carry"),
                lambda d: grant_case(
                    d, chain(), [usd],
                    possession=[{**httpsig_use("pop-client-0001"), "binding": "dpop-content-digest"}],
                ),
            ),
            (
                "GV52",
                "an mTLS possession record naming a freshness, which a certificate proof does not have",
                lambda d: grant_case(
                    d, mtls_chain(), [usd], possession=[{**mtls_use(), "binding": "mtls", "freshness": "clock"}]
                ),
            ),
            (
                "GV53",
                ("an honest DPoP record of the earlier form whose journal at is held an hour past its check (iat = the "
                 "check): held, since a held write only moves at later than the check"),
                lambda d: grant_case(d, chain(), [usd], possession=[dpop_use("proof-1")], after_us=[3_600_000_000]),
            ),
            (
                "GV54",
                ("a DPoP proof of the earlier form made an hour before its record's own time, then a second proof by "
                 "the same key on another line: held, not a replay, since at far past iat refuses nothing"),
                lambda d: grant_case(
                    d, chain(), [usd, eur], possession=[{**dpop_use("proof-1"), "iat": CHECKED - 3600},
                                                        dpop_use("proof-2")]
                ),
            ),
        ],
        "quorum": [
            (
                "QV1",
                "two approvers fill the two roles; the proposer does not vote",
                lambda d: quorum_case(
                    d, [vote("carol", "finance"), vote("alice", "security")]
                ),
            ),
            (
                "QV2",
                "one approval where two are required",
                lambda d: quorum_case(d, [vote("carol", "finance")]),
            ),
            (
                "QV3",
                "one person votes in both roles",
                lambda d: quorum_case(
                    d, [vote("bob", "finance"), vote("bob", "security")]
                ),
            ),
            (
                "QV4",
                "a deputy votes for bob in finance, alice in security",
                lambda d: quorum_case(d, [erin, vote("alice", "security")]),
            ),
            (
                "QV5",
                "the record drops the proposer to let the proposer vote",
                lambda d: quorum_case(
                    d,
                    [vote("carol", "finance"), vote("alice", "security")],
                    proposer=None,
                ),
            ),
            *quorum_typed_rows(),
        ],
    }
    cases["autonomous"] = [
        (
            "AV1",
            "an autonomous call that rests on the standing grant its block names: identity holds",
            lambda d: autonomous_case(d),
        ),
        (
            "AV2",
            "the allow rests on a broad plain grant the agent key also holds, the block names the standing grant",
            lambda d: autonomous_case(
                d, authority="plain", intent="plain", tool="wire", args={"to": "acct-9"}
            ),
        ),
        (
            "AV3",
            "the allow rests on no grant at all, the block names the standing grant",
            lambda d: autonomous_case(
                d, authority="policy", tool="wire", args={"to": "acct-9"}
            ),
        ),
        (
            "AV4",
            "the intent names another grant than its block",
            lambda d: autonomous_case(d, intent="plain"),
        ),
        (
            "AV5",
            "the grant evidence states another agent than the block for the grant's context",
            lambda d: autonomous_case(
                d, ctx={"agent": "agent-other", "session": "run-2026-11-08-nightly"}
            ),
        ),
        (
            "AV6",
            "a call outside the standing grant's constraint",
            lambda d: autonomous_case(d, args={"amount_cents": 9000}),
        ),
    ]
    cases["constraints"] = constraint_rows()
    cases["approvals"] = approval_rows()
    cases["identities"] = identity_rows()
    cases["approvers"] = approver_rows()
    cases["effects"] = effect_rows()
    cases["loss"] = loss_rows()
    trust = Trust(
        grant_root_key_ids=frozenset({ROOT.key_id}),
        quorum_policies={"pay": POLICY, **APOL},
        waive_revocation=True,
    )
    family_trust = {
        "autonomous": autonomous_trust(),
        "identities": identity_trust(),
        "approvers": approvers_trust(),
    }
    for family, rows in cases.items():
        out_rows = []
        auditor, auditor_doc = family_trust.get(family, (trust, trust_doc()))
        for vid, description, build in rows:
            with tempfile.TemporaryDirectory() as tmp:
                j = build(Path(tmp))
                checkpoint = j.checkpoint()
                lines = [
                    line for line in j.path.read_text().splitlines() if line.strip()
                ]
                report = verify_journal(
                    tmp, [GATE.public_pem()], checkpoint, trust=auditor
                )
            out_rows.append(
                {
                    "id": vid,
                    "description": description,
                    "journal": lines,
                    "checkpoint": checkpoint,
                    "keys": [GATE.public_pem().decode()],
                    "trust": auditor_doc,
                    "expected": {
                        k: report[k]
                        for k in (
                            "verdict",
                            "records",
                            "verified",
                            "failures",
                            "checkpoint",
                        )
                    },
                }
            )
            if family == "grants":
                out_rows[-1]["possessionLabels"] = possession_labels(lines)
        (out / f"{family}.json").write_text(
            json.dumps(out_rows, indent=2, sort_keys=True) + "\n"
        )
    (out / "identity.json").write_text(
        json.dumps(identity_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "grant_bodies.json").write_text(
        json.dumps(grant_bodies(), indent=2, sort_keys=True) + "\n"
    )
    (out / "grant_calls.json").write_text(
        json.dumps(grant_calls(), indent=2, sort_keys=True) + "\n"
    )
    (out / "standing_grants.json").write_text(
        json.dumps(standing_grant_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "canonical_identity.json").write_text(
        json.dumps(canonical_identity_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "delegation.json").write_text(
        json.dumps(delegation_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "identity_digests.json").write_text(
        json.dumps(digest_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "erasure.json").write_text(
        json.dumps(erasure_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "authority_registry.json").write_text(
        json.dumps(authority_registry_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "regex.json").write_text(
        json.dumps(regex_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "canonical.json").write_text(
        json.dumps(canonical_rows(), indent=2, sort_keys=True) + "\n"
    )
    (out / "received.json").write_text(
        json.dumps(received_rows(), indent=2, sort_keys=True) + "\n"
    )
    (out / "revocation.json").write_text(
        json.dumps(revocation_rows(), indent=2, sort_keys=True) + "\n"
    )
    (out / "revocation_head.json").write_text(
        json.dumps(revocation_head_rows(), indent=2, sort_keys=True) + "\n"
    )
    (out / "revocation_query.json").write_text(
        json.dumps(revocation_query_rows(), indent=2, sort_keys=True) + "\n"
    )
    (out / "exceptions.json").write_text(
        json.dumps(exception_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "authority.json").write_text(
        json.dumps(authority_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "authority_fuzz.json").write_text(
        json.dumps(fuzz_vectors(), indent=2, sort_keys=True) + "\n"
    )
    (out / "verified_identities.json").write_text(
        json.dumps(verified_identity_vectors(), indent=2, sort_keys=True) + "\n"
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
