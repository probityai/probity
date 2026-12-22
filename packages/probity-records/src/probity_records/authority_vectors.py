"""Conformance vectors for the per-record authority check (``authority.check_signed_record``).

Each case is ``{"id", "description", "family", "record", "delegations", "trust", "expected"}``: ``record`` is one
journal line as the journal holds it (the JSON text of a DSSE envelope, or of a bare statement for the cases that test
that), ``delegations`` the session key certificates the auditor supplies, ``trust`` the auditor's trust document and
``expected`` what ``check_signed_record`` returns: ``{"decision", "reason", "problems", "revocation",
"revocationHead", "signer"}``. A reader that judges one record (the verifier's authority reader, the TypeScript twin)
must give the same decision, reason and problems in the same order; a reader that reports who signed the record names
the same ``signer`` (the verifying key id, the pinned root it rests on, and the session key certificate, if any).

The trust document is ``{"recordSigners": [PEM], "grantRootKeyIds": [id], "quorumPolicies": {id: policy},
"revocations": {"rootKeyIds": [id], "lists": [signed list]} (absent: none pinned), "waiveRevocation": bool,
"possessionSkewSeconds": int}``. ``waiveRevocation`` is a JSON boolean and ``possessionSkewSeconds`` a whole number of
seconds, 0 to 2**53 - 1: a reader that finds anything else (a text ``"false"``, a ``0``, a ``true`` skew) refuses the trust
document rather than reading its truthiness, because a value that only looks like a waiver must never waive. Every chain these vectors pin has a head issued at or after the record's ``at``,
except the cases that test exactly that.

``exception_vectors()`` writes ``vectors/shared/exceptions.json`` (the exception check, every refusal and every
``exception_malformed`` shape) and ``authority_vectors()`` writes ``vectors/shared/authority.json`` (the signed record,
revocation currency, the carried quorum policy, the time boundaries, the per-record codes). Keys are derived from fixed
seeds and Ed25519 signs deterministically, so both files are byte-identical on every run; ``scripts/gen_shared_vectors.py``
writes them.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import authority, governance, quorum
from .authority import Trust, check_signed_record
from .core import (
    Signer,
    _b64,
    args_sha256,
    canonical,
    permit_id,
    sign_envelope,
    statement,
)
from .grants import grant_digest, grant_evidence, issue_grant, raw_public
from .possession import cnf_for_signer
from .records import TOOL_CALL_RECORD, tool_call_predicate
from .revocation import RevocationState, check_list_id, sign_revocations
from .signing import DELEGATION_DOMAIN, DELEGATION_FORMAT

NB, EXP = "2026-01-01T00:00:00Z", "2099-12-31T00:00:00Z"
AT = "2026-06-01T00:00:00Z"
GENESIS = "0" * 64
SKEW = 120
TOOL = "refund"
ARGS: dict[str, Any] = {"amount_cents": 1200, "currency": "USD"}
ARG_RULES: dict[str, Any] = {"amount_cents": {"type": "range", "min": 1, "max": 5000},
                             "currency": {"type": "one_of", "values": ["USD", "EUR"]}}


def key(name: str) -> Signer:
    return Signer(Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"probity-authority-vectors/{name}".encode()).digest()))


GATE, OUTSIDER, SESSION, DELEGATOR = key("gate"), key("outsider"), key("session"), key("unpinned-delegator")
GROOT, MID1, MID2, AGENT = key("grant-root"), key("holder-1"), key("holder-2"), key("agent")
RLROOT = key("revocation-root")
APPROVERS = {name: key(f"approver-{name}") for name in ("alice", "bob", "carol", "dave", "erin")}


def shift(at: str, seconds: int) -> str:
    """``at`` moved by ``seconds``, as a UTC second (the revocation list's form)."""
    moment = datetime.strptime(at[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC) + timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch(at: str) -> int:
    return int(datetime.fromisoformat(at).timestamp())


def policy(policy_id: str, names: tuple[str, ...], threshold: int, **extra: Any) -> dict[str, Any]:
    return {"approvers": {n: raw_public(APPROVERS[n]) for n in names}, "policyId": policy_id,
            "threshold": threshold, **extra}


PAY = policy("pay", ("alice", "bob", "carol"), 2)


# -- grants -------------------------------------------------------------------------------------------------------


def grant(issuer: Signer, holder: Signer, *, parent: Mapping[str, Any] | None = None, tools: Mapping[str, Any] | None = None,
          depth: int = 0, **kw: Any) -> dict[str, Any]:  # fmt: skip
    return issue_grant(issuer, grant_id=f"g-{holder.key_id[:8]}", holder_key=raw_public(holder),
                       cnf=cnf_for_signer(holder), tools=tools or {TOOL: {"approval": "none", "args": ARG_RULES}},
                       not_before=kw.pop("not_before", NB), expires_at=kw.pop("expires_at", EXP), parent=parent,
                       max_depth=depth, **kw)


def one_grant(**kw: Any) -> list[dict[str, Any]]:
    return [grant(GROOT, AGENT, **kw)]


def deep_chain() -> list[dict[str, Any]]:
    """Three grants: the root's issuer is GROOT, depth 1's is MID1, depth 2's is MID2; AGENT holds the leaf."""
    g0 = grant(GROOT, MID1, depth=2)
    g1 = grant(MID1, MID2, parent=g0, depth=1)
    return [g0, g1, grant(MID2, AGENT, parent=g1)]


def dpop(at: str, *, holder: Signer = AGENT, iat: Any = None) -> dict[str, Any]:
    return {"iat": epoch(at) if iat is None else iat, "jkt": cnf_for_signer(holder)["jkt"], "jti": "proof-1",
            "method": "dpop"}


# -- records ------------------------------------------------------------------------------------------------------


def predicate(reason: str, evidence: Mapping[str, Any] | None, *, args: Any = None, **kw: Any) -> dict[str, Any]:
    args = ARGS if args is None else args
    digest = args_sha256(args)
    members = {"phase": "authorize", "decision": "allow", **kw}
    return tool_call_predicate(run_id="r1", tool_call_id="c1", tool=TOOL, args_sha256_hex=digest,
                               permit_id=permit_id("p", "c1", digest), reason=reason, authority=evidence,
                               **members)


def grant_predicate(chain: list[dict[str, Any]], at: str, *, args: Any = None,
                    possession: Mapping[str, Any] | None = None) -> dict[str, Any]:
    args = ARGS if args is None else args
    evidence = grant_evidence(chain, args, {}, possession=possession or dpop(at))
    return predicate(authority.GRANT_ALLOW, evidence, args=args, grant_digest=grant_digest(chain[-1]["body"]))


def body_of(pred: Mapping[str, Any], at: str) -> dict[str, Any]:
    return statement("tool-call:c1", str(pred.get("argsSha256")), TOOL_CALL_RECORD,
                     {**dict(pred), "at": at, "prev": GENESIS, "seq": 1})


def line(pred: Mapping[str, Any], at: str, signer: Any = GATE) -> str:
    """The journal line: the statement signed in a DSSE envelope, as ``journal.Journal`` writes it."""
    payload = json.dumps(body_of(pred, at), sort_keys=True, separators=(",", ":")).encode()
    return json.dumps(sign_envelope(signer, payload), sort_keys=True, separators=(",", ":"))


def certificate(session: Signer, root: Signer, not_before: str, not_after: str, *, hierarchy: str = "record",
                custody: str = "ours") -> dict[str, Any]:
    """A ``probity-key-delegation/v2`` certificate, built as ``signing.delegate`` builds one, for a fixed key."""
    content = {"custody": custody, "format": DELEGATION_FORMAT, "hierarchy": hierarchy, "notAfter": not_after,
               "notBefore": not_before, "rootKeyId": root.key_id, "rootProvenance": {"backend": "local"},
               "sessionKey": raw_public(session), "tenant": "tenant-a", "windowS": 600}
    return {"body": content, "sig": _b64(root.sign(DELEGATION_DOMAIN + canonical(content)))}


# -- revocation chains --------------------------------------------------------------------------------------------


def chain_of(*lists: tuple[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Signed lists 1..n, each ``(issuedAt, entries)``."""
    out: list[dict[str, Any]] = []
    for seq, (issued_at, entries) in enumerate(lists, 1):
        out.append(sign_revocations(RLROOT, list_id="rl", seq=seq, issued_at=issued_at, entries=entries,
                                    previous=out[-1] if out else None))
    return out


def entry(kind: str, ident: str, revoked_at: str) -> dict[str, Any]:
    return {"id": ident, "kind": kind, "revokedAt": revoked_at}


def revoking(*entries: dict[str, Any]) -> list[dict[str, Any]]:
    """A January list, then a July list that newly revokes ``entries`` (a list's entries are never later than it)."""
    return chain_of(("2026-01-01T00:00:00Z", []), ("2026-07-01T00:00:00Z", list(entries)))


FRESH = chain_of(("2026-01-01T00:00:00Z", []), ("2026-07-01T00:00:00Z", []))


def trust_doc(*, lists: list[dict[str, Any]] | None = None, waive: bool = False,
              policies: Mapping[str, Any] | None = None, signers: tuple[Signer, ...] = (GATE,)) -> dict[str, Any]:
    doc: dict[str, Any] = {"grantRootKeyIds": [GROOT.key_id], "possessionSkewSeconds": SKEW,
                           "quorumPolicies": dict(policies if policies is not None else {"pay": PAY}),
                           "recordSigners": [s.public_pem().decode() for s in signers], "waiveRevocation": waive}
    if lists is not None:
        doc["revocations"] = {"listId": "rl", "lists": lists, "rootKeyIds": [RLROOT.key_id]}
    return doc


def trust_from_doc(doc: Mapping[str, Any]) -> Trust:
    """The ``Trust`` a vector's trust document states."""
    revocations = None
    if "revocations" in doc:
        block = doc["revocations"]
        pin = block.get("listId") if isinstance(block, Mapping) else None
        try:
            check_list_id(pin)
        except (TypeError, ValueError):
            # No default chain: a document that does not name the one chain it trusts is refused, never folded under
            # whichever chain its first list names.
            raise ValueError("revocations.listId is required: the listId of the one chain the audit follows") from None
        revocations = RevocationState.from_lists(block["lists"], block["rootKeyIds"], list_id=pin)
    return Trust(grant_root_key_ids=frozenset(doc["grantRootKeyIds"]), quorum_policies=dict(doc["quorumPolicies"]),
                 revocations=revocations, waive_revocation=doc.get("waiveRevocation", False),
                 possession_skew_seconds=doc["possessionSkewSeconds"])


def judge(record: Any, delegations: list[Any], doc: Mapping[str, Any]) -> dict[str, Any]:
    """What ``check_signed_record`` returns for one vector's inputs."""
    return check_signed_record(record, [pem.encode() for pem in doc["recordSigners"]], delegations,
                               trust_from_doc(doc))


def case(vid: str, family: str, description: str, record: Any, doc: Mapping[str, Any],
         delegations: list[Any] | None = None) -> dict[str, Any]:
    delegations = list(delegations or [])
    return {"delegations": delegations, "description": description, "expected": judge(record, delegations, doc),
            "family": family, "id": vid, "record": record, "trust": dict(doc)}


# -- quorum evidence ----------------------------------------------------------------------------------------------


def votes_for(pol: Mapping[str, Any], request: str, names: tuple[str, ...], *, at: str = AT,
              issued_at: str = NB, expires_at: str = EXP) -> list[dict[str, Any]]:
    return [quorum.sign_vote(APPROVERS[n], approver=n, policy_id=str(pol["policyId"]), request=request,
                             issued_at=issued_at, expires_at=expires_at) for n in names]


def quorum_evidence(pol: Mapping[str, Any], names: tuple[str, ...], *, proposer: str | None = None,
                    args: Any = None, **vote_kw: Any) -> dict[str, Any]:
    args = ARGS if args is None else args
    digest = args_sha256(args)
    request = quorum.request_hash(TOOL, digest, permit_id("p", "c1", digest), proposer=proposer)
    votes = votes_for(pol, request, names, **vote_kw)
    out = {"kind": "quorum", "policy": dict(pol), "policyDigest": quorum.policy_digest(pol), "requestHash": request,
           "votes": votes}
    if proposer is not None:
        out["proposer"] = proposer
    return out


# -- exceptions ---------------------------------------------------------------------------------------------------


EXC_POLICY = policy("exceptions", ("alice", "bob", "carol"), 2)


def exception_parts(*, tool: str = TOOL, scope_args: Mapping[str, Any] | None = None, not_before: str = NB,
                    expires_at: str = "2026-12-31T00:00:00Z", policy_id: str = "exceptions",
                    voters: tuple[str, ...] = ("alice", "bob"), args: Any = None) -> tuple[dict, dict]:
    """(predicate, evidence) of an exception allow: the body, its votes over the exception digest, the record."""
    args = ARGS if args is None else args
    body = governance.exception_body(exception_id="x-1", owner="ops-lead", rationale="month-end refunds", tool=tool,
                                     args=ARG_RULES if scope_args is None else scope_args, not_before=not_before,
                                     expires_at=expires_at, policy_id=policy_id, requested_by="agent-refunds")
    pol = EXC_POLICY if policy_id == "exceptions" else policy(policy_id, ("alice", "bob", "carol"), 2)
    digest = governance.exception_digest(body)
    counted = quorum.count(pol, digest, votes_for(pol, digest, voters), AT)
    evidence = governance.exception_evidence(body, counted, pol, args)
    pred = predicate(governance.EXCEPTION_ALLOW, evidence, args=args, exception_digest=digest)
    return pred, evidence


def _with_evidence(pred: Mapping[str, Any], edit: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    out = copy.deepcopy(dict(pred))
    edit(out["authority"])
    return out


def exception_vectors() -> list[dict[str, Any]]:
    doc = trust_doc(lists=FRESH, policies={"pay": PAY, "exceptions": EXC_POLICY})
    valid, _ = exception_parts()
    rows: list[tuple[str, str, dict[str, Any]]] = [
        ("EX01", "valid exception, approved 2 of 3 over its digest: allow", valid),
        ("EX02", "the call is after expiresAt", exception_parts(expires_at="2026-05-01T00:00:00Z")[0]),
        ("EX03", "the call is before notBefore", exception_parts(not_before="2026-07-01T00:00:00Z")[0]),
        ("EX04", "the exception covers another tool", exception_parts(tool="transfer")[0]),
        ("EX05", "an argument the scope does not name",
         exception_parts(scope_args={"amount_cents": ARG_RULES["amount_cents"]})[0]),
        ("EX06", "an argument outside its constraint",
         exception_parts(scope_args={**ARG_RULES, "amount_cents": {"type": "range", "min": 1, "max": 100}})[0]),
        ("EX07", "the record names another exception digest", {**valid, "exceptionDigest": "ab" * 32}),
        ("EX08", "the votes are under another policy than the body names",
         _with_evidence(valid, lambda e: e["exception"].__setitem__("policyId", "pay"))),
        ("EX09", "one approval of a 2-of-3 policy: quorum pending", exception_parts(voters=("alice",))[0]),
        ("EX10", "malformed: the body is not an object", _with_evidence(valid, lambda e: e.__setitem__("exception", [1]))),
        ("EX11", "malformed: a member is missing", _with_evidence(valid, lambda e: e["exception"].pop("notBefore"))),
        ("EX12", "malformed: a member the format does not define",
         _with_evidence(valid, lambda e: e["exception"].__setitem__("note", "x"))),
        ("EX13", "malformed: the scope is not an object",
         _with_evidence(valid, lambda e: e["exception"].__setitem__("scope", "refund"))),
        ("EX14", "malformed: the scope's args are not an object",
         _with_evidence(valid, lambda e: e["exception"]["scope"].__setitem__("args", ["amount_cents"]))),
        ("EX15", "malformed: a scope argument that is not a constraint",
         _with_evidence(valid, lambda e: e["exception"]["scope"]["args"].__setitem__("amount_cents", 5))),
        ("EX16", "malformed: a time outside the grammar",
         _with_evidence(valid, lambda e: e["exception"].__setitem__("expiresAt", "2026-12-31"))),
        ("EX17", "malformed: the quorum is not an object", _with_evidence(valid, lambda e: e.__setitem__("quorum", [1]))),
        ("EX18", "the quorum's policy is a string, which names no policy",
         _with_evidence(valid, lambda e: e["quorum"].__setitem__("policy", "exceptions"))),
        ("EX19", "malformed: a text member is a number",
         _with_evidence(valid, lambda e: e["exception"].__setitem__("owner", 7))),
        ("EX20", "the exception is absent", _with_evidence(valid, lambda e: e.pop("exception"))),
        ("EX21", "malformed: a scope constraint holds an integer past 2**53, outside I-JSON, so the statement is refused",
         _with_evidence(valid, lambda e: e["exception"]["scope"]["args"]["amount_cents"].__setitem__("max", 2**60))),
    ]
    return [case(vid, "exception", description, line(pred, AT), doc) for vid, description, pred in rows]


# -- the authority cases ------------------------------------------------------------------------------------------


def _signed_rows() -> list[dict[str, Any]]:
    """T-SIGNED: the record's envelope and the signer checks of every journal line."""
    chain = one_grant()
    pred = grant_predicate(chain, AT)
    doc = trust_doc(lists=FRESH)
    cert = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z")
    stranger = certificate(SESSION, DELEGATOR, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z")
    late = "2026-06-01T00:05:00Z"
    other_hierarchy = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z", hierarchy="identity")
    customer_authority = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z",
                                     hierarchy="authority", custody="customer")
    elsewhere = certificate(SESSION, GATE, "2026-05-01T00:00:00Z", "2026-05-01T00:10:00Z")
    rows = [
        case("RS01", "signed", "a pinned record signer signed the record: allow", line(pred, AT), doc),
        case("RS02", "signed", "a bare statement, no envelope", json.dumps(body_of(pred, AT), sort_keys=True), doc),
        case("RS03", "signed", "signed by a key the auditor did not pin", line(pred, AT, OUTSIDER), doc),
        case("RS04", "signed", "signed by a session key whose certificate is withheld", line(pred, AT, SESSION), doc),
        case("RS05", "signed", "signed by a session key a pinned signer certified: allow", line(pred, AT, SESSION), doc,
             [cert]),
        case("RS06", "signed", "the session key signed at its certificate's notAfter, outside the half-open window",
             line(grant_predicate(chain, late), late, SESSION), doc, [cert]),
        case("RS07", "signed", "a certificate signed by a key that is not a pinned record signer",
             line(pred, AT, SESSION), doc, [stranger]),
        case("RS08", "signed", "a pinned signer certified the session key for the identity hierarchy, not record",
             line(pred, AT, SESSION), doc, [other_hierarchy]),
        case("RS09", "signed", "a pinned signer certified the session key for the authority hierarchy, customer custody",
             line(pred, AT, SESSION), doc, [customer_authority]),
        case("RS10", "signed", "two different certificates for one session key, the one covering at first: refused",
             line(pred, AT, SESSION), doc, [cert, elsewhere]),
        case("RS11", "signed", "the same two certificates, the one covering at second: the same verdict",
             line(pred, AT, SESSION), doc, [elsewhere, cert]),
        case("RS12", "signed", "one certificate given twice is one certificate: allow", line(pred, AT, SESSION), doc,
             [cert, copy.deepcopy(cert)]),
    ]
    for kind, ident, what in (("key", GATE.key_id, "the signer key"), ("permit", str(pred["permitId"]), "the permit")):
        for n, (offset, verdict) in enumerate(((-3600, "revoked"), (0, "revoked at exactly at"),
                                               (1, "revoked one second after at: allow")), 1):
            lists = revoking(entry(kind, ident, shift(AT, offset)))
            rows.append(case(f"RS{'K' if kind == 'key' else 'P'}{n}", "signed", f"{what} {verdict}", line(pred, AT),
                             trust_doc(lists=lists)))
    for n, (offset, verdict) in enumerate(((-3600, "revoked"), (0, "revoked at exactly at"),
                                           (1, "revoked one second after at: allow")), 1):
        lists = revoking(entry("key", GATE.key_id, shift(AT, offset)))
        # the root is revoked, so it is pinned twice over: as the record signer (to certify) and through the list
        rows.append(case(f"RSR{n}", "signed", f"the session key's certifying root {verdict}", line(pred, AT, SESSION),
                         trust_doc(lists=lists), [cert]))
    return rows


def _current_rows() -> list[dict[str, Any]]:
    """T-CURRENT: the pinned chain's head against the record's time, and the retroactive revocation."""
    pred = grant_predicate(one_grant(), AT)
    january: list[tuple[str, list[dict[str, Any]]]] = [("2026-01-01T00:00:00Z", []), ("2026-01-10T00:00:00Z", []), ("2026-01-20T00:00:00Z", [])]
    revoke_issuer = [entry("key", GROOT.key_id, "2026-05-01T00:00:00Z")]
    retro: list[tuple[str, list[dict[str, Any]]]] = [("2026-01-01T00:00:00Z", []), ("2026-02-01T00:00:00Z", []), ("2026-03-01T00:00:00Z", []),
             ("2026-07-01T00:00:00Z", [])]
    same = "2026-06-01T00:00:00.000000Z"
    offset = "2026-06-01T02:00:00+02:00"
    return [
        case("RC01", "current", "head issued in January, record in June: not current", line(pred, AT),
             trust_doc(lists=chain_of(*january))),
        case("RC02", "current", "a freshness list issued in July: allow", line(pred, AT),
             trust_doc(lists=chain_of(*january, ("2026-07-01T00:00:00Z", [])))),
        case("RC03", "current", "a later list revokes the issuer key before at", line(pred, AT),
             trust_doc(lists=chain_of(*january, ("2026-07-01T00:00:00Z", revoke_issuer)))),
        case("RC04", "current", "head issued at exactly at, which carries microseconds: current",
             line(grant_predicate(one_grant(), same), same), trust_doc(lists=chain_of(("2026-06-01T00:00:00Z", [])))),
        case("RC05", "current", "head issued at exactly at, which carries an offset: current",
             line(grant_predicate(one_grant(), offset), offset),
             trust_doc(lists=chain_of(("2026-06-01T00:00:00Z", [])))),
        case("RC06", "current", "head issued one second before at: not current", line(pred, AT),
             trust_doc(lists=chain_of(("2026-05-31T23:59:59Z", [])))),
        case("RC07", "current", "lists 1 to 4, head after at: allow as of head seq 4", line(pred, AT),
             trust_doc(lists=chain_of(*retro))),
        case("RC08", "current", "list 5, issued later, revokes the issuer key one hour before at (retroactive)",
             line(pred, AT), trust_doc(lists=chain_of(*retro, ("2026-08-01T00:00:00Z",
                                                                 [entry("key", GROOT.key_id, shift(AT, -3600))])))),
        case("RC09", "current", "no chain pinned and revocation not waived", line(pred, AT), trust_doc()),
        case("RC10", "current", "no chain pinned, revocation waived by the auditor", line(pred, AT),
             trust_doc(waive=True)),
        case("RC11", "current", "a chain of no lists: nothing is current", line(pred, AT), trust_doc(lists=[])),
    ]


def _carried_rows() -> list[dict[str, Any]]:
    """T-CARRIED: a grant that carries its own quorum policy under an id the auditor pinned, or did not."""
    pinned = policy("pay", ("alice", "bob", "carol", "dave", "erin"), 3, proposerBound=True)
    narrow = policy("pay", ("alice",), 1, proposerBound=True)
    swapped = copy.deepcopy(pinned)
    swapped["approvers"].pop("erin")
    swapped["approvers"]["frank"] = raw_public(key("approver-frank"))
    other = policy("solo", ("alice",), 1, proposerBound=True)

    def carried(pol: dict[str, Any], voters: tuple[str, ...], proposer: str = "agent-refunds",
                voted: dict[str, Any] | None = None) -> str:
        """The grant carries ``pol``; the votes are under ``voted`` (``pol`` unless given)."""
        tools = {TOOL: {"approval": "required", "args": ARG_RULES, "quorum": pol}}
        chain = one_grant(tools=tools)
        pred = grant_predicate(chain, AT)
        pred["authority"]["quorum"] = quorum_evidence(voted or pol, voters, proposer=proposer)
        return line(pred, AT)

    doc = trust_doc(lists=FRESH, policies={"pay": pinned})
    return [
        case("RQ01", "carried", "the grant carries pay as 1 of 1, the auditor pinned pay as 3 of 5",
             carried(narrow, ("alice",)), doc),
        case("RQ02", "carried", "the grant carries the pinned pay policy, three votes: allow",
             carried(pinned, ("alice", "bob", "carol")), doc),
        case("RQ03", "carried", "a carried policy under an id the auditor did not pin: judged under it",
             carried(other, ("alice",)), doc),
        case("RQ04", "carried", "the carried pay has the pinned id and threshold, one approver changed",
             carried(swapped, ("alice", "bob", "carol")), doc),
        case("RQ05", "carried", "the grant carries a changed pay policy, the votes are under the pinned one",
             carried(swapped, ("alice", "bob", "carol"), voted=pinned), doc),
    ]


def _time_rows() -> list[dict[str, Any]]:
    """T-TIME: every time bound at its boundary and one second either side, relative to the record's own ``at``."""
    rows = []
    doc = trust_doc(lists=FRESH)
    window = {"not_before": "2026-05-01T00:00:00Z", "expires_at": "2026-07-01T00:00:00Z"}
    for vid, at, what in (("RT01", "2026-05-01T00:00:00Z", "at exactly notBefore: allow"),
                          ("RT02", "2026-04-30T23:59:59Z", "one second before notBefore"),
                          ("RT03", "2026-07-01T00:00:00Z", "at exactly expiresAt: allow"),
                          ("RT04", "2026-07-01T00:00:01Z", "one second after expiresAt")):
        rows.append(case(vid, "time", what, line(grant_predicate(one_grant(**window), at), at), doc))
    standing = {"sponsor": {"issuer": "https://idp.example", "subject": "owner"}, "review_by": "2026-06-01T00:00:00Z"}
    for vid, at, what in (("RT05", "2026-06-01T00:00:00Z", "at exactly reviewBy: overdue"),
                          ("RT06", "2026-05-31T23:59:59Z", "one second before reviewBy: allow")):
        rows.append(case(vid, "time", what, line(grant_predicate(one_grant(**standing), at), at), doc))
    for n, offset in enumerate((-1, 0, 1), 7):
        lists = revoking(entry("key", GROOT.key_id, shift(AT, offset)))
        rows.append(case(f"RT{n:02d}", "time", f"the issuer key revoked {offset:+d} s from at",
                         line(grant_predicate(one_grant(), AT), AT), trust_doc(lists=lists)))
    for n, offset in enumerate((-1, 0, 1), 10):
        lists = revoking(entry("key", APPROVERS["alice"].key_id, shift(AT, offset)))
        rows.append(case(f"RT{n:02d}", "time", f"a vote key revoked {offset:+d} s from at",
                         line(predicate(authority.QUORUM_ALLOW, quorum_evidence(PAY, ("alice", "bob"))), AT),
                         trust_doc(lists=lists)))
    for n, delta in enumerate((-SKEW - 1, -SKEW, SKEW, SKEW + 1), 13):
        rows.append(case(f"RT{n:02d}", "time", f"the DPoP iat is {delta:+d} s from at (skew {SKEW})",
                         line(grant_predicate(one_grant(), AT, possession=dpop(AT, iat=epoch(AT) + delta)), AT), doc))
    for depth, issuer in ((1, MID1), (2, MID2)):
        lists = revoking(entry("key", issuer.key_id, shift(AT, -60)))
        rows.append(case(f"RT{16 + depth}", "time", f"the issuer key at depth {depth} revoked before at",
                         line(grant_predicate(deep_chain(), AT), AT), trust_doc(lists=lists)))
    rows.append(case("RT19", "time", "a three-grant chain, nothing revoked: allow",
                     line(grant_predicate(deep_chain(), AT), AT), doc))
    return rows


def _record_rows() -> list[dict[str, Any]]:
    """The row's own three, the per-record codes, the out-of-scope records and the typed members."""
    doc = trust_doc(lists=FRESH)
    chain = one_grant()
    good = grant_predicate(chain, AT)
    leaf = grant_digest(chain[0]["body"])
    lists_revoked_grant = revoking(entry("grant", leaf, "2026-02-01T00:00:00Z"))
    deep = deep_chain()
    lists_revoked_parent = revoking(entry("grant", grant_digest(deep[0]["body"]), "2026-02-01T00:00:00Z"))
    lists_revoked_issuer = revoking(entry("key", GROOT.key_id, "2026-02-01T00:00:00Z"))
    approval = one_grant(tools={TOOL: {"approval": "required", "args": ARG_RULES}})
    needs = grant_predicate(approval, AT)
    needs["authority"]["quorum"] = "approved"

    def edited(pred: Mapping[str, Any], **members: Any) -> dict[str, Any]:
        return {**copy.deepcopy(dict(pred)), **members}

    def ev(pred: Mapping[str, Any], **members: Any) -> dict[str, Any]:
        out = copy.deepcopy(dict(pred))
        out["authority"].update(members)
        return out

    revoked_cel = one_grant(tools={TOOL: {"approval": "none", "args": ARG_RULES, "when": ["args.amount_cents < 3000"]}})
    lists_revoked_cel = revoking(entry("grant", grant_digest(revoked_cel[0]["body"]), "2026-02-01T00:00:00Z"))
    rows = [
        ("RA01", "the row's control: a valid one-grant chain", good, doc),
        ("RA02", "the leaf grant revoked: denied whatever the record's time", good, trust_doc(lists=lists_revoked_grant)),
        ("RA03", "the root of a three-grant chain revoked: every descendant falls", grant_predicate(deep, AT),
         trust_doc(lists=lists_revoked_parent)),
        ("RA04", "the issuer key revoked before at", good, trust_doc(lists=lists_revoked_issuer)),
        ("RA05", "a 2-of-3 quorum with one vote", predicate(authority.QUORUM_ALLOW, quorum_evidence(PAY, ("alice",))),
         doc),
        ("RA06", "the 2-of-3 quorum with two votes: allow",
         predicate(authority.QUORUM_ALLOW, quorum_evidence(PAY, ("alice", "bob"))), doc),
        ("RA07", "argsSha256 is not the digest of the carried arguments", edited(good, argsSha256="cd" * 32), doc),
        ("RA08", "grantDigest is not the leaf's digest", edited(good, grantDigest="ef" * 32), doc),
        ("RA09", "approval required and the quorum is not an object", needs, doc),
        ("RA10", "the DPoP iat is true, which is not an integer",
         ev(good, possession={**dpop(AT), "iat": True}), doc),
        ("RA11", "the authority's kind is not the reason", ev(good, kind="quorum"), doc),
        ("RA12", "the chain is a number", ev(good, chain=7), doc),
        ("RA13", "the context is a list", ev(good, ctx=["agent"]), doc),
        ("RA14", "the possession record names another key", ev(good, possession=dpop(AT, holder=OUTSIDER)), doc),
        ("RA15", "the possession record is absent", {**good, "authority": {k: v for k, v in good["authority"].items()
                                                                           if k != "possession"}}, doc),
        ("RA16", "a revoked grant whose body carries CEL: denied, not unestablished", grant_predicate(revoked_cel, AT),
         trust_doc(lists=lists_revoked_cel)),
        ("RA17", "reason rule: out of scope", edited(good, reason="rule"), doc),
        ("RA18", "reason absent: out of scope", edited(good, reason=None), doc),
        ("RA19", "phase intent: out of scope", edited(good, phase="intent"), doc),
        ("RA20", "decision deny: out of scope", edited(good, decision="deny"), doc),
        ("RA21", "the quorum evidence names a policy the auditor did not pin",
         predicate(authority.QUORUM_ALLOW, quorum_evidence(policy("other", ("alice",), 1), ("alice",))), doc),
        ("RA22", "the record's at is outside the timestamp grammar", good, doc),
    ]
    out = [case(vid, "record", d, line(p, "2026-06-01 00:00:00" if vid == "RA22" else AT), t) for vid, d, p, t in rows]
    out.append(case("RA23", "record", "the predicate is a list", _raw_line(GATE, [1]), doc))
    return out


def _raw_line(signer: Signer, pred: Any) -> str:
    content = {"_type": "https://in-toto.io/Statement/v1", "predicate": pred, "predicateType": TOOL_CALL_RECORD,
               "subject": []}
    payload = json.dumps(content, sort_keys=True, separators=(",", ":")).encode()
    return json.dumps(sign_envelope(signer, payload), sort_keys=True, separators=(",", ":"))


def authority_vectors() -> list[dict[str, Any]]:
    return [*_record_rows(), *_signed_rows(), *_current_rows(), *_carried_rows(), *_time_rows()]
