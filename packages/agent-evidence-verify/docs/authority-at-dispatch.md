# Check authority at dispatch, and tie each record to its signed outcome

`agent-evidence-verify authority-at-dispatch` reads records of the `authority-at-dispatch/v1`
contract: one record per attempted dispatch by an agent acting under delegated authority, with the
bytes it dispatched beside it. It decides `allow` or `deny`, names the check that decided, and says
why. Given the outcomes an implementation signed for its records, it also checks each signature
under a signer you pin and binds each record to its signed statement member by member.

```sh
agent-evidence-verify authority-at-dispatch cases/revoked-before-dispatch/record.json --json
agent-evidence-verify authority-at-dispatch --suite SUITE_DIR --signer 0xa41494e1e5f9e5eaf786961e6ef84cd1a3071eec \
  --expect 8 --freshness-limit 60
```

## One record

The first form follows the external-verifier contract of the
[`vectors-authority-at-dispatch`](https://pypi.org/project/agent-evidence-vectors/) corpus. It
prints one JSON object and exits 0 for `allow`, 1 for `deny`:

```json
{"checks": ["contract_id_missing", "contract_id_unknown", "evidence_age_inconsistent",
            "authority_evidence_stale", "grant_revoked", "grant_expired", "scope_amplified",
            "dispatch_not_approved"],
 "decidingCheck": {"code": "grant_revoked", "position": 6}, "decision": "deny",
 "detail": "grant grant-1 was revoked at 2026-10-03T11:58:00+00:00, at or before the decision",
 "reason": "grant_revoked"}
```

`checks` lists the checks this run made, in order. `decidingCheck.position` is the check's
position in the table below, which does not change with `--freshness-limit`.

So the corpus can run this verifier against all fourteen of its cases:

```sh
agent-evidence-vectors --corpus vectors-authority-at-dispatch \
  --verifier 'agent-evidence-verify authority-at-dispatch'
```

`agent-evidence-verify corpus` answers the same cases in the shared verdict-line format.

A record that cannot be judged exits 2 with a message that names the member, and prints no
decision. That covers input that is not a JSON object, a repeated member, a member of the wrong
type (a scope written as one string, a boolean age), a time without a zone, a `payloadFile` that
is absolute, climbs out of the record's directory (directly or through a symbolic link), loops or
names no regular file, and a file that cannot be read. Such a record is never read as `allow`, and
never as `deny`.

The reader refuses some records the corpus's reference reader decides. From check 3 on, it checks
the shape of every member a later check reads before it runs any of them, so a record with no
`approvedAction` is refused even when its age is inconsistent and the reference reader would deny
it `evidence_age_inconsistent`. It refuses a revocation with a malformed `revokedAt` even for a
grant outside the chain, which the reference reader passes over. And it reads a time only in the
RFC 3339 form with a `T` and a zone (`Z` or `+hh:mm`), where the reference reader also takes times
with no zone (when none of the record's times has one) or with a space for the `T`.

Several records, or one record with `--summary` or `--expect`, are judged the same way, one table
row each. With no signed outcome to agree with, a row passes only when its record is allowed. The
run exits 0 when every record is allowed, 2 when any record cannot be judged, and 1 otherwise (a
deny, or a count other than `--expect`).

## The checks, in order

The first check that fails decides the record. A record that passes every check is `allow` with
reason `authorized`.

| Position | Reason | The record fails when |
| --- | --- | --- |
| 1 | `contract_id_missing` | it carries no `contractId` |
| 2 | `contract_id_unknown` | `contractId` is not `https://probityai.github.io/agent-evidence-observer/contract/authority-at-dispatch/v1` |
| 3 | `evidence_age_inconsistent` | `evidenceAgeSeconds` is not `decisionTime` minus `observedAt`, or `observedAt` is after `decisionTime` |
| 4 | `freshness_limit_not_selected` | you selected a limit with `--freshness-limit`, and the record states another one |
| 5 | `authority_evidence_stale` | the evidence is older than the limit (evidence exactly as old as the limit is fresh) |
| 6 | `grant_revoked` | a grant in the chain was revoked at or before `decisionTime` |
| 7 | `grant_expired` | `decisionTime` is before a grant's `notBefore` or at or after its `expiresAt` |
| 8 | `scope_amplified` | a hop's scope holds an action the hop before it lacks |
| 9 | `dispatch_not_approved` | the dispatched tool, target or bytes are not the approved ones, or the tool is outside the last hop's scope |

Without `--freshness-limit`, check 4 does not run. The order and codes are then the corpus's
eight, and the reader gives the corpus's answer on every case. It is stricter than the corpus's
reference reader in one place: evidence observed after `decisionTime` is denied
`evidence_age_inconsistent`, where the reference reader accepts a matching negative age.
The contract names the deployed limit
`freshnessLimitSeconds`; the corpus records name it `maxAgeSeconds`. A record may carry either. If
it carries both, they must agree, or the record cannot be judged. The contract has the reader refuse
a limit other than the one the consumer selected, and `--freshness-limit` is how you select it.

## Records and their signed outcomes

An implementation that signs its decisions can name the signed outcome in the record, as
`proofable.signedDecision` (`qHash`, `outcome`, `reason`). The signed outcome is a CAIP-380
portable proof envelope in the EIP-191 profile. Pass the published envelopes with `--envelopes`
and the records as arguments, or pass a published suite directory with `--suite`. Both need at
least one `--signer`, the address whose signatures you trust. Without one, no record is tied, so
the address an envelope names for itself never becomes its own trust anchor.

For each envelope the reader:

1. recomputes the qHash over the canonical subset;
2. rebuilds the signer message and recovers the address with the package's own secp256k1 code;
3. requires the low-s signature form and the `eip191` method;
4. requires a `did:pkh:eip155` identifier that names the envelope's chain and address;
5. requires the recovered address to be a pinned signer.

It checks every envelope in the set this way, and the statement each one signs must be JSON,
whether or not a record names the envelope. An envelope that fails a check fails the run, on a
`FAIL` line that gives its position in the set, its qHash and the checks it failed. The first line
of the output counts the envelopes checked and the envelopes failed.

It then binds the record to the signed `agent-job-authority-decision` statement:

| Record member | Signed member |
| --- | --- |
| `decisionTime` (milliseconds) | the envelope's `signedTimestamp`, and `requestedAtMs` |
| `approvedAction.payloadSha256`, and the SHA-256 of the dispatched bytes | `argsDigest` |
| `authorityEvidence.observedAt` | `statusReadAtMs` |
| the freshness limit | `maxStatusAgeMs` |
| the last hop's `grantId` | `delegationQHash` |
| the first hop's grantor | `principal` |
| the last hop's grantee | `agentWallet` |
| the last hop's `grantId`, grantor, grantee and `expiresAt` | the decision's `grant` (`qHash`, `controllerWallet`, `agentWallet`, `expiresAt`), when it carries one |
| the last hop's scope | the grant's `allowedActions` less its `deniedActions` |
| `signedDecision.outcome` and `reason` | `outcome` and `reason` |

Each row of the report lists the members it bound and the members no signature covers. A refused
dispatch's signed decision carries no grant, so the scope and expiry of that record's last hop stay
unsigned, and in a chain of two or more hops so does its grantor. In such a chain the signed
decision binds only the first hop's grantor and the last hop's members: the first hop's grant id,
grantee, scope and expiry, and every member of a hop between, are listed as unsigned. The
revocations, `notBefore` and `evidenceAgeSeconds` are never signed in this profile; the age is
still checked, against the signed times. The decision does sign `action` and `agentId` (for
example `job.dispatch` and `proofable-authority-review`), but in the deploying service's own words:
the contract maps neither to a record's tool or target, so the reader binds neither, and lists the
tools and targets as unsigned.

A record agrees when it is judged, tied, named by no other record, and its decision equals the
signed outcome. An outcome other than `ALLOW` or `DENY` (`STEP_UP`, a list, null) agrees with no
decision. An envelope published twice, and an envelope two records both name, fail every record
that names it. Sameness is judged by the message the signature covers, not by the qHash: the
qHash also covers the `did`, which the signer message does not, and the did's address is read
without regard to letter case, so one signature can stand behind several qHashes. Two envelopes
over one signed message count as one envelope published twice.

With `--suite`, the reader also requires the following, and reports each failure against the file
it is about:

- every file it reads to be listed in `SHA256SUMS` with its digest (a listed file it does not
  read, such as the suite's README, is not checked);
- at least one record, and a number of records equal to `--expect` (required with `--suite`) and to
  the integer `case_coverage.expected` in `manifest.json`;
- the number of envelopes to equal the integer `portable_proofs.count`;
- `trace.jsonl` to list each record under exactly one case, along with that record's envelope qHash
  (in a list `authority_decision_qHashes`, or `authority_decision_qHash`) and its delegation
  (`delegation_qHash`, a string);
- each case directory and record to lie inside the suite directory once symbolic links are
  followed.

In comparison mode every record is read, whatever another record does; a record that cannot be
read or judged is a failure on its own row. The output is one table row per record, then one
`FAIL` line per problem, each naming its record or file. `--json` prints the whole report;
`--summary FILE` appends the table and failures to a Markdown file, such as a CI step summary.
Exit 0 when every record agrees and no suite problem was found, and 1 otherwise, including when a
suite file such as `portable-proofs.json` cannot be read. Exit 2 means the run was not made: a
usage error, an `--envelopes` file that cannot be read, or a `--suite` path that is not a
directory.

## What a pass does not establish

A tied record shows that the pinned signer signed a decision with these values, and that the
contract's checks give the same answer from them. It does not show that the grant state the service
read was complete, that a revocation reached every enforcement point in time, or that the side effect
committed. Those need the status source and the target-side observation that the contract's record
fields name.

An agreeing row says nothing about the members no signature covers. Changing the approved and
dispatched tool or target together, or the revocations, does not break the tie by itself.
Changing the revocations does change the decision, and so breaks agreement with the signed outcome.
The reader checks scope narrowing between hops, but not that each hop's grantee is the next hop's
grantor; in a chain longer than one hop, only the first hop's grantor and the last hop's members
are bound. `SHA256SUMS` and
`manifest.json` catch a file changed by accident, but whoever publishes the suite can rewrite them.
The anchors are the commit you pin and the signer you pin.

## Source

The reader's checks are those of `agent_evidence_vectors.authoritydispatch` 0.39.0. The tests run
the corpus's fourteen cases and the Proofable suite of 23 November 2026
(`proofable/docs` at `ef99151`), both vendored under `tests/data/authority-dispatch/` with a
`SOURCES.json` of URLs and digests.
