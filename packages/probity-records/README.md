# probity-records

Signed records of agent tool calls that anyone can check offline: a single-use permit bound to the
exact call arguments, the human approval it rests on, and what the call did, including a lost reply.

It is for framework integrations (Temporal, Pydantic AI) that write those records, and for the
auditor who verifies them without access to the system that ran the agent.

Install: `pip install probity-records`

```python
from probity_records import Journal, Signer, verify_journal
from probity_records.authority import Trust
from probity_records.clock import SystemClock

signer = Signer.generate()
journal = Journal("records", signer, clock=SystemClock())
journal.append("https://example.org/predicate/v1/note", "note", "00" * 32, {"text": "hello"})
# no revocation list is pinned here, so the auditor waives revocation explicitly
report = verify_journal("records", [signer.public_pem()], journal.checkpoint(), trust=Trust(waive_revocation=True))
print(report["verdict"], report["verified"], "of", report["records"], "revocation", report["revocation"])
```

It prints `PASS 1 of 1 revocation waived`. Without a pinned revocation chain (`Trust.revocations`) and without the
waiver, the verdict is `NOT_ESTABLISHED`: no revocation was checked, so nothing is passed on it.

Every producer takes its time from a `probity_records.clock.Clock` passed in at construction; a test or a
verifier passes a `FixedClock`, and `python -m probity_records.clock_lint SRC` refuses any direct clock read.

Each tool-call record carries two published contracts, and their published readers judge them:
`approval-binding/v1` by `agent_evidence_vectors.approvalbinding`, and `uncertain_effect/v1` by
`agent-evidence-verify`.

## Who signed each line

`verify_journal` reports `signers`, one entry per line in order: `{"line": n, "signer": {"keyId", "rootKeyId",
"delegation"}}`. `keyId` is the key whose signature verified the line, found by trying every accepted key, never read
from the envelope's unsigned `keyid`. `rootKeyId` is the pinned key the signature rests on: the key itself, or the root
that certified a session key, whose certificate (scope and half-open window) is `delegation`. A line that no accepted
key verifies has `"signer": null`. `check_signed_record` reports the same `signer` for one record. Once a key verified
the signature, both readers name it whatever follows: a payload that is not admitted JSON, a check that raised, or a
refused certificate beside the record (reported, and adding no key) never hides it. A caller that receives a record
claiming an actor compares that claim with the signer; a named signer is not acceptance, so read the line's failures
too (a revoked key or a session key used outside its window is still named).

## Conditional append

`Journal.head()` returns the journal's head, `JournalHead(seq, digest)`: the last line's `seq` and the SHA-256 of its
bytes (0 and 64 zeros for an empty journal). `journal.append(..., expect_head=head.digest)` appends only if the head is
still that one; `expect_head` also takes a `seq`, which pins the line count but not the line. The comparison runs
under the journal's file lock after the head is refreshed from disk, so of several writers in any number of processes
that expect the same head exactly one appends, and each other one gets `JournalHeadMismatch` (code
`journal_head_mismatch`) whose `head` names the head it found; nothing of a refused append is written. A torn tail left
by a crashed writer is cut and recorded first, as on every append, which moves the head, so a conditional append that
meets one is refused with the new head and can retry against it. An `expect_head` that is neither a line digest (64
lower-case hex characters) nor a `seq` (an int of 0 or more, never a bool) is the caller's mistake: a `ValueError` or
`TypeError` whose message starts with the code `journal_expect_head_invalid`, raised before the journal or its lock file
is opened, so nothing is created or written.

## Key custody and the customer-held witness key

The signing key can live in Vault transit, AWS KMS or Cloud KMS, and the customer runs the witness key. [Key custody and the witness](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/key-custody.md) has the details. A root certifies short-lived session keys for one hierarchy, custody, tenant and half-open window; [the certificate format](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/key-delegation.md) is `probity-key-delegation/v2`.

## Authority beyond one approval

| Module | What it records and checks |
|---|---|
| `grants` | Signed capability grants: per-tool, closed-world argument constraints (17 types, from `range` and `subpath` to `url_safe` and `shlex`), delegation that can only narrow, the grant digest in the permit, and the holder confirmation key (`cnf`, RFC 7800) every grant must name |
| `possession` | Proof that the presenter holds the grant's key, checked statelessly: DPoP proofs (RFC 9449, ES256 or EdDSA) or a mutual TLS client certificate (RFC 8705) against the issuer-signed `cnf`; the possession record an allow carries; and the offline check that no DPoP proof was spent by two permits inside its lifetime, so any verifier catches replay from the journal alone |
| `quorum` | M-of-N approvals, one key per approver, bound to the request hash, fetched and retried while pending |
| `revocation` | Signed revocation lists for keys, permits and grants, each list carrying only what it newly revokes; root rotation; a last-known-good cache that fails closed |
| `governance` | Exceptions with owner, rationale and expiry under a quorum; intake, risk routing, approval, attestation and sign-off as signed steps |
| `exports` | `python -m probity_records seal-export`: a signed census of a governance platform export that anyone re-checks offline |

`verify_journal(path, keys, checkpoint, trust=Trust(...))` re-runs the grant, quorum, revocation and
governance checks from the records and the trust the auditor pins, and re-counts every human approval
(M of N) under the approver keys and threshold the auditor pinned, re-verifying each approver's own
signature. An export seal is re-checked with `verify_export_seal` or `python -m probity_records
verify-export`.

## Instance renewal

`renewal` writes and checks the signed records of an agent instance's life: its certificate, each renewal request and
grant, and the authority's refusal, and it finds offline a key that two parties held. [The format](docs/instance-renewal.md)
gives each record's members and domain tag, the refusal codes an authority signs, and why log facts are a trust input.

## Signer stake

`ai_passport.verify` reports [the signer's stake](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/ai-passport-signer-stake.md).

## Where each identity piece lives

`identity`, `canonical_identity`, `grants`, `possession`, `revocation` and `quorum` each have one module, and a TypeScript twin in `node/probity-records-verify` where one exists. [The table](docs/identity-homes.md) names every file. [The vectors action](docs/identity-vectors-action.md) runs `identity-vectors --check` in a workflow.
