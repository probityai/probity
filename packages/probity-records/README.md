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

## Signers and conditional append

`verify_journal` names the key that signed each line ([who signed each line](docs/journal-signers.md)), and `journal.append(..., expect_head=...)` appends only if the head is still the one the caller read ([conditional append](docs/conditional-append.md)).

Every whole line a journal instance reads is admitted before its cached head moves past it: the line parses as a signed statement with a predicate, its `seq` is the exact integer one more than the head's and its `prev` the head's digest (a line of only ASCII whitespace is not a line). The first line that fails is never skipped, chained over or cut: `head()`, `append()`, `gap()` and `checkpoint()` raise `JournalLineUnreadable` (code `journal_line_unreadable`) and `witness.LagGate` answers with the code, nothing is written, and every later call refuses the same way, in this process and any other, until the bytes change. The refusal names `offset` (the byte where the admitted lines end), `line` (the position the refused line would take), `reason` (`parse`, `seq` or `prev`), `size` (the refused line's bytes with its line feed) and `sha256` (the digest of its bytes without it). To resolve it, move the bytes from `offset` to the end aside, kept as evidence, and truncate the file to `offset`, or restore the file from a copy; an instance reads a file replaced or cut under it again from its start. A statement no reader would admit (NaN, a lone surrogate, a number no double holds, nesting or size past the reader's limits, or a value JSON cannot hold) is refused before anything is opened or written, with `JournalAppendInadmissible` (code `journal_append_inadmissible`, a `ValueError`).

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

`verify_journal` re-runs these checks from the records and the trust the auditor pins ([what it re-runs](docs/journal-signers.md#what-verify_journal-re-runs)).

## Instance renewal

`renewal` writes and checks the signed records of an agent instance's life: its certificate, each renewal request and
grant, and the authority's refusal, and it finds offline a key that two parties held. [The format](docs/instance-renewal.md)
gives each record's members and domain tag, the refusal codes an authority signs, and why log facts are a trust input.

## Signer stake

`ai_passport.verify` reports [the signer's stake](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/ai-passport-signer-stake.md).

## Where each identity piece lives

`identity`, `canonical_identity`, `grants`, `possession`, `revocation` and `quorum` each have one module, and a TypeScript twin in `node/probity-records-verify` where one exists. [The table](docs/identity-homes.md) names every file. [The vectors action](docs/identity-vectors-action.md) runs `identity-vectors --check` in a workflow.
