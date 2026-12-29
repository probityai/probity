# probity-records

Probity Records signs a journal of tool calls, each with an approval, a single-use permit bound to exact arguments and an outcome, including lost replies.

Framework developers can write records from Temporal or Pydantic AI. Auditors can verify them offline.

Use Python 3.12 or later. Run `pip install probity-records` and try this in an empty directory. This example checks one signed note. It grants no approval.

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

## Status

[PyPI](https://pypi.org/project/probity-records/) 0.19.0 runs the example. The [0.20.0 changelog](https://github.com/probityai/probity/blob/main/packages/probity-records/CHANGELOG.md) describes additional sealed-value checks in source.

Producers take a `probity_records.clock.Clock`. Tests and verifiers use `FixedClock`. Run `python -m probity_records.clock_lint SRC` to flag direct clock reads.

Each tool-call record carries two published contracts, and their published readers judge them:
`approval-binding/v1` by `agent_evidence_vectors.approvalbinding`, and `uncertain_effect/v1` by
`agent-evidence-verify`.

## Signers and conditional append

`verify_journal` names the key that signed each line ([who signed each line](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/journal-signers.md)), and `journal.append(..., expect_head=...)` appends only if the head is still the one the caller read ([conditional append](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/conditional-append.md); [unreadable lines](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/conditional-append.md#an-unreadable-line)).

## Key custody and the customer-held witness key

The signing key can live in Vault transit, AWS KMS, Cloud KMS or ssh-agent, and the customer runs the witness key. [Key custody and the witness](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/key-custody.md) has the details. A root certifies short-lived session keys for one hierarchy, custody, tenant and half-open window; [the certificate format](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/key-delegation.md) is `probity-key-delegation/v2`.

## Authority beyond one approval

| Module | What it records and checks |
|---|---|
| `grants` | Signed capability grants: per-tool, closed-world argument constraints (17 types, from `range` and `subpath` to `url_safe` and `shlex`), delegation that can only narrow, the grant digest in the permit, and the holder confirmation key (`cnf`, RFC 7800) every grant must name |
| `possession` | Proof that the presenter holds the grant's key, checked statelessly: DPoP proofs (RFC 9449, ES256 or EdDSA) or a mutual TLS client certificate (RFC 8705) against the issuer-signed `cnf`; the possession record an allow carries; and the offline check that no DPoP proof was spent by two permits inside its lifetime, so any verifier catches replay from the journal alone |
| `quorum` | M-of-N approvals, one key per approver, bound to the request hash, fetched and retried while pending |
| `revocation` | Signed revocation lists for keys, permits and grants, each list carrying only what it newly revokes; root rotation; a last-known-good cache that fails closed |
| `governance` | Exceptions with owner, rationale and expiry under a quorum; intake, risk routing, approval, attestation and sign-off as signed steps |
| `exports` | `python -m probity_records seal-export`: a signed census of a governance platform export that anyone re-checks offline |

`verify_journal` re-runs these checks from the records and the trust the auditor pins ([what it re-runs](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/journal-signers.md#what-verify_journal-re-runs)).

## Instance renewal

`renewal` writes and checks the signed records of an agent instance's life: its certificate, each renewal request and
grant, and the authority's refusal, and it finds offline a key that two parties held. [The format](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/instance-renewal.md)
gives each record's members and domain tag, the refusal codes an authority signs, and why log facts are a trust input.

## Signer stake

`ai_passport.verify` reports [the signer's stake](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/ai-passport-signer-stake.md).

## Where each identity piece lives

`identity`, `canonical_identity`, `grants`, `possession`, `revocation` and `quorum` each have one module, and a TypeScript twin in `node/probity-records-verify` where one exists. [The table](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/identity-homes.md) names every file. [The vectors action](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/identity-vectors-action.md) runs `identity-vectors --check` in a workflow.
