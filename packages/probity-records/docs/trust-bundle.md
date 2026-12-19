# Signing anchors in the trust bundle

`probity_records.trust_bundle` reads the `anchors` member of a version 2 trust bundle
([verified-identities.md](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/verified-identities.md))
and verifies a DSSE-signed in-toto statement under one. Why anchors live in the bundle, and not in a manifest of their
own: [one-name.md](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/one-name.md).

```json
{
  "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "..."},
  "thumbprint": "<RFC 7638 thumbprint of jwk>",
  "role": "kernel-substrate-signer",
  "status": "retired",
  "notBefore": "2026-06-10T00:00:00Z",
  "notAfter": "2026-09-01T00:00:00Z",
  "predicateTypes": ["https://probityai.github.io/agent-evidence-vectors/predicate/v2/kernel-substrate"]
}
```

Every member is required and no other is allowed. `status` is `active`, `retired` or `revoked`; `notAfter` is `null`
only for an active anchor; times are RFC 3339 with an offset; `predicateTypes` is a non-empty list of distinct https
URIs. The reader recomputes the thumbprint and refuses a mismatch, a private member, a key that is not Ed25519 and a key
listed twice, each as `trust_bundle_malformed`.

## Verifying a statement

```python
from probity_records.clock import NS_PER_S
from probity_records.trust_bundle import WitnessedTime, verify_anchored

verdict = verify_anchored(envelope, bundle, now=clock.now() // NS_PER_S, revocations=state,
                          witnessed=WitnessedTime(note, policy, index, proof))
verdict.statement, verdict.anchor.role, verdict.signed_no_later_than
```

`now` is the verifier's clock in whole seconds since the Unix epoch, an `int` from 0 to 253402300799 (the last second
of the year 9999). A `Clock` reads nanoseconds, so divide by `NS_PER_S` as above; a value in milliseconds or
nanoseconds, a float, a bool or None raises `ValueError` rather than being read as a time. Each listed anchor key is
tried against the envelope; its unsigned `keyid` is never read. In order:

| Check | Refusal |
|---|---|
| no anchor key verifies the signature | `anchor_unknown` |
| the anchor's status is `revoked` | `key_revoked` |
| the signed payload is not admissible JSON (a repeated member, a lone surrogate, NaN, nesting past 128) | `anchor_statement_malformed` |
| the statement's `predicateType` is not a string the anchor may sign (a list or an object included) | `anchor_predicate_not_authorized` |
| the verifier's clock (`now`) is before `notBefore` | `anchor_signed_outside_window` |
| the anchor is `retired`, has a `notAfter`, or its key is on the signed revocation list, and no witnessed tree head bounds the signing time | `anchor_signing_time_unbound` |
| the witnessed bound is before `notBefore` or after `notAfter` | `anchor_signed_outside_window` |
| the key's `revokedAt` on the list is at or before the witnessed bound | `key_revoked` |

**The witnessed bound.** `WitnessedTime` carries a C2SP checkpoint note, the c2sp.org/tlog-policy the verifier pins, and
the RFC 9162 inclusion proof of the envelope at `index`. The leaf is the envelope as one journal line (JSON, sorted
keys, no spaces). The note must verify under the policy and meet its quorum (`quorum none` gives no bound), and the leaf
must be in the cosigned tree; a proof that is not a list or tuple of 32-byte hashes gives no bound. The bound is the
latest cosignature time of the counted witnesses: an honest counted witness saw the statement no later than that. It is
an upper bound only. A bound at or before `notAfter`, and before `revokedAt`, shows the signature came in time.

**What `notBefore` can and cannot show.** Nothing the verifier holds bounds the signing time from below: the statement's
own times are the signer's word, and a log position shows when the statement was logged, not when it was signed. So
`notBefore` can only refuse. The verifier's clock is an upper bound too (the statement exists when it is checked), and a
`now` or a witnessed bound before `notBefore` shows the statement was signed before the window opened. A pinned anchor
whose window has not opened yet therefore verifies nothing, even when it is `active` with no `notAfter`. No skew is
applied to `notBefore`, so a verifier whose clock runs behind the anchor's start refuses every statement under a
just-opened anchor until its own clock passes `notBefore`. An accepted statement is never shown to have been signed at
or after `notBefore`: a statement signed before the window and first presented with a later head of the same log
verifies, and `signed_no_later_than` is the only signing time the verdict states.

**Two names for a key, both derived.** The bundle names an anchor by its RFC 7638 thumbprint; signatures and the
signed revocation list (`kind = "key"`) name it by `sha256(raw key)`, which `Anchor.key_id` computes. Neither is read
from input.
