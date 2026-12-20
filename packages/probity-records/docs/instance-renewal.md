# Instance renewal records

`probity_records.renewal` writes and reads the signed records of an agent instance's life, and checks offline that
one instance key was not held by two parties. This page is the format; the module's docstrings carry the same rules.

## The four records

Every record is `{"body": <object>, "sig": <base64>}`. The signature is Ed25519 over the domain tag followed by the
RFC 8785 (JCS) bytes of the body. The `sig` member, and every public key a body carries, is canonical padded base64. A digest is
`sha256:` and 64 lowercase hex characters over the JCS bytes of a body. Integers are whole numbers from 0 to
2^53 - 1; JSON `true` is never an integer. Names (`instance`, `agent`, `session`, `scope`, `audience`, `keyId`,
`leaseId`, `source`, a model `id`) are 1 to 512 printable ASCII characters.

| Record | `type` | Domain tag | Signed by | Members |
|---|---|---|---|---|
| Instance certificate | `instance-certificate/v1` | `probity-instance-certificate-v1\x00` | the authority | `agent`, `authority`, `build`, `counter`, `instance`, `key`, `keyId`, `model`, `notAfter`, `notBefore`, `scope`, `session`, `type` |
| Renewal request | `instance-renewal/v2` | `probity-instance-renewal-v2\x00` | the instance's current key | `attestation`, `audience`, `counter`, `epoch`, `instance`, `issuedAt`, `keyId`, `previous`, `successor`, `type` |
| Renewal grant | `instance-renewal-grant/v2` | `probity-instance-renewal-grant-v2\x00` | the authority | `authority`, `certificate`, `counter`, `epoch`, `instance`, `issuedAt`, `lease`, `requestDigest`, `type` |
| Renewal refusal | `instance-renewal-refusal/v1` | `probity-instance-renewal-refusal-v1\x00` | the authority | `authority`, `code`, `epoch`, `instance`, `issuedAt`, `requestDigest`, `type` |

The member sets are exact: a missing or extra member is refused. The `lease` of a grant is an object with exactly
`epoch`, `leaseId`, `notAfter`, `notBefore` and `source`, and its window ends after it starts. A certificate's `key`
is a raw 32-byte Ed25519 key and `keyId` its SHA-256 in hex; its `build` is a digest; its `model` is `"undeclared"` or
`{"id"}` with an optional `digest`. A request's `counter` starts at 1, its `previous` is the digest of the previous
request's body (of the issuing certificate for counter 1), `successor` is `null` or a raw 32-byte key, and
`attestation` is `null` or the digest of the evidence it carries. A grant's `certificate` is `null` or the signed
certificate of the successor key, and a reader reads it as one before any signature: a value that is not `{body, sig}`
is `renewal_record_malformed`, and its body is read as a certificate with that record's own codes. The `authority` of
a certificate, a grant or a refusal is the authority's key id as text (1 to 512 printable ASCII); a reader that holds
roots refuses it unless it names the root that signed the record (`renewal_authority_mismatch`).

A member name that is not a string is refused at any depth (`renewal_record_malformed`). JSON text cannot carry one;
the rule holds a Python caller, which could otherwise build `{1: "a"}` and sign the bytes of `{"1": "a"}`.

### Type before members

A reader reads `type` before the member set, and the body before its signature. A body that is not an object, or has
no `type`, is `*_members_invalid`; a `type` other than the record's is `*_type_invalid`; only then is the member set
checked. So a record of another version is refused as the wrong type, never as tampered members or as a signature no
root made.

The `epoch` acknowledgement is version 2 of the request and the grant. Version 1 had no `epoch`; it was written and
read by probity-records 0.13.0 to 0.16.0, and it is not read here: a version 1 request is
`renewal_request_type_invalid` and a version 1 grant `renewal_grant_type_invalid`. The type string names one grammar
for good, and an `epoch` that a request may leave out would let that request pass the epoch check. probity-records
0.16.0 stays the reader of version 1 records.

## Refusal codes an authority signs

A refusal's `code` is one of a closed set, registered under the check `lifecycle.authority`. The reader and the
writer refuse any other (`renewal_refusal_code_invalid`).

- `DEAD_CODES` make the named request dead for good, so its holder may build another request at the same counter:
  `attestation_nonce_unknown`, `clock_skew_exceeded`, `renewal_epoch_stale`, `rotation_pending`,
  `rotation_too_early`.
- `STOP_CODES` stop the instance itself and make no request dead: `attestation_measurement_mismatch`,
  `authority_revoked`, `instance_draining`, `instance_revoked`, `renewal_fork`, `renewal_replayed`,
  `renewal_wrong_audience`, `rotation_key_reused`, `standing_revoked`, `standing_unknown`.

## The offline check

`verify_chain(certificates, requests, roots, refusals=(), *, facts=None)` opens each certificate under the pinned
roots (nothing in a record selects the root), checks every request under the key current at its counter, and
reports the chain's length or the fork it found. The key current for request n is the one certified at the greatest
counter below n, whose window covers the request's own `issuedAt`; on the chain it is the issuing key until a rotation
request, then only the successor that request named. A key that asked to retire never extends the chain, even when the
successor's certificate is not at hand, and a successor never signs a request from before its own rotation: either is
`renewal_signature_unverified`. Every request on one `previous` must carry the counter one more than its
predecessor's (`renewal_counter_gap`) and verify under the current key before siblings are compared; two different
requests that pass are a fork, reported as a result. So is a successor certificate at a counter whose request on the
chain named another successor or none: the authority granted a second request at that counter, and the fork names
that request and the certificate. One successor key certified more than once at its counter is one current key.
A `RenewalError` from `verify_chain` does not mean no fork exists: a wrong-counter request beside a real fork is
`renewal_counter_gap`, and `fork_proven` on the real pair still reports the fork.
`fork_proven(first, second, certificates, roots, refusals=(), *, facts=None)` judges one pair. Two requests on one
`previous` with different counters are `renewal_counter_gap` there too. It has no chain, so it binds each request only
to the certificates it is given: with a successor's certificate withheld, two requests the retired key signed after
its rotation are reported as a fork. Its caller passes every certificate the authority issued the instance.

A request named by a refusal a pinned root signed, with a code in `DEAD_CODES` and for this instance, is set aside
before siblings are compared: its holder built another in its place, and the two are not a fork. A refusal no pinned
root signed is a refusal of the whole check, never ignored. A refusal with a stop code, or for another instance, sets
nothing aside. A request that continues a dead request is orphaned (`renewal_request_orphaned`).

`granted_successor(signed_grant, request, roots)` opens a signed grant `{body, sig}` under the roots and returns its
body with the certificate it carries for the request: none for a plain renewal, and for a rotation exactly the key
the request names, at its counter and for its instance. The grant is opened as `open_grant` opens it, so a bare body
is `renewal_record_malformed`, a grant no pinned root signed, or one edited after signing, is
`renewal_signature_unverified`, and one a pinned root signed whose `authority` names another key is
`renewal_authority_mismatch`. The opened grant is then bound to the request: its `requestDigest`, `instance` and
`counter` must be the request's. Anything else, including a rotation answered with no certificate, is
`renewal_grant_successor_mismatch`. The certificate is opened under the roots too, so a certificate that no root
signed is `renewal_signature_unverified`. The binding is the authority's signed word, checked here, so a holder reads
the lease and the next epoch from the body this call returns, never from a body it checked some other way. That
body is a copy, so changing `signed_grant` after the call does not change it.

### Log facts are a trust input

`LogFacts(epoch, newest_ms, skew_ms, judged)` states what the authority's log proves about requests that carry no
refusal of their own: the acknowledgement epoch the log is in, the newest time it holds in that epoch, the scope's
skew bound, and the digests of the requests it judged live (accepted, or the offending request of a recorded fork). A
request not judged live that names an earlier epoch, or names this one and is dated before `newest_ms - skew_ms`,
is set aside. A judged request is never set aside, so a recorded fork stays reported.

Facts are a trust input as strong as the pinned roots. Facts that name a high epoch or an empty `judged` set aside
any request and so hide any fork. A verifier derives facts only from the authority's log it holds and authenticated,
never from a party it is checking. What signed records alone prove is narrower: the newest root-signed `epoch` is a
sound lower bound of the epoch, but the skew bound and a recorded fork's offending request are in no signed record.
Every member of `LogFacts` is checked: integers as above, and `judged` a `frozenset` of digests.

## Refusal codes

Every refusal is a `RenewalError` whose `code` is registered under `lifecycle.renewal`; the registry
(`refusal_codes.json`) gives each its meaning. The mutation check `scripts/mutate_renewal.py` switches off each guard
in turn and requires the renewal tests to fail.
