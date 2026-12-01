# passport-check/v1

A signed record that an AI Passport revocation check happened, what the caller saw, and what it decided.

AI Passport Revocation Check v1 (1.0-draft.1, 22 October 2026) tells a caller to ask the issuer's responder before it
acts on a Passport, and to deny on anything but a fresh, well-formed, not-revoked answer. The check leaves nothing
behind. This predicate is the record a gateway writes each time it checks, and `probity_records.passport_check` is the
one rule that writes and reads it.

## The record

A DSSE envelope (payload type `application/vnd.in-toto+json`, Ed25519) over an in-toto Statement v1. Its one subject is
the gated action, `{"name": <action name>, "digest": {"sha256": <action digest>}}`. Its `predicateType` is
`https://probityai.github.io/agent-evidence-vectors/predicate/v1/passport-check`. The predicate has exactly these
members:

| Member | Value |
|---|---|
| `action` | `{"name", "sha256"}`: the gated action; equal to the statement's subject |
| `asked` | `{"subject"}` or `{"authority", "identifier"}`: what the caller asked |
| `passport` | null, or `{"issuer", "subject", "revision", "sha256", "refetched"}`: the Passport held, its content digest, and whether it is already the one refetch section 5.6 allows |
| `responder` | `{"issuer", "url"}`: the issuer whose configured responder answered, and the URL asked |
| `received` | `{"outcome": "timeout"}`, `{"outcome": "unreachable"}`, or `{"outcome": "response", "status", "bodyB64", "cacheControl", "age", "receivedAt"}`: the body as the bytes received (base64, at most 65536 bytes), and every `Cache-Control` and `Age` field value in the order received (at most 16 lines of 1024 bytes each) |
| `applied` | null, or `{"answer", "expired"}`: the earlier answer the caller had applied for this subject, and whether it is past its directive |
| `use` | `{"decidedAt", "reused", "irreversible", "irreversibleLimitS"}` |
| `decision` | `{"outcome", "code"}`: `proceed`, `deny` or `refetch`, and the code of the rule that decided it (`ok` for proceed) |

Times are RFC 3339 date-times with an offset (`grammar/timestamp.json`). Integers are exact (`grammar/integer.json`).

## The rule

`decide` is the caller rule of the specification, sections 3 to 6. It returns `proceed` only when the response is a 200
whose body is I-JSON with every required member of its type, `revoked` is the literal `false`, `revoked_scopes` is
empty, the subject is the one asked about and the held Passport's, the answering issuer is the held Passport's, the
answer is fresh at decision time, and the held revision is at least `min_required_revision`. A held revision below the
floor gives `refetch`, once. Every other case denies with a registered code (`refusal_codes.json`, check
`passport.check`).

Freshness follows RFC 9111 as section 5.3 reads it: the first `max-age` is the lifetime; `no-store`, `no-cache`, a
lifetime of 0 or no parseable lifetime make the answer single-use; current age is `Age` plus the time since receipt;
`evaluated_at` may be no older than the lifetime plus 300 seconds of clock skew, and no more than 300 seconds ahead of
the caller's clock; an answer applied more than 300 seconds after it arrived counts as reused; a reused answer for an
irreversible action may be no older than the organisation's limit (5 seconds by default). Equal and lower
`state_version` answers follow section 5.4.

## Reading a receipt

`verify_receipt(envelope, keys, action_sha256=None)` opens the envelope under the given keys, reads the predicate in
exactly the shape above, runs `decide` over the recorded observation and refuses a receipt whose recorded decision is
not the one the rule gives (`passport_receipt_proceed_unsupported` when the receipt says proceed and the rule does not,
`passport_receipt_decision_mismatch` otherwise). Refusals are registered under check `passport.receipt`.

What a receipt proves: that its signer recorded a check, and that the decision follows from what it recorded. What it
does not prove: that the responder said it. Revocation answers are unsigned in v1 (the specification's open question
8.2).

## Conformance

`vectors/shared/passport_check.json` (written by `python -m probity_records.passport_check_vectors <path>`) holds 36
receipts with their declared verdicts. `interop/servicenow-ai-passport/adapter.py` answers the caller role of the AI
Passport conformance suite with `decide`: `python3 run.py --role caller --adapter "python3 <adapter>"` passes all 74
caller cases (41 caller vectors and 33 responder answers seen by a caller). The suite's vector file is vendored beside
the adapter under its Apache-2.0 licence.
