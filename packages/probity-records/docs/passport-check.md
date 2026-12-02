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
| `applied` | null, or `{"bodyB64", "cacheControl", "age", "receivedAt"}`: the earlier answer the caller had applied for this subject, as it received it: the body bytes of that 200, the `Cache-Control` and `Age` field values that came with it, and when (same bounds as `received`). It is read by the same parser and judged by the same freshness rule as the new answer; whether it is past its directive is derived, never recorded as a flag |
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

Freshness follows RFC 9111 as section 5.3 reads it, and one judgment applies it to whichever answer is about to be
applied, the new one or a retained one:

1. `Age` is absent or one value of 1 to 15 digits; anything else denies (`passport_check_age_invalid`).
2. The lifetime is the first `max-age`. An answer with none, with an unparseable `Cache-Control`, with `max-age=0`, or
   with `no-store` or `no-cache` is single-use: a reuse denies (`passport_check_not_reusable`), and so does any `Age`,
   since an `Age` says a cache sent it (RFC 9111 section 5.1).
3. Otherwise current age, `Age` plus the time since the caller received it, must stay below the lifetime.
4. `evaluated_at` may be no older than the lifetime plus 300 seconds of clock skew, and no more than 300 seconds ahead
   of the caller's clock.
5. A reused answer for an irreversible action may be no older than the organisation's limit (5 seconds by default;
   with a limit of 0 no reuse passes). Its age is the larger of `now - evaluated_at` (the responder's clock) and `Age`
   plus the time since the caller received it (the caller's own), so a responder clock set ahead, an `Age` or the
   caller's own holding never makes an answer younger.
6. A first use of an answer for an irreversible action may come with an `Age` no greater than the limit; a larger
   `Age` denies (`passport_check_irreversible_reuse`). Section 5.3 computes freshness per RFC 9111 "including `Age`".
   An `Age` field means a cache sent the answer, and its value is how long that answer has been held: an `Age` above 0
   means the cache served a stored answer, that is, reused it. `Age` and the limit are both whole seconds, so `Age: 0`
   says the answer is under a second old and passes a limit of 0: a shared cache such as Varnish sends `Age: 0` on an
   answer it fetched for this request, which is not a stored answer. A missing `Age` counts as 0 (RFC 9111 section
   4.2.3). A malformed `Age` is refused by step 1 before any limit reads it, and a reversible action is not held to
   the limit. A retained answer is always a reuse (step 5), so this step reads only the new answer.

A first use is otherwise not a reuse: section 5.3 says that with a limit of 0 the caller obtains an answer for the
action, which it could never act on if its own holding counted against the limit, so step 6 reads the `Age` alone and
not the time the caller held the answer. An answer applied more than one second after the caller received it is a
reuse, whatever the record says: holding is read on the caller's one clock, so the bound is the limit's resolution
(whole seconds), not the 300-second skew between two clocks.

Equal and lower `state_version` answers follow section 5.4, for the same non-null subject. A retained answer is within
its directive when the judgment above passes for it as a reuse. A lower new answer is discarded: the retained answer
decides, held as a reuse to the irreversible limit, or the caller denies (`passport_check_superseded`) when it is past
its directive. Equal versions within the directive merge to the more restrictive (revoked if either is, the higher
floor, the union of scopes); in a merge the retained answer only restricts, so the limit is not applied to it.

`Cache-Control` is read by its grammar (RFC 9110 sections 5.3 and 5.6). Each field line is a list of its own, a comma
inside a quoted-string does not separate, and one member outside `token [ "=" ( token / quoted-string ) ]` (a
quoted-string left open or spanning two lines included) makes the field one the caller cannot parse: no lifetime, so
the answer is applied once.

Every fact is checked in one place. `observation_ok` (`_admit` inside the module) is the only check of an
observation's types and bounds: exact integers, a status of 100 to 599, a limit of 0 to 86400, booleans, text of 1 to
2048 characters, bodies of at most 65536 bytes, field lines of at most 1024 bytes, no answer received after the
decision, and the earlier answer a section 5.1 answer. `decide` denies with `passport_check_observation_invalid` when
it fails, and a receipt whose recorded observation fails it is malformed. `answer_of` is the only reader of an
answer's bytes, for the new answer and the retained one.

## Reading a receipt

`verify_receipt(envelope, keys, action_sha256=None)` opens the envelope under the given keys, reads the predicate in
exactly the shape above, runs `decide` over the recorded observation and refuses a receipt whose recorded decision is
not the one the rule gives (`passport_receipt_proceed_unsupported` when the receipt says proceed and the rule does not,
`passport_receipt_decision_mismatch` otherwise). The envelope carries no member beyond `payload`, `payloadType` and
`signatures`, and each signature entry is an object with none beyond `sig` and a text `keyid`
(`passport_receipt_signature_unverified` otherwise): the shared DSSE reader checks that the members it needs are
present, so this module checks only that there are no others.
Refusals are registered under check `passport.receipt`.

What a receipt proves: that its signer recorded a check, and that the decision follows from what it recorded. What it
does not prove: that the responder said it. Revocation answers are unsigned in v1 (the specification's open question
8.2).

## Conformance

`vectors/shared/passport_check.json` (written by `python -m probity_records.passport_check_vectors <path>`) holds 51
receipts with their declared verdicts. `interop/servicenow-ai-passport/adapter.py` answers the caller role of the AI
Passport conformance suite with `decide`: `python3 run.py --role caller --adapter "python3 <adapter>"` passes all 74
caller cases (41 caller vectors and 33 responder answers seen by a caller). The suite's vector file is vendored beside
the adapter under its Apache-2.0 licence.
