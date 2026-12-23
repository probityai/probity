# Reference routes for the agent-evidence-vectors corpora

The agent-evidence-vectors GitHub Action runs this package as its reference stage and prints
`reference-checked conformance N of M`. N counts the members whose declared verdict this verifier
reached on its own; M counts every member. A corpus with no claim type here reads `0 of M`. This page
says what a reference check means for each corpus this package judges, which claim type it uses, and
how the corpus's declared verdict maps onto the three decisions.

## The rule every route follows

A member is one record, or one bundle of records, plus the verdict its corpus declares. The route
binds the member's bytes into a case (path, length, SHA-256), names the claim type in the consumer
policy, and calls `agent_evidence_verify.adjudicate`. The claim each type checks is that the bound record
satisfies its contract. The verifier reads only the record bytes, never the expected verdict.

| Verifier outcome | Meaning | Corpus verdict it must match |
| --- | --- | --- |
| `supported`, reason = the contract's accepted reason | every rule of the contract holds | accept / allow / MUST-ACCEPT |
| `contradicted`, reason = the first rule that fails | the record's own bytes refute the claim | reject / deny / MUST-REJECT, with the same reason |
| `not_established` | a bound artifact is missing or unbound | never a corpus verdict; always a disagreement |
| `CaseError` (CLI exit 2) | the case or policy is malformed, or an input nests too deeply to walk | never a corpus verdict; always a disagreement |

A route agrees with a member only when the decision and the reason both match. A rule failure is
`contradicted` and never `not_established`: the record was read, and it fails the contract.

## The claim types

### `uncertain_effect/v1` (`vectors-uncertain-effect`)

The assessment names one artifact, `record`. The claim: the trail is consistent with at most one
effect for the operation, and the outcome the runtime reported is one the effect owner's answers
support. The fifteen checks run in the corpus's order (`contract_id_missing` to
`stop_straddle_reported_settled`), including `idempotency_key_follows_trigger` (a redelivery, replay or
completion that runs the step under a key other than the operation's own) and `owner_effect_unaccounted`
(the owner holds more effects than the trail has attempts that could have made one, as when the attempt was
lost with a checkpoint or deleted with the history). All pass: `supported` / `effect_held`. Otherwise `contradicted`
with the first failing check. Corpus `allow` maps to `supported`, `deny` to `contradicted`.

The record is strict JSON (no repeated member, no NaN), and each carried field stays in the contract's
domain: `ownerEffects` is a non-negative integer, `final`, `deduplicatesByKey` and `charged` are booleans,
and `reply`, `result`, `reported.outcome`, `stop.reported` and each authority check's `result` are words
from closed lists; an attempt's `trigger`, when carried, is an object whose `kind` is a string. Anything else raises `CaseError` before a check runs, because the checks branch on
truthiness and on those lists: `"final": "no"` would read as final, and a repeated `ownerEffects` would
read as whichever copy the parser kept. A pass that rests on such a value is not a pass.

### `restoration_record/v1` and `restoration_bundle/v1` (`vectors-restart-records`)

`restoration_record/v1` takes one artifact, `record`: a decoded in-toto Statement whose
`predicateType` names one of the five restoration-evidence predicates. Strict JSON first, then the
predicate document's rules in table order. Accepted reasons are the predicate's own
(`authorization-recorded`, `sweep-recorded`, `decision-recorded`, `assignment-recorded`,
`boundary-recorded`); a failure is `contradicted` with the rule code.

`restoration_bundle/v1` takes `records`, a list of artifact names, and applies B1 (every record
passes its document) through B7 of the restoration-evidence/v1 profile. `bundle-consistent` is
`supported`. The route sends `shape: record` members to the first type and `shape: bundle` members to
the second. Corpus `accept` maps to `supported`, `reject` to `contradicted`.

### `jcs_canonical/v1` (`vectors-a2a-jcs-v01`)

The assessment names `target` (`rfc8785` or `card-signing-input`), an `input` artifact (JSON text)
and a `claimed` artifact (bytes). The claim: `claimed` is the canonical form of `input` for the
target. For `card-signing-input` that is the card without its top-level `signatures` member,
canonicalized per RFC 8785 (A2A specification 8.4.1 rules 2 and 3).

- Equal bytes: `supported` / `canonical_bytes_match`.
- Input with no canonical form (a lone surrogate, NaN or Infinity, a duplicate member, text that is not
  JSON, an integer outside the double range): `contradicted` / `no_canonical_form`.
- Different bytes: `contradicted` / `canonical_bytes_differ`.

The route builds the claim from each vector. A MUST-ACCEPT vector claims its
`expected.canonical_utf8_hex` bytes for its input, with every number token as the file spells it, and
must be `supported`. A MUST-REJECT vector claims that its `input_raw` bytes are their own canonical
form, and must be `contradicted`: with `no_canonical_form` for the RFC 8785 clauses, and with
`canonical_bytes_differ` for the rule-3 vectors, whose input still carries `signatures`. The default
target is `card-signing-input`, which owns every vector.

### `observed_effect/v1` (`vectors-observed-effect`)

The assessment names an `envelope` artifact (a DSSE envelope) and the `observer_public_key`, plus
optional `blobs`, `expected_code_digest` and `expected_invocation_binding`. Every trust input comes
from the consumer's policy, never from the record. The claim: the envelope is a conforming Observed
Effect record under that key. The rules run in the corpus's order and the first refusal is the code.

A conforming record is `supported` / `record_conforms`, and the decision's `vantage` is `independent`
only when the record's effects were independently observed. Both refusals are `contradicted` with the
code as the reason. The check keeps the corpus's verdict (`valid`, `invalid` or `malformed`), because
the corpus scores a verifier that collapses the last two as wrong. It also carries what a consumer may
read: `derivedTier`, recomputed and never copied, `effectsIndependentlyObserved` and
`absenceEstablished`, the names the predicate's specification gives them. The same values stay under
the names earlier releases wrote, `derived_tier`, `effects_independently_observed` and
`absence_established`. A record refused before its tier was recomputed has an empty tier, and both
booleans are false for every refused record. The route compares those, the verdict and the codes. The
one `indeterminate` member agrees when the verdict is among its declared readings.

A pin in `expected_code_digest` or `expected_invocation_binding` is a lowercase SHA-256. Any other value
is the policy's defect and raises `CaseError`; it never refuses the record.

Four rules are not forced by any member, because none carries `codeDigest` or `invocationBinding`:
`code-digest-shape`, `code-digest-policy`, `invocation-binding-shape` and `invocation-binding-policy`.
`tests/test_corpus_routes.py` forces them with a member re-signed under a test key.

### `audit_principal/v1` (`vectors-agent-audit-record`, rows PR1 to PR11)

The assessment names an `envelope` artifact (a DSSE envelope holding an agent audit record) and the
`observer_public_key`, both from the consumer's policy. The claim: the record's `principal` member
(the identity provider's authenticated principal) is well formed and bound to the record. `tokenDigest`
equals `agent.credentialDigest`, the subject matches the delegation, the token's lifetime covers the
decision, and the issuer key's RFC 7638 thumbprint is the recorded one. The rules run in the corpus's
order, the first refusal is the code, and the signature is checked last.

A conforming principal under a valid signature is `supported` / `principal_conforms`. A record with no
`principal` member is `not_established` / `principal_absent`. Any refusal is `contradicted` with its code
as the reason, and the check keeps the corpus's verdict (`valid`, `invalid` or `malformed`). The check
does not establish that the identity provider issued the token: the token and the issuer's key set are
not carried.

### `agent_audit_record/v1` (`vectors-agent-audit-record`, every member)

The assessment names a `record` artifact, a `trust` artifact and the `shape` the consumer holds, and
may name a `predicate_type`. The shape is `envelope` (a DSSE envelope holding an agent audit record),
`retained` (`envelope` beside the retention entry a retaining party keeps for it) or `set` (`records`,
judged one by one and then together under one consumption ledger). It is required and never read off
the record, because a presenter who could choose it would strip a retention entry whose dating fails
and have the bare envelope pass. The trust document is the consumer's: any JSON object carrying
`keys.observer.publicKey`, `predicateType` and, for a retained record, `anchorTrust` (the tree heads
and Bitcoin block headers it already holds). The corpus `MANIFEST.json` is one. Nothing the record
carries chooses its own key or its own trusted heads.

The check carries everything a corpus member declares: the verdict and the first refusal code, the
recomputed tier, `withinLimit`, the dating result of Section 4.7.1 for a retained record, and the joint
result and missing permits of a set. Each time comparison keeps its own bound: the future side takes the
300 second skew tolerance only, the past side the entry's `maxAge`, the late anchor bound `anchorWithin`
plus the tolerance, and an OpenTimestamps time the 7200 second allowance on both the `receivedAt` and
the late bound. Every integer is read inside the I-JSON range before any arithmetic, so `maxAge` of
2^53 or more is `unsafe-integer` and 2^53-1 is read; an `anchorWithin` of 2^53 or more makes the
entry malformed, and any smaller one is compared exactly. A time value is an RFC 3339 date-time and
nothing else, so a week date or a comma fraction is `timestamp-malformed`. A lone surrogate escape is
`not-parseable`, nesting past 128 levels is `nesting-too-deep` at any depth, and no input, signed or
not, makes the reader raise.

A valid record, with a well-formed retention entry where it has one and a valid joint result where it
is a set, is `supported` / `record_conforms`. Anything else is `contradicted` with the first refusal
code as the reason. The Action's reference stage routes every member of the corpus here, so it reads
`reference-checked conformance M of M` on that corpus.

### `proof_of_control/v1` (`poc-evidence-vectors`, 171 cases)

The assessment names one `input` artifact: a Proof-of-Control artifact as the `poc-evidence-vectors` corpus writes
it (a signed token, a Merkle inclusion or consistency proof, a token chain, or a canonical-form check). The check
parses it strictly (duplicate keys, lone surrogates and non-canonical numbers are refused), verifies Ed25519
signatures, recomputes RFC 6962 inclusion and consistency proofs, walks the chain against the expected measurement
and anchor, and recomputes the JCS digest. A chain anchor's `index` counts steps from genesis: 0 names the genesis
head, and an index below 0 or not a JSON integer is malformed (the corpus's reference twin reads `records[index -
1]`, which counts an index of 0 or below from the end of the chain; no corpus case uses one). A verifying artifact is `supported` / `artifact_verifies`; any refusal is
`contradicted` with the corpus's code as the reason. The same rules run as `agent-evidence-verify-poc`, which reads
one artifact on stdin and prints `{"result": "accept"}` or `{"result": "reject", "code": ...}`, the interface the
corpus runner calls: `python3 -m poc_evidence_vectors.run_vectors --verifier agent-evidence-verify-poc` passes all
171 cases. A signed artifact (a token or a chain) carries its own public key, which proves nothing alone, so its
verdict also needs that key authorised under the assessment's `key_authority` ([key authority](key-authority.md)):
an unauthorised key is `contradicted` with the authority's reason, and a key no authority decides is
`not_established`. The authority is asked for each signed statement with its `iss` and `iat`, so a registry or
key-transparency authority can decide; a DID document or an inclusion proof is a case artifact the policy names. The roots of an inclusion or consistency proof are the artifact's own and carry no trust outside
it.

### `credential_reachability/v1` (`vectors-credential-reachability`, 58 cases)

The assessment names an `envelope` artifact (a DSSE envelope holding a Credential Reachability statement) and
every trust input, all from the consumer's policy and none from the record: `trusted_signers` and `agent_keys`
(each `{keyid: base64 raw Ed25519 key}`, a keyid being the SHA-256 of its key), `environment` (`name` and
`sha256` of the environment contract), `audience`, `challenge`, `judged_at`, `max_age_seconds`, `payload_type`,
and optionally `probe_digests`. The claim: the record is a conforming probe result for that environment, bound
to that audience and challenge, fresh at `judged_at`, signed by a trusted signer, and every class verdict and
the result are the ones its attempts derive. The 26 rules run in the contract's order and the first refusal is
the reason.

A signature is checked only under the key of `trusted_signers` that the envelope's `keyid` names. A key the
agent holds is used only to refuse: any signature that verifies under one, whatever `keyid` it names, is
`contradicted` / `signed_by_agent_key`. A policy that lists one key in both tables, names a keyid that is not the
SHA-256 of its key, or carries a malformed pin raises `CaseError`.

A record that passes every rule is `supported` with the reason `contained_verified`, `exposed_verified` or
`incomplete_verified`; a supported `exposed` record is a verified finding, and only `contained` supports "no
credential other than one issued to the agent is reachable" for the listed classes, at `probedAt`, from the agent's
vantage. Every other rule failure is `contradicted` or `not_established` as the contract states, with its
code as the reason. The corpus's two `no_verdict` members (an envelope that is not JSON, a signature that is
not base64) map to `contradicted` / `malformed_envelope`, because the kernel has three decisions.

The corpus is unreleased until agent-evidence-vectors v0.38.0, so `tests/data/credential-reachability` holds a
copy of its 58 members with the MANIFEST's digest pinned in `tests/test_credential_reachability.py`; the
adversarial tests there re-sign a member to try a forged payload byte, a swapped key naming the trusted keyid, an
agent co-signature, a replayed challenge, an expired result, another audience and a class-set downgrade.
## Corpus-mode routes

These suites are judged by `agent-evidence-verify corpus DIR`, which prints one verdict line per member in the
shared verdict-line format, and not yet by a claim type. `corpus.SUITES` is the one list of the suites corpus mode
answers, and `scripts/check-corpus-agreement.py` holds every suite on it to the corpus of the pinned
agent-evidence-vectors release: CI and the release workflow fail when any member's verdict or normative reason
differs from the one its manifest declares.

### `approval-binding/v1` (`vectors-approval-binding`, 47 members)

Each member is `cases/<id>/record.json` with the payload bytes beside it. The 22 checks run in the order of the
reference reader, `contract_id_missing` to `release_not_served_at_decision`, and a record that passes them all is
`allow` / `bound`. Among them: the approval is one the server issued (`issuedApprovalIds`), one request is answered
once, the outcome is a grant, the enforcement mode is `enforce`, every transition naming the approval has a status
the contract defines, and a key listed in `retiredKeys` signed before the earliest instant any entry retires it.

This reader is stricter than the reference reader and the TypeScript reader on records outside the corpus: most of
these rules deny a record one of them allows, and per-check typing changes which check names the reason. A member is type-checked in the check that first reads it, so the first
failing check in contract order names the reason, and a member of the wrong JSON type is denied there as
`approval_binding_malformed`: registers are lists, `trustedKeys`, `retiredKeys`, `effectRegistry` and
`policyRelease` are objects, and every identifier a check looks something up by (`approvalId`, `requestId`,
`approver`, `keyId`, a retired entry's `keyId`, a renewal's predecessor identifier, `effectKey`) is a non-empty
string. Every instant is RFC 3339 with an explicit offset and at most six fraction digits, compared as integer
microseconds, and `graceSeconds` is a JSON integer from 0 to 31622400 (366 days). A `payloadFile` must be a plain file name naming a regular file of
at most 16 MiB in the record's directory, opened without following a symbolic link; any other is denied
`payload_file_unsafe` and never read, and there is no default name. The TypeScript reader still coerces lookup keys
with `String()`, reads `graceSeconds` with `Number()`, searches a string register by substring and defaults the
payload name to `payload.bin`.

### `status-receipt-binding/v1` (`vectors-status-receipt-binding`, 24 members)

The corpus's `accept` reads as `accept` and `reject` as `reject`, and the reason is the corpus's refusal code. The
receipt's one signature is verified under the authority key the case supplies, never a key the receipt or the
credential names. The receipt must name the credential by the SHA-256 of its payload, so a swapped capability set or
key list is refused even when the credential's own signature verifies. Ten checks run in order, `receipt_malformed`
to `credential_not_active`, and a case that passes all of them is `credential_bound`.

A member whose bytes the strict reader refuses (a repeated member, an integer outside the double range) is an `error`
line, never an accept.

### `agent-payment-mandate/v1`: not answered in corpus mode

Corpus mode answers every member of `agent-payment-mandate/v1` `not-applicable` with reason
`contract-version-not-read` (a suite with no reader at all is `suite-not-implemented`). The published corpus
(`vectors-agent-payment-mandate`, 62 members at agent-evidence-vectors 0.39.0) signs its mandates, receipts and
agent proofs and states key rotation and revocation; the payment-mandate adapter reads the earlier form, whose
mandate carries only a signature digest, and agrees with 1 of the 62 published answers. The adapter is held to its
copy of that earlier form (`tests/data/payment-mandate`, 36 members) by its own tests. A card-side record is held to
its mandate digest, the credential's binding, expiry, ceiling, currency, merchant, token, receipt and post-checkout
actions. An x402 record (`scheme: x402-exact-evm-eip3009`) carries the facilitator request in v2 field names; the
reader recomputes the EIP-712 digest of the EIP-3009 authorization under the requirement's token domain and recovers
the signer from the signature, and never reads `payload.signer` or any other field naming a signer. Corpus mode
answers the suite again when the adapter reads the signed form and agrees with every published member.

### `agent-identity-statement/v1` (`vectors-agent-identity-statement`, 46 members)

Each member is a directory: `context.json` (the issuer's keys, the agent and the head of the history the consumer
pins), `history.json` (the issuer-signed versions of the agent's identity document, in any order) and
`decision.json` (the instant the relying party acted and the DSSE envelope the agent signed, whose one signature
names its key). The 25 checks run in the corpus's order, `history_malformed` to `key_not_in_force`, and a member
that passes them all is `accept` / `key_in_force`. The same checks serve the `agent_identity_statement/v1` claim
type, where the pins, the instant and the key come from the consumer's policy and the key may be named by its
RFC 7638 JWK thumbprint; the tests judge every member both ways and show that every check is the reason of some
member. See [agent identity statement](agent-identity-statement.md).

### `actor-marker-survival/v1` (`vectors-actor-marker-survival`, 30 members)

Each member is `cases/<id>/record.json`: a chain of signed statements in which an origin issuer states the token it
sent and each hop states the token it received and the token it sent (RFC 8693 nested `act`, or the `actorChain`
member proposed in a2aproject/A2A issue 2028). Before any member is read, the route loads the corpus's `TRUST.json`
and refuses the whole corpus (exit 2, `NOT RUN`) unless its SHA-256 is the manifest's `trustSha256`. Each writer's
Ed25519 key and its role (`origin`, `agent`, `relay`) come only from that bundle and never from the record. The
record is strict JSON: a repeated member, NaN or a lone surrogate is `record_malformed`. The twenty checks then run
in the corpus's order, and the first that fails is the reason. A chain that passes them all is `accept` /
`marker_survives`. The reader (`actor_marker.py`) is written from the contract and shares no code with the corpus's
Python or Go readers. The tests judge every member, copied under `tests/data/actor-marker-survival/`, and show that
every reader check is the reason of some member.

## Why the rules are ported, not imported

The rule code of each claim type is a port of the corpus's own reader, at the commit named in each
module's docstring. The verifier depends on no corpus package, so a corpus release cannot change the
reference verdicts, and a disagreement between the two readers shows up as `N < M` in the Action. The
tests run every member of each corpus, copied under `tests/data/`, through the kernel.

## What a reference check does not establish

The same limits as each corpus: that a producer recorded truthfully, that clocks agree, that a
signature key belongs to anyone. The restart-records members are unsigned Statements, so signature
checking is out of scope for both restoration types.
