# Adapters

## Operand lineage

`operand_lineage/v1` recomputes ordered binary arithmetic over exact decimal
strings. A consumer policy pins separate source and execution artifacts,
declares constants, and names the final step. Every declared constant and
step must contribute to that figure. A missing artifact or a consumer witness
pin mismatch yields `not_established`; missing references also yield
`not_established`. A file that differs from its declared length or SHA-256
refuses with exit 2 and no verdict. Unsafe file reads also refuse.
Mismatched known operands or results yield `contradicted`.
Nonterminating division needs a rounding rule and yields `not_established`.
Malformed input exits 2 without a verdict.

`supported` means the supplied trace is internally consistent with the
selected source bytes. The policy's authority label does not authenticate
who observed execution, establish source completeness, or show that the
chosen operation answered the intended question. A real execution claim
needs an independently captured trace and its own binding policy.

## Authority anchor

`authority_anchor/v1` compares a consumer-selected JSON field with an expected
identity in a pinned HTTP capture. It checks the request target, status, and
capture window. A different bound identity is `contradicted`; an absent,
unparseable, wrong-target, or stale bound capture is `not_established`.
Unsafe reads and declared artifact binding mismatches refuse without a verdict.

The consumer must pin a capture obtained outside the observed artifact and
establish its provenance. The verifier does not contact the authority or
authenticate the transport or capture clock. An AVE class stamp naming
`external_authority` describes a possible vantage; it is not evidence that a
particular finding made that probe. The example uses invented identities.

## Event absence

`event_absence/v1` checks a claim that no event of a selected type occurred
for one invocation and interval. A bound event in that interval contradicts
the claim even if coverage is incomplete. An empty record supports it only
when a separate capability record declares field visibility and the
observation record declares complete coverage for that claim and scope. The
same rule applies when the event field is absent or present but empty.

Missing visibility or coverage is `not_established`. Malformed records fail
without a verdict. Both records are pinned by the consumer policy. Matching
identifiers and digests do not authenticate the producer or prove that its
coverage statement is true; the consumer must establish those facts separately.

An observation with `coverage: incomplete` must name its gaps as `start` and
`end` intervals inside its scope. Use `coverage: unknown` when no gap can be
located. A bare `incomplete` flag is malformed, not a property verdict.

## Evidence sufficiency

`evidence_sufficiency/v1` takes one signed Observed Effect record (a DSSE envelope), the pinned
`observer_public_key`, the `claim_ref` of the invocation under evaluation and a `property`, and decides
what the record lets a verifier conclude. The record is admitted through the same rules as
`observed_effect/v1`; the claim-level rules then read only the admitted predicate and the consumer's context.

| property | `supported` | `contradicted` | `not_established` |
| --- | --- | --- | --- |
| `no_write_in_scope` | pass | a write observed inside the scope | the unmet obligation: `observation_coverage`, `observation_vantage`, `invocation_binding` or `producer_capability_coverage` |
| `action_outcome` | `absent` | `present` | `pending`, with the same obligations |
| `observer_independence` | each of the three conditions names evidence the producer neither controls nor established | | the first unmet condition, or the vantage or interval it fails on |

Optional assessment members carry what the consumer established outside the record: `anchored_commitment_digest`
(the prior commitment expected for this invocation), `producer_capability` (the paths the producer could see
writes on, for this `claim_ref`), and for independence the `producer` and `independence_evidence`. The check
echoes them in `scope`. A record with a malformed coverage statement, and a property the adapter does not
implement, raise `CaseError` with no verdict, as processing failures. The adapter does not open an
`evidence_ref`, and `supported` holds given the context the consumer supplied. The 39 cases of section 7.4 of the
CoSAI WS4 containment paper (the 36 of the draft plus three on a gap inside the observed interval) are the test vectors: `tests/data/evidence-sufficiency/cases`.

## Broker-recorded file completion

[`brokered_file_write/v1`](brokered-file-write.md) checks a separately selected
typed `completion_recorded` assertion against authenticated Observer v0 file
records. Missing terminal evidence has an explicit state. Process failure,
recorded completion and later retained file bytes remain separate. The check
does not establish arbitrary effects or independent custody.

## Done-receipt checks

[`protected_paths/v1`, `acceptance_observed/v1`, `tool_claim_match/v1`, `completion_claim/v1` and `done_receipt/v2`](done-receipt.md)
check a coding agent's completion claim against a sealed contract and records made
outside the agent. `protected_paths/v1` is the event-absence rule above, applied to
file mutation.

## Adversarial execution evidence statements

`adversarial_execution_evidence/v1` judges one in-toto statement whose predicate type is
`https://in-toto.io/attestation/adversarial-execution-evidence/v0.7`. The assessment names the
statement artifact and may pin `substrate_observation_keys`, raw Ed25519 public keys as 64 lowercase
hex digits. The adapter recomputes the predicate's gates from the statement's own bytes: `supported`
means the statement is valid and its carried result equals the recomputed result; `contradicted`
means a gate refused it. The `execution_evidence` check carries the verdict, the failure codes in
detection order, and for a valid statement the result and each row's tier (`attested` only when every
covering record verifies under a pinned key). [examples/execution-evidence](../examples/execution-evidence)
uses a conformance-corpus statement and the corpus's published test key, which carries no trust
outside the corpus.

## Identity-provider log witness

`idp_log_witness/v1` reconciles the principal each signed agent audit record names with the
identity provider's own account of the same token issuance. The policy pins the records, the
observer key they are signed under, an export of the provider's log, the provider (`auth0`,
`entra` or `okta`), the issuer the records must name, and the window the export covers.

The export is read in its published shape. For Auth0 it is tenant log events as a JSON array,
newline-delimited JSON or log-stream batches; token-exchange success codes count as issuances and
the matching failure codes as refusals, and the subject of an event is its `user_id`, `agent_id`,
`external_agent_id` or any `sub` in the on-behalf-of actor chain. For Okta it is System Log events
of type `app.oauth2.as.token.grant.access_token` or `.id_token`, with the client and subject read
from the ids of the actor and its targets.

Each record is first judged by `audit_principal/v1`. A conforming record is backed when the export
holds a successful issuance to the same client for the same subject within 300 seconds of the
record's `principal.issuedAt`. Otherwise the record gets a finding: `principal-issuer-unpinned`,
`issuance-refused`, `issuance-principal-mismatch` or `issuance-unlogged`, each of which
contradicts the claim, or `issuance-outside-window`, which leaves it `not_established`. The first
contradicting finding is the reason. The `unobserved_issuances` check lists issuances to an agent
principal inside the window that no record accounts for: a token the provider issued that the
records never saw used.

`supported` means the two accounts agree for every pinned record. It does not establish that the
export is complete or unaltered; the consumer pins its bytes and declares its window. A malformed
export exits 2 without a verdict.

### Microsoft Entra

For `entra` the export is Microsoft Graph
[`signIn`](https://learn.microsoft.com/en-us/graph/api/resources/signin) objects: a JSON array, or
one response object with exactly `@odata.context` and `value`. Keep the response's
`@odata.context`: it must be `https://<host>/beta/$metadata#auditLogs/signIns`, written exactly
so, on any host, and a response without it, or with the context of another version, collection
or column list, is refused. A bare array names no version, so its version and coverage rest on
your declaration. Collect every page of the result into one array first. A response that still carries `@odata.nextLink` is refused, and so is an export that
holds one sign-in id twice.

The [list request](https://learn.microsoft.com/en-us/graph/api/signin-list) returns interactive
sign-ins only unless it filters on `signInEventTypes`. The reader reads the beta resource only: a
v1.0 row has neither `signInEventTypes` nor `resourceTenantId`, so it names no kind of sign-in and
no tenant, and a row without `signInEventTypes` refuses the export. Each row's `signInEventTypes`
must be a nonempty array of distinct values from the five the beta resource defines
(`interactiveUser`, `nonInteractiveUser`, `servicePrincipal`, `managedIdentity` and
`unknownFutureValue`), written as the resource writes them; an empty, null or other value refuses
the export. The beta resource page says one filter can ask for both user types, but that a filter for
user and service principal sign-in types together is not supported. To witness every kind of
issuance, run three beta queries over the same `createdDateTime` bounds, follow each one's
`@odata.nextLink` to its last page, and concatenate the `value` arrays of all of them into one
array:

```text
GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=createdDateTime ge <start> and createdDateTime le <end> and signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser')
GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=createdDateTime ge <start> and createdDateTime le <end> and signInEventTypes/any(t: t eq 'servicePrincipal')
GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=createdDateTime ge <start> and createdDateTime le <end> and signInEventTypes/any(t: t eq 'managedIdentity')
```

State the union of what you queried in the assessment's `export_sign_in_types`, which `entra`
requires and no other provider reads; declare a type only when its query ran to its last page.
Merge the results as they came back. A sign-in that two of the queries return, such as a row whose
`signInEventTypes` are of both kinds, then appears twice, and an export that holds one id twice is
refused. The reader cannot tell a type whose query was never run from a type with no sign-ins
in the window, so a wrong declaration turns a gap in the export into a contradiction. The
provider writes its log some time after each sign-in, so take the export only after the window's
end plus that delay, or a sign-in not yet written reads as absent. The `issuer` must be an
Entra issuer that names a tenant id (`https://login.microsoftonline.com/<tenant>/v2.0` or
`https://sts.windows.net/<tenant>/`). A row is tied to that tenant when its
`resourceTenantId` names it. Microsoft documents `resourceTenantId` as the tenant of the resource
and a token's issuer as the tenant signed in to; reading the two as one tenant is this reader's
premise, which no Microsoft page states. A row whose `resourceTenantId` names another tenant, or
that leaves it out, is no evidence for or against a record, since nothing ties it to the issuer.
Such a row is not dropped either. When it is a success by the record's client for the record's
subject, or for no named subject, or the record's subject is not an object id, the record is
`tenant-not-comparable`.

A sign-in succeeded when `status.errorCode` is the integer 0. Every other code, an interrupted
sign-in's included, is a refusal. Every id member (`id`, `appId`, `userId`, `servicePrincipalId`
and `resourceTenantId`) must be a GUID, in any letter case, or absent, which is one of four forms:
the member missing, `null`, `""` or the nil GUID. Any other value, a padded or braced GUID
included, refuses the export. A record's `principal.clientId` is matched with `appId`, which every
row must name, as it must name its `id`: a row whose `id` or `appId` is absent is refused. Its
`principal.subject` is matched with `userId` on a user sign-in, and with `servicePrincipalId` on
a service principal or managed identity sign-in. A token's `oid` and `sub` name the service
principal object, never the application id, so `appId` is never a subject. A row that names no
subject, because the member is absent or because its `signInEventTypes` are of both kinds or
include `unknownFutureValue`, can back no record and names no other subject.

The sign-in log names identities by object id. It never carries a token's `sub` claim, which for a
user is
[a different value for each application](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference).
A record therefore reconciles for a user only when the decision point writes the token's object id
as the principal's subject. A record whose subject is not an object id is never an
`issuance-principal-mismatch`: when a successful sign-in by its client is near, it is
`subject-not-comparable` and the claim stays `not_established`. A subject in GUID form is read as
an object id.

A backing row ends the search for a record. Without one, nothing is concluded from the gap unless
the export could have held the row:

| Finding | Meaning | Decision |
|---|---|---|
| `sign-in-types-uncovered` | `export_sign_in_types` lacks one of the four types | `not_established` |
| `issuance-outside-window` | the window does not reach 300 seconds on each side of the issuance | `not_established` |
| `subject-not-comparable` | a successful sign-in by the client is near, and the record's subject is not an object id or the row names no subject | `not_established` |
| `tenant-not-comparable` | a successful sign-in by the client is near in a row not tied to the pinned tenant, and it names the record's subject, or names none, or the record's subject is not an object id | `not_established` |
| `issuance-refused` | a refusal of the client and subject is near; for a subject that is not an object id, any refusal of the client | `contradicted` |
| `issuance-principal-mismatch` | successful sign-ins by the client are near, each for another subject | `contradicted` |
| `issuance-unlogged` | no successful sign-in by the client is near | `contradicted` |

`unobserved_issuances` lists successful sign-ins that the row's `agent` member marks as an agent's,
rows not tied to the pinned tenant included. It reads `pass` only when all four types are declared and every unaccounted success in the window
says what kind of identity it is. Either `agent.agentType` or `agent.agentSubjectType` alone can
mark an agent, so a row says it is not an agent's only when both are present and both are
`notAgentic`; an absent member or a value the enum does not define leaves it unclassified.

A backing row shows a successful sign-in by that client and subject near the issuance time. The
record carries nothing that ties the row to one token. `createdDateTime` is when the sign-in was
initiated. The two exports in
[tests/data/idp-log-witness-entra](../tests/data/idp-log-witness-entra) are authored from the
published member names; no tenant produced them. The beta export is the one the reader reads, and
the v1.0 export is kept as an input it must refuse. Other Entra log formats, the Azure Monitor
diagnostic export among them, are not read.

## Evaluation claims

[`evaluation_claim/v1`](evaluation-claim.md) judges one evaluation claim record (how an
implementation fared against a pinned case set) under an acceptance rule the consumer writes
inline in the assessment. It is a port of the reference reader in agent-evidence-vectors, with the
same rules, order and refusal codes, and a parity test over that reader's corpus.

## Telemetry evidence: digests and event logs

[`evidence_digest/v1`](telemetry-evidence.md) checks that a manifest of digests binds the copies the
consumer actually reads: N of N consumed items carry one digest under a declared canonical form
(`rfc8785`, `cbor-deterministic` or `raw`), a repeated member is refused, zero items is
`empty_denominator` and never a pass, and a signed manifest agrees only under the consumer's key
authority. [`event_log_completeness/v1`](telemetry-evidence.md) checks that a session log is one
contiguous, linked sequence inside the consumer's coverage boundary, ending at a signed head the
consumer retained outside the log. Both share check order and reason codes with
`cbor_receipt_chain/v1`.

## Lifecycle binding

[`lifecycle_binding/v1`](lifecycle-binding.md) groups decision, control and execution records by decision and
instruction and reports one of five states per group (`satisfied`, `failure`, `missing`, `not_evaluated`,
`indeterminate`): a duplicate identity is never resolved by order, revocation is required, the signature suite
comes from the producer's key binding, and absent evidence is never `satisfied`.

## Action evidence packages

[`aep_package/v1`](aep-package.md) checks a `.aep` package's hash, canonical form, full-block RSA DigestInfo,
receipt, ML-DSA-65 signature and RFC 3161 time stamp in order, with each check after the first failure reported
`not_evaluated`, and admits the signer and time-stamp keys only under the consumer's authorities.

## Agent capability credentials

[`capability_credential/v1`](capability-credential.md) reads any agent credential mapped into the
`capability-credential/v1` profile and refuses, each with its own code, the parser-differential classes (a
case-variant member, an escaped or non-ASCII or newline-terminated time, `-0` in either signing direction) and the
distinct-authority classes (a named key that does not sign, one key under two ids, the issuer's own key as cosigner,
a threshold met by one authority).

## Catalog trust manifests

[`catalog_trust_manifest/v1`](catalog-trust-manifest.md) judges one signed object of an ARD catalog
or an AI Catalog: which key signed which bytes under which of four closed constructions, and whether
the signed subject binds the entry, its artifact and its vendored DSSE attestations. Every signing
key goes through the consumer's key authority. It is a port of the reference reader in
agent-evidence-vectors, with the same checks, order and codes, and a parity test over that reader's
corpus and the matrix row 11 break vectors.

## DNS-AID discovery and the calls that followed it

[`dns_aid_sig/v1`, `dnssec_rrset/v1` and `declared_versus_acted/v1`](dns-aid.md) check a DNS-AID
record's signed binding under a key authority the consumer names, validate any RRset offline under
DNSSEC from a pinned trust anchor, and join an observer's witnessed trajectory of discovery answers
and calls, so a call to an undeclared endpoint, after a binding's `exp`, or under an unauthorised key
is `contradicted`.
## Signed Agent Cards

[`a2a_signed_card/v1`](a2a-signed-card.md) judges one A2A Agent Card: which keys of the card's own
DID signed its bytes (JWS over RFC 8785 of the card minus `signatures`), whether every `kid` is a key
of that DID, and whether the consumer's key authority lets each key speak for it. A key served with
the card, or fetched from its `jku`, is never authority by itself. A card that lists the
conformance extension names its corpus and verifier inside its signature.

## Co-signed receipts

[`co_signed_receipt/v1`](co-signed-receipt.md) judges one tool-call receipt: the admission
member rules first (a valid signature over a malformed receipt is refused), then the agent's
signature and any co-signature, then each party's key under its own key authority. It reports the
evidence attribution once key authority decides it, `co_signed`, `single_signed` or
`unattributed_evidence`.

## Agent identity history

[`agent_identity_statement/v1`](agent-identity-statement.md) judges a past decision against an agent's
issuer-signed identity history: the history is one chain under the pinned issuer keys ending at the pinned head,
and at the decision's instant the version in force listed the key and had not suspended or revoked the agent. The
key may be named by its SHA-256 or by the RFC 7638 thumbprint a Web Bot Auth signature carries.

## Delegation chain binding

[`delegation_chain_binding/v1`](delegation-chain-binding.md) walks the OCSF delegation an audit record carries up to
its root: each parent is selected by the fingerprint its child names (SHA-256 over the parent's RFC 8785 bytes), never
by the first object with its `uid`, and each child's scopes, audience and expiry must lie within the bound parent's,
up to a root issued by the pinned issuer. A widening hop is `contradicted`; an absent, unbound or different parent
leaves the chain `not_established`. The root must be the pinned root (by `issuer_uid`, and by `uid` or `sha256` when
pinned), and nothing in the export may bind its uid to other content (`root_uid_reused`, `root_fingerprint_unreadable`).
