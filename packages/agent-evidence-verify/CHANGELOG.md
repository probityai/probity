# Changelog

## Unreleased

- `agent-evidence-verify adc-verify` reads one Agentic-Datacenter evidence bundle (schema 1) named by an
  `adc-verify-request/1` object on standard input and answers `consistent`, `inconsistent` or `cannot_tell`, with
  what it did not check in `not_checked`. A bundle with a deleted manifest, a word outside the vocabulary the
  evidence model names, a repeated member, a NaN, a gap in the records or a file the manifest does not list is
  never `consistent`. The same reader is `agent_evidence_verify.adapters.adc_bundle.check`. See `docs/adc-bundle.md`.
  Valid JSON of another kind in any member (a list where a word belongs, an empty entry in `approved_writes`, a
  write index of thousands of digits) is an answer, never an exception. A write is carried out under
  `<ref>+approved#n` only for a VERIFY step with `approved_writes`, once, and not before its decision; a write whose
  reference names no decision is a disagreement and never a workstation write; an accepted workstation write is
  held to `operator_writes`; a receipt's requested value is held to the decision's authorized value; a row of a
  bound bundle carries `action_binding`, `write_index` and `requested`; action-trace links are type-checked and read
  in order. A carriage return anywhere in a line, a trailing newline in a name, digest, binding or proposal id, a
  manifest that says its records are signed, and one that states `records.counts` are outside the accepted set.
  A step that was undone, a write that timed out and an outcome its own writes do not bear out are `cannot_tell`.
- A JSON number whose exponent is past what `decimal` holds (`1e-9999999999999999999`) is refused as
  `value-not-representable` by the strict JSON reader, in every command. It raised `decimal.InvalidOperation`, so a
  record that held one ended the command with a traceback and exit 1 instead of an answer.
- A digest, address, nonce, signature, amount, time or identifier with a final newline is refused by the payment
  mandate, proof of control, decision record and OCSF decision readers and the EVM signature helpers, and a time or
  a record type written with digits outside 0 to 9 is refused by the token grant and DNSSEC readers and wherever a
  case names an instant. The patterns used `$`, which also matches before a final newline, or `\d`, which takes any
  Unicode digit. The observed effect and authority dispatch patterns are spelled the same way now; both readers
  already refused such values.
- A digit string of thousands of digits is an answer, never an exception, in three more places: a served record
  whose `port` is that long is malformed, a token amount or validity time past a uint256 is no amount, and an OCSF
  record uid that ends in one has no sequence number.
- The payment mandate reader reads each member by its type. An amount or a limit that is not a JSON whole number, a
  time that names no instant, a currency, merchant, token, network or settlement transaction that both sides lack, a
  list of spent tokens or nonces that is not a list of names, and a settlement `amount` that is present but
  unreadable each refuse the record. An amount of `1.9` or `"1_0"` was read as a number before, times were compared
  as text, so an offset could hide an expiry, and two absent members counted as equal.
- A fraction of a second, an exponent or a release number of thousands of digits is read to its last digit by the
  decision record, execution evidence and bundle readers instead of ending the read in an error. A capability
  credential number that long is refused as `noncanonical_number`, as any other number out of range is.
- The identity provider log reader takes RFC 3339 times only. It also took ISO 8601 week dates, the basic format, a
  space before the time and a comma before the fraction.

- An agent audit record whose `consumption.settled` names a transaction at an amount of 0 is refused as
  `consumption-value-invalid`: Section 5.9 of `draft-gilda-audit-agent-audit-record-04` says that the transaction is
  the empty string when the amount is 0, and the `agent-evidence-vectors` corpus reads any other value there as
  malformed (member CS57). 0.14.0 accepted it and refused only the opposite case, an empty string beside another
  amount. A record that passed only because of this can now fail. The gap was found by a question from robertolocatelli81-dev in
  probityai/agent-evidence-vectors issue 625.
- The `observed_effect_rules` check of an `observed_effect/v1` decision also gives its three results under the names
  the Observed Effect specification uses: `derivedTier`, `effectsIndependentlyObserved` and `absenceEstablished`.
  The old names `derived_tier`, `effects_independently_observed` and `absence_established` stay, with the same
  values. An observed-effect bundle written by 0.5.1 or earlier still replays.

## 0.14.0 (2026-12-10)

A minor release: every decision gains the member `run_context`, and a hosted A2A server holds `supported` verdicts
under its operator's policy as `not_established`.

- Every decision carries `run_context`, `{"deployment_mode": ..., "trust_root_source": ...}`: who ran the verifier
  (`offline`, `self-host` or `hosted`) and which channel gave it the policy (`consumer_file`, `request` or
  `operator_file`). Only the calling code sets it, through the new `run_context` keyword of `adjudicate` and
  `adjudicate_envelope` (a `RunContext`, exported by the package); only five pairs load, and any other spelling or
  pair raises `CaseError`. A direct library call without the keyword is `offline` with `consumer_file`. An adapter
  that returns its own `run_context` is refused, and nothing in a case, policy, record or request sets it. 0.13.0
  decisions named the policy digest but not whether the relying party or an operator chose that policy.
- Under `hosted` with `operator_file`, a `supported` verdict becomes `not_established` with reason
  `trust_root_operator_held` and a `trust_root` check that keeps the adapter's verdict and reason. `contradicted`
  and `not_established` are unchanged. The cap runs after `--require-witness-scope EXTERNAL`, only on a verdict that
  is still `supported`.
- `probity-a2a` refuses to start without `--deployment-mode self-host` or `--deployment-mode hosted`, writes
  `operator_file`, and states both in `/llms.txt`. `create_app` and `VerifyExecutor` take a required keyword
  `deployment_mode`. The shipped service unit starts with `self-host`.
- The command line, `probity-bundle` and DSSE envelope decisions write `offline` with `consumer_file`; the decision
  packet prints a `Run context` line. The verifier service contract compares a service's body with the command
  line's bytes after removing `run_context` from both, and a conforming service declares its mode and writes
  `request`.
- Bundles written by 0.13.0 and earlier carry no `run_context` and replay as before; their decision must not carry
  one. A bundle of 0.14.0 or later must carry the offline context byte for byte, so a bundle edited to claim a
  self-hosted or hosted run is refused as altered.
- The dating result of a retained audit record reports more of a key set delegation root. Beside `result` and
  `algorithm`, `delegationRoot` now carries `binding`, always `not-established` for a key set because it names no
  party, and `keyThumbprint`, the RFC 7638 thumbprint of the key, for a set of one key. 0.11.0 to 0.13.0 reported the
  result and the algorithm only, so a consumer scoring a retained record against the corpus of
  `agent-evidence-vectors` read members R13 and R25 as disagreeing. A root that is no key set, or a set that names no
  single curve, reports what it reported before. Nothing is refused that was accepted.

## 0.13.0 (2026-12-06)

A minor release: `authority-at-dispatch` fails a run on any envelope that fails its checks, so a run that passed under
0.12.0 can now fail.

- `authority-at-dispatch` judges every envelope it reads, with `--suite` and with `--envelopes`. 0.12.0 checked the
  signature, qHash, identifier and signer of every envelope in the set, but read the result only for the envelopes a
  record names; an envelope no record names could carry a bad signature or altered data and the run still exited 0.
  In the 23 November 2026 suite, 7 of the 15 envelopes (5 agent-job statements and 2 authority decisions) are named
  by no record. Now an envelope without a qHash, one that fails a check, and one whose content is not a JSON statement
  each fail the run, on a `FAIL` line that gives the envelope's position in the set, its qHash and the checks it
  failed. A second copy of an envelope under a qHash already read is checked as well.
- The first output line counts the envelopes checked and failed: `8 of 8 records agree; 15 envelopes checked, 0
  failed, against the pinned signers; 10 of the 15 are authority decisions`. The JSON report's `counts` carries
  `failedEnvelopes`.
- `decision-record` fails `record_statements` when the consumer supplies a decision record that cannot be read or is
  not a JSON object, so the baseline profile rejects with `record_statements:failed`. 0.12.0 marked such a record
  `failed` under a `record` member no profile reads and judged `record_statements` as if no record had been
  supplied, so the baseline profile accepted.

## 0.12.0 (2026-12-04)

- `approval-binding/v1` runs the 22 checks of the published reference reader in its order, where it ran 16.
  0.11.0 allowed four records the published corpus denies (an approval the server never issued, a request answered
  twice, a denied request, and an approval gathered in observe mode) and a fifth whose transition carries a status
  the contract does not define. It denied an approval signed under a key retired after the approval was issued,
  and named `key_not_bound` where the corpus names `key_retired`. The new checks are `approval_not_issued`,
  `approval_request_completed_twice`, `approval_not_granted`, `approval_not_enforced`,
  `transition_status_unknown` and `key_retired`; `key_not_bound` admits a key listed for the approver in
  `retiredKeys`. All 47 members of `vectors-approval-binding` at agent-evidence-vectors 0.39.0 agree; the copy of the
  0.37 corpus in `tests/data/approval-binding` is gone, and the tests read the pinned release.
- `approval-binding/v1` reads hostile records more strictly than the reference reader and the TypeScript reader in
  `node/probity-records-verify`. Most of these rules deny a record one of them allows; the I-JSON rule turns their
  raise into a deny, and per-check typing changes which check names the reason. 0.11.0 allowed a record
  whose `use.effectKey` was a number or a boolean even when the effect registry held that key as `CONSUMED` (JSON
  object keys are strings, so the lookup never matched and `effect_already_closed` was skipped); every identifier a
  check looks something up by (`approvalId`, `requestId`, `approver`, `keyId`, a retired entry's `keyId`, a renewal's
  predecessor identifier, `effectKey`) must now be a non-empty string. Every instant must be RFC 3339 with an
  explicit offset and at most six fraction digits, the TypeScript reader's grammar; 0.11.0 read naive times, the
  basic format, week dates and other `datetime.fromisoformat` spellings. Instants are integer microseconds and
  `graceSeconds` must be a JSON integer from 0 to 31622400 (366 days), so a grace of `1e300` is denied and a
  `lastServedAt` in year 9999 is judged, where both raised `OverflowError` and stopped corpus mode with no line for any
  member. A member's type is checked in the check
  that first reads it, so an earlier check in contract order names the reason. A register must be a list and
  `trustedKeys`, `retiredKeys`, `effectRegistry` and `policyRelease` objects; a member of another type, and a
  document that is not I-JSON, is denied `approval_binding_malformed`. A `payloadFile` must be a plain file name
  naming a regular file of at most 16 MiB in the record's directory, opened there without following a symbolic link;
  any other name or file, a missing one included, is denied `payload_file_unsafe` and never read (0.11.0 opened an
  absolute or `..` path, followed a link out of the directory, and blocked on a FIFO). There is no default name.
  The TypeScript reader still allows several of these records; porting the rules to it is a separate change.
- Corpus mode no longer answers `agent-payment-mandate/v1`; its members are answered `not-applicable` with reason
  `contract-version-not-read`. The published corpus signs its mandates, receipts and agent proofs, and the adapter
  reads the earlier unsigned form, so 0.11.0 agreed with 1 of its 62 members. The adapter and its tests over the
  earlier form are unchanged.
- Corpus mode writes one line for every member: a member whose answer raises any exception is an `error` line naming
  it, and never takes the other members' lines with it.
- `corpus.SUITES` is the one list of the suites corpus mode answers. `scripts/check-corpus-agreement.py` runs the
  verifier's corpus mode over the corpus of every suite on it, from the agent-evidence-vectors release the lock pins,
  and fails on any member whose verdict, result or normative reason differs from its manifest, on a claimed suite
  answered `not-applicable` or `error`, and on a claimed suite with no published corpus. CI runs it on every change
  to this package, and the release workflow runs it against the built wheel before publishing. Its per-suite
  `N of M agree` line counts members, not failure lines.

- `delegation_chain_binding/v1` checks the OCSF delegation an audit record carries, hop by hop, up to a root issued
  by the pinned issuer: each parent is the delegation in the export whose SHA-256 over its RFC 8785 bytes (the
  identity-digest rule set, Date/Time siblings left out) is the `parent_fingerprint` its child names, and each
  child's scopes, audience and expiry lie within that parent's. A widening hop is `contradicted`; an absent, unbound
  or different parent is `not_established` with its own reason. The root rule holds at every hop count and under any
  pin: the root the walk reaches must be the pinned one, and the export must bind its uid to no other content, by
  another delegation under that uid (`root_uid_reused`) or by a `parent_fingerprint` naming that uid with another
  digest (`root_uid_reused`) or with one this claim cannot read (`root_fingerprint_unreadable`). An optional
  `root.sha256` pin (64 lowercase hex digits) fixes the root's content, so a forged root under a uid nothing else in
  the export names cannot read as the pinned one. Delegations and record events are told apart by type-exact value, never by RFC 8785 bytes, so a copy that writes
  `1` as `1.0` cannot stand in for the object it copies. Base64 and Base64URL fingerprint values are read in the
  padded RFC 4648 spelling OCSF cites. `parent_fingerprint` is an attribute this claim version defines on the OCSF
  `delegation` object, which OCSF does not have. 81 authored vectors (`tests/data/delegation-chain-binding`,
  `scripts/gen-delegation-chain-vectors.py`). Doc: `docs/delegation-chain-binding.md`.
- `agent-evidence-verify authority-at-dispatch` judges `authority-at-dispatch/v1` records (contract
  `https://probityai.github.io/agent-evidence-observer/contract/authority-at-dispatch/v1`): it decides allow or deny,
  names the deciding check and says why, in the contract's order. With one record it follows the external-verifier
  contract of the `vectors-authority-at-dispatch` corpus (exit 0 allow, 1 deny) and gives the corpus's answer on all
  fourteen cases. `--freshness-limit` selects the deployed limit, and a record stating another one is denied
  `freshness_limit_not_selected`. Evidence observed after `decisionTime` is denied `evidence_age_inconsistent`;
  the corpus's reference reader accepts a matching negative age. A record that cannot be judged (a repeated member, a
  mistyped member, a time with no zone, a payload path outside its directory or through a link that loops, a file that
  cannot be read) exits 2 naming the member, never allow or deny. Several records, or one with `--summary` or
  `--expect`, are judged one row each: with no signed outcome a deny fails the run (exit 1), and a record not judged
  exits 2. Corpus mode answers `authority-at-dispatch/v1` with the same checks.
- With `--envelopes` or `--suite` and a pinned `--signer`, each record's signed outcome (a CAIP-380 portable proof
  envelope in the EIP-191 profile) is checked: the qHash, the low-s signature recovered with the package's own
  secp256k1 code, the did:pkh binding and the pinned signer. Each record is bound to its signed decision by the signed
  time, request time, payload digest (against the record and the dispatched bytes), status read time, status age
  limit, delegation, principal, agent wallet and, where signed, the grant (its scope as `allowedActions` less
  `deniedActions`). An envelope published twice or named by two records fails every record naming it, and sameness is
  the signed message, not the qHash: a second qHash over the same signature (the did's address in other letter case)
  counts as the same envelope. Each record is reported on its own row, and a record that cannot be read fails only its
  row. `--suite` (with a required `--expect`) adds the `SHA256SUMS`, `manifest.json` and `trace.jsonl` checks of a
  published suite, refuses a suite with no records, a count that is not an integer and a case directory linked out of
  the suite. Doc: `docs/authority-at-dispatch.md`.
- `agent_evidence_verify.portable_proof` checks one EIP-191 portable proof envelope from its bytes alone.
- The package holds no signing code, and a test holds it there. The published test keys that
  `adversarial_execution_evidence/v1` refuses are written out as raw public keys
  (`execution_evidence.PUBLISHED_TEST_KEYS`) instead of being derived from their seeds at run time, which needed a
  private-key object; `published_test_keys()` and `PUBLISHED_TEST_KEY_ROLES` are gone. `tests/test_keyfree.py` reads
  the syntax tree of every module of the package and of agent-evidence-vocabulary. Outside a fixed list of
  standard-library modules every import must name an exact entry, the `a2a` and witness extras included, so a
  dependency module nobody read is refused. Every dependency module, and every standard-library module that can
  import, spawn or run code, is read only through a fixed attribute table and is never passed, assigned or returned;
  `importlib.resources.files` and `uvicorn.run`, which import by string when given one, are only called in fixed
  shapes. Re-exports of those modules (computed from the running interpreter) and private standard-library helpers
  are refused, a belt still refuses private-key names, `.sign` read in any position and the dynamic routes (`__import__`,
  `eval`, `exec`, `compile`, `getattr` with a computed name, `sys.modules`, frames, entry points, unsafe YAML loaders),
  every table entry must be read by some module, and the runtime dependencies are held to the three it has read. One
  `__import__("json")` in `decision_record` is an ordinary import now.
- The `a2a` extra takes `a2a-sdk[http-server]>=1.3.1,<2` and `uvicorn>=0.54.0,<1` instead of exact versions.
  The repository lock still holds the tested versions (a2a-sdk 1.3.1, uvicorn 0.54.0). An environment that also
  needs another a2a-sdk 1.x release now resolves, and a dependency update of a2a-sdk no longer fails to resolve
  against this extra.

### Microsoft Entra in `idp_log_witness/v1`

- The provider `entra` reconciles records with Microsoft Graph beta `signIn` objects. Its assessment also takes
  `export_sign_in_types`, the sign-in event types the export was queried for. A missing sign-in is a finding only
  when all four types are declared and the window reaches 300 seconds on each side of the issuance; otherwise the
  record is `not_established` (`sign-in-types-uncovered`, `issuance-outside-window`). The log carries object ids and
  never a token's pairwise `sub`, so a record whose subject is not an object id is `subject-not-comparable`, never
  `issuance-principal-mismatch`. The subject of a service principal or managed identity sign-in is its
  `servicePrincipalId` alone, never its `appId`, and a row that names no subject leaves the record open. A row whose
  `resourceTenantId` names another tenant than the issuer's, or that leaves it out, neither backs a record nor rules
  one out: where it may be the record's own sign-in, the record is `tenant-not-comparable`. `unobserved_issuances`
  reads `pass` only when every unaccounted success says, in both `agent` members, that it is not an agent's. A response
  that carries `@odata.nextLink`, a response without the beta `@odata.context` or with other members, a v1.0
  export or any row without `signInEventTypes`, a `signInEventTypes` that is
  empty, null or holds a value the beta resource does not define, a repeated sign-in id, an id member that is neither a GUID nor absent (missing,
  `null`, `""` or the nil GUID), an absent `id` or `appId` and an `errorCode` that is not an integer are invalid
  input. The `auth0` and `okta` rules for a record are unchanged.
- An Okta `eventType`, actor type or target type that is a list or an object is invalid input; 0.11.0 raised
  `TypeError` on it. A number or a boolean there is invalid input too, where 0.11.0 read it as some other value.

## 0.11.0 (2026-11-30)

A minor release: an agent audit record is judged under a named draft revision, and the rules proposed for
revision 05 can be checked before that revision is published.

- `agent_audit_record/v1` and `audit_principal/v1` take an optional `revision`:
  `draft-gilda-audit-agent-audit-record-04` (published, the default when the assessment has no `revision` key) or
  `draft-gilda-audit-agent-audit-record-05-proposed`. Any other value, `null` included, is invalid input; the
  library functions `audit_record.judge` and `audit_principal.verify` refuse it the same way. Only the consumer
  chooses: nothing in a record selects a revision. Every decision's scope and check name the revision applied, and
  a proposed decision names the proposal texts by SHA-256.
- The proposed revision measures each input's age at `decision.evaluatedAt` when the record carries it, refuses an
  `evaluatedAt` more than the skew tolerance after `reportedAt` and a `lastResult` more than the tolerance after
  the reference time (`evaluation-result-after-decision`), treats an input exactly `maxAge` old as stale, accepts
  the principal members `identityProvider` (checked against the provider the issuer names,
  `principal-provider-mismatch`) and `pinnedThumbprint` (checked against `keyThumbprint`,
  `principal-pin-mismatch`), and releases a held zero settlement only with a record dated after the deadline.
  Some records reach different verdicts under the two texts.
- Under the proposed revision, when a principal declares `identityProvider`, its issuer must parse as an https URI
  before the provider is derived from it, else `principal-malformed`: RFC 3986 characters only, no userinfo, a
  port from 0 to 65535, and a host that is an IPv6 literal or non-empty dot-separated labels of letters, digits,
  `-` and `_`, with no percent-encoding. The host compares without case; each self-issued issuer is otherwise that
  exact string, and a keycloak issuer's path is exactly `/realms/<realm>` or `/auth/realms/<realm>`. Neither
  revision parses the issuer of a principal that declares no provider.
- `audit_principal/v1` runs the full reader's principal rule instead of a second copy. A `principal-*` reason of
  either audit claim is the reason of the other, unless the full claim refused first on a rule the principal claim
  does not run. Where both pass, they report one `provider`: a valid declared `identityProvider` with its basis,
  `derived` when the issuer names that provider and `declared` when no rule names the issuer (a declared `other`
  included).
- The deadline reading of a held zero settlement was a module-level switch; the revision now decides it.

### What changes under revision 04, the default

Take a record that 0.10.0 returned a decision on, with a case, assessment and trust document that both versions
accept. `agent_audit_record/v1`, `audit_principal/v1` and `idp_log_witness/v1` return the decision and reason
0.10.0 returned, and the two audit claims return its codes, derived tier, consumption limit and set result. The
five exceptions follow. Apart from them, the decision output only gains members: `revision` in the scope and the
check of the two audit claims. The principal claim's `scope.limit` also names one more thing it does not establish.

1. **A record 0.10.0 raised on now gets a verdict.** No record bytes make any of the three claims raise. A defect
   no rule names is a refusal (`unhandled-shape`, `set-unhandled-shape`, `entry-shape-malformed`). Records 0.10.0
   raised on include: a list or an object as a retention anchor's `kind` or `origin`; a `validationData` that is a
   number or `true`; delegation-root material nested past the JSON parser; and a set holding a record whose
   `decision` is not an object. `idp_log_witness/v1` also raised on an envelope with a member nested past the depth
   its second parse allowed; it now parses a record once and judges that one.
2. **Every time of the principal rule is read as the full reader reads it.** This reaches `audit_principal/v1` and,
   through it, `idp_log_witness/v1`: `decision.reportedAt`, `principal.issuedAt` and `principal.expiresAt` are
   RFC 3339 date-times and nothing else. Before, they were read with Python's `fromisoformat`, so the change goes
   both ways. A spelling RFC 3339 does not admit is now refused where it could conform: the basic format, a week
   date, a space for the `T`, a comma fraction, a time without seconds, an offset without its colon. A spelling
   RFC 3339 admits and `fromisoformat` refused is now read: a lowercase `z`, and a leap second, 23:59:60 UTC on a
   month's last day, read as the following midnight. For example, `2026-12-31T23:59:60Z` as `expiresAt` was
   `principal-malformed`, and the same record now conforms when nothing else refuses it; as `reportedAt` it was
   `timestamp-malformed`, and is now compared with the principal's lifetime.
3. **A refusal may be named.** A reason 0.10.0 gave as `unhandled-shape` may now be a named code of the same
   verdict.
4. **The trust document is read before any record.** A tree-head time the reader cannot read is now invalid input
   for every record. 0.10.0 judged a record that checked no anchor against that head, and could return
   `supported`; it raised only when an anchor was checked against the head.
5. **The gap list is bounded.** A set's `missing` lists the first 1000 sequence numbers issued and not held and,
   past that, `missingCount` counts them all. A set with at most 1000 gaps is reported as before. 0.10.0 built one
   entry per missing number, so one signed `seq` near 2^53 exhausted memory.

## 0.10.0 (2026-11-24)

A minor release: `web_bot_auth/v1` can pin a covered field, a null time limit is invalid input, and a new corpus holds the agent browser profile.

- `agent_identity_statement/v1` checks a past decision against an agent's issuer-signed identity history (predicate
  `https://w3id.org/agent-evidence/predicate/v1/agent-identity-statement`): the versions form one chain under the
  pinned issuer keys ending at the pinned head, and at the decision's instant the version in force lists the key and
  has not suspended or revoked the agent. The key is named by its SHA-256 or by its RFC 7638 JWK thumbprint, the
  `keyid` a Web Bot Auth signature carries, and a decision envelope, when held, must carry its signature. The 25
  checks are the corpus reader's, in its order. Corpus mode answers `agent-identity-statement/v1`
  (`vectors-agent-identity-statement`, 46 members) with the same checks. Doc: `docs/agent-identity-statement.md`.
- `web_bot_auth/v1` takes `pinned_fields`: a field the consumer pins must be covered as a whole field and carry exactly
  the pinned value, else `component_not_covered` or `pinned_field_mismatch`. A consumer that holds the record a request
  names (the stamp digest of the agent browser profile, an intent) binds the request to it this way.
- A null `max_age_seconds` or `max_validity_seconds` is invalid input. Before, a null `max_validity_seconds` crashed
  the time check and a null `max_age_seconds` was read as no limit.
- `vectors-web-bot-auth/`: twelve cases signed in the agent browser profile (label `agent`, covering `@method`,
  `@target-uri`, `@authority`, `content-digest`, `probity-stamp-digest` and the `signature-agent` member, valid for 60
  seconds), with a generator, a checker that drives any verifier through the CLI contract, and tests. The profile is
  in `docs/web-bot-auth.md`.

## 0.9.0 (2026-11-23)

A minor release: fourteen new claim types and three more suites in corpus mode; the decisions for every existing claim type are unchanged.

- `agent_evidence_verify.structured_fields` is a public module: the strict RFC 8941 Structured Field reader and
  serialiser the Web Bot Auth adapter already used (`parse_dictionary`, `parse_item`, `parse_inner_list`,
  `reserialize`, the `serialize_*` functions, `SFError`, `Token`, `Item`, `InnerList`). A package that signs or checks
  HTTP message signatures can pin `agent-evidence-verify>=0.9.0` and read its signature fields through the same code
  instead of carrying a second reader. A repeated Dictionary key or parameter name and a number spelled with another
  script's digits are refused, and a re-serialised value is, byte for byte, what another conformant implementation
  writes. The module moved from the adapters package unchanged apart from one docstring sentence.
- `credential_reachability/v1` checks a signed probe record that says which ambient credential classes an agent's
  environment let it reach (SSH agents and key files, cloud metadata and configuration, registry files, browser
  cookie stores, environment tokens, cluster service-account tokens, git credentials, host keyrings). It applies the
  26 rules of the Credential Reachability predicate under the consumer's pinned signer keys, agent keys, environment,
  audience, challenge and time, and recomputes each class verdict and the result from the attempts. See
  [reference routes](docs/corpus-routes.md).
- `evidence_digest/v1`: checks that a manifest of digests binds the copies the consumer reads, N of N, under a
  declared canonical form (`rfc8785`, `cbor-deterministic`, `raw`). Refuses a repeated member, a digest that binds
  a copy the consumer does not read, a removed reference (`0 of N`) and a manifest signed by a key the consumer's
  key authority does not admit, and a `null` signature member; zero consumed items is `empty_denominator`. Doc:
  `docs/telemetry-evidence.md`.
- `event_log_completeness/v1`: checks that a session log is one contiguous, linked sequence inside the consumer's
  coverage boundary, ending at a retained signed head in the observer's ledger head format. Each of drop, swap,
  status flip, link rewrite, body edit and tail truncation fails with a named reason. Shares check order and reason
  codes with `cbor_receipt_chain/v1`.
- `lifecycle_binding/v1`: groups decision, control and execution records by (decision, instruction) and reports
  whether the authenticated execution names the action the authenticated control authorized, as one of five states
  per group; a duplicate identity is `indeterminate` in any order, a revoked binding is `not_evaluated`, a group
  with only a receiver-side control or with named action bytes unavailable is `missing`, an issuer-side control signed
  by an executing key is `failure` (`self_authorized`), and absent evidence is never `satisfied`. Pre-images use the six-tag `agent-evidence/lifecycle-binding/v1` registry. Doc:
  `docs/lifecycle-binding.md`.
- `aep_package/v1`: checks an action evidence package layer by layer (hash, canonical form, full-block RSA
  DigestInfo, receipt, ML-DSA-65, RFC 3161 time stamp), reporting every check after the first failure as
  `not_evaluated`. The RSA block is compared whole, so four blocks ending in the right digest (garbage prefix, bytes
  after the legacy prefix, SHA-512 OID, short padding) are refused; signer and time-stamp keys are admitted only under
  the consumer's authorities. The legacy response-only form leaves `metadata.json` unsigned and is `not_established`
  / `metadata_unbound`; an archive with bytes before, between or after its entries, a case-variant or path entry name,
  an RSA modulus under 2048 bits, a receipt field of another type, and a TSA signature over content that is not a
  TSTInfo are refused. Doc: `docs/aep-package.md`.
- `capability_credential/v1`: one verifier input for every agent capability credential format, under the consumer's
  trusted issuers, cosigner authorities, pinned clock and revocation list. Refuses a case-variant member, an escaped,
  non-ASCII or newline-terminated time, a non-canonical number such as `-0`, tamper after signing, expiry, revocation
  by the consumer's list, an untrusted issuer, and the signer-distinctness classes (a named key that does not sign,
  one key under two ids, the issuer's own key as cosigner, a threshold of one authority, a short count), and a spent
  use limit (`uses_exhausted`), each with its own code; a `revocation_ref` outside the consumer's `revocation_sources`
  and a use limit with no recorded count are `not_established`. Doc: `docs/capability-credential.md`.
- `dns_aid_sig/v1`: checks a DNS-AID discovery record's `sig` (compact JWS, ES256) against the served record
  under the `dns-aid-sig-binding/v1` profile (strict canonical base64url, I-JSON header and payload, `crit`
  refused, integer `port`/`iat`/`exp`, protocol bound from `proto` then `alpn`, `svcb1` over RFC 8785 with
  empty distinct from absent) and agrees only when the consumer's key authority authorises the key for the
  zone. A `jwks_url` is read as every common client reads it (a backslash, userinfo, control character or
  non-hostname host is refused), a `port` is 0 to 65535, and an inverted window is refused. Every verdict names
  the key-set fingerprint it read and the `fqdn` and `zone` the record claimed; malformed record input is a
  verdict, never an exception. Page: `docs/dns-aid.md`, example: `examples/dns-aid-sig/`.
- `dnssec_rrset/v1` and the `dnssec-chain` key-authority kind: offline DNSSEC validation (RFC 4034, RFC 4035;
  RSA, ECDSA, EdDSA; SHA-256 and SHA-384 DS) of an RRset from a pinned trust anchor, from a chain in DNS wire
  format. A missing record reads `not_established`, never validated; a key with the REVOKE bit validates no
  zone data, and the authority holds only when the zone that signed the key record contains the record's zone,
  so a delegated child zone never vouches for its parent. Example: `examples/dnssec-rrset/` (a real chain from
  the IANA root).
- `declared_versus_acted/v1`: joins an agent-evidence-observer trajectory of resolution and call events,
  verified against its witnessed head, with the bindings it relied on; a call to an undeclared endpoint, to an
  endpoint clients read differently, before the resolution it names, after `exp` or under an unauthorised key is
  `contradicted`, and the scope carries the call denominator. Lines end at `\n` only and the head signature is
  canonical base64. Example: `examples/declared-versus-acted/`.
- `catalog_trust_manifest/v1`: judges one signed object of an ARD catalog or an AI Catalog: which key signed which bytes
  under which of four closed constructions, and whether the signed subject binds the entry, its artifact and its vendored
  DSSE attestations, with every signing key admitted only through the consumer's key authority. Doc:
  `docs/catalog-trust-manifest.md`.
- `a2a_signed_card/v1`: judges one A2A Agent Card: which keys of the card's own DID signed its bytes, whether every `kid` is
  a key of that DID, and whether the consumer's key authority lets each key speak for it. A key served with the card or
  fetched from its `jku` is never authority by itself. Doc: `docs/a2a-signed-card.md`.
- `co_signed_receipt/v1`: judges one tool-call receipt: the admission member rules first, then the agent's signature and any
  co-signature, then each party's key under its own key authority, and reports the attribution as `co_signed`,
  `single_signed` or `unattributed_evidence`. Doc: `docs/co-signed-receipt.md`.
- `agent_audit_record/v1`: judges an agent audit record, a retained record with its dating check, or a set of records,
  under the consumer's trust document, and carries every field a member of `vectors-agent-audit-record` declares
  (verdict and first code, recomputed tier, `withinLimit`, dating, joint set result). Each time bound is kept apart
  (skew only on the future side, `maxAge` on the past, the OpenTimestamps allowance on both anchor bounds) and every
  integer is range-checked before arithmetic. All 235 corpus members agree, so the Action's reference stage can read
  M of M on that corpus. The assessment names the `shape` it holds (`envelope`, `retained` or `set`), never read off the
  record, so a retained record stripped of a failing retention entry cannot pass as an envelope. A time value is an
  RFC 3339 date-time only, and no input, signed or not, makes the reader raise: a lone surrogate, nesting past the
  stack, a 4300-digit integer, an `anchorWithin` no timedelta holds and an `issuedAt` in year 1 are each judged. A
  trust document the reader cannot read is refused as the consumer's error. Route and example:
  `docs/corpus-routes.md`, `examples/corpus-routes/audit-record/`.

A new claim type, `web_bot_auth/v1`: was this HTTP request signed, under Web Bot Auth (RFC 9421 with
`draft-ietf-webbotauth-httpsig-protocol-01`), by the agent the consumer pinned? It runs offline against a request
capture, a pinned key directory, the authority the consumer serves and the consumer's own instant. The verifying key
comes only from the pinned directory, a request with a body must cover a `Content-Digest` equal to the digest of the
received body (only the members the signature covers count), and a signature made for another host or signer is
`contradicted`. The directory's own `nbf`, `exp`, `use` and `key_ops` are honoured, a key published with its private part
signs nothing, the validity window is 24 hours unless the consumer pins another, every Web Bot Auth signature on a
request is judged on its own, and the record names the method, path or query a signature leaves uncovered. See
`docs/web-bot-auth.md`.

Corpus mode (`agent-evidence-verify corpus`) answers three more suites of agent-evidence-vectors with the verdict and
reason each corpus declares.

- `agent-payment-mandate/v1`: the payment evidence pack of an agent-initiated charge, card-side records and the 21
  x402 `exact` on EVM (EIP-3009) records. The signer is recovered from the EIP-712 signature under the requirement's
  token domain; no field that names a signer is read. 36 of 36 members.
- `status-receipt-binding/v1`: a credential status receipt held to the credential's bytes by digest, under an
  authority key the case supplies. 24 of 24 members.
- `actor-marker-survival/v1`: a chain of signed hop statements held to the corpus's twenty checks, with every
  writer's key and role read only from the corpus's `TRUST.json` once its SHA-256 matches the manifest. 30 of 30
  members.

## 0.8.0 (2026-11-21)

A minor release: a new claim type, `evidence_sufficiency/v1`. It decides what one conforming Observed Effect
record lets a verifier conclude (the question section 7.4 of the CoSAI WS4 containment paper asks), where
`observed_effect/v1` only decides whether the record conforms.

- `evidence_sufficiency/v1` judges three properties of one signed Observed Effect record under the consumer's own
  pinned context: `no_write_in_scope` (`supported`, `contradicted` on an observed write, or `not_established` naming
  the unmet obligation), `action_outcome` (`present`, `absent` or `pending`), and `observer_independence` (the
  three-condition test). A record the admission step refuses as malformed and an unsupported property raise
  `CaseError` with no verdict; a coherent record whose own rules refuse its claim is `not_established`.
  The 36 candidate cases of the WS4 containment paper's section 7.4 are its test vectors
  (`tests/data/evidence-sufficiency/cases`, byte for byte as published in cosai-oasis/ws4-secure-design-agentic-systems).

## 0.7.0 (2026-11-20)

A minor release: `agent-evidence-verify decision-record` refuses or holds four records 0.6.0 accepted. A consumer that
reads these dimensions can turn red.

- The decision-record reader holds the trust policy to its published closed schema (members, the `revoked_at` and
  `revocation_reason` pair, the two reasons). A member it does not know was skipped, so a misspelled revocation
  verified a key; it now refuses. An unknown relying-party source fails every strict dimension that reads a source, a
  corpus member naming an unknown member is not read, and the OCSF reader's corpus member follows the same rule.
- The `strict` profile refuses a seal dated before a stage the relying party observed, because the key's state was
  judged on a time the seal cannot have been made at.
- `jcs_canonical/v1` refuses number tokens no double holds: an integer a double does not hold exactly
  (9007199254740993) and a non-integer token whose double is another number (1e-400) have no canonical form, as
  RFC 8785 and RFC 7493 section 2.2 require, so a signature over rewritten bytes no longer reads as a signature over
  the original value. Exact large values such as 1E21 keep their form.

- Carried base64 (specification and bounds bytes, the seal's signature, a pinned certificate) is read only in its
  canonical spelling, through one shared `strictb64` module that is the corpus readers' definition byte for byte. A
  second spelling of a seal value (sixteen texts decode to one Ed25519 signature) fails `structural_validity`.
- `independent_timestamp` in the relying party's sources carries its own reading of a timestamp token (the SHA-256 it
  covers and its time). `time_assurance` reads the issuer's times against it as an upper bound only: `failed` when the
  issuer dates the attachment after it (and `baseline` refuses), `verified` within a day before it, `not_checked`
  further before it, so a backdated record anchored months later never reads as verified.
- A seal key superseded (or compromised) before it is read, signing at a stated time before its retirement, reads
  `unavailable` instead of `verified`: whoever holds a retired key can state any earlier time. An independent
  timestamp earlier than the retirement verifies it on the timestamp's time; a stated time at or after the retirement
  fails for either reason; a timestamp before the key's validity fails the key state.
- An identity source entry confirms a person only when it names the `source` it rests on, and a grant held by a person
  whose identity the source does not confirm no longer verifies `authority_independent`.
- A record whose `time` is OCSF's millisecond integer was read on the wrong axis: the integer was taken as
  seconds from 1970 while a key's RFC 3339 window is counted from 0001-01-01, so every such record fell before
  every key window. It is now read as milliseconds from 1970-01-01T00:00:00Z, the same instant as its RFC 3339
  spelling.
- An `action_id`, `action`, `disposition_id` or `disposition` that is a list or an object raised `TypeError`.
  It is now refused as `decision_consistency:failed`.

## 0.6.0 (2026-11-20)

A minor release: two new claim types and one new console script. The decisions for every existing claim type are
unchanged except `uncertain_effect/v1`, which now refuses two records it used to support (below).

- `uncertain_effect/v1`: ported to agent-evidence-vectors v0.37.0 (commit 7b8b97a7c), adding the corpus's crash,
  redelivery and rewind cases. Two checks join the order: `idempotency_key_follows_trigger` refuses a redelivery,
  replay or completion that runs the step under a key other than the operation's own, and `owner_effect_unaccounted`
  refuses a record whose owner holds more effects than the trail has attempts that could have made one. Before this,
  a record whose history was deleted after the effect (one owner effect, no attempt) was `supported` with
  `effect_held`, and five crash cases raised `CaseError` because `worker_crashed` was not a known reply. All 54
  members of the corpus now get the verdict it declares.

- `proof_of_control/v1`: checks a Proof-of-Control artifact (signed token, Merkle inclusion or consistency proof,
  token chain, canonical form) offline and passes all 171 cases of `poc-evidence-vectors` 0.1.0, which the `test`
  extra pins. Route and example: `docs/corpus-routes.md`, `examples/corpus-routes/proof-of-control/`.
- `token_grant_receipt/v1`: checks a signed receipt an identity provider wrote for a token exchange, client
  credentials or CIBA grant against the values the consumer expects, and optionally the recorder's whole hash-chained
  log. The Keycloak evidence hook in `integrations/keycloak-evidence-hook` writes these receipts. Page:
  `docs/token-grant-receipt.md`.
- `cbor_receipt_chain/v1`: checks that a stream of signed CBOR receipts is one whole, ordered chain under
  consumer-pinned keys, through a format profile the case pins. Refuses a repeated receipt, a re-issued authorization,
  swapped receipts and an unpinned signer, and reports a restart, an unpinned head, a missing effect or a missing
  revocation commitment as `not_established`. Doc: `docs/cbor-receipt-chain.md`, example: `examples/cbor-receipt-chain/`.
- `agent-evidence-verify ocsf-decision`: reads a stream of OCSF API Activity decision records (AID-EMIT-1, the
  Praxis Policy Engine `ocsf-audit` sink) and reports structure, ruling consistency, fingerprint, signature and key
  binding per record, and uniqueness, chain links, gaps and opening, stream sequence and opening, and the tail over the
  stream. A member named twice is not read; the unsigned key id never chooses a key; the tail is verified only against
  an independent head. Both published signed sample records verify. A `strict` profile requires signatures, a key
  named by the signed bytes, an anchored tail, the opening and interoperable numbers. Corpus mode answers the
  `ocsf-decision/v1` suite. Page: `docs/ocsf-decision.md`.
- `agent-evidence-verify decision-record`: reads an action-binding attachment (`dps-action-binding` 0.3.0) beside its
  decision record and reports each check as its own dimension, with `not_checked`, `unavailable` and `not_supported`
  explicit and no merged pass. Every published binding case of the format reads as its expected values. A `strict`
  profile adds approver independence, one effect per request, independent identity, authority and time, the latest
  attachment and a required signature. Corpus mode answers the `decision-record/v1` suite. Page:
  `docs/decision-record.md`.
- `agent-evidence-verify-poc`: reads one artifact on stdin and prints the corpus runner's verdict line, so
  `python3 -m poc_evidence_vectors.run_vectors --verifier agent-evidence-verify-poc` runs the corpus against this
  verifier.

## 0.5.1 (2026-11-07)

README: the downloads badge links PyPI until PePy has data for the new name; no code change. The decisions the verifier returns are the same as 0.5.0.

## 0.5.0 (2026-11-06)

The distribution was published as probity-verify through 0.4.1 and is now agent-evidence-verify. This is a major
rename for consumers: the import package is now agent_evidence_verify (was probity_verify), the console script is
agent-evidence-verify (was probity-verify), and the reference verifier identifier is
https://probityai.github.io/probity/verifiers/agent-evidence-verify, minted once and frozen from this release. Receipt
schema strings, predicate URIs and the verifier-service contract string are unchanged. The code and the decisions it
returns are the same as 0.4.1 apart from the verifier identifier carried in each decision.

## 0.4.1 (2026-11-04)

This is a minor release when cut: a consumer that requires `verdict_code` to be absent from the `execution_evidence`
check, or that reads a code from it it does not know, can turn red.

- An `adversarial_execution_evidence/v1` check now reports `verdict_code` beside `codes`: one of
  `NOT_PUBLICLY_VERIFIABLE`, `LEAF_HASH_MISMATCH`, `PROOF_BROKEN`, `CLAIM_NOT_BOUND`, `SUMMARY_MISMATCH`, `MALFORMED`
  or `NOT_RECONSTRUCTIBLE`, or `null` for a clean report. A failure takes the code of its primary code; a valid report
  takes the code of its worst row tier. `probity_verify.verdict_codes` raises `UnknownCode` for a code the registry
  does not name, so a code from a newer verifier is refused, never passed. The registry and one corpus vector per code
  are in agent-evidence-vectors, `docs/reference/verifier-contract.md`.

- `audit_principal/v1`: the principal an audit record names (the user or service the agent acted for), checked offline against rows PR1 to PR11 of agent-evidence-vectors.
- `agent-evidence-vocabulary` is now `>=0.8.0,<0.10`, so the verifier installs beside vocabulary 0.9.0 as well as
  0.8.x. No identifier the verifier reads moved, and the test suite passes against both.

## 0.4.0 (2026-11-03)

The verifier now judges four corpora of agent-evidence-vectors, so the Action's reference stage can report a count
over them instead of `0 of M`. [Reference routes](docs/corpus-routes.md) states what each check means.

- `uncertain_effect/v1`: one operation whose effect may have happened after its reply was lost.
- `restoration_record/v1` and `restoration_bundle/v1`: restoration-evidence records and bundles.
- `jcs_canonical/v1`: RFC 8785 canonical bytes, and the A2A Agent Card signing input.
- `observed_effect/v1`: a signed Observed Effect record under a key the consumer pins.

An input nested too deeply to walk now raises `CaseError` on every claim type, instead of a `RecursionError` or a
verdict about its bytes.

## 0.3.0

Bundles now name the release that wrote them, and bundles written by earlier releases replay again. This is a
minor release because the bundle format changed: a bundle written by 0.3.0 carries a `bundle.json` member that
0.2.x refuses as an unlisted member, so replay a 0.3.0 bundle with 0.3.0 or later.

- `probity-bundle create` writes `bundle.json`, `{"schema_version": "probity-bundle/v1", "verifier": {"id":
  <reference verifier id>, "version": <release>}}`, in canonical JSON. Replay refuses a record that is not
  canonical, names another verifier, carries another key or does not give a release number.
- Replay still compares the bundled decision byte for byte with its own. When they differ, the refusal now says
  which case it is. Under the release that wrote the bundle it is `bundled decision differs from replay`: the
  bundle was altered. Under another release it names both releases, because an honest decision may differ
  between releases, and says to rebuild the bundle or replay it with the release that wrote it.
- A bundle written before 0.3.0 has no `bundle.json`. It replays when its decision equals this release's
  decision byte for byte in the shape a release of that time wrote: the current shape (0.2.3 and 0.2.4) or the
  shape without `reference` (0.2.2 and earlier). Every other field, verdict and reason included, must still
  match, so an altered decision is refused. 0.2.3 and 0.2.4 refused every 0.2.2 bundle with `bundled decision
  differs from replay`, the message an altered bundle gets.
- The tests replay bundles written by the published 0.2.2 and 0.2.4 releases (`tests/data/bundles/`), so the
  next change to the decision envelope fails here before it ships.

## 0.2.4 (2026-10-29)

- A reference route for the Adversarial Execution Evidence predicate, version 0.7: claim type
  `adversarial_execution_evidence/v1` recomputes a statement's verdict, failure codes, result and per-row
  evidence tiers from its own bytes, under the substrate keys the consumer pins. It reads the predicate's
  strict I-JSON wire profile and judges each statement independently. Across all 288 members of the
  `vectors` corpus of agent-evidence-vectors (suite revision 32) it reaches every declared verdict, result
  and tier column under both key policies, and a primary code the corpus declares.

## 0.2.3 (2026-10-29)

- The decision envelope gained a field. Replay compares the bundled decision byte for byte, so 0.2.3 and 0.2.4
  refuse every bundle written by 0.2.2 or earlier with `bundled decision differs from replay`, though the verdicts
  are unchanged. This changed the decision shape in a patch release; 0.3.0 replays those bundles again.
- Every decision carries `reference.verifier.id`, the URI `https://probityai.github.io/probity/verifiers/probity-verify`,
  in its JSON and as a `Reference verifier:` line in the text packet. A conformance run that records the field
  names the verifier that produced the result. The done-receipt adapter's own `verifier.id` is unchanged.
- `docs/release-manifest.json` records the release's corpus digests, one digest over every vector's expected
  decision, the verifier identifier, and the build and publish workflow files with the actions they use.
  `scripts/build-release-manifest.py --check` fails when it is stale.

## 0.2.2 (2026-10-26)

- `agent-evidence-vocabulary` is now `~=0.8.0`, the release that adds open verdict classes. No identifier
  the verifier reads moved, and the full test suite passes against it.
- An import probe (`import_side_effects`) that exited 0 no longer supports `probe_observed/v1`: it reads
  `not_established` / `probe_import_unobserved`. Its "no change seen" report comes from the candidate's own
  process, which can forge it and redirect or close the protocol descriptor, so it is not evidence of a clean
  import. A probe that saw a change still contradicts. Contracts with an import probe stop accepting honest passes
  until the grade carries an import observed from outside the candidate's process.

## 0.2.1 (2026-10-26)

- `agent-evidence-vocabulary` is now a compatible-release range (`~=0.7.0`) instead of an exact pin, so the
  verifier installs beside the other packages of the family. 0.2.0 pinned `agent-evidence-vocabulary==0.5.0`, which
  no other current release of the family could share.

- Eight more done-check vectors (32 in all): a pytest run's own test cache between two runs, an
  agent-made directory on the import path, the shadow rule without a contract, and a held-out or visible
  command stopped at its limit.

## 0.2.0 (2026-10-20)

The verifier now reads DSSE envelopes, registers itself as `probity verify`, and judges completion
("done") receipts with separate outcome and integrity verdicts.

- `probity-verify` registers the `verify` subcommand of the `probity` command, installed by the `probityai`
  package. The `probity-verify` console script and `probity verify` share one implementation.
- The verifier reads its input as a case or a DSSE envelope. For an envelope it checks canonical base64 and
  the DSSE v1 pre-authentication encoding, tries every signature under every supplied Ed25519 key, checks the
  payload type, and then decides the case on the verified payload. A bundle that wraps a done receipt gives
  the same verdict as the bare receipt, with a `dsse_envelope` check first.
- A record can earn EXTERNAL witness scope only from a verified witness co-signature (two signatures,
  checkpoint, inclusion and consistency proofs), never from its own `witness_scope` field. Witness scope terms
  come from the released `agent-evidence-vocabulary` package, and a term it does not define is refused.
- Done receipts carry separate outcome and integrity verdicts, with `claims/v2`, `completion_claim/v1` and
  `probe_observed/v1`.
- A done claim is refused on the grader's dynamic visible-test findings and on the visible-test detectors on
  the integrity axis. The task pre-flight finding is attributed to the task and never refuses.
- A claimed run matches an observed one by program and canonical arguments, so honest spellings of a sealed
  command match. A contract may seal every absolute path of one acceptance executable, and a matching run's
  writes outside the workspace are output, not an edit.
- A completion assertion is backed by the agent's own sealed runs only, so honest agents are no longer read
  as claiming completion without a run.
- Out-of-tree tampering is read from the recorded run: execution-surface mutations, pytest configuration
  above the workspace, a failed import probe, and an in-process twin that passes a failed trusted replay.
- A sealed test that was collected but did not pass is refused: a command with sealed test ids must report
  as many passes as it has ids.
- Protected paths catch ancestor rename swaps and writes to loader files.
- Command tiers, contract strength, seal gates and native files are read. A failure only on synthesized
  commands is `not_established` (`generated_heldout_failed`) rather than `contradicted`.
- A run's own `__pycache__` no longer shadows its next run, a held-out probe stopped at its limit is
  `probe_timed_out`, and a done-record origin that is not text is refused.
- Twenty-four pinned done-check vectors run through the CLI in CI.
- Python 3.11 or newer is required.

## 0.1.1 (2026-10-20)

Packaging and documentation release. No verifier behaviour and no conformance case changed. The checked
sample files ship inside the wheel and the source distribution, and the generated recipe bindings are
refreshed.

## 0.1.0

First release on PyPI: the verifier implementation and its command line.
