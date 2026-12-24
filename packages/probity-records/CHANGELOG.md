# Changelog

## 0.20.0 (2026-12-24)

- **A sealed value with no subject reads `opened`, no longer `erased`.** A value with every field kept in clear (its
  schema seals none, or the sealed fields are absent, or null with no key given) has no handles. Given a key store,
  `verify_journal` and `sealed.open_values` in 0.19.0 reported such a value as `erased` although no erase line named
  it, and `open_values` returned nothing for it. Both now read it as `opened`, and `open_values` returns its fields.
  Nothing written changes: a value `seal_value` made under 0.19.0 reads `opened` after the upgrade.
- **A sealed block that cannot be read back whole is refused by name.** `seal` writes none of these blocks; a key holder
  could sign one by hand. A block with both `a` and `a.b`, with no `schema`, or with an approver index of some thousand
  digits raised an error that is not `EnvelopeError`, so a single such line left `verify_journal` with no sealed report
  for the whole journal. Where `a` was an object, `open_sealed` returned one of the two signed values and dropped the
  other without a word, and a field its own ciphertext left out was dropped the same way. They are now
  `field_inside_field`, `schema_malformed`, `roles_malformed` and `ciphertext_field_missing` (`block:<code>` or
  `open:<code>` for a sealed value), and the journal's other lines keep their report. `open_sealed` also refuses kept
  values that are not the block's kept fields (`kept_mismatch`).
- **`seal` refuses a member whose own name holds a dot.** Under a rule for `a.b`, a record with a member itself named
  `a.b` was sealed with a null value, or, beside an object `a` that has a `b`, with the value of `b` in both places, so
  the other value was lost without a word. It is now `field_undeclared`. A child with an empty name (`a.`) reads back as
  that child, where it took the place of `a`.
- **A log record that OTLP/JSON does not write is refused as `record_malformed`.** `otel.verify_stream` read an
  `intValue` with `int()` and a `boolValue` with `bool()`, so `"1_0"` or `10.4` in place of a signed 10, and `"false"`
  in place of a signed true, still verified, and a number of thousands of digits or an attribute with no key ended the
  whole report in an exception. Such a record is now refused by name and the others keep their verdict.
  `from_otlp_record` raises `ValueError` for it.
- **A key document's `notAfter` is an RFC 3339 instant only.** `2027-W01-1T00:00:00Z`, the basic format and a space
  before the time are `domain_document_malformed`.
- **A name, id or digest that ends in a newline is refused.** Four patterns in `registry` used `$`, which also matches
  before a final newline. `domain_name` accepted `acme\n.example`, and `verify_entry` read a leaf whose `canonicalId`,
  label or `validation.digest` ended in one. Each is now refused with the code the value already had.
- **Every refusal survives copy and pickle.** `SealedValueRefused`, `ErasureRefused` and `JsonRefused` repeated their
  prefix in a copy's message, and `SshAgentRefused` and `WitnessRefused` could not be rebuilt, so one raised in a
  worker of a process pool broke the pool. Each now crosses as itself, with its attributes and notes, and so do the
  journal's three refusals when a caller added an attribute.
  `SshAgentRefused` has a `detail` member.
- **Breaking: a `regex` constraint is an I-Regexp (RFC 9485), read by one matcher written in both readers.** It ran on
  Python's `re` in one reader and on JavaScript's `RegExp` in the other, which differ on `.`, `\d`, `$` and characters
  past U+FFFF, and which a crafted pattern could hold for a very long time. `iregexp.py` and its twin `iregexp.ts` match
  in time linear in the value, with Unicode categories pinned to Unicode 18.0.0. A pattern outside the grammar or the
  limits is `constraint_regex_invalid`; a value that costs more than the work budget, or holds a lone surrogate, is
  undecided, so the call is refused, under `not` too. **Upgrade both readers together, and run `iregexp.problem` over
  every pattern in an issued grant**: a grant that carries a refused form is now refused whole and has to be issued
  again. Refused forms include every escape I-Regexp lacks (`\d`, `\w`, `\s`, `\b`, `\/`, `\$`, `\x41` and their like);
  `(?:...)`, named groups, lookaround, flags and back references; lazy and possessive repeats, `{,n}` and a repeat past
  1000; a bare `]`, `{` or `}`; and a bare `^` or `$`. RFC 9485 reads those last two as ordinary characters, which would
  have turned `not ^rm .*$` from a refusal of `rm -rf /` into an allow, so they are refused instead: a match is always
  of the whole value, so drop them, or write `\^` and `[$]` for the characters. **Some patterns are read differently and
  not refused; check them under `not`, where a value that no longer matches is admitted.** In the Python reader `.` no
  longer matches a carriage return, so `not .*rm.*` admits a value where `rm` follows one; write `(.|\r|\n)*` for any
  text. In the TypeScript reader `.` now matches U+2028 and U+2029, a character past U+FFFF is one character and not
  two, and `\p{L}` is a property and not the text `p{L}`; the Python reader already read the first two so. Shared
  vectors: `regex.json` is new, as are `GBR1` to `GBR5` in `grant_bodies.json` and the `GCR` cases in
  `grant_calls.json`; a second reader must learn all three.
- **The clock tripwire finds its exemption file from the project's pytest configuration.** The plugin registers an ini
  key, `clock_exempt`, naming the exemption file relative to the ini file, so every runner of a suite (CI, a developer,
  a batch job, a child pytest) loads the same file. `PROBITY_CLOCK_EXEMPT` still overrides it. A file named either way
  that does not exist is a usage error rather than an empty set, and the report header names the file and its entry
  count.
- **The logging record stamp is recognised by its frame chain, not by a name.** The tripwire passes the
  `time.time_ns` (`time.time` on 3.12) read of `LogRecord.__init__` only when the reading frame and its two callers run
  the code objects of `LogRecord.__init__`, `Logger.makeRecord` and `Logger._log` with the `logging` module's own
  globals, all captured at install and compared by identity. A user-built record, a Python record factory, a subclass
  that adds a frame, a reloaded or patched `logging` and any other clock function from the stamp frame are still
  reads, so a suite that logs no longer needs an exemption that names `logging`.
  `scripts/record_logrecord_census.py` records every read `logging` makes while a real suite runs, and the tests hold
  the rule's verdict on each to its frames' names.

## 0.19.0 (2026-12-21)

Version 0.18.0 was never published; its changes, listed under 0.18.0 below, ship in this release with the changes here.

- **A subject is erased inside the signed journal.** `Journal.erase` appends the caller's signed statement as an erase line whose reserved member `erases` names the handles and the key store's provenance; the line is durable before any key is destroyed, a failed destroy is returned in `Erasure.incomplete` and `Journal.finish_erasures` rolls it forward, destroying keys only for erase lines whose signature verifies under the journal's writer key (others are listed in `Erasure.refused`). A short write of a journal or key-file line now raises instead of returning, and a journal or key file the writer creates has its directory synced. Refusals raise `ErasureRefused` (registered code `erasure_refused`) with nothing written. The writer refuses a line whose `erases` member is malformed or names an erased handle as `journal_line_unreadable` with reason `erases`, and refuses a value under an erased handle (`subject_erased`). `verify_journal` reports the subject statuses `erased`, `erase_declared`, `erase_unverified` and `erasure_incomplete` (registered code `erasure_incomplete`) and the value statuses `erased` and `partly_erased`; a subject reads erased only from a verified erase line and a key the store answers destroyed. See docs/erasure.md.
- **A signing key held in ssh-agent.** `SshAgentKey(public, socket=None, timeout=10.0, clock=SystemClock())` signs
  through an ssh-agent (RFC 9987) with a plain `ssh-ed25519` key the caller pins, as an `Ed25519PublicKey` or one
  OpenSSH public key line; the signature is the key's RFC 8032 Ed25519 signature, so every verifier accepts it
  unchanged. Every other key type is refused before anything is sent, each answer is checked in a fixed order and
  verified under the pin, one deadline from the injected clock bounds each call, and provenance names only the key's
  SHA256 fingerprint. Every refusal is `SshAgentRefused` (a `SigningError`, code `SSH_AGENT_REFUSED`) naming one of
  eight reasons. `vectors/ssh_agent/` holds a sign request vector and a real OpenSSH agent's answers for every record
  of the shared authority and exception vectors. See the ssh-agent section of `docs/key-custody.md`.
- **A journal line is admitted before the cached head moves past it.** The head cache moved its read position past a line before parsing it, so after a line it could not read, a retry read nothing new: `head()` returned the line before it and a conditional `append` against that stale head wrote a line chained past the unreadable one. Now a whole line must parse as a statement with a predicate, carry the exact `seq` one more than the head's and the head's digest as `prev`; the first line that does not is refused by `head`, `append`, `gap` and `checkpoint` with `JournalLineUnreadable` (registered code `journal_line_unreadable`) and by `witness.LagGate` with the code, on every call until the bytes are resolved, and nothing is written or cut. Behaviour change: a journal holding such a line, which used to be appended after, now refuses until the line is moved aside. A file replaced or cut under an instance is read again from its start; `checkpoint`, `gap` and the lag gate read the head under the journal lock (`gap` judges `afterSeq` there); and a statement no reader would admit is refused before the lock is taken with `JournalAppendInadmissible` (registered code `journal_append_inadmissible`), as is a line whose signed envelope passes the reader's byte limit, before it is written. `Journal._tail` is removed.
- **A journal append can require the head it expects.** `Journal.append(..., expect_head=)` takes a line digest or a
  `seq` and appends only when the journal's head equals it, compared under the journal's file lock after the head is
  refreshed from disk; otherwise it raises `JournalHeadMismatch` (registered code `journal_head_mismatch`), whose
  `head` names the head found, and writes nothing. Of several writers in several processes that expect one head,
  exactly one appends. `Journal.head()` returns that head as `JournalHead(seq, digest)`. A torn tail is cut and
  recorded first, as on every append, so a conditional append that meets one is refused with the new head. An
  expectation that is neither 64 lower-case hex nor an int of at least 0 (never a bool) is refused with the registered
  code `journal_expect_head_invalid` (a `ValueError` or `TypeError` whose message starts with it) before the lock file
  is opened, so it creates no journal file and no lock file. A seq of any length is refused as `JournalHeadMismatch`:
  its message shows a long int by its first digits and digit count, never converting past Python's int-to-str limit,
  and the exception survives pickle and copy, so a refusal raised in a process pool reaches its caller as itself.
- **The verify report names who signed each line.** `verify_journal` returns `signers`, one entry per line in order,
  `{"line": n, "signer": {"keyId", "rootKeyId", "delegation"}}`: the key whose signature verified the line (found by
  the signature check, never read from the envelope's unsigned `keyid`), the pinned root it rests on, and for a session
  key the certificate's root, scope and half-open window. A line no accepted key verifies has `"signer": null`.
  `check_signed_record` returns the same `signer` member (null when no accepted key verified the envelope), from one
  function, `authority.signer_report`. Once a key verified the signature both readers name it, whatever follows: a
  payload that is not admitted JSON (`jcs_refused:<defect>` in both), a check that raised (`record_check_raised`), or a
  refused certificate beside the record, which adds no key and is reported (`record_delegation_invalid`) but hides no
  signer that a pinned root or an accepted certificate vouches for. A caller can now compare the actor a record claims with the key
  that signed it. Shared vectors: every case of `authority.json`, `exceptions.json` and `authority_fuzz.json` carries
  `expected.signer`; a second reader that reports a signer must name the same one, and one that does not still
  compares decision, reason and problems as before. A signed statement the I-JSON profile refuses is now named by its
  defect in `check_signed_record` too (`jcs_refused:<defect>`, as the journal reports the line); it was
  `record_statement_malformed`, so vector `EX21` (an integer past 2**53) reads `jcs_refused:UnsafeInteger`.
- **A window key no longer mints accepted stamps after its window ends.** `stamp.verify_stamp_in_window` checked only
  the stamp's own `created` against the window certificate's [notBefore, notAfter). The signer picks `created`, so a
  key kept past its window could backdate a stamp to the window's last second with a 300 s lifetime, and that stamp
  was accepted for up to 300 s after notAfter. The verifier's own time is the one time it knows the stamp existed at,
  so the check now also requires that time to fall in the window: a stamp read at or after notAfter is refused with
  `stamp_window_outside`, whatever its `created` and `expires` say, and a stamp read before notBefore is refused with
  the same code rather than `stamp_not_yet_valid`. Verdicts change for existing stamps: one signed in a window whose
  `expires` runs past notAfter was accepted until `expires` and is now refused from notAfter on. The registered
  meaning of `stamp_window_outside` now covers both times. The window checks run before the signature and lifetime
  checks, so a stamp read after its window now answers `stamp_window_outside` where it used to answer
  `stamp_expired`, `stamp_forged` or another later check, and counts of those codes move. A `now` that is not an
  `int` (a float such as `time.time() * 1e9`, or a bool) now raises `TypeError` instead of being compared. The
  TypeScript reader has no window reader, so it is unchanged.
- **A `cidr` constraint judges an IPv6 address that carries an IPv4 address as that IPv4 address.** An address in
  `::ffff:0:0/96` (IPv4-mapped), `::/96` (IPv4-compatible, `::` and `::1` excepted) or `64:ff9b::/96` (NAT64) names
  the IPv4 host in its last 32 bits, and a dual-stack or translating consumer connects to that host. It was judged
  only as an IPv6 address, so `not cidr 10.0.0.0/8` admitted `::ffff:10.1.2.3`, `::10.1.2.3` and `64:ff9b::a01:203`.
  An address is now inside a network when any spelling of its host is (`addresses.in_network`, and `inNetwork` in
  the TypeScript twin), for `cidr` and `not cidr` alike: `::ffff:10.1.2.3` is inside `10.0.0.0/8`, and `10.1.2.3` is
  inside `::ffff:a00:0/104`. Narrowing compares what each network admits, so `::ffff:a00:0/104` now narrows
  `10.0.0.0/8` and the reverse, and a network that holds an IPv6-only address never narrows an IPv4 one. Shared
  vector CV3 changes with it: `::ffff:10.1.2.3` is inside `10.0.0.0/8`; CV17 and CV18 pin `not cidr` over each
  embedded form and an IPv4 value inside an IPv6 network. Any other form is still judged as plain IPv6:
  `64:ff9b:1::/48` and other operator NAT64 prefixes, 6to4, Teredo and `::ffff:0:0:0/96`. A grant on a network that
  translates under its own prefix must refuse that prefix by name (`not cidr <prefix>`). Verdicts on existing
  journals change: a line under `not cidr` that passed with an embedded form, or with an IPv4 value against an IPv6
  network that carries it, now fails, and a `cidr` line that failed with one now passes: `not cidr ::/0` and
  `not cidr ::ffff:0:0/96` now refuse `10.1.2.3`, and `cidr ::ffff:a00:0/104` now admits it.
- **Breaking: `verify_anchored` takes a required keyword `now`; an anchor verifies nothing before its window opens,
  and `notBefore` is no longer read as proven.** Existing calls raise `TypeError` until they pass `now=` (whole
  seconds since the Unix epoch, for example `clock.now() // NS_PER_S`); a `now` that is not an `int` from 0 to
  253402300799 (a float, a bool, None, or a clock read in milliseconds or nanoseconds) raises `ValueError`.
  `trust_bundle.verify_anchored` compared `notBefore` with the witnessed bound, which bounds the signing time from
  above only, so a bound at or after `notBefore` was read as proof the statement was signed inside the window, and an
  `active` anchor with no `notAfter` and no bound skipped `notBefore` entirely. Nothing the verifier holds bounds the
  signing time from below, so `notBefore` now only refuses: a `now` before `notBefore` is refused as
  `anchor_signed_outside_window`, as a witnessed bound before it already was, whatever the anchor's status or
  `notAfter`, with no skew allowance. Verdicts change: a statement under a pinned anchor whose window has not opened
  was accepted and is now refused. An accepted statement is still
  never shown to have been signed at or after `notBefore`: one signed before the window and presented with a later
  head of the same log verifies, and the docs and the verdict now say so. The registered meaning of
  `anchor_signed_outside_window` now covers the verifier's clock. No shared vector covers anchors. See
  `docs/trust-bundle.md`.
- **The offline renewal check binds each request to the key current at its counter.** `verify_chain` and
  `fork_proven` checked a request under every certified key whose window covered the request's own `issuedAt`, so a
  key retired by a rotation could keep extending the chain, and a successor could sign a request from before its own
  rotation, with no fork reported. Request n now verifies only under the key certified at the greatest counter below
  n, and on the chain only under the successor the last rotation request named; a retired key is refused even when
  the successor's certificate is withheld (`renewal_signature_unverified`). A successor certified at a counter whose
  request on the chain named another successor, or none, is reported as a `Fork` of that request and that certificate.
  One successor key certified twice at its counter verifies whichever certificate comes first. A request whose counter
  is not one more than its predecessor's is `renewal_counter_gap` even when its `previous` has another child, where it
  was reported as a `Fork`, and `fork_proven` raises `renewal_counter_gap` for two requests on one `previous` with
  different counters. Such an error from `verify_chain` does not mean no fork exists: `fork_proven` on the real pair
  still reports it. `fork_proven` binds a request only to the certificates it is given, so its caller passes every
  certificate of the instance.
- **A permit id or reason that is not text is refused by name, never by a check that raises.** A tool-call record's
  `permitId` or `reason` that was a list or an object reached a set or a map in the journal reader (the budget count,
  the run-level rules, the authority check), which raised, and the line or the whole run was refused as
  `record_check_raised:TypeError`; a number or a missing permit id on an intent with no effect raised the same way
  when the open intent was named. `verify_journal` and `check_signed_record` now check both members where they first
  read the record, and refuse one that is neither text nor null with the new code `record_member_invalid:permitId` or
  `record_member_invalid:reason`; the record is then left out of the run's statements, as a malformed statement is.
  The TypeScript `verifyJournal` gives the same refusal, now also refuses a statement or predicate that is not an
  object (`record_statement_malformed`), and keys a permit as Python does, so a missing permit id and a null one are
  the same permit in both readers. An intent with no permit names its open intent `null` in both. In the Python
  reader, a reconciled retry whose `context` or `reconciliation` is not an object is
  `reconciled_retry_without_final_absent_answer` instead of `record_check_raised:AttributeError`; the TypeScript
  reader has no retry rules, so this sentence does not apply to it. A tool-call statement with no `predicate` member
  is refused as `record_statement_malformed` in both readers, where Python raised `record_check_raised:KeyError` for
  the run and TypeScript threw out of `verifyJournal`. A statement whose `predicateType` is not text no longer throws
  out of the TypeScript reader (`sameIdentifier` is false when either side is not text), and both readers give it the
  same verdict. Verdicts change: `check_signed_record` allowed a grant record whose permit id was a list or a number,
  and now denies it. Shared vectors: RV6 to RV12 in `received.json` are new; AF0272, AF0303 and AF0408 in
  `authority_fuzz.json` now deny with `record_member_invalid:permitId`.
- **An honest DPoP record of the earlier form is no longer refused after a held journal write.** A possession record
  `{iat, jkt, jti, method}` carries no `checked`, so the call-site check (`authority._iat_problem`, TypeScript
  `iatProblem`) judged it by `|iat - at| <= skew`, and a write held past the skew by the lock or a second writer whose
  clock runs ahead refused an honest record. Such a move puts `at` at or after the check, so `at` bounds the check
  from above only: the form is now refused iff `iat - at > skew`. A replayed proof is still found by
  `duplicate_proofs`, which reads no clock. This supersedes the residual an earlier entry below named for this form.
  Two limits remain. A wall clock stepped back between the check and the write past every `at` in the file, or a
  journal clock that lags the check's, puts `at` before the check, so an honest proof whose `iat` the check admitted
  ahead of it is still refused once `iat - at > skew` (a false refusal, which fails closed). And for this form the
  auditor's pinned skew is no longer enforced on the stale side: a gateway that ran a wider skew or skipped its stale
  check is not detected offline. Verdicts change for existing journals: a line of this form whose `iat` lies more
  than the skew before its `at` was refused and is now allowed. Shared vectors: GV35 is now an earlier-form proof
  made 121 s after its record's `at` (refused), GV53 an honest earlier-form record held an hour (held) and GV54 an
  earlier-form proof made an hour before its record's `at` beside a second proof (held, not a replay); RT13 (iat
  121 s before `at`) is now allowed and AF0072 and AF0528 lose their `possession_iat_outside_skew` problem; RT16
  (121 s after) is still refused. The registered meaning of `possession_iat_outside_skew` now covers both forms.
- **`identity-vectors --check` compares each vector whole and requires every vector.** It compared only `id` and
  `expected`, so a copy whose inputs (`jwks`, `tokens`, `pins`, `at` and the rest) were changed with `expected` kept
  passed, and so did `[]` or any subset. Each vector is now compared whole with the recomputed vector of its id, and
  every recomputed vector the file lacks is named in `differ`. The comparison is of canonical JSON text, so `false` in
  place of `0` or `true` in place of `1` differs, and a repeated id is named even when both copies are whole. A file
  that is missing or is not admitted JSON prints one line, `{"differ": [...every id], "error":
  "vectors_unreadable:..."}`, and exits 1 instead of a traceback. The `records-identity` CI job also checks a copy with
  an altered input and an empty file.
- **The AI Passport verifier reports the signer's stake.** A `stake` step between `members` and `validity` derives
  whether the issuer that signed a Passport vouches for its own subject (`self`), for a subject of a party it has a
  commercial stake with (`partner`), or has no stake (`none`), from the vendor references the Passport names and the
  relying party's configuration (`IssuerAnchor.entity`, `Anchors.stake`, a `StakeTable`); anything else is
  `undetermined`. `Verdict.signer_stake` carries it. A declared `business_context.signer_stake` the derivation does not
  give, and a stake above `verify(..., max_signer_stake=...)`, are rejected with four `passport_signer_stake_*` codes.
  With no bound and no declared value every verdict is unchanged. See `docs/ai-passport-signer-stake.md`.
- **Breaking: `granted_successor` takes the signed grant and verifies it.** It took a grant body and checked its
  shape, its binding to the request (`requestDigest`, `instance`, `counter`) and the certificate inside, but not the
  grant's own signature, so the binding was only as strong as the caller's earlier `open_grant` call: a body nobody
  signed, signed by an unpinned key, or edited after signing to name another request was accepted. It is now
  `granted_successor(signed_grant, request, roots)`, opens the `{body, sig}` record under the roots as `open_grant`
  does, and returns `(body, certificate)`, the certificate `None` for a plain renewal. Read the lease and epoch from
  that body, a deep copy that a later change to the caller's input cannot alter (`open_grant` and the other openers
  now copy the same way). Passing a bare body, as before, is refused with `renewal_record_malformed`; a grant no
  pinned root signed is `renewal_signature_unverified`, and one a pinned root signed whose `authority` names another
  key is `renewal_authority_mismatch`. The signature is changed in place rather than beside a new function so that no
  call that skips the grant's signature remains.
- **Received JSON is read under the I-JSON profile (RFC 7493) by default, in both twins.** `admitted_loads` and the
  TypeScript `parseReceived` refuse a number whose value has magnitude 2**53 or more as `jcs_refused:UnsafeInteger`
  (a fraction such as `9007199254740991.5`, which parses to 2**53, included), and a Unicode noncharacter as
  `jcs_refused:StringNotScalar`; `canonical`, the TypeScript `canonicalBytes` and the journal writer print neither.
  RFC 8785 prints every number as a double, so 2**53 and 2**53 + 1 had one canonical form and a signature over one held
  for the other. Writers should put such a value, and every decimal amount, in a string. A statement whose signature
  holds but whose bytes fall outside the profile is `record_statement_malformed` (it was
  `exception_malformed:canonical` for an exception allow), and an overflowing number such as `1E400` is now
  `UnsafeInteger` rather than `NonFiniteNumber`. Breaking: a journal, record, checkpoint or revocation list written before
  this change that holds such a number or character (a noncharacter in a revocation entry's `reason`, say) no longer
  verifies, in both twins. `admitted_loads(raw, i_json=False)` and
  `parseReceived(raw, { iJson: false })` read the bytes for a caller that handles them itself; no verifier, export or
  CLI offers that option, and the TypeScript `jcs` command, which canonicalizes Agent Cards, stays plain RFC 8785.
  Shared vectors: CV15, CV17, CV19 and the new RV13 to RV15 are refused under the profile; MA13,
  the approver-shapes issuer rows and r7 N3 compare `1e15` with `10**15`, inside it; EX21 is
  `record_statement_malformed`.
- **The clock tripwire judges a time function by the time it is given.** `time.strftime(fmt, t)`, `time.asctime(t)`,
  `time.gmtime(secs)`, `time.localtime(secs)` and `time.ctime(secs)` format or convert the time they are handed and
  read no clock, so the tripwire no longer refuses them; with the time left out, passed as None, or spread through
  `f(*args)` where the count cannot be read, they are still a read. This ends a false `WallClockUse` from
  `datetime.strptime`, `calendar.day_abbr` and `date.strftime`, which format fixed dates through `time.strftime`
  (on Python 3.14 the first `strptime` of a process tripped it). The lint and the tripwire share one table,
  `clock_lint.TIME_ARGUMENT`, and the lint now also refuses a literal None or a spread argument in the time position.
- **The `records-identity` action installs only hash-pinned files.** It installed the package with a plain
  `pip install`, so the build backend and every dependency (`cryptography`, `jcs-admit`, `agent-evidence-verify`,
  `agent-evidence-vectors`, `cel-expr-python`) resolved at run time to whatever the index served inside the declared
  ranges. It now installs wheels from `actions/records-identity/requirements.txt`, exported from this package's
  `uv.lock`, and `setuptools` from `build-requirements.txt`, both with `--require-hashes`, then builds the shipped
  source with `--no-deps --no-build-isolation --no-index`. pip runs `--isolated` with no inherited `PYTHONPATH`, and
  `pip check` then holds the installed set to the package metadata. The docs example pins `actions/checkout` and
  `actions/setup-python` by commit.
- **A revocation reader follows one pinned chain and judges a signed head of it.** This breaks 0.x callers on purpose:
  a reader that was never told which chain it follows fails at start instead of following whichever chain it meets
  first.
  - `RevocationState` is keyword-only and takes `list_id` with no default (`TypeError` when absent or not a str,
    `ValueError` outside the listId form); `from_lists(lists, roots, *, list_id)`. A list of any other chain, the first
    one included, is `revocation_list_other_chain`, compared byte for byte. The audit's trust document carries the pin
    as `revocations.listId`, and a document without one is refused, by the TypeScript `verifyJournal` too.
  - `predicate/v2/revocation-head`: `sign_revocation_head`, `parse_revocation_head`, `verify_revocation_head`,
    `head_digest`, `RevocationState.currency(head, HighWater)` and `currency_at(head, now_ns)` returning a
    `HeadCurrency` of current, behind, stale, fork, expired, other_chain or unverified, in one order of checks
    (`docs/revocation-head.md`). Nine `revocation_head_*` codes under `revocation.head`, and `unknown_revocation_kind`
    under `revocation.query`. The TypeScript twin verifies heads (`revocationCurrencyAt`) and signs none.
  - A `seq` whose received bytes spell a float (`2.0`, `2e0`) is shape in a head and in a list, in both readers, and a
    head signed for less than the reader window expires at its own `nextUpdate`.
  - Shared vectors: `listId` on every `revocation.json` row, RL53 to RL56, `revocation_head.json` (RH01 to RH64, each row
    with the head digest the Python reader computes) and `revocation_query.json` (RQ01 to RQ07).
- **`same_identifier` is false unless both sides are text.** The Python helper, here and in its byte-identical copies
  in agent-evidence-verify, agent-evidence-observer and probity-effects, called two equal non-strings such as `None`
  and `None`, or `7` and `7`, the same identifier; the TypeScript `sameIdentifier` now refuses them, and this keeps
  the twins in step. Every caller compares text with text, so no verdict moves.
- **Two refusal meanings read more exactly.** `credential_header_repeated` now says the gateway holds the repeated
  header back as a credential, proof or stamp, which is what the guard checks (it also covers `Cookie`, `X-Api-Key`
  and the client's stamp fields, from which the gateway reads no credential). `peer_forwarded_wrong_credentials`
  now says it also covers a credential line outside printable ASCII and HTAB, which no signer signs, so a header
  presented with one was signed over other lines. Only the `meaning` text changes; no code, check or URI changes.
- **A received value that is not a string is refused, never looked up in a set.** A list or an object is unhashable,
  so a set lookup raised `TypeError` instead of a refusal. `verify_anchored` refuses a `predicateType` that is not a
  string as `anchor_predicate_not_authorized`, as any other type the anchor may not sign is. In the authority registry
  a listing whose `component_kind`, or a withdrawal whose `reason`, is not a string is `registry_statement_malformed`
  and has no effect; before, one such leaf, by any key and checked before any signature, made `read_listing`, `replay`
  and `verify` raise for every listing in the log (vectors REG-38 and REG-39). `witness.verify_inclusion` returns
  False for a proof that is not a list or tuple of 32-byte hashes (`bytes` or `bytearray`; an iterator is refused),
  so a `WitnessedTime` whose `proof` is None, a str or a list of str gives no witnessed bound instead of raising out
  of `verify_anchored`.
- **The `agent-evidence-vectors` range now admits 0.41.** The pin was `>=0.38.0,<0.41`, which excluded the latest release; the range is `>=0.38.0,<0.42`. Release 0.41.0 adds one case to the `scitt-cose-carriage-conformance` corpus and changes none.

## 0.18.0 (2026-12-08)

This is a minor release: a caller that declared one of the codes below unregistered now finds it registered, and a
subpath constraint refuses paths it admitted before.

- **Seventeen refusal codes of the gateway's token authority, admission stages and approver sign-in are registered.**
  Under `identity.principals`: `principal_issuer_not_delegation` (a one-token request presents a token from an issuer
  the tenant does not pin as a delegation issuer), `token_authorization_details_invalid` (the token's
  `authorization_details` is not exactly one `probity_tools` entry over a valid tool map, or a delegated token carries
  none), and the five refusals of a delegated token's own claims, `token_dlg_invalid`, `token_chain_mismatch`,
  `token_claims_invalid`, `token_cnf_invalid` and `token_act_invalid`. Under a new check, `gateway.admission`, the
  refusals of the gateway's admission stages: `token_tools_refused`, `token_tools_not_read` and
  `token_tools_unevaluable` (the tool bound a token carries), `binding_not_proven` and `arguments_not_bound` (the
  possession binding), `standing_grant_refused` and `approval_unavailable`. Under a new check, `approval.approver`,
  `approver_not_authenticated`; under `approval.oidc`, `oidc_code_rejected` and `token_outside_validity`. A gateway
  already answered each of them; each is now registered, and the tests pin every meaning word for word. No code that
  0.17.0 registered changes.
- **A subpath constraint refuses a path holding a control character or white space, in both languages.**
  `constraints._check_subpath` and the TypeScript twin's `subpathOk` refused only a NUL byte, so a path with a
  trailing space, a tab, a line break or a no-break space was judged by its normal form and admitted under the root,
  though a tool that trims, splits or prints the path may read another path. A path is now a slash followed by no C0
  or C1 control, DEL, or character a platform's trim or split reads as white space (Unicode White_Space and U+FEFF),
  stated by the new `grammar/subpath.json` as code points (`constraints.SUBPATH`, TypeScript `SUBPATH`), never by
  `str.isspace` or `\s`, which each draw the set differently. Such a path no longer satisfies the constraint, and a
  child subpath constraint whose root holds one no longer narrows its parent; no path refused before is now admitted.
  `tests/test_constraint_subpath.py` checks every code point after the slash, inside a segment and at the end, a
  property over generated paths, and both readers on more than 50,000 generated values and every narrowing pair. The
  TypeScript verifier `@probityai/records-verify` 0.3.0 carries the same rule.
- **The possession change below ships in this release.** It was listed under 0.17.0, but the 0.17.0 release was built
  before it landed, so 0.18.0 is the first release that carries it.

- **Possession proofs name their binding profile; RFC 9421 signatures and a replica-bound server nonce join DPoP.**
  This is a minor release: readers older than it refuse the new possession records (`possession_record_malformed`),
  so readers ship before any producer writes them.
  - `server_nonce.ReplicaNonce`: a server nonce bound to the issuing server and replica (RFC 9449 sections 8 and 9),
    checked with no shared state; `check_dpop`, `check_possession` and `verify_request` take `nonce=`. Seven
    `possession_nonce_*` codes.
  - `possession.check_message_signature`: an RFC 9421 message signature labelled `pop` over the method, target URI,
    authority, RFC 9530 content digest and Authorization field, Ed25519 or ECDSA P-256, at most 15 seconds, checked
    with the holder key the verifier holds. `check_possession` takes `signature_headers=` and `signature_jwk=`,
    `verify_request` takes `holder_jwk=`, and a request with both proof forms is `possession_proof_ambiguous`.
    Sixteen codes.
  - One clock per verdict. A DPoP or signature possession record now carries `checked`, the whole second of the
    verifier's clock its online check compared the proof with (a record contract change: a profile-named record
    without an exact integer `checked` is `possession_record_malformed`). `possession.admit_window` (TypeScript
    `admitWindow`) gives the exact online bounds: `created - 5` to `created + 14` for a `pop` signature, whatever
    skew the auditor pins, and `iat - skew` to `iat + skew` for DPoP. The call-site check admits a record iff its
    `checked` lies inside that window; it no longer reads the journal's `at`, which orders the chain and dates
    nothing about a proof, so a held write, a second writer whose clock runs ahead or a wall-clock step back never
    refuses an honest record. `duplicate_proofs` reads no clock: each spend occupies its own window plus
    `REPLAY_GRACE`, read from the signed `iat`, and a record is a replay when the earliest earlier spend of the same
    proof (key, method and `iat`) names another permit, or, for a proof never spent before, when the earliest earlier
    spend of the same key whose window meets its own does, on any reason or decision path. The memory finds every
    second spend of one proof by itself; the window audits each record. `*_proof_use_time_invalid` is no longer
    emitted. Two bounds are named: a short-lived signature checked after its own `expires` is not refused offline (the
    record carries no `expires`), and a nonce or `jti` reused with a new `iat` whose window meets the first is reported
    as a replay. A spend whose `permitId` is neither text nor null is `dpop_proof_permit_invalid` or
    `httpsig_proof_permit_invalid` (new codes): the two readers compare no other JSON type alike. The auditor's skew
    (`Trust.possession_skew_seconds`, TypeScript `possessionSkewSeconds`) is a whole number of seconds from 0 to
    2**53 - 1 at every entry (`possession.skew_problem`, TypeScript `skewProblem`); a negative skew, which would invert
    every window and blind the memory, a boolean, a fraction or a larger number is `TypeError`, and the TypeScript
    `verifyJournal` now refuses such a trust document before it reads a line. The one residual: a record in the earlier DPoP form `{iat, jkt, jti, method}` carries no `checked` and
    keeps the rule `|iat - at| <= skew`, so an honest record of that form held more than the skew is still refused;
    a later release retires the form.
  - Every possession record names its `binding` (`BINDING_PROFILES`) and a DPoP or signature record its `freshness`;
    `possession_label` prints them. `admit=` (default `ARGUMENTS_BOUND`) replaces `require_content_binding` on
    `check_dpop`, `check_possession` and `verify_request`; `possession_binding_invalid` and
    `possession_binding_not_admitted` are new. Records written before this release are read as "holder-bound,
    binding not recorded".
  - The TypeScript verifier gives the same answers, and now applies the call-site freshness check to a possession
    record. The shared vectors gain VN1 to VN15, VH1 to VH22, VP1 to VP7 and GV31 to GV52 (GV43 removed: its case
    is GV46). Every grants.json row gains `possessionLabels`, the printed label of each authorize line's record by
    line number (null for a record no reader admits), derived and compared by both readers.

## 0.17.0 (2026-12-06)

- **Eighty refusal codes of the runtime's gates are registered.** The gateway's identity gate (twenty-two codes
  under `identity.principals`: the instance certificate and its session, the agent's registry entry, the sponsor and
  the standing grant, the strict profile's act chain, the one-token and two-token presentations), its window permits
  and their store (nine under `mesh.permit`), its stamp (`stamp_no_sponsor`, `stamp_no_window_key`,
  `stamp_sponsor_replaced`) and its revocation gate (`credential_rotated`, `revocation_unevaluable` under
  `mesh.revocation`). Eight new checks: `revocation.rotation` holds the ten refusals of a signed rotation notice and
  of a served rotation chain; `mesh.tool` holds `data_rooted` and `screen_held`; `mesh.provenance` holds
  `call_not_derived`; `mesh.write` holds the three refusals of a write whose key the run's key binding does not bind
  to the writer, and `store_name_not_canonical` for a store name the journal cannot state exactly; `mesh.read` holds
  the five refusals of a value read back from a shared store; `rail.revoke` holds the seven refusals of the adapter
  that carries an on-chain revoke and labels it; `rail.stablecoin` holds the six refusals of the spend side of an
  on-chain allowance; `rail.card` holds the nine refusals of the card authorization and capture proxy.
  `session_model_changed` names both readers that refuse it: the identity gate and the lifecycle authority. Three
  registered codes gain more refusing readers and keep their check, with a meaning that names every reader:
  `principals_missing` names five (the decision record writer and reader, the gateway's call stage, the
  deferred-work dispatch and the mesh write gate), `principals_differ_from_permit` gains the mesh write gate and
  `authority_chain_violation` the tool gate. A reason a chain's contract writes in a transaction receipt is not a
  refusal code and is not registered, so `amount_invalid` and `recipient_not_allowed` state only the rail's refusal
  before it submits. The tests pin the meanings of the eighty codes and of the three widened ones word for word.
- **Instance renewal requests and grants are version 2, and the authority's refusal is a published record.** A
  request (`instance-renewal/v2`) and a grant (`instance-renewal-grant/v2`) now carry the acknowledgement `epoch`, and
  sign under new domain tags. Version 1, written by 0.13.0 to 0.16.0, had no `epoch`; it is not read by this release,
  and 0.16.0 stays the reader of version 1 records. Every renewal reader reads `type` before the member set and the
  body before its signature, so a record of another version is refused as the wrong type
  (`renewal_request_type_invalid`, `renewal_grant_type_invalid`), never as tampered members. The new
  `instance-renewal-refusal/v1` record carries one of a closed set of codes, registered under `lifecycle.authority`:
  five `DEAD_CODES` that make the named request dead and ten `STOP_CODES` that stop the instance. `verify_chain` and
  `fork_proven` take the refusals and set a dead request aside, so a holder that rebuilt a refused request is not a
  forked key, and take `LogFacts`, which are a trust input as strong as the pinned roots. New helpers:
  `request_body`, `request_binding`, `check_name` and `granted_successor`. Nineteen codes are registered:
  `renewal_refusal_members_invalid`, `renewal_refusal_type_invalid`, `renewal_refusal_code_invalid` and
  `renewal_grant_successor_mismatch` under `lifecycle.renewal`, and the fifteen refusal codes under
  `lifecycle.authority`. A refusal whose `authority` names another key than the root that signed it is
  `renewal_authority_mismatch`, as for certificates and grants. A renewal body with a member name that is not a string
  is now refused at any depth as `renewal_record_malformed`, where before it was signed as the string it prints as.
  A grant's `certificate` is read as a signed certificate, and the `authority` of a certificate, a grant and a refusal
  as text, before any signature, so a body that carries neither is refused when it is written and when it is read.
  The format is in `docs/instance-renewal.md`; `scripts/mutate_renewal.py` checks that the tests hold every guard.
- **Changed: revocation is never skipped in silence.** `verify_journal` reports `revocation` as `checked` (a chain is
  pinned in `Trust.revocations`), `waived` (the new `Trust.waive_revocation`) or `not_pinned`, and a run that is
  `not_pinned` (no chain, no waiver, or no trust at all) is `NOT_ESTABLISHED`, never `PASS`. A pinned chain whose head
  was issued before a line's `at` cannot hold a revocation in force at that time: the line is listed in
  `notEstablished` as `revocation_not_current` and the run is `NOT_ESTABLISHED`. `revocationHead` names the head every
  revocation verdict is relative to. A trust that both pins and waives is refused.
- **Fixed: a checkpoint signed by a key the trust refuses ruled out truncation.** The journal checkpoint is the one
  statement that rules out a cut tail, yet both readers accepted it from any pinned or certified key: a key revoked
  before the checkpoint's `at`, a session key outside its certified window, or one whose certifying root was revoked
  signed the checkpoint of a journal whose last lines were deleted, and the run was `PASS` with revocation `checked`.
  The checkpoint's signer is now held to every rule a line's signer is held to (`signer_problems`), at the checkpoint's
  own `at`, and an `at` outside the timestamp grammar is refused first. Each refusal is a failure
  `checkpoint:<code>` (`checkpoint:signer_key_revoked`, `checkpoint:signer_root_key_revoked`,
  `checkpoint:session_key_used_outside_its_certified_window`, `checkpoint:permit_revoked`,
  `checkpoint:grant_use_time_invalid`), `checkpoint` is `invalid`, and the custody of a refused checkpoint is not
  judged. With a chain pinned, a checkpoint whose `at` is later than the chain head is listed in `notEstablished` as
  `checkpoint:revocation_not_current`. `checkpoint` is a location of the refusal-code grammar, like `line_<n>`. The
  TypeScript reader applies the same signer rules to the checkpoint, and a checkpoint or a line later than a pinned
  chain's head keeps its run from `PASS` there too.
- **Fixed: a session key certified for another hierarchy signed records.** The three hierarchies of
  `probity-key-delegation/v2` are disjoint, but both record readers took any session key a pinned root certified, so a
  key certified for `identity`, or for `authority` under customer custody (which gets round "a record root is never
  customer"), signed records that verified. `verify_journal` and `check_signed_record` now read session keys through
  one rule, `authority.SessionKeys`: a pinned root signed the certificate and it names `record`. Two certificates that
  differ for one session key refuse that key whatever order they are given, so a verdict never turns on the order of
  `keys.jsonl` (`delegation_session_key_ambiguous`; two identical ones are one). `verify_permit` takes only an
  `authority` session key (`signing.verify_session_key(certificate, roots, hierarchy)`), and a `Journal` refuses to be
  signed by a key of another hierarchy. A journal or a record that relied on the old reading now fails with
  `session_key_delegation_invalid:delegation_hierarchy_not_record` or `record_delegation_invalid`.
- **Fixed: `verify_journal` raised on a line that is not UTF-8, on a checkpoint whose key provenance is not an
  object, and on a certificate whose declared window is near 2**53 seconds.** A journal line stays bytes, as the writer
  hashed it, so a line that is not UTF-8 fails as that line and the chain goes on over its bytes; only ASCII
  whitespace makes a line blank (the TypeScript reader agrees). The custody check reads the predicate of the verified
  checkpoint and, when a custody is pinned and the checkpoint states none that can be compared, reports
  `key_custody_provenance_malformed`. `windowS` is compared in whole microseconds, so a window past what a
  `timedelta` holds is read (shared vector DG32) instead of raising `OverflowError` in `verify_delegation` and
  `delegate`; DG33 to DG35 hold both readers to the exact microsecond over the whole range a timestamp spells. A
  checkpoint statement with no `predicate` member is `checkpoint_invalid:record_statement_malformed`, as one whose
  predicate is not an object. The checkpoint, witness, custody and loss-report stages each refuse the run as
  `record_check_raised` when they raise. Only the auditor's own mistakes (no key pinned, a trust of the wrong type) still raise.
- **Changed: a `Trust` is typed.** `waive_revocation` must be a bool (the text `"false"` or a `0` is refused with
  `TypeError`, in `Trust` and in a trust document), `possession_skew_seconds` a whole number of seconds, 0 or more,
  and `identity_profile` one of `basic` or `strict`. A second reader reads a trust document's `waiveRevocation` the
  same way: a value that only looks like a waiver never waives.
- **Fixed: a malformed exception no longer makes the verifier raise.** The exception body, its scope, its times and
  its quorum are type-checked before any check reads them and refused as `exception_malformed:<member>`. A journal
  line whose check raises anyway is refused as `record_check_raised`, and a statement or predicate that is not an
  object as `record_statement_malformed`.
- **Fixed: a grant-carried quorum policy can no longer replace the policy the auditor pinned under its id.** It must
  equal the pinned policy by digest (`quorum_policy_differs_from_pinned`); under an id the auditor did not pin it is
  still trusted through the verified chain.
- **Added: `possession_iat_outside_skew`.** A DPoP possession record whose `iat` is further than the pinned
  `possession_skew_seconds` from the record's `at` is refused.
- **Added: `authority.check_signed_record`**, the per-record judge: the DSSE envelope under pinned record signers or
  certified session keys, the signer checks every journal line gets (one shared function), then the authority check.
  It returns `allow`, `allow_revocation_waived`, `deny` or `not_established`. The shared vectors gain
  `exceptions.json`, `authority.json` and the seeded `authority_fuzz.json`, which hold a second reader to it.
- **Registry:** new codes `exception_malformed`, `record_signature_unverified`, `record_delegation_invalid`,
  `record_statement_malformed`, `record_check_raised`, `possession_iat_outside_skew`, `phase_out_of_scope`,
  `decision_out_of_scope`, `reason_out_of_scope`, `revocation_not_pinned`, `revocation_not_current`,
  `key_custody_provenance_malformed`;
  `authority_args_are_not_the_call_arguments` is retagged `authority.record`, since grant records report it too.
- **Added: the caller rule of Revocation Check v1 (`probity_records.passport_check`), with a receipt a second reader
  can verify.** `decide` takes one observation (the revocation responder's answer, the answer already applied, the
  held Passport, the action and the organisation's limit for an irreversible one) and returns proceed, refetch or
  deny with a registered reason, applying sections 5.1 to 5.4 of the specification: the answer's body and status,
  its subject and issuer, its freshness (`Cache-Control` read by the RFC 9110 list grammar, `Age` plus the time from
  sending the request, per RFC 9111 section 4.2.3),
  the reuse of an earlier answer, and the minimum revision. `sign_receipt` and `verify_receipt` record the observation
  with the decision, and the reader recomputes the decision from the record and refuses one that does not follow.
  Pinned by 68 shared vectors (`vectors/shared/passport_check.json`) and by the ServiceNow suite's 74 caller cases.
- **The receipt is `passport-check/v2`, which replaces v1; a v1 receipt is refused as another type**
  (`passport_receipt_type_unexpected`). v1 never shipped in a release, and a wire form is never changed in place: the
  same recorded inputs get another verdict under v2, so a v1 receipt re-judged in place would blame a signer who
  followed the rule of its day. What v2 changes:
  - The retained answer records the issuer whose responder gave it (`applied.issuer`), and a retained answer from
    another issuer than the one that answered is ignored, as one for another subject is: section 5.1 makes a subject
    the issuer's opaque identifier, and section 5.4 orders `state_version` per subject at one responder. Before, a
    higher not-revoked answer from another issuer replaced a lower revoked one and the caller proceeded.
  - A retained answer is admitted only if the rule could have applied it when it arrived: judged as a first use at its
    own receipt. One that was stale, unreadable, single-use with an `Age`, or more than 300 s ahead of the caller's
    clock on arrival is an impossible observation (`passport_check_observation_invalid`; a receipt recording it is
    malformed). Before, an equal-version revoked retained answer dated 301 s ahead of its receipt was ignored and the
    caller proceeded.
  - `evaluated_at` is held to the 300 s skew against the instant the answer arrived, not the decision, so holding an
    answer that was beyond the skew on arrival no longer brings it within.
  - `received` and `applied` record `requestedAt`, and the current age is RFC 9111's `corrected_age_value` (`Age` plus
    the response delay) plus the time since receipt. An answer with `Age: 50` under `max-age=60` whose request left
    10 s before it arrived is now stale. The first-use limit of an irreversible action still reads `Age` alone, so a
    limit of 0 stays reachable through a slow responder. A request recorded after its response is impossible.
  - `Response` and `Applied` take keywords only: each holds two instants of one type.
- **An irreversible action denies a first use of an answer whose `Age` exceeds the organisation's limit**
  (`passport_check_irreversible_reuse`): section 5.3 computes freshness "including `Age`", so an answer a cache
  served with `Age: 599` does not pass a limit of 0, while one with `Age: 0` or no `Age` does.
- **Registered: 23 refusal codes, 17 under `passport.check` and 6 under `passport.receipt`.**
  - `passport.check`: `passport_check_age_invalid`, `passport_check_body_invalid`,
    `passport_check_evaluated_in_future`, `passport_check_identity_unresolved`, `passport_check_irreversible_reuse`,
    `passport_check_issuer_mismatch`, `passport_check_not_reusable`, `passport_check_observation_invalid`,
    `passport_check_revision_below_floor`, `passport_check_revision_withdrawn`, `passport_check_revoked`,
    `passport_check_scope_entry`, `passport_check_stale`, `passport_check_status_not_ok`,
    `passport_check_subject_mismatch`, `passport_check_superseded` and `passport_check_unanswered`.
  - `passport.receipt`: `passport_receipt_action_mismatch`, `passport_receipt_decision_mismatch`,
    `passport_receipt_malformed`, `passport_receipt_proceed_unsupported`, `passport_receipt_signature_unverified` and
    `passport_receipt_type_unexpected`.
- **Changed: dependency ranges.** `agent-evidence-verify` is admitted below 0.15 (0.16.0 required below 0.13, so it
  refused verify 0.13.0) and `agent-evidence-vectors` below 0.41 (0.16.0 required below 0.40, so it refused vectors
  0.40.0). The suite runs against vectors 0.40.0, which the package lock now holds.

## 0.16.0 (2026-12-01)

- **`url_safe` refuses every address literal under `denyPrivate`, and no reader asks which addresses are private.**
  Python asked the running interpreter (`ipaddress.is_global`, whose table differs between CPython 3.12.2 and 3.12.4
  and lags the IANA registries) and the TypeScript twin read a table copied from one release, so one URL could get two
  verdicts (`https://192.0.0.23/`, `https://[5f00::1]/`, and on 3.12.2 `https://[2002:a00:1::]/`). Which addresses
  are globally reachable is a registry that moves, so neither reader keeps a copy of it: with `denyPrivate` (the
  default) a host written as an IPv4 or IPv6 address is refused whatever its class, as `localhost` names are. This
  refuses public literals such as `https://8.8.8.8/` that were accepted before; a grant that must reach an address
  literal sets `denyPrivate` to false and names the address in `hosts`, or uses `url_pattern`. Address and network
  text is read by one grammar, `grammar/ip-address.json`, in both readers (`probity_records.addresses`,
  `src/addresses.ts`), never by `ipaddress` or Node's `net`: a `cidr` network in netmask or hostmask notation, with a
  zone index or with a leading zero in its prefix length is now `constraint_cidr_invalid`, and an argument with a zone
  index, a leading zero in an octet or an IPv4-mapped spelling is outside an IPv4 network. A constraint now has three
  answers inside a grant: admitted, refused, or undecided (a URL `url_parts` does not read, an address literal under
  `denyPrivate`, a value the address grammar does not read). Undecided passes through `not`, `all` and `any` and is
  refused at the top, so `not url_safe` no longer admits `https://127.1/` or `https://8.8.8.8/`, and `not cidr` no
  longer admits `fe80::1%eth0`. Every change refuses what was accepted, with one correction in the twin:
  its narrowing read an IPv6 network written without a prefix as a /32, so it refused `2001:db8::7` under
  `2001:db8::/64`; it now reads a /128, as the Python reader always did. Pinned by `tests/test_addresses.py`,
  `tests/test_postmerge_verify_attacks.py` and `test/addresses.test.ts`.
- **Fixed: an allow that names a grant key but carries no possession record is now refused.** Both readers, Python and
  TypeScript, refuse such an allow with the registered code `possession_record_missing`, where before the missing
  record passed unchecked. The shared vectors gain GV16 to GV18 for the case, the vector generator gives each grant
  allow its own proof, and the two readers agree on the 163 shared vectors.
- **`grants.tools_problem` validates a grant's `tools` member on its own.** It returns the refusal code
  `body_problem` names for a body that is well formed on every other axis, from the same check, and never raises.
  A reader that carries a tool map without a grant around it (a token minted for one) no longer builds a
  placeholder body to reach the check. No refusal code is added or changed.
- **Constraint nesting is bounded at depth 32, in both verifiers.** An `all`, `any` or `not` constraint at depth 32
  (the outermost constraint is at depth 1) that nests another is refused as `constraint_member_invalid:<type>.of`
  before either reader recurses into it. A tool map or grant body nested 1000 deep used to raise `RecursionError` in
  `tools_problem`, `body_problem` and `constraints.check` (and `RangeError` in the TypeScript `bodyProblem` from about
  3000); every depth of `all`, `any` and `not` nesting now gets a code: `tools_problem` and `body_problem` return it,
  and `constraints.check` raises `ConstraintError` carrying it. The shared vectors GBN1 to GBN6 hold both twins to the
  bound.
- **The refusal registry carries the forwarded credential refusal and the gateway's repeated credential header.**
  Under `peer.forwarded`, `peer_forwarded_wrong_credentials`: a forwarded certificate header a pinned proxy signed
  over the credential header lines of one request, presented with other lines. `peer_forwarded_wrong_request` keeps
  its meaning (another method, target or body), so a refusal names which half of the binding failed. Under a new
  check of the gateway family, `gateway.request`, `credential_header_repeated`: a header the gateway reads a
  credential, proof or stamp from appears more than once. A gateway already answered this code; it is now
  registered. It is refused while the request's own form is read, before any credential, as
  `receiver_header_repeated` is under `receiver.request`, and the two keep separate meanings so a published refusal
  says which reader refused. No code that 0.15.0 registered changes.

## 0.15.0 (2026-12-01)

- **The refusal registry carries the peer certificate, forwarded certificate, channel and receiver request refusals.**
  `refusal_codes.json` registers 21 codes, so a verifier or a receiver that reports one names a registered code
  instead of keeping its own table. Under `peer.certificate`, the refusals of a peer's X.509-SVID: a chain that is
  empty or does not parse, a leaf that is no SVID, a trust domain no pinned bundle issues for, a bundle not scoped for
  the role, a path that does not reach a root of its bundle, and an agent certificate that names another identity
  than its registry entry. Under `peer.forwarded`, the five refusals of a certificate chain that a pinned
  terminating proxy forwarded in a signed header. Under `peer.channel`, the refusal of a channel the deployment does
  not authenticate. `possession.proof` gains the refusal of a principal token that confirms another key than the one
  the request proves. Under `receiver.request`, the eight refusals of a request whose own form is wrong, before any
  credential is read. Two tests hold each code under its check and the set of peer and receiver request codes to the
  table. No code that 0.14.0 registered changes.

## 0.14.0 (2026-11-30)

- **Fixed: faults in earlier releases. Upgrade witnesses, feeds and readers.** Each fault below was reproduced against
  the published wheel of every release its line names, and none of them shows in 0.14.0.
  - Witness, 0.4.0 to 0.13.0: with an ML-DSA-44 log key trusted, `add_checkpoint` checked only that key's line, which
    signs the origin, size and root, and then made its Ed25519 cosignature (type 0x04) over the whole text, extension
    lines included. A third party could add an extension line to the log's request and the witness cosigned it. Now
    403 `witness_extensions_unsigned`.
  - Witness, 0.2.0 to 0.13.0: two `Witness` objects on one state directory each trusted their own memory, so after one
    cosigned a checkpoint the other could cosign a fork of it. The witness now takes a lock on the directory and
    reads the state again before it checks a request.
  - Witness, 0.2.0 to 0.13.0: a long log origin (130 bytes in the reproduction) made the state file name too long, and
    `add_checkpoint` raised `OSError` on every request for that log.
  - Policy, 0.2.0 to 0.13.0: `parse_policy` accepted one witness listed in two groups, and its one cosignature counted
    in both, so one witness alone could meet a quorum of two groups. Now `policy_group_members`.
  - Feed, 0.2.0 to 0.13.0: one faulty witness stopped `publish` although the other witnesses met the policy, by
    answering with a line under another witness's name and key ID, with a 409 body such as a superscript two, or with a
    reply that is not UTF-8; the last two raised a bare `ValueError`.
  - Note readers, 0.2.0 to 0.13.0: a signature line from an unknown key with a long name (300 bytes in the
    reproduction) rejected the whole note.
  - Request parsing, 0.2.0 to 0.13.0: `parse_add_checkpoint` raised a bare `ValueError` for a size of 5,000 digits.
  - Readers, 0.2.0 to 0.13.0: `verify_note` accepted a checkpoint of size 0 whose root is not the empty-tree hash.
  - Readers, 0.4.0 to 0.13.0: `verify_note` counted an ML-DSA-44 line dated 0 as a checkpoint cosignature. A line dated
    0 is a subtree cosignature. Any witness that serves `sign-subtree` makes them, the `Witness` of 0.14.0 among them,
    for subtrees that need not be its latest checkpoint. Upgrade every reader that trusts the ML-DSA-44 key of such a
    witness.
  - Witness server, 0.2.0 to 0.13.0: `serve_witness` read `Content-Length` with `int()`. A negative value passed the
    64 KiB limit and the server read the body until the client closed the connection, and a value that is not a number
    got no reply.

- **Do not run an earlier release again on a state directory that 0.14.0 has written.** 0.14.0 keeps each log's state
  in a `.checkpoint` file and removes the older `.state` file. Earlier releases read only `.state` files, so after such
  a rollback the witness knows nothing of that log and cosigns it again from size 0, a fork included.

- **Changed: feed files are read as written.** 0.13.0 and earlier read a feed's `witness-<key ID>.size` file with
  newline translation and `int()`, so a copy ending in CR or CRLF, a size with no newline and a size after a space all
  read as the number. 0.14.0 accepts only a decimal with no leading zeros followed by one newline. Anything else is
  that witness's error (`note_decimal_invalid`): nothing is sent to it, and `publish` refuses with
  `feed_not_published` when the policy is not met without it. The feed's `checkpoint` file is also read without
  newline translation: where 0.13.0 read a CRLF copy, `witnessed_size` and `LagGate` now raise
  `note_control_character`. The witness's `<SHA-256 of origin>.checkpoint` files, new in 0.14.0, are read the same way:
  a CR in one is refused with 500 `witness_state_unreadable`. A witness `.state` file from an earlier release is still
  split on whitespace, so a CR in it is still read. Before upgrading a feed whose directory was converted to CRLF line
  endings (by a copy or a checkout tool), restore LF line endings.

- **Shared vectors.** The two files added since 0.13.0, `authority_registry.json` and `c2sp-conformance.json`, are read
  by the Python package only; the TypeScript twin needs no change and is not released with this version.

- **The conformance registry's proof format** (`authority_registry`, [docs/authority-registry.md](docs/authority-registry.md)).
  `verify` checks one bundle offline: inclusion of a listing under a cosigned C2SP checkpoint, an optional full log
  replayed in order for withdrawal and supersession, and consistency from a checkpoint the reviewer pinned, for the
  key and the interval of a control receipt. Keys come only from the reviewer's trust root, over the window the trust
  root gives each key. The caller names the grade it requires (`require`, no default). A statement is named by its
  digest, the sha256 of its RFC 8785 bytes; a registry statement this reader cannot read is judged by its signer
  before it can make a lifecycle indeterminate. 37 vectors in `vectors/shared/authority_registry.json`, 29 refusal
  codes under check `authority.registry`.

- **The witness keeps the checks 0.13.0 added to the note readers.** Base64 is read by the package's one rule
  (`core.unb64`, as the TypeScript twin reads it); `note_base64_invalid` and `note_base64_noncanonical` still say
  which way it failed, read from `core.NoncanonicalBase64`, the `ValueError` subclass `unb64` now raises for a
  non-canonical spelling. A note, a checkpoint or a name that is not UTF-8 text is refused with `note_malformed`,
  `checkpoint_malformed` or a false name check, a policy string holding a code point that is no octet with
  `policy_control_character`, and `verify_inclusion` refuses an index or size that is not an `int`. There is one
  `inclusion_proof`; it refuses an index outside the tree (`proof_inclusion_invalid`) instead of returning `[]`. Every witness
  function that encodes caller text (names, note text, the cosigner and origin of a subtree) refuses a lone
  surrogate with a code, and a `bool` is never taken as a tree size, index or timestamp. Pinned by
  `tests/test_witness_merge_0140.py`.

- **Witness soundness fixes, each pinned by `tests/test_witness_soundness_review.py` and
  `tests/test_witness_repair_attacks.py`.** A policy refuses a name listed in two groups (`policy_group_members`); an
  ML-DSA-44 line dated 0 is a subtree cosignature and is never made or counted as a checkpoint cosignature, so
  `sign_checkpoint(..., pq=...)` now needs a `timestamp`; a size-0 tree and an empty subtree carry only the empty-tree
  hash; the witness persists one fsynced `<hex SHA-256 of origin>.checkpoint` per log under a directory lock, reads a
  `.state` file from 0.13.0 or earlier as its floor, and refuses to start on state it cannot read
  (`witness_state_unreadable`) or to
  cosign what it cannot persist (`witness_state_unwritable`); the monitor copy holds only lines the witness verified or
  made; `sign-subtree` answers 400 for more than one signature and signs with the key that cosigned; the feed keeps
  one verified line per asked witness and treats any transport fault as that witness's error; unknown keys of any name
  length are ignored; the client refuses a non-UTF-8 reply (`witness_response_malformed`); the server checks
  `Content-Length`; the refusal lint reads the argument a raiser names and refuses a code composed at run time.

- **`probity_records.witness` is now the whole C2SP witness surface, and every refusal carries a registered code.**
  New cases, each pinned by `tests/test_witness_c2sp_surface.py` and the published examples in
  `vectors/shared/c2sp-conformance.json` (the c2sp.org/signed-note example, golang.org/x/mod sumdb notes, a Sigstore
  Rekor checkpoint, a Pixel transparency log checkpoint, a Static CT checkpoint, and the torchwood subtree table):
  - signature type 0x02, ECDSA on P-256, P-384 or P-521 over SHA-256 with the SPKI-hash key id (`VerifierKey.ecdsa`,
    `ecdsa_signature`), as Rekor and transparency-dev/witness sign;
  - signature type 0x05, the RFC 6962 `TreeHeadSignature` of c2sp.org/static-ct-api, ECDSA P-256 or RSA
    (`VerifierKey.rfc6962`, `rfc6962_signature`, `rfc6962_timestamp`); such a checkpoint carries no extension lines;
  - one constructor per type, `VerifierKey.ed25519`, `.cosignature_v1`, `.mldsa44`, `.ecdsa`, `.rfc6962`, and
    `VerifierKey.public_key()`; `parse_vkey` refuses a non-canonical DER key;
  - checkpoint extension lines (`Checkpoint.extensions`), kept by `parse_checkpoint`, under one rule,
    `require_extensions_signed`: a checkpoint is accepted only when a verified line beside its extension lines signs
    them (0x01, 0x02 or 0x04; a 0x05 or 0x06 line signs only origin, size and root). `verify_note` and `open_note`
    refuse otherwise (`checkpoint_extensions_unsigned`), and the witness answers `add-checkpoint`
    with 403 `witness_extensions_unsigned`, so it never cosigns or serves to monitors text the log did not
    authenticate (`sign-subtree` signs only the subtree statement and stores and serves nothing, so it does not apply
    the rule);
  - `log_signature(text, name, signer)`, `sign_checkpoint(cp, signer, *, name=None, pq=None, timestamp=0)` taking an
    Ed25519 private key or any `SigningKey`, and `is_empty_root`;
  - ML-DSA-44 subtree cosignatures (`subtree_message(cosigner, timestamp, origin, start, end, hash)`, `cosign_subtree`,
    `verify_subtree_cosignature`), subtree hashes and subtree consistency proofs (`valid_subtree`, `subtree_hash`,
    `subtree_consistency_proof`, `verify_subtree_consistency`), and RFC 9162 inclusion proofs (`inclusion_proof`,
    `verify_inclusion`);
  - c2sp.org/tlog-proof (`TlogProof`, `parse_tlog_proof`, `verify_tlog_proof`);
  - `open_note`, the generic signed-note verifier: unknown keys ignored, a failing known key rejects;
  - `parse_policy` keeps the optional log and witness URLs (`Policy.log_urls`, `Policy.witness_urls`) and reads octets;
  - `Witness` holds ML-DSA-44 and Ed25519 keys (`key`, `more_keys`) and cosigns with each, answers `sign-subtree`, and
    keeps the latest cosigned checkpoint for the monitor endpoint `GET <hex SHA-256 of origin>/checkpoint`;
    `serve_witness` serves all three; clients `sign_subtree` and `fetch_checkpoint`;
  - `NoteError.code` and `WitnessRefused.code` return a code from `refusal_codes.json` (62 new codes); the text after
    the first `:` is detail. The refusal lint now covers the witness module.
  Minor, not patch: `subtree_message` takes the subtree start, `sign_checkpoint` takes keyword arguments after the
  signer, `verify_inclusion`'s keyword `tree_root` is renamed `root_hash` (with no alias: a call that names
  `tree_root=` raises `TypeError`; positional calls are unchanged), the 0.13 message texts are replaced by codes, and
  `Witness.add_checkpoint` returns one line per key.

## 0.13.0 (2026-11-29)

- **A grant's URL constraints read the URL by one grammar, in both languages.** `url_pattern` and `url_safe` read
  the URL by `grammar/constraint-url.json` (Python `constraints.url_parts`, TypeScript `urlParts`) instead of
  `urlsplit` and WHATWG `new URL`, which each repaired text the other refused, so one grant had two verdicts. A URL
  is now refused, in both readers, when it is not written in the RFC 3986 alphabet (a backslash, a space, a
  non-ASCII full stop), has fewer than two slashes after the scheme, carries userinfo (an empty one too), a port of
  0, past 65535 or with a leading zero, a host with an empty label (a trailing dot), a host ending in a number that
  is not a canonical dotted quad (`127.1`, `0x7f.0.0.1`, `2130706433`), a path with a `.` or `..` segment or an
  empty segment, or an escape that decodes to a dot, a slash, a backslash or a percent sign. Before, such a path
  was resolved and then checked; it is now refused. Scheme, host and the grant's host patterns are compared in ASCII
  lower case. No URL either reader allowed before is newly allowed. `tests/test_constraint_url.py` runs both readers
  on 21,484 generated URLs and compares the parts and every verdict.

- **One grammar per received text, in both languages.** `grammar/*.json` states what a timestamp, an integer claim, a
  compact JWS member, a target URI, an X.509 certificate, a stamp field and the trust bundle are; both readers are
  tested against those files and the differential in `tests/parity_r6c` is generated from them. A timestamp is
  written in the digits 0 to 9 (Python's `\d` also read other scripts' digits) and is read for years 0001 to 9999
  (the TypeScript reader refused every year before 100); its value is integer microseconds, a `bigint` in
  TypeScript. An integer claim (`iat`, `exp`, `nbf`, a DPoP `iat`) beyond 2**53 - 1 is refused, and times are
  compared as integers. A DPoP `x5c` and a client certificate are read from their DER bytes by one outline walk
  (`certificate.py`, TypeScript `x509.ts`): PEM text, bytes after the certificate and a length that is not in its
  shortest form are refused, where Node's parser accepted the first two. A port is leading zeros and at most five
  digits. A header `alg` or `typ` that is not a string names nothing (TypeScript read a list holding `"EdDSA"` as
  `"EdDSA"`). A stamp's byte sequence with one base64 digit left over is refused in both readers, its three
  structured fields parse before its key is looked up, and a field value is trimmed of space and tab only.
  `TrustBundle.parse` refuses a pin whose roles hold a list or an object instead of raising, and
  `identity.token_segments` returns None for a signature in a second spelling instead of raising. A test counts
  text coercion (`str()`, `String()`) and platform text functions in reader code: the request readers have none.

- **A vote, a delegation and quorum evidence are read by type, in both languages.** A vote's `approver`,
  `onBehalfOf` and `role`, a delegation's `deputy`, `deputyKey` and `roles`, and the evidence's policy id and
  `proposer` count only when they are strings (`roles` a list of strings), and the TypeScript reader looks a name up
  among an object's own members only. Before, the TypeScript reader read a list holding `"carol"` as `"carol"`, found
  an approver, a policy and a proposer named `constructor` in every object, and took a proposer `[]` as present,
  while the Python reader raised on a `role` that was a list and on a vote with no `decision`. A vote whose
  `decision` is neither `"approve"` nor `"reject"` is now `vote_shape` in both readers, and a delegation whose `roles`
  is one text no longer delegates every role that text contains. Evidence whose `policy` is not an object names no
  pinned policy, and evidence whose `votes` are not a list is `quorum_vote_invalid:vote_shape`; the Python reader
  raised on both. `vectors/shared/quorum.json` adds QV6 to QV25.

- **One reading of a request target, of base64 and of a token segment, in both languages.** A DPoP `htu` and a stamp
  `@target-uri` are read by `possession.http_uri_parts` (TypeScript `httpUriParts`): text outside the RFC 3986 URI
  alphabet (a space, a control byte, a tab or line break, a backslash, a non-ASCII character), userinfo, an empty
  host and an empty, non-numeric or out-of-range port are refused before any parse. Before, `urlsplit` stripped a
  leading space or deleted a tab that WHATWG URL parsing kept or rewrote, so the two readers compared different
  targets. A DPoP `x5c` certificate, approval payloads, envelope payloads and an authority block's `argsB64`
  (`core.call_args_of`, TypeScript `callArgsOf`) are read as canonical padded base64 only (`core.unb64`), so missing
  or extra padding, a line break or the URL-safe alphabet is refused in both. The TypeScript principal token reader
  reads its header and claims through one strict reader (canonical base64url, `TOKEN_MAX_DEPTH`, jcs-admit), refuses
  a `crit` header as `token_critical_unsupported`, and reads its key through `publicJwk`. Every key reader refuses
  private key material through one guard (`identity.refuse_private`, TypeScript `refusePrivate`) inside
  `public_jwk` and `jwk_thumbprint`, and a test finds every reader rather than listing them; a passport holder key or
  a pinned JWKS carrying private material is now refused.

- **One list of private JWK members, and a differential that reaches every refusal code.** Every key reader refuses
  the members of `identity.PRIVATE_JWK_MEMBERS` (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv`); the naming
  registry, the principal reader and the DPoP header reader used to pass a key carrying `oth`. The key-bound tokens of
  one request must carry the same `cnf` as RFC 8785 bytes in both readers (Python took `true` for `1`, TypeScript
  never equated equal nested values), and `possession_record_problem` refuses a list or object `method` instead of
  raising. The differential in `tests/parity_r6c` now signs edited tokens and DPoP proofs again and judges
  `check_possession`, `possession_record_problem` and `duplicate_proofs` directly, so each of the 55 registered codes
  of `verified_identities` and `possession` is reached in both languages, and a code no case reaches fails the run.

- **A public key has one spelling.** `identity.public_jwk` reads a JWK's `x`, `y`, `n` and `e` only in their canonical
  base64url, an EC coordinate only at the full size of its curve (RFC 7518 section 6.2.1.2), an Ed25519 `x` only at
  32 bytes, and RSA `n` and `e` only without a leading zero octet (RFC 7518 section 2). `jwk_thumbprint` exists only
  for such a key, and the JWS checks (`identity`, `registry.verify_signature`) read keys through it. Before, a short
  EC coordinate verified as the same point under a second thumbprint, a trust bundle could pin a respelled key that
  the TypeScript reader then decoded leniently, and a respelled stamp key made `TrustBundle.stamp_key` raise. The
  TypeScript twin's `publicJwk` applies the same rule, and the differential in `tests/parity_r6c` now respells every
  bundle key of every shared row. A key's `kty` and `crv` name a curve only as strings: a `crv` of `["P-256"]` read as
  P-256 in TypeScript under a second thumbprint and made the Python lookup raise, and a `kty` of `"constructor"` made
  the TypeScript thumbprint raise; each is now `jwk_unsupported`.
- **Every document a stranger can hand the package is read by one strict reader, `core.admitted_loads`.** A repeated
  member, invalid UTF-8, a lone surrogate (raw or escaped), NaN, a number no double holds, nesting past the reader's
  depth (128 containers; 32 for a token segment or registry document, `core.TOKEN_MAX_DEPTH`) and, where a caller sets
  one, more than a byte bound are refused as `core.JsonRefused` (a `ValueError`; its `variant` names the cause). Before,
  these inputs went to `json.loads`: deep nesting raised `RecursionError` out of a verifier, a repeated member kept
  the last value, and a lone surrogate reached a canonicalizer and raised. The readers now behind it: the record
  bundle (envelope, payload, leaf, map commitment), the stamp window field, renewal requests, the anchored statement
  of a trust bundle, registry documents and tokens, identity-provider token segments (`verified_identities`,
  `identity.verify_token`), DPoP header and claims, OIDC approval claims, the call arguments of an exception or a
  grant allow, exports and seals, the journal verifier's key certificates and checkpoint provenance, the journal's
  own lines, sealed plaintext and the Vault answer. Each answers with its own registered refusal and never raises.
- **A token or DPoP segment has one spelling, and text a verifier cannot encode is a refusal.** `identity.unb64url`
  reads only the canonical unpadded base64url of a segment: a space, a newline, padding, a stray last digit or text
  outside ASCII is refused, where `base64.urlsafe_b64decode` skipped or accepted it, so one token had many spellings
  and digests. The TypeScript twin's `strictB64url` applies the same rule at every token and DPoP segment, which
  removes the one disagreement the differential found (`token_malformed` in Python, `token_signature_unverified` in
  TypeScript). `identity.verify_token` answers `token_malformed` for a token that is not ASCII, and `check_dpop`
  answers `dpop_malformed` for a proof that is not ASCII (checked before its size) and `dpop_ath_mismatch` for an
  access token that is not; before, each raised `UnicodeEncodeError`. Comparisons of received claims go through
  `core.same_text`, which never raises (`hmac.compare_digest` raised `TypeError` on text outside ASCII), and the
  witness note, checkpoint and policy readers, the receipt map key and the DSSE envelope's `payloadType` refuse a
  lone surrogate (`core.is_utf8_text`) instead of raising.
- **New refusal codes:** `anchor_statement_malformed` (the signed payload under a trust anchor is not admissible JSON),
  `jws_signature_not_low_s` and `passport_kb_critical` (see below). `identity.verify_token` now also answers
  `token_critical_unsupported` for a token header that demands an extension through `crit`, and `token_malformed` for a
  header or claim set that is not a JSON object. A hostile `argsB64` in an exception or grant allow is
  `authority_args_are_not_the_call_arguments`.
- **An ES256 token is read only in its low-S form (`s <= n/2`) by the registry verifier** (`jws_signature_not_low_s`):
  ECDSA `(r, s)` and `(r, n - s)` both verify, so one signed statement had two token texts and two digests. An ES256
  issuer of registry tokens must normalize `s` (`s = n - s` when `s > n/2`) before encoding. The single-use key of a
  validation is `Validation.spend_key`, `(issuer, jti)`, so the statement is spent once whatever its spelling.
  Third-party identity-provider tokens (`identity.verify_token`, `verified_identities`) are not held to low-S: about
  half of the ES256 tokens those providers issue are high-S, and their single-use keys are the `jti`, not the text.
- **A key binding JWT that demands an extension through `crit` is refused** (`passport_kb_critical`); the issuer JWT
  already was.
- **A record bundle's leaf is compared as canonical bytes, not as values.** A leaf spelling `"sequence":true` or `1.0`
  for sequence 1 compared equal before and is now `bundle_record_mismatch`; the map commitment's `coversSize` must be
  an integer.
- **`exports.parse_export` takes `max_bytes` (default `MAX_EXPORT_BYTES`, 128 MiB) and reads through the strict
  reader**: a repeated member is `jcs_refused:DuplicateMember`, no longer `export_has_duplicate_keys`. The
  `verify-export` and `compare-seals` commands report an unreadable seal as a failure (exit 1) instead of a traceback.
- **The TypeScript verifier reads token and DPoP segments the same way** (32 containers deep, strict UTF-8, no lone
  surrogate), so a segment the Python verifier refuses is refused there with the same code.

- **`approver` names every person an approval counted: one principal, or a list of at least two.** A principals block
  may now carry `approver` as a list of principals when an approval took several people (an M-of-N quorum); each member
  is a full principal checked as the single form is, and each must be a person the approval may name. The single form
  is unchanged and still means one approver. New refusals, under every profile: `principal_approver_duplicate` (a list
  names one subject twice) and `principal_approver_list_too_short` (a list of fewer than two: one approval takes the
  single form); a list member that fails the principal checks is refused `principal_approver:<code>`, and one that
  names a person the approval cannot name is refused `principal_approver_not_an_approval_signer`, as before.
- **Behaviour change, allows only: strict needs every counted approver named.** A human-session block whose ALLOW
  counted two or more people and that names only some of them is now `basic`, with the new shortfall
  `approvers-partial` (`identity.strict_shortfall`, and `principals_below_strict:approvers-partial` from a strict
  auditor); before, naming any one counted approver was strict. An autonomous block, which has no basic grade, is
  refused `principals_need_every_approver` in the same case. An intent or effect inherits its permit's allow. A block
  whose approval counted one person is graded as before.
- **A deny is graded as before.** A deny counts nobody: its approver principal may name any person whose binding it
  carries, and strict never needs each of them named. `identity.check_principals` and `strict_shortfall` take the
  people the approval counted (`counted`) apart from the people the block may name (`approvers`); for an allow they
  are one set, the default; for a deny `counted` is empty. So a deny resting on two people's bindings that names one
  of them stays strict (`approver-absent` still applies to a deny that names none), and an autonomous deny of that
  shape stays `autonomous`. `@probityai/records-verify` takes the same argument (`checkPrincipals(..., counted)`).
- **Behaviour change: a 0.12.0 schema with a rule on `principals.approver` is refused until it declares `members`.**
  Such a schema no longer lints (`approver_list_undeclared:principals.approver`), so `seal` refuses every record
  under it (`schema_refused`), lists or not. Add `members=True` to the approver rule; a record with no approver list
  then seals byte for byte as 0.12.0 sealed it. `erasure.seal` reads every subject key as bytes: a `bytearray` or a
  `memoryview` is its bytes (one key under two members is refused in any spelling), and a key that is not bytes-like
  is refused `subject_key_not_bytes` instead of raising `TypeError`.
- **Behaviour change: constraint values are compared by one key in both readers (`core.value_key`).** Python compared
  with `==` and `repr` and the TypeScript twin with a text form, so `true` and `1` were equal in one and different in the
  other. A `not_one_of` list, a `subset` or `contains` list, `exact` and `one_of`, and the narrowing proof for each now
  read two values as one when their RFC 8785 bytes are equal: `true` is never `1` (a `not_one_of [1]` now admits `true`,
  where it denied it), `3` and `3.0` are one number, and object member order is free. A value jcs-admit refuses equals
  nothing, so a `not_one_of` constraint denies it. New shared vectors: CV12 to CV16.
- **Behaviour change: an ID or access token is read by one strict rule in both readers.** `identity.verify_token`
  (and the OpenID Connect approval count) reads a token's header and claims with `identity.token_segments`: three
  base64url segments without padding, each of header and claims one JSON object that jcs-admit admits. A token with
  `NaN` or `Infinity`, a duplicate member, a header or claims that is not an object, or an `iat`, `exp` or `nbf` that
  is not an integer (a float such as `1794301200.0`, a string, a boolean, null) or an `iat` or `exp` outside years 1
  to 9999 is refused `token_malformed`. Before, Python truncated a float `iat`, read a string one, raised `TypeError`
  on a null one and counted a token with a `NaN` claim, and the TypeScript twin read each of these another way.
- **The approver list is a set: its order never changes a verdict or a digest.** A permit's parties are each role's
  issuer and subject; for a list they are its members' (issuer, subject) pairs in no order, so an intent naming the
  allow's approvers in another order, or after one approver's credential was refreshed, is the same parties (before,
  a list compared whole credentials in order, and both read as `principals_differ_from_permit`). Each party is
  compared by its RFC 8785 bytes with numbers read as IEEE doubles (`core.value_key`, `valueKey` in the TypeScript
  twin), so two readers give one answer: `1.0` and `1`, `1e16` and `10000000000000000`, and an object written with
  its members in another order are one value, and `true` is never `1`; a list is the same parties when its members
  match one for one.
  `digests.principals_digest` accepts an `approver` list of at least two principal objects and hashes its members
  sorted by their RFC 8785 bytes, so one set of approvers has one digest in any written order; a list of one, a list
  with a member that is not an object, and any other role given as a list are refused `identity_principals_malformed`.
  `identity.approver_principals` and `identity.approver_subjects` read either form.
- **Erasure seals an approver list per member, where the schema declares one.** A subject key is one person's. A
  rule declares that its approver field lists several people with `members` (`Rule(..., members=True)`; JSON
  `"members": true`, written only when set, so a schema without it serializes as before), and `lint_schema` refuses
  every rule that could seal the identity profile's approver list under one key (`approver_list_undeclared:<path>`):
  a non-kept rule on `principals.approver` that is not for the approver role with `members` (one for another
  subject, the user's included, would put every approver under that subject's key), and a non-kept rule on the whole
  `principals` block. It refuses `members` on any rule that is kept or not for the approver role
  (`members_outside_approver:<path>`). A list under a declared rule is sealed member by member:
  member `n` is the field `<path>.<n>` under the subject `approver.<n>`, with its own key and its own ciphertext group,
  and erasing one approver (destroying that member's key) leaves the others readable; the erased member opens as null
  in its place. A list under an approver rule without the flag is one approver's own value (the roles they voted in)
  and seals whole under the `approver` key, byte for byte as 0.12.0 does; the JSON type of a value never decides how
  many people it names. `erasure.seal` refuses, with `field_names_several_subjects`, a declared list whose members do
  not each have a key, two members passed one key, declared lists of different lengths in one record (member `n` of
  every list is one person), and a record with a declared list that also seals a field under the one `approver` key;
  it refuses an empty list (`approver_list_empty`). `check_block` refuses a member field under another member's
  subject and a list whose members are not 0 to N-1 (`roles_malformed`). A record with no approver list seals byte
  for byte as before. `erasure.member_subject(n)` names member n's subject. The erasure block of a record with a list
  shows how many approvers it has (one `<path>.<n>` entry and one ciphertext group per member).
- Shared vectors, every case released before this change byte for byte unchanged: `identity.json` adds ID41 to ID55
  (a list of two, strict; two counted and one named, basic; a subject twice; a list of one; an empty list; a member not
  counted; a member whose thumbprint does not recompute; a member that is not an object; a list with no approval;
  autonomous with both named; autonomous with one of two named; an empty list; a deny naming one of two, strict; a deny
  naming both; an autonomous deny naming one of two; the list in the other order). A vector may carry `counted` apart
  from `approvers`. `identity_digests.json` adds PD21 to PD25 (PD22: the other order, the same digest). The new family
  `approvers.json` holds nine journals under a 1-of-2 and a 2-of-2 policy (MA1 to MA9: both named, strict; one named;
  one named twice; a list naming a replayed approval; an intent naming both; an intent naming one; a deny of two naming
  one, strict; an intent naming both in the other order; an intent after one approver's credential refresh).
  `approvers.json` also holds MA10 and MA11 (an intent whose approver is two strings spelling the allow's approver,
  in either order: malformed, and not the parties of its permit, in both readers). `erasure.json` adds S11 to S17,
  O13 to O16 and L6 (the per-member seal and its refusals, one key under two members, one approver's own list sealed
  whole, a list beside a field under the one approver key, lists of different lengths, opening with every key, with
  one approver's key destroyed, a member under another member's subject, members not 0 to N-1, the `members` lint).
  `approvers.json` adds MA12 and MA13 (an issuer written `1.0` against `1`, and `1e16` against
  `10000000000000000`: one number, the same parties). `erasure.json` adds L7 and S18 (the 0.12.0 example schema:
  no longer lints, and a record under it is refused) and L8 and L9 (a `principals.approver` rule for the user's key,
  and a rule on the whole `principals` block, each refused). **Six released 0.12.0 erasure vectors give another
  output for their 0.12.0 inputs:** S1, S2, S4, S5 and S6 are now `schema_refused`, and L1 reports
  `approver_list_undeclared:principals.approver`, because their schema input is the 0.12.0 example schema. Those
  vectors now carry the example schema with `members` on its two approver rules, and under it each gives its 0.12.0
  output byte for byte; L7 and S18 keep the 0.12.0 schema as the vectors of its refusal. A reader that has not
  learned the list form refuses every vector that carries one; `@probityai/records-verify` learns it in the same
  change, so both releases go out together.
- `@probityai/records-verify` reads `TrustDoc.revocations` wherever the Python reader reads `Trust.revocations`: the
  record's signer key (`signer_key_revoked`) and permit (`permit_revoked`), the agent, sponsor and standing grant of
  a principals block (`principals_agent_revoked`, `principals_sponsor_revoked`, `principals_standing_grant_revoked`),
  a grant chain's issuer keys and grants (`grant_deny:grant_issuer_key_revoked:<depth>`,
  `grant_deny:grant_revoked:<depth>`) and approver keys (`approver_key_revoked`). Before, it read them for approver
  keys only and passed a journal the Python reader failed.
- Minor, not patch: this releases as 0.13.0. Vectors that turn a passing implementation red (an allow of several, one
  named, is now basic; six 0.12.0 erasure vectors whose schema no longer lints; tokens with a float or null time
  claim or a `NaN` claim, now refused), a schema 0.12.0 accepted that this release refuses, and a new accepted shape
  make this a minor release under strict semver.

## 0.12.0 (2026-11-26)

- **The C2SP note verifier agrees with the reference on three cases; two of them refuse input it accepted before.**
  A cosignature dated more than `max_skew` seconds after the verifier's clock (`verify_note` with `now`) is now skipped
  instead of rejecting the whole note, so a witness whose clock runs ahead neither vetoes a quorum the other
  witnesses meet nor completes one; before, `verify_note` raised `NoteError`. `parse_policy` now refuses any control
  character other than tab and newline (`NoteError`); before, such a policy parsed. `cosignature_message` now refuses a
  timestamp outside `0..2**63-1` (`NoteError`); before, it encoded any integer. `verify_line` is now public (it was
  `_verify_line`): it checks one signature line against one known key. Minor, not patch, because a policy or a
  timestamp that verified before is now refused. No wire format or shared vector changes.

## 0.11.1 (2026-11-26)

- **A writer killed mid-append no longer leaves a journal that cannot be read or appended to.** An append is durable
  on return, so the bytes after the last newline are an append that never returned and that nothing acted on.
  `Journal.statements()`, `verify_journal`, the `keys.jsonl` reader and `otel.export_journal` now read only whole
  lines (up to the last newline), as `Journal`'s own head refresh and `witness.journal_leaves` already did; before,
  `statements()` and `export_journal` raised `JSONDecodeError` on the torn tail, so a restarted authority could not
  catch up, and `verify_journal` and the keys reader counted it as a failed record. `Journal.append` and the
  session-key certificate writer cut a torn tail under the journal lock, and fsync the cut, before writing; before,
  the next line was glued onto the torn bytes and the file stayed unreadable. `verify_journal` reports the torn tail's
  length as `tornTailBytes` and no longer counts it in `records`, so the count agrees with a checkpoint the restarted
  writer signs; lines are split on `\n` only, as the writer and the witness tree split them. The witness feed cuts a
  torn entry from `checkpoints.log` before the next note, and writes its `witness-*.size` files whole (a kill mid-write
  left an empty file that stopped every later `Feed.publish`). The TypeScript twin's command line verifies only whole
  lines and reports `tornTailBytes`. No wire format or shared vector changes.

## 0.11.0 (2026-11-26)

- **Breaking: a canonical identity names every sponsor.** `CanonicalIdentity.sponsor: Ref | None` is replaced by
  `sponsors: tuple[Ref, ...]` (TypeScript: `sponsors: Ref[]`), sorted by each rendered ref with no entry twice, and
  empty when no sponsor answers for the agent; there is no `sponsor` attribute any more. An agent acting for no user
  still needs at least one sponsor, so `sponsors=()` there is refused `identity_attribute_missing`. In the string, the
  `sponsor` attribute lists the refs joined by `+`; one sponsor is written exactly as before, so a single-sponsor
  string and every access-list entry naming it are unchanged, and a reader that predates the list refuses a string
  with two. In the structured form, `sponsor` is now a non-empty list of refs even when it holds one, so a policy that
  read `identity.sponsor.subject` must iterate `identity.sponsor`; a rule that denies one sponsor then fires whatever
  others are named. The structured form's `version` is now 2 (`DOCUMENT_VERSION`; the string grammar stays version
  1), `document()` always writes it, and `from_document` refuses version 1 with `identity_version_unknown`. A policy
  consumer refuses a structured identity whose `version` is not 2, because a version 1 rule over `sponsor` is
  undefined on the list and would stop denying silently. `+` is never part of a ref (it is not unreserved, so it is
  written `%2B` inside a component), so the list always splits into the refs that were joined. New refusal codes: `identity_sponsor_order` (unsorted), `identity_sponsor_repeated` (a sponsor
  twice) and `identity_sponsor_malformed` (not a tuple, or a document member that is not a non-empty list).
  `vectors/shared/canonical_identity.json` adds CI11 to CI13 (two sponsors, and a sponsor whose subject holds `+`),
  CR29 to CR35 and CD6 to CD11, and every document vector carries version 2 and, where it names a sponsor, the list.
- `build_approval_binding` writes the members the agent-evidence-vectors 0.38 approval-binding reader judges, each from
  the party that holds it: `issued=` (keyword, required) is the server's issuance register, written as
  `issuedApprovalIds`; `enforcement=` (keyword, required, one of `ENFORCEMENT_MODES`: `enforce`, `observe`, `monitor`)
  is the mode the gate ran in. The approval body carries its own `outcome` (`approved`, `approved-with-corrections` or
  a refusal) and `requestId`, which the approver signs; an approval with no `requestId` is refused with
  `approval_request_id_missing`. Nothing is defaulted: an approval the server never issued is denied
  `approval_not_issued`, a refused one `approval_not_granted`, and one taken in observe or monitor mode
  `approval_not_enforced`. Every caller passes the two new keywords.
- `judge_approval_binding` denies a record the reader cannot read (a missing or mistyped member) with
  `approval_binding_malformed` (`BINDING_MALFORMED`), so one malformed binding is a failure of its line instead of an
  exception that ends `verify_journal`.
- The dependency range of `agent-evidence-vectors` is `>=0.38.0,<0.40`.
- The TypeScript twin `@probityai/records-verify` judges approval bindings with the 0.38 reader's twenty-two checks in
  its order. `vectors/shared/approvals.json` adds AV29 to AV37 (not issued, refused, approved with corrections,
  observe and monitor modes, one request answered twice, a lost request identifier, a retired key and a key used
  before its retirement), and every approval vector was regenerated under the 0.38 reader.

## 0.10.0 (2026-11-25)

This release changes the revocation list format, so a list written by 0.9.0 or earlier is refused by 0.10.0 and a
list written by 0.10.0 is refused by 0.9.0. Version 0.9.0 on PyPI is the cumulative format.

- Revocation lists are deltas. A list carries only the subjects it newly revokes, and a reader folds each list into
  the state it already holds, so applying one list costs what that list holds, not everything the chain has revoked.
  The list type is `agent-evidence-vectors/predicate/v2/revocation-list`; a list of the v1 (cumulative) type is
  refused as `revocation_list_shape`. `sign_revocations(..., entries=...)` takes the new entries only.
- A list that names a subject an earlier list in the chain revoked is refused with `revocation_entry_repeated`: an
  entry is published once, and its `revokedAt` and `reason` never change. `revocation_list_drops_entry` is removed,
  because a delta cannot drop an entry. An empty list is a freshness list: a new `seq` that revokes nothing new.
- A rotation successor that an earlier list revoked never becomes a root; a list it signs is refused as
  `revocation_list_signer_not_a_root`.
- A state's entries are a read-only view over a store shared along one chain. The state at the chain's tip extends
  the store in place; any other state copies the entries it sees once. An older state never sees later entries, and
  two lists applied to one state give two independent states.
- `vectors/shared/revocation.json`: every list is rewritten as a delta, so RL01 to RL19 and RL21 to RL47 have new
  list bytes, signatures and head digests (RL20 is unchanged). RL34 and RL35 now expect `revocation_entry_repeated`.
  New cases: RL48 (an empty list after a list with entries), RL49 (a v1 list is refused), RL50 (a root rotated to a
  revoked successor ends the chain), RL51 (a list that re-dates an earlier entry) and RL52 (the state after such a
  rotation holds no root). A reader that has not learned the v2 type refuses every case.
- `vectors/shared/effects.json`: EV4 and EV5 now expect `owner_effect_unaccounted`, not `duplicate_effect`. The owner
  holds two effects and the trail one attempt that could make one, and agent-evidence-verify 0.6.0 checks that before
  it checks for a duplicate; the committed cases had been written by an older reader. The TypeScript twin reads
  uncertain effects with the same checks.
- The journals in `vectors/shared/approvals.json`, `constraints.json`, `effects.json`, `grants.json` and
  `quorum.json` are recorded at one fixed instant, so `scripts/gen_shared_vectors.py` writes the same bytes on every
  run. Every journal line and checkpoint of those files changed; no verdict, record count or failure changed other
  than EV4 and EV5.

## 0.9.0 (2026-11-24)

- The revocation list names an identity provider's token-signing key with kind `idp-key`. Its id is the key's RFC 7638
  SHA-256 JWK thumbprint, exactly 43 characters of `[A-Za-z0-9_-]` with the two unused bits of the last character
  zero, so one key has one spelling; any other id is refused as `revocation_list_shape:entry_id_form:idp-key`. Kind
  `key` keeps its 64-hex ids and is still the only kind that may carry a `successor`. `RevocationState.idp_key_revoked`
  and the TypeScript `idpKeyRevoked` hold from the entry's `revokedAt` on; the TypeScript reader also gains
  `revokedAt(state, kind, id, at)`. The shared vectors in `vectors/shared/revocation.json` add RL40 to RL47, and RL02
  now names an `idp-key` entry, so its head digest changed: a reader that has not learned the kind refuses RL02.
- The dependency range of `agent-evidence-vectors` stays `>=0.36.3,<0.38`. The approval-binding reader in 0.38.0 also
  requires an issuance register, the approval's outcome and the enforcement mode, which `build_approval_binding` does
  not write, so it denies a record built here; the cap rises when the builder writes them. The range of
  `agent-evidence-verify` is `>=0.9.0,<0.12`.
- Session-key certificates are `probity-key-delegation/v2` ([docs/key-delegation.md](docs/key-delegation.md)). The
  root now signs the window key's scope as explicit members of the certificate body: `hierarchy` (`identity`,
  `authority` or `record`), `custody` (`ours`, `customer` or `custodian`; a record root is never `customer`), `tenant`
  and `windowS` (the declared window, which `[notBefore, notAfter)` may not exceed). `delegate(root, scope, now=...,
  lifetime=None)` takes a `DelegationScope`; `Delegation` carries `scope`. A deployment that carried the scope inside
  `rootProvenance` reads it from these members instead.
- `Delegation.covers` is half-open, `notBefore <= t < notAfter`: an instant at `notAfter` is outside. Version 0.8.0
  counted `notAfter` inside. A journal line or a permit stamped at `notAfter` now fails with
  `session_key_used_outside_its_certified_window` or does not verify.
- A v1 certificate is refused with `delegation_format_retired`; `verify_delegation` reports sixteen codes in one order
  (`DELEGATION_CODES`). The TypeScript twin `@probityai/records-verify/delegation` (`verifyDelegation`, `covers`)
  returns the same verdicts on the 31 cases of `vectors/shared/delegation.json`.
- The shared vectors in `vectors/shared/verified_identities.json` now carry what a receiver spends for a possession
  proof, not only its method. An accepted case's `proof` was the string `dpop` or `mtls`; it is now
  `possession_record` of the proof and, for DPoP, its single-use `key` (`proof_key(jkt, jti)`) and `expires` (the
  proof's `replay_exp`): `{"method": "dpop", "iat", "jkt", "jti", "key", "expires"}` or
  `{"method": "mtls", "x5t#S256"}`. A verifier that reported only the method no longer conforms. The TypeScript
  twin `@probityai/records-verify/verified` returns the same values from `verifyRequest` (`DpopProof`,
  `CertificateProof`, `proofKey`, `REPLAY_GRACE`), so a Node receiver spends the same key for the same window as a
  Python one. Two new cases: VI16 (a proof at the oldest accepted `iat`) and VI17 (a `jti` that is not ASCII).
- The refusal registry holds the agent browser's codes. Check `browser.signer`: `browser_target_unsignable` and
  `browser_stamp_missing`. Check `browser.session`: `browser_host_mismatch`, `browser_session_expired`,
  `browser_session_revoked`, `browser_session_value_in_request`, `browser_session_cookie_foreign`,
  `browser_session_no_grant`, `browser_release_unrecorded` and `browser_answer_unscrubbable`. Check `browser.proxy`:
  `browser_body_too_large`, `browser_upgrade_refused`, `browser_tunnel_refused` and `browser_upstream_failed`.
- `docs/verified-identities.md` describes the agent browser's signature: the `Probity-Stamp-Digest` field (an RFC 8941
  String holding `digests.stamp_digest`) and the Web Bot Auth profile that covers it.

## 0.8.0 (2026-11-23)

- A grant body now has one grammar, checked the same way by the Python verifier and the TypeScript verifier. Before
  this version the two refused different things with different text: Python carried library messages in its details
  (a Python `repr`, the cel-cpp message) that the TypeScript twin could not reproduce, a malformed quorum policy or
  an invalid regex crashed `verify_chain` in Python, and `{"spend": null}` passed validation and then crashed
  narrowing. `validate_body` now refuses every malformed body as a registered code with a fixed detail, in one
  order: `cnf`, times, tools, depth, context, budget, standing, issuer key.
- 23 new refusal codes: `grant_arg_constraint_invalid`, `grant_context_constraint_invalid`, `grant_when_invalid`,
  `grant_quorum_invalid` and `grant_issuer_key_invalid`; the constraint codes `constraint_unknown`,
  `constraint_member_missing`, `constraint_member_invalid`, `constraint_range_unbounded`, `constraint_regex_invalid`
  and `constraint_cidr_invalid`; the CEL codes `cel_expression_empty`, `cel_syntax_invalid` and
  `cel_type_check_failed`; and the quorum policy codes `quorum_policy_shape`, `quorum_roles_shape`,
  `quorum_role_invalid`, `quorum_roles_unsatisfiable`, `quorum_threshold_out_of_range`,
  `quorum_approver_key_shape`, `quorum_approvers_share_a_key`, `quorum_policy_without_approvers` and
  `quorum_proposer_bound_shape`. A caller that matched on the old free-text details changes to match on these codes.
- CEL expressions are checked for syntax at validation in both verifiers; the type check stays in `issue_grant`
  (`cel_type_check_failed`), because no TypeScript CEL engine exports one.
- Shared vectors `grant_bodies.json` (62 cases) and `grant_calls.json` (5 cases) hold both verifiers to these codes,
  and `grants.json` gains journal cases GV14 and GV15.

## 0.7.0 (2026-11-23)

- The refusal registry holds the receiver policy's codes (check `receiver.policy`): `receiver_policy_denied` (a
  deny rule or the route default refuses an identity the request presents) and `receiver_agent_rule_missing` (an
  agent caller, or a caller with no verified agent, matched only a rule that names no agent condition).

## 0.6.0

- Breaking: the agent stamp is an RFC 9421 HTTP message signature, label `probity`, in place of the
  `Probity-Agent-Stamp` JWS. A gateway sends four fields: `Probity-Principals` (the canonical identity, the agent
  client and the principals digest), `Content-Digest` (RFC 9530, sha-256), `Signature-Input` and `Signature`. The
  signature covers `@method`, `@target-uri`, `@authority`, `content-digest` and `probity-principals`, in that order,
  with `created`, `expires` (at most 300 s later), `nonce`, `keyid`, `alg="ed25519"` and `tag="probity-principals/v1"`.
  `verify_request` reads the stamp from `RequestFacts.headers` and returns its `nonce` and `expires` for a single-use
  store; `stamp` is no longer a token role. A stamp for another method, target, authority or body is refused as
  `stamp_forged` or `stamp_request_mismatch`. The fields are read by `agent_evidence_verify.structured_fields`, so the
  floor is agent-evidence-verify 0.9.0.
- The refusal registry holds the gateway's outbound credential codes (`exchange_*`, `outbound_*`,
  `release_unrecorded`).
- Record envelope v2 (`probity_records.erasure`) closes a length channel and gains two helpers. A schema may fix the
  plaintext size of a class (`Schema.fixed`, `Schema.size`); every ciphertext of that class is padded to exactly
  that size and a larger plaintext is refused (`payload_over_fixed_size`). With padding to a multiple of 256 alone,
  an approver whose name and principal crossed a boundary was re-linked across its votes from the ciphertext length
  after its key was destroyed. The lint refuses a malformed, duplicated or partial fixed size (`fixed_size_malformed`,
  `fixed_size_duplicate`, `fixed_size_partial`). A schema's JSON form now requires `fixed` (`{}` when nothing is
  fixed); a schema document written before this version without it is refused as `schema_malformed`. `open_sealed` refuses a signed
  ciphertext length that is not the blob's (`ciphertext_length_mismatch`) and `check_block` refuses a `bytes` that is
  not an integer of at least 28. New: `check_padding` (a keyless check that a writer padded), `reference` (a keyed
  per-leaf handle for a value inside a body its subject signs) and `personal_traces` (the canary lint over signed
  bytes). Shared vectors `erasure.json` gain S8 to S10, O12, P1 to P4, L4, L5, R1 to R3, T1 and T2.

## 0.5.0

Breaking changes from 0.4.0; callers change as each item says.

- **Breaking: the agent stamp has a new required `identity` member.** The `stamp` claim is now exactly `user`, `agent`,
  `principals`, `act`, `grants` and `identity`; `identity` is the canonical identity string of the request and must name the
  same user, agent, act digest and grant digest as the other members. A signer that builds a stamp without it produces a
  stamp this version refuses (`stamp_malformed`); a stamp whose `identity` names another user, agent, act claim or grant
  chain is refused as `stamp_identity_mismatch`. `Stamp` takes a sixth field, `identity`, and `Stamp.canonical_identity()`
  returns the parsed identity. Every stamp signer adds the member.
- **Breaking: the strict grade follows the gateway writer's rule.** A call no human approved is now strict without an
  approver (it was basic, so a strict writer refused the record that answers a pending approval). An approver principal
  that no approval counts is refused under every profile (`principal_approver_without_approval`); an approved call that
  does not name its approver is basic. `principals_below_strict` names what is missing (`act-absent`, `sponsor-absent`,
  `approver-absent`); `identity.strict_shortfall` returns it.
- **Breaking: grant times need a UTC offset.** `notBefore`, `expiresAt` and `reviewBy` parse in one RFC 3339 grammar in both
  verifiers. A grant time with no offset is refused (`grant_timestamp_offset_missing:<member>`) instead of raising
  TypeError out of `verify_chain`; any other form, an out-of-range field included, is refused
  (`grant_timestamp_invalid:<member>`), and a use time that names no instant is refused (`grant_use_time_invalid`). The
  TypeScript verifier no longer rolls a month 13 forward. Grants written without an offset must be rewritten.
- New: `probity_records.verified_identities` (`verified_identities`, `verify_request`, `RequestFacts`) turns the
  credentials a request presented, a pinned trust bundle and the time into canonical identities. The trust bundle is a
  new pinned document (`trust_bundle_malformed` when it is not exactly the bundle format); the public stamp format and
  the bundle are described in `docs/verified-identities.md`, with 53 shared vectors in
  `vectors/shared/verified_identities.json`.
- Eight refusal codes are registered for key-bound agent tokens and presented grant chains:
  `agent_cnf_not_the_registered_key`, `agent_credential_is_bearer`, `principal_issuer_not_scoped_for_role`,
  `principal_issuer_not_scoped_for_tenant` and `principal_lifetime_exceeds_ceiling` (identity.principals),
  `grant_holder_is_not_the_agent` (possession.proof), `grant_chain_header_malformed` (grants.chain) and
  `delegation_root_not_the_entry_agent` (delegation.hop).
- New refusal codes (the registry in `refusal_codes.json` lists each with its check and meaning): `grant_timestamp_invalid`,
  `grant_timestamp_offset_missing`, `grant_tool_shape`, `grant_use_time_invalid`, `grant_when_shape`,
  `identity_environment_mismatch`, `identity_evidence_malformed`, `identity_sources_mixed`, `identity_string_malformed`,
  `principal_user_token_not_issued_to_agent`, `principals_agent_revoked`, `stamp_identity_mismatch`, `stamp_key_mismatch`,
  `token_critical_unsupported`, `token_digest_mismatch`, `trust_bundle_malformed` and `unauthenticated_tenant`.
- Shared vectors for approvals, constraints, effects, grants, identities and quorum are regenerated with the new rules.

## 0.4.0

Breaking changes from 0.3.0; callers change as each item says.

- Standing grants and the autonomous principals profile (#404). A grant body may carry `sponsor` ({"issuer", "subject"})
  and `reviewBy`, together or not at all, with `notBefore < reviewBy <= expiresAt`; `issue_grant` takes `sponsor=` and
  `review_by=`. From `reviewBy` on, the grant and every grant delegated under it admit nothing (`grant_review_overdue`).
  A child keeps its sponsor and reviews no later than its parent (`child_changes_sponsor`,
  `child_review_later_than_parent`); a child of a plain grant never becomes one (`child_adds_sponsor`). New:
  `grants.is_standing`, `grants.chain_problem`, `grants.chain_digests`, `identity.sponsor_id`, and the `autonomous`
  principals grade (strict-equivalent), whose block carries `agent`, `sponsor`, `session` and `standingGrant` and never
  a `user` (`principals_autonomous_has_user`). `check_principals` takes `sponsors=` and `standing_grants=`; `Trust`
  gains `agent_sponsors` and `standing_grants`. Shared vectors `autonomous.json` and `standing_grants.json`.
- One refusal-code registry (#407). `probity_records.refusal_codes` and the packaged `refusal_codes.json` register every
  code a check reports, each with a stable identifier `REGISTRY/<code>`; `refusal_lint` refuses an unregistered
  refusal string in source. The detail of a refusal now follows a colon after the code. Renamed codes (breaking for
  any caller that matches the old text): `grant_approval_<x>` is `grant_approval_failed:<x>`; a grant that needs
  approval reports `grant_needs_approval:<reason>` and a denial `grant_deny:<reason>`; `<kind>_allow_without_authority_evidence`
  is `authority_evidence_missing:<kind>`; `<kind>_allow_but_no_trust_pinned` is `authority_trust_not_pinned:<kind>`;
  `exception_<x>` is `exception_quorum_failed:<x>` and `step_<x>` is `step_quorum_failed:<x>`;
  `step_missing_<f>` is `step_field_missing:<f>`; `no_<phase>_record` is `hop_record_missing:<phase>`,
  `<phase>_names_another_grant` is `hop_names_another_grant:<phase>` and `<phase>_arguments_differ` is
  `hop_arguments_differ:<phase>`; `seq_<n>_not_<i>` is `seq_mismatch:<n>:<i>`; a quorum that did not approve reports
  `quorum_refused` or `quorum_pending`; `grant_<cnf problem>` is the cnf problem code alone; a session key line
  reports `keys_line_<n>:session_key_delegation_invalid:<detail>`.
- Identity records that name the wrong party are refused. An issuer's pins written as one string pin nothing (a
  string that contained a thumbprint used to match it). `verify_token` refuses a token whose `typ` names another
  credential type than the principal's `source` (`token_type_mismatch`), and takes the record's time `at=` to refuse
  a token whose `nbf` is after it (`token_not_yet_valid`; the OIDC approval check passes its decision time). Under the
  strict profile an allow with no principals is refused (`principals_missing`). An intent, effect or re-issued allow
  that names other parties than the allow its permit rests on is refused (`principals_differ_from_permit`); a
  refreshed credential for the same parties is not. A revoked sponsor is refused for every block that names one, not
  only autonomous ones. An approver principal must name an approver the allow counts, not merely one whose binding
  it carries (a replayed approval no longer qualifies).
- Record envelope v2 (`probity_records.erasure`): a record whose fields are kept, pseudonymized or encrypted per
  data subject by a closed schema, so its signed bytes, its chain and its log proofs stay verifiable after a
  subject's key is destroyed. Seal, open, one-field disclosure, the schema lint and the erasability label a
  verifier prints. Spec in [docs/erasure.md](docs/erasure.md), 28 shared vectors in `vectors/shared/erasure.json`.
- ML-DSA-44 checkpoint cosignatures (c2sp.org/tlog-cosignature, signature type 0x06). `witness` parses 0x06
  vkeys, verifies 0x06 lines over the `subtree/v1` CosignedSubtree, and `cosign_mldsa` signs one (it refuses a
  checkpoint with extension lines, which the line would not cover). A tlog-policy may name a 0x06 witness key, and a
  0x06 log key named after the origin, the log's own post-quantum signature. `VerifiedCheckpoint.log_types` lists
  the log's valid signature types and `post_quantum(policy)` the counted 0x06 witnesses. Held to
  filippo.io/torchwood in both directions: `vectors/shared/mldsa44-xcheck.json`.
- The receipt map (`probity_records.receipt_map`): a sparse Merkle map keyed on (issuer key, permit id, stage),
  whose proofs show a record is the one receipt a log committed for that key, or that the key has none. Spec in
  [docs/receipt-map.md](docs/receipt-map.md), 16 proof cases, 4 keys and 5 refused keys in
  `vectors/shared/receipt-map.json`.
- `cryptography` 50 or later (ML-DSA-44); `agent-evidence-verify` already required it.

## 0.3.0

Breaking changes from 0.2.0; callers change as each item says.

- Proof of possession (#390). Every grant body carries `cnf` (RFC 7800) with one confirmation method, `jkt` (DPoP,
  RFC 9449) or `x5t#S256` (mTLS, RFC 8705). `issue_grant` needs `cnf=`; a grant without it is neither issued nor
  verified. New: `check_possession`, `check_dpop`, `check_client_certificate`, `cnf_for_jwk`, `cnf_for_certificate`,
  `cnf_for_signer`.
- Canonical identity string (#393). `probity_records.canonical_identity` parses and renders the `aid1!` identity
  string with an explicit actor kind (human-attested, agent, unknown, transport). Spec in
  [docs/canonical-identity.md](docs/canonical-identity.md), 53 shared vectors.
- One signed revocation list (#397). Seven subject kinds (agent, build, grant, key, permit, sponsor, stream), a chain
  of cumulative lists signed by pinned roots, root rotation, and one refusal code per failure (`REFUSAL_CODES`). This
  replaces the earlier revocation format. 39 shared vectors in `vectors/shared/revocation.json`.
- Identity digests (#396). `probity_records.digests` is the one definition of `principals_digest`,
  `act_chain_digest`, `grant_chain_digest` and `stamp_digest`. Spec in
  [docs/identity-digests.md](docs/identity-digests.md), 53 shared vectors.
- One injectable clock (#398). `probity_records.clock` holds `Clock`, `SystemClock`, `FixedClock` and `HighWater`.
  `Journal`, `AuditStream` and `Witness` take `clock=`, `delegate` takes `now=`, `seal_export` takes `sealed_at=`.
- `check_subject_id(kind, id)` is public: it raises `revocation_list_shape` unless a list entry can name `id` under
  `kind`, so an enforcement point never admits work under a subject no list can revoke.
- `agent-evidence-verify` may be any release before 0.10.
