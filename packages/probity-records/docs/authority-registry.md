# The conformance registry's proof format

A conformance registry is a transparency log of signed statements about the keys that sign control receipts: the
keys of gateways, tools, approval systems and stop controls. `probity_records.authority_registry` checks one proof
bundle offline and answers one question. Was key K, which the reviewer's own trust root already certifies for a
component kind and a component, listed as a conformant implementation over the whole of an interval T, as far as
checkpoint N of the registry shows?

It never answers which key a component holds. Keys come only from the reviewer's trust root, and nothing in this
module fills or updates one. A listing is a discovery record. Reading it as authority would let whoever runs the
registry certify keys.

## The log

The registry is a C2SP log, checked with the package's `witness` module: an RFC 9162 tree over SHA-256,
c2sp.org/tlog-checkpoint checkpoints signed as c2sp.org/signed-note, witness cosignatures, and the reviewer's
c2sp.org/tlog-policy. A checkpoint counts only when the policy's log key signed it and its witness quorum cosigned it.
Witnesses exclude a split view only when each keeps state and any two quorums share an honest witness. For q of n
witnesses with at most f faulty, that takes 2q - n > f.

## Statements

Each leaf is the RFC 8785 bytes of one DSSE envelope. Its payload type is
`application/vnd.authority-registry-statement+json;version=0.1`, its payload is the RFC 8785 bytes of one statement
(`_type` `authority-registry-statement/0.1`), and it carries exactly one Ed25519 signature over the DSSE PAE of the
received payload type and payload. DSSE signs the payload type and the payload, not the envelope, so the envelope has
one spelling. It has exactly `payloadType`, `payload` and `signatures`. The one signature has exactly `keyid` and `sig`,
and `keyid` is the lowercase sha256 hex of the raw key that verifies `sig`. Both base64 fields are canonical padded
standard base64, and the signature's S is below the group order. An envelope outside this spelling has no effect
(`registry_envelope_noncanonical`).

A statement has one identity, its **statement digest**: the sha256 of its RFC 8785 bytes. The lifecycle is keyed by it,
and `supersedes` and a withdrawal's `target` name it. The RFC 9162 leaf hash and index serve only for inclusion, and
the verdict reports both.

A payload type is `type "/" subtype *(";" name "=" value)`, with no whitespace and no quoting; each token is RFC 9110
`tchar`, and a parameter name occurs at most once. Type, subtype and parameter names compare under ASCII case folding.
Exactly the bytes above select version 0.1. Any other payload type that parses and has the same type and subtype is a
statement of an unknown version; one that does not parse is malformed and has no effect.

- A **listing** names `registry` (the log origin it is meant for), the `subject` (`component_kind`, `component_id`,
  `key_id`, `public_key_b64`), the `implementation` (`name`, `version`, `artifact_digest`), the `conformance` it passed
  (`suite_id`, `suite_digest`, `verifier_id`, `verifier_sha256`, `evidence_digest`), a half-open window
  `[valid_from, valid_until)`, and `supersedes`. `supersedes` is null for the key's first listing in this registry,
  and otherwise the statement digest of the key's current listing. The subject key signs it.
- A **withdrawal** names `registry`, the `target` listing's statement digest, a `reason` (`key_compromise`, `nonconformant`
  or `retired`) and `effective_from`, which may be earlier than its place in the log. The listing's subject key signs
  it, or an operator key the reviewer pins does.

A statement whose members are not of these forms is malformed (`registry_statement_malformed`) and has no effect,
whoever signed it. That includes a `component_kind` that is not one of the strings `tool`, `gateway`, `approval` and
`stop`, and a `reason` that is not one of the three above, a list or an object among them.

## The lifecycle

With the full log, the verifier applies every leaf in index order. A leaf takes effect only after it passes every check:

- A key's first listing must have `supersedes` null. A later listing takes effect when it names the key's current
  head, keeps its component kind and component, starts no earlier than the head, and is signed by the same key.
- A second copy of a statement, byte-identical or under a second signature, changes nothing and shares the state of
  the statement it copies (`listing_replayed`). A withdrawal therefore ends every copy.
- A withdrawal takes effect only against a listing established earlier in the log. A withdrawal of the head closes
  the key's chain, so listing again needs a new key. `key_compromise` ends every listing of the key, and after it
  nothing the key signs takes effect. When several withdrawals end one listing, the earliest `effective_from` governs.
- A registry statement this reader cannot read (another payload type version, another `_type` of the statement
  family, or a kind other than listing and withdrawal) is judged by its signer before anything else. Signed by a
  pinned operator key, it makes every lifecycle indeterminate. Signed by a key with an established listing that is not
  compromised at that index, it makes that key's lifecycle indeterminate; a later compromise does not lift it. Any
  other signer has no effect (`statement_signer_ineligible`), and neither does a signature that does not verify
  (`statement_unsigned`). A verdict on key K is refused (`registry_statement_unknown`) exactly when such a statement
  is scoped to every listing or to K.

An established listing is in force over `[valid_from, end)`, where end is the earliest of its `valid_until`, its
successor's `valid_from` and the `effective_from` of any withdrawal that ends it.

## The bundle

`authority-registry-proof/0.1` is a JSON object:

| Member | Required | Content |
|---|---|---|
| `_type` | yes | `authority-registry-proof/0.1` |
| `inclusion` | yes | `{"proof": <c2sp.org/tlog-proof text>, "leaf": <base64 of the leaf bytes>}` |
| `log` | no | every leaf of the tree, index 0 to N - 1, each as base64 of its bytes |
| `consistency` | when the reviewer pins a checkpoint | `{"proof": [<base64 32-byte hash>, ...]}`, RFC 9162, from the pinned checkpoint to the bundle's |

With `inclusion` alone the grade is `published`: the listing was in the log by checkpoint N, and withdrawal and
supersession stay testimony. With `log` the grade is `in_force`. The verifier needs exactly N leaves, with the leaf at
the inclusion's index byte-identical to it, recomputes the root, replays the lifecycle, and requires the listing to be
established at exactly the inclusion's index and leaf hash: a bundle that names a later copy of an established
listing fails (`listing_not_established`). A suffix of the log is never enough, because a withdrawal placed before a replayed copy of its listing
would fall outside it.

A pinned checkpoint comes only from the reviewer's own state. The bundle's checkpoint must be at least as large
(`registry_checkpoint_stale`). Equal sizes need equal roots and an empty proof (`registry_checkpoint_fork`). A pinned
checkpoint with no consistency part is refused (`registry_consistency_missing`).

## The verdict

T is the receipt's declared interval, `[time.value - uncertainty_ms, time.value + uncertainty_ms]`
(`authority_registry.interval`). The verdict passes when the whole of T lies in the window (grade `published`) or in
the in-force interval (grade `in_force`): `valid_from <= T_min` and `T_max < end`. Otherwise the first code that
applies is reported, in this order: `listing_withdrawn`, `listing_superseded`, `listing_window`,
`listing_time_ambiguous`. A listing whose subject disagrees with the trust root fails (`listing_subject_mismatch`).
So does one for a key the trust root does not hold (`listing_key_not_in_trust_root`), and one whose trust-root
entry's window `[valid_from, valid_until)` does not hold over the whole of T (`listing_key_window`).

The caller names the grade it requires: `verify(..., require="in_force")` or `require="published"`, with no default.
`in_force` refuses a bundle without its log (`registry_grade_short`), so a caller that only catches exceptions cannot
be handed a stripped bundle. Every public entry point (`trust_root_keys`, `parse_time`, `interval`, `read_listing`,
`replay`, `verify`) checks its argument types and ranges and refuses with a registered code: `trust_root_invalid`,
`registry_time_invalid`, `registry_time_naive` (an interval end that is naive or not in UTC) or
`registry_input_invalid`.

`verify` returns the grade, the checkpoint, the witnesses that cosigned it, the listing, its leaf hash and statement
digest, the withdrawals that end it
(with the key that signed each), the leaves that had no effect, and two lists: what was re-checked and what stays
testimony. Testimony covers the conformance run until its evidence is re-run against pinned digests, the deployed
implementation, whether the key was uncompromised when it signed, and anything appended after checkpoint N.

## Vectors

`vectors/shared/authority_registry.json` holds 39 vectors, written by `authority_registry_vectors` through
`scripts/gen_shared_vectors.py`. Each passes with its grade or fails with exactly the one code it declares;
`tests/test_authority_registry.py` holds the verifier to them.
