# Delegation chain binding

`delegation_chain_binding/v1` asks one question of an OCSF event export: is the delegation an audit record carries
bound, hop by hop, to parents it narrows, up to a root issued by the issuer the consumer pins?

## Input

The case binds one artifact, the export: a JSON array of OCSF event objects. The assessment names it and pins the
record and the root:

```json
{
  "claim_type": "delegation_chain_binding/v1",
  "events": "events",
  "record_uid": "evt-leaf-1",
  "root": {"issuer_uid": "https://sts.example.com", "uid": "dl-root-1"}
}
```

`record_uid` is the audit record's `metadata.uid`. `root.issuer_uid` is required; `root.uid` is optional.
`root.sha256` is optional: 64 lowercase hex digits, the root's fingerprint (the value a child names for it). Any
other spelling of it, upper case included, refuses the policy.

The record's `delegation` (the OCSF `delegation` object of the `ai_operation` profile) is the first link. A link
names its parent by `parent_uid` and binds the parent's content by `parent_fingerprint`, an OCSF `fingerprint`
object. The parent is looked up among the `delegation` objects of every event in the export; one delegation riding
on many events is one object.

Two parsed values are the same object only when they are the same value of the same type: `1`, `1.0` and `true` are
three values, member order is not part of an object, and array order is. RFC 8785 writes `1` and `1.0` as the same
bytes, so canonical bytes are never used to tell objects apart: a copy of a parent that writes an integer member as
`1.0` is another object (one with no fingerprint, since the identity domain refuses floats), and it cannot take the
parent's place. The record is found the same way: two events with the record's `metadata.uid` that differ only by
`1` against `1.0` are two events (`record_uid_reused`), and one event exported twice is one.

`parent_fingerprint` is not an OCSF attribute: OCSF's `delegation` object has `parent_uid` and nothing that binds the
parent's content. This claim version reads the attribute under that name and with the rule below. If OCSF defines
the binding under another name or rule, a new claim version reads that and this one is unchanged. A producer that
does not write `parent_fingerprint` gets `parent_unbound` for every hop: the claim cannot be `supported` for it,
except for a record whose delegation is itself a root.

## The fingerprint

The fingerprint is SHA-256 over the RFC 8785 (JCS) bytes of the parent delegation object as the export carries it,
without the Date/Time profile's `created_time_dt` and `expiration_time_dt`. Every other attribute is covered: the
parent's own `parent_fingerprint` (so each earlier ancestor is bound in turn), its `approvers`, and any attribute
this claim does not know. Arrays are covered in the order the export lists them. The parent object must lie in the
identity domain: null, booleans, strings of Unicode scalar values, integers within +-(2^53 - 1), arrays, and objects
whose member names are printable ASCII, nested at most 64 deep. A parent outside it (a fractional number, say) has no
fingerprint, so no child can bind it. This is the rule of the `probity-records` identity digests; the tests hold the
fingerprint to their shared vectors.

The `fingerprint` object must say `algorithm_id` 3 (SHA-256) and `serialization_id` 2 (JCS). Its `value` is read in
the encoding `encoding_id` names: Hex (either case) when `encoding_id` is 1 or absent, standard Base64 (2) or
Base64URL (3). OCSF cites RFC 4648 section 4 for Base64 and section 5 for Base64URL and states no exception to RFC
4648 section 3.2, which says an encoder MUST include the padding unless the citing specification says otherwise. So
both are read padded, in their one canonical spelling: a Base64URL value without its padding (the RFC 7515
convention, which OCSF does not cite) is a value its declared encoding cannot hold, and the input is refused with a
message that names the missing padding.

A value with no `encoding_id` declares no encoding (OCSF's `file_hash_t` is a value in any format, and `encoding_id`
is only recommended). It is read as Hex when it is 64 hex digits, and otherwise leaves the hop open
(`fingerprint_encoding_unsupported`): a `sha256:`-prefixed value, say. With `encoding_id` 1, 2 or 3 the same value is
malformed.

## The walk

From the record's delegation to a root (a delegation with no `parent_uid`), for each hop:

1. **Binding.** Every delegation in the export with the parent's `uid` is fingerprinted, and the one whose
   fingerprint is the value the child names is the bound parent. The first object with that `uid` is never taken
   on trust: an export that also holds a widened copy of the parent under the same `uid` still binds the real one.
2. **Scopes.** The child's `scopes` are a subset of the bound parent's.
3. **Audience.** The child's `audience` is the parent's. A bound parent with no `audience` is an unscoped
   delegation (OCSF: issuers that mint unscoped delegations omit it), so any child audience passes.
4. **Expiry.** The child's `expiration_time` is no later than the parent's.

### The root rule

Narrowing is transitive: scopes are a subset at each hop, expiry no later, and the audience equal or the parent
unscoped. Nothing binds the record's own delegation. So every hop between the record and the root could be
fabricated, and the record would still lie within the root the walk reaches: the verdict rests on that root being
the one the consumer pinned. A fabricated middle cannot carry the record outside the root it reaches, because each
child selects its parent by fingerprint; the root is the one delegation whose identity comes from the pin, so its
`uid` is the one looked up across the whole export.

For the root the walk reaches, after any number of bound hops (zero included) and under any pin, the first of these
that applies decides:

1. **The pin.** The root's `issuer_uid` is not the pin's, or the pin names a `uid` and the root's is another, or the
   pin names a `sha256` and the root has no fingerprint or another one: `root_unpinned`. The check names which pin
   members differ (`differs`).
2. **A root identity.** No hop was walked (the record's own delegation names no parent) and the pin names neither
   `uid` nor `sha256`: `record_is_root_unpinned`. A record whose `parent_uid` was removed looks exactly like one
   issued directly under the root issuer, and only a pinned root identity tells them apart.
3. **The root's uid bound to other content.** The export binds the root's `uid` to content other than the root's, in
   either of two ways: `root_uid_reused`.
   - **Another object.** Another delegation in the export carries the root's `uid` with other content (other scopes,
     audience, expiry, approvers, or a number of another type; the Date/Time siblings aside).
   - **A reference.** Some delegation in the export, on the walk or off it, has `parent_uid` equal to the root's `uid`
     and a `parent_fingerprint` this claim reads, and the bytes it names are not the root's fingerprint. A root outside
     the identity domain has no fingerprint, so every readable reference to its `uid` names other content. One digest
     spelled in any encoding is one digest.
4. **A reference this claim cannot read.** A `parent_fingerprint` under `parent_uid` equal to the root's `uid` names an
   algorithm, serialization or encoding this claim does not read: `root_fingerprint_unreadable`. The export says
   something about the root that the claim did not compare, and anything that leaves the chain open is
   `not_established`. When a reference also names other content, `root_uid_reused` takes precedence.

Otherwise the root passes, with `record_delegation_is_pinned_root` when no hop was walked and
`chain_bound_and_narrowing` otherwise. A child that names the root's `uid` with no `parent_fingerprint` binds no
content and adds nothing; one child riding on many events counts once. When clause 3 or 4 decides, the root check
carries `objects_with_other_content`, `fingerprints_naming_other_content` (each `child_uid` with the `named_sha256`)
and `fingerprints_unreadable` (each `child_uid` with the `reason`).

An honest export never trips clauses 3 and 4 with readable references: OCSF says a delegation `uid` is stable for the
delegation's lifetime, and no attribute of a delegation changes after it is issued. A producer that writes references
this claim cannot read (SHA-512, a serialization other than JCS, an Unknown or Other encoding, a `sha256:`-prefixed
value) already leaves every hop it writes open; under clause 4 its reason names the root.

The content pin removes the case the uid rules cannot see: a forged root under a `uid` that nothing else in the export
names. Against `root.uid` or the issuer alone, that root reads as the pinned one. Against `root.sha256`, the root's
bytes are fixed by the consumer, so no rewrite of the export, a forged root included, gives `supported` for authority
outside the pinned root's.

## Decisions

| decision | reason | when |
|---|---|---|
| `supported` | `chain_bound_and_narrowing` | every hop bound and narrowing; the root is pinned, and nothing in the export binds its `uid` to other content |
| `supported` | `record_delegation_is_pinned_root` | the record's delegation names no parent, is the root pinned by `uid` or `sha256`, and nothing in the export binds its `uid` to other content |
| `contradicted` | `scope_widened` | a bound hop's child holds a scope its parent lacks |
| `contradicted` | `audience_outside_parent` | a bound hop's child names another audience than its parent |
| `contradicted` | `expiry_extended` | a bound hop's child expires after its parent |
| `not_established` | `events_unavailable` | the export is not in the artifact root |
| `not_established` | `record_absent` | no event has the record's `metadata.uid` |
| `not_established` | `record_uid_reused` | two different events have it |
| `not_established` | `record_without_delegation` | the record carries no `delegation` |
| `not_established` | `parent_unbound` | a hop has `parent_uid` and no `parent_fingerprint` |
| `not_established` | `fingerprint_algorithm_unsupported` | the fingerprint is not SHA-256 |
| `not_established` | `fingerprint_serialization_unsupported` | its serialization is absent or not JCS |
| `not_established` | `fingerprint_encoding_unsupported` | its encoding is Unknown or Other, or absent with a value that is not 64 hex digits (a `sha256:` prefix included) |
| `not_established` | `parent_absent` | no delegation in the export has the parent's `uid` |
| `not_established` | `parent_differs` | delegations with that `uid` exist and none has the named fingerprint |
| `not_established` | `scopes_not_comparable` | the child or its bound parent lists no `scopes` |
| `not_established` | `audience_not_comparable` | the bound parent names an `audience` and the child does not |
| `not_established` | `expiry_not_comparable` | the child or its bound parent has no `expiration_time` |
| `not_established` | `chain_uid_repeated` | the walk reaches a `uid` it already passed |
| `not_established` | `root_unpinned` | the root's `issuer_uid`, `uid` or `sha256` is not the pin |
| `not_established` | `record_is_root_unpinned` | the record's delegation names no parent and the pin names neither root `uid` nor `sha256` |
| `not_established` | `root_uid_reused` | the export binds the root's `uid` to other content: another delegation with that `uid` and other content (the Date/Time siblings aside), or a `parent_fingerprint` under `parent_uid` = that `uid` naming another digest; at any hop count, under any pin |
| `not_established` | `root_fingerprint_unreadable` | a `parent_fingerprint` under `parent_uid` = the root's `uid` that this claim cannot read (algorithm, serialization or encoding) |

The walk stops at the first hop whose parent is not bound: nothing above an unbound parent is fixed by the record.
The first contradicting check is the reason, even above a hop that left a comparison open; when none contradicts,
the first check that leaves the claim open is. Each hop reports `parent_binding`, `scopes`, `audience` and `expiry`
checks, and the binding check names the digest the child names and how many objects in the export carry the
parent's `uid`.

The input is refused (exit 2, no verdict) when the export is not an array of event objects, when any event's
`delegation` is not an OCSF delegation object, when a `parent_fingerprint` comes without `parent_uid`, carries a
member the OCSF `fingerprint` object lacks, uses an id OCSF does not define, has a caption that disagrees with its
id, or holds a value its declared encoding cannot hold (a `sha256:` prefix under a declared encoding, or Base64 or
Base64URL without its padding). These refusals apply to every delegation in the export, including ones the record's
chain never reaches, and the refusal names the event and the attribute.

The grammar of a delegation object this claim reads, attribute by attribute (any other attribute is carried and
covered by the fingerprint, unread):

| attribute | must be |
|---|---|
| the event's `delegation` | an object; `null` is refused by this claim's grammar (OCSF states no meaning for a null attribute value) |
| `uid` | a nonempty string |
| `parent_uid`, `issuer_uid`, `audience` | when present, a nonempty string |
| `created_time`, `expiration_time` | when present, an integer (OCSF `timestamp_t`) |
| `created_time_dt`, `expiration_time_dt` | when present, an OCSF `datetime_t` string, matched whole with ASCII digits |
| `scopes` | when present, an array of nonempty strings |
| `approvers` | when present, an array of objects |
| `parent_fingerprint` | when present, an OCSF `fingerprint` object, with `parent_uid` present |
| the event's `metadata`, and its `uid` | when present, an object and a nonempty string |

An empty string is refused wherever the claim types a string: OCSF's `string_t` has no minimum length, but an empty
uid, audience or scope label names nothing a hop could be compared on, so this claim reads it as malformed rather
than as a value.

## What it does not show

A fingerprint shows which parent content a child named, not who computed it. Whoever can rewrite the events can
rewrite a whole chain and recompute every fingerprint, so the binding is as strong as the integrity protection of
the events (for example a signature over each event), which this claim does not verify. Nothing binds the record's
own delegation, so the claim rests on the root: it is `supported` only when the root is the one the consumer pinned
and nothing in the export (another delegation under the root's `uid`, or a fingerprint naming that `uid`) binds the
uid to other content. Against a `uid` pin alone, a forged root under a uid nothing else in the export names reads as
the pinned root; pin `root.sha256` and no rewrite of the export can give `supported` for authority outside the
pinned root's. The claim does not compare the record's time with
the delegation's expiry, check revocation, or judge whether the issuer was entitled to issue the root.

The Date/Time siblings `created_time_dt` and `expiration_time_dt` are checked only as OCSF `datetime_t` strings, never
against the integers beside them, and they are outside the fingerprint: the decision reads only `created_time` and
`expiration_time`. OCSF's `datetime_t` admits a spelling with no offset and any number of fraction digits, for which
agreement with an epoch-millisecond integer is not defined, so a reader of the export who reads `expiration_time_dt`
reads text no child named and this claim did not compare.

Worked example: `examples/delegation-chain-binding/` (the `bound-chain` vector). Vectors:
`tests/data/delegation-chain-binding/`, written with their expectations by `scripts/gen-delegation-chain-vectors.py`.
