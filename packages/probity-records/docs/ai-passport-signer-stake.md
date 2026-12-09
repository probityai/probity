# The signer's stake in an AI Passport

An AI Passport v1 (ServiceNow/ai-passport, 1.0-draft.1) describes an AI asset and is signed by its issuer. The
specification lets the issuer be the organisation's own control plane, and a vendor or a partner of a vendor can be the
party that signs an attestation about what it sells. A relying party may want to know, offline and without trusting a
label the signer chose, whether the party that signed has a stake in what it vouches for. `ai_passport.verify` answers
that at its `stake` step, which runs after `members` and before `validity` and reads only the verified Passport and the
relying party's configuration.

## In brief

`ai_passport.verify` checks an AI Passport v1 and, at its `stake` step, reports whether the issuer that signed it built
or sells the subject (`self`), is a commercial partner of a party that does (`partner`), or has no stake (`none`),
derived from the vendors the Passport names and the relying party's own stake table, never from the Passport's own
label. This page gives the derivation, the two refusals and the optional policy bound.

## The values

The values are those of the vocabulary term `signer_stake` (agent-evidence-vectors, `packages/vocabulary`, section
`principal_identity`), closed, strongest first:

| Value | When |
|---|---|
| `self` | the entity the relying party bound to the issuer is one of the vendor references the Passport names, or the stake table lists it under `own` (an organisation's own issuer) |
| `partner` | not `self`, and the stake table links the issuer's entity with a vendor the Passport names (from either side of the pair) |
| `none` | the stake table lists the issuer's entity as `independent`, every party the Passport names is a reference the verifier compares, and the host is known |
| `undetermined` | anything else; a verifier outcome, not a term value |

`Verdict.signer_stake` carries the value on every verdict that reached the step, and is None on a verdict decided at
`signature` or `members`.

## What the step reads

- **The parties.** `business_context.vendor.entity` and the `vendor.entity` of every `business_context.composition`
  entry, each entry evaluated, in any order and any number (section 3). A reference is a string of 1 to 2048 characters,
  compared exactly: no case folding, no Unicode normalisation, no trimming.
- **A party the verifier cannot compare.** A vendor named only by `name`, an empty or over-long `entity`, a vendor or
  an entry that is not an object, or a `composition` whose `entries` is not an array. Section 8.3 makes a name a
  reference only inside the issuer's namespace, which the relying party's table does not share. Such a party leaves
  every value but `self` undetermined, because it may be the signer itself.
- **The host.** `none` needs the host to be known: `issuance_class` is `owned`, or the subject's own vendor is named by
  reference. With `proxy`, or no class at all (section 3 says a check that reads an unknown class must not pass), and no
  such vendor, the party that runs the subject is unnamed and `none` is unreachable.
- **The configuration**, built before any Passport arrives: `IssuerAnchor.entity`, the relying party's reference for
  the party that runs the issuer, and `Anchors.stake`, a `StakeTable` of `own`, `partners`, `independent` and `aliases`.
  An alias is the only equivalence of references. `Anchors` refuses (`AnchorsInvalid`) a table in which one party could
  be independent under one reference and staked under another: an independent entity that is also own, a partner of
  anything, or an alias; an alias that is an entity of the alias table, or the alias of two entities; and any member
  that is not a frozenset of references. No table reads as an empty one, from which only `self` is derived.

Nothing the Passport carries lowers the derived stake: `none` comes only from the configuration, and every form of a
party the verifier cannot compare is read as possibly the signer.

## Refusals

Both are `reject` at step `stake`, with codes registered under the check `passport.stake`:

- `business_context.signer_stake`, an object `{"value": ...}` (section 8.2), is a declared value. One that is not one of
  the three values gives `passport_signer_stake_value_unknown`; one other than the derived value, or any declared value
  while the derivation is undetermined, gives `passport_signer_stake_mismatch`. Other members of the object are read by
  no check (section 8.5): a declared value can only restrict. `sign` refuses to sign a declared value every verifier
  rejects. A top-level `signer_stake` is ignored, as section 3 ignores every unrecognised top-level member.
- `verify(..., max_signer_stake=None | "partner" | "none")`. None requires nothing, so every existing caller keeps its
  verdict. A derived stake stronger than the bound gives `passport_signer_stake_exceeds_policy`; an undetermined one
  under any bound gives `passport_signer_stake_undetermined`. Any other bound raises `TypeError`. The declared value is
  judged before the bound.

## The value set and the vocabulary

probity-records does not depend on the vocabulary package, so `ai_passport.SIGNER_STAKES` is a literal set.
`tests/data/signer-stake/vocabulary-term.json` is a copy of the term's block taken from the agent-evidence-vectors
commit that landed it, with that commit id and the SHA-256 of `vocabulary.yaml` there, and a test holds the set and its
order to the copy.
