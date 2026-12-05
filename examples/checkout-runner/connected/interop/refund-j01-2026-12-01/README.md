# Refund J01 December admission trust packet

This directory supplies Probity's two consumer-owned trust inputs for the
bounded simulator admission run coordinated in
[`aeoess/agent-governance-vocabulary#193`](https://github.com/aeoess/agent-governance-vocabulary/issues/193).
It does **not** supply the three PIC-owned inputs, run the admission adapter,
authorize a real refund, or claim a successful connected run.

The packet deliberately keeps the existing public test signer and the
`runner-admission-standin` issuer.  Renaming either one would imply that an
independent admission service now exists; it does not.  Version 3 changes only
the selection window, which version 2 set for the December 1--2 simulator run
and which ended at `2026-12-05T00:00:00Z`, before that run took place:

- selected at `2026-12-05T15:55:00Z`;
- valid from `2026-12-05T00:00:00Z` (inclusive);
- valid until `2026-12-12T00:00:00Z` (exclusive);
- workflow `wf-refund-193` and provider namespace `sim-local` only.

The evaluation accepts exactly the canonical SHA-256 reference of the issuance
snapshot.  Both files are strict JSON and contain only a publicly known test
key.  They are safe for a local simulator and carry no merchant, payment
provider, or production authority.

The run is still blocked on the independently produced files
`pic-proposal.json`, `pic-verification.json`, and `pic-keys.json`.  Substituting
locally generated placeholders would erase the independent-operator property
that the interop is intended to test.
