# Refund J01 December admission trust packet

This directory supplies Probity's two consumer-owned trust inputs for the
bounded simulator admission run coordinated in
[`aeoess/agent-governance-vocabulary#193`](https://github.com/aeoess/agent-governance-vocabulary/issues/193),
scheduled from `2026-12-15T14:00:00Z` through `2026-12-16T22:00:00Z`.
It does **not** supply the three PIC-owned inputs, run the admission adapter,
authorize a real refund, or claim a successful connected run.

The packet keeps the existing public test signer and the
`runner-admission-standin` issuer.  Renaming either one would imply that an
independent admission service now exists; it does not.  Version 4 changes the
validity window, the selection time and the identifiers that follow from them.
Version 3 expires before the run.

- selected at `2026-12-08T16:09:00Z`;
- valid from `2026-12-08T00:00:00Z` (inclusive);
- valid until `2026-12-18T00:00:00Z` (exclusive), the same end as the APS
  approval in the run's replacement bundle;
- workflow `wf-refund-193` and provider namespace `sim-local` only.

The evaluation (`eval-connected-december-3`) accepts exactly the canonical
SHA-256 reference of the issuance snapshot,
`sha256:7a8be53111eb3f5b535935785e552f975e8d00663268ea469ac2efe018e38a8e`.
`MANIFEST.json` records the size and SHA-256 of the raw files.  Both files are
strict JSON and contain only a publicly known test key.  They are safe for a
local simulator and carry no merchant, payment provider, or production
authority.

To check the packet, from `examples/checkout-runner`:

    uv run --frozen pytest tests/test_interop_packet.py

The run needs the independently produced files `pic-proposal.json`,
`pic-verification.json`, and `pic-keys.json`.  Substituting locally generated
placeholders would erase the independent-operator property that the interop is
intended to test.
