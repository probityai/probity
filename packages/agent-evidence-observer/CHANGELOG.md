# Changelog

Releases before 0.3.0 are described on the [releases page](https://github.com/probityai/probity/releases?q=agent-evidence-observer).

## 0.3.0

### Fixed

- **A malformed packet is refused, not a crash.** `verify_packet` reads a packet's fields before every signature over
  them is checked, so a field that was missing or of the wrong type left 0.2.0 as a bare `TypeError` or `KeyError`.
  Each is now a `VerificationError` that names the problem.

### Changed

- **`agent-evidence-observer` answers every input with one JSON object.** `verify`, `verify-boundary` and
  `verify-workload` exit 0 when the record verifies and 1 when it is refused, with
  `{"reason": ..., "refusal": ..., "status": "refused"}` on standard output, where 0.2.0 printed a traceback. If the
  verifier itself fails they exit 3 with status `verifier-error`, so a consumer can tell a wrong record from a check
  that did not finish. A usage error still exits 2.
- **Breaking: one grant model.** `probity_observer.grant_records` is replaced by `probity_observer.exact_grant`. An
  exact request is now a `probity-records` capability grant, passed as a chain and presented with a permit, and its
  window includes both ends; the old grant's end was excluded. `verify_dispatch_bundle`, `verify_ticket_result`,
  `verify_aae_ticket_result`, `replay_checks` and `replay_consumption` read the new form by default.
- **`probity-records` is a dependency** (`>=0.9.0,<0.21`), so the base install brings it and its own dependencies.
- A refund handoff record whose profile is written under `https://probityai.org/` reads as the same contract as one
  under `https://probityai.github.io/`.

### Added

- **Witnessed trajectories.** `TrajectoryRecorder` hash-links the events of a run, `TrajectoryWitness` counts each
  entry itself and signs the head it counted, and `verify_trajectory` checks a file against that head, so a dropped
  tail is found. See [docs/TRAJECTORY.md](docs/TRAJECTORY.md).
- **Resolution records.** `probity_observer.resolution.ResolutionObserver` writes what agent discovery declared and
  where each call went into one trajectory. See [docs/RESOLUTION.md](docs/RESOLUTION.md).
- **`probity_observer.retained_grants`** reads runs signed under the grant form of 0.2.0 and earlier, against the
  exact module bytes those runs pinned.

### Upgrading

Code that imports `probity_observer.grant_records` imports `probity_observer.exact_grant` instead. To verify a run
signed with a 0.2.0 grant, pass `grant_verifier=probity_observer.retained_grants` to the readers named above. A script
that searched the output of `verify` for a traceback reads the exit code or the JSON `status`.
