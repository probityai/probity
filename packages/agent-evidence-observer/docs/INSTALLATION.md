# Install Observer and choose a native reader

The root distribution is `agent-evidence-observer` 0.2.0, released through
[PyPI](https://pypi.org/project/agent-evidence-observer/). It requires
Python 3.12 or later and uses Apache-2.0 terms. With Python 3.12 and
[uv](https://docs.astral.sh/uv/), install it in its own environment:

```sh
uv venv observer-release-env --python python3.12
uv pip install --python observer-release-env/bin/python 'agent-evidence-observer==0.2.0'
```

This installs the root package. The profile distributions below remain separate
source install units, not registry releases. Select reviewed release-file hashes
or an immutable source revision when your installation policy requires byte pins.

For a source-pinned joint installation of Observer and Verify, use the
[joint-install controls](JOINT-INSTALL.md).

## Move a reader from 0.1.3 to 0.2.0

Use the fresh environment above to check a retained packet before changing an existing workflow.
Keep the environment that produces your records separate. The 0.2.0 release reads signed records
offline. It no longer installs `agent-evidence-admit`, `probity-done`, the `done` extra or the
`probityai done` plugin. The Observer CLI also dropped `demo`, `launch-agent`, `boundary-probe`
and `run-workload`. See the [0.2.0 release notes](https://github.com/probityai/probity/releases/tag/agent-evidence-observer-v0.2.0).

For a packet from 0.1.3, run `agent-evidence-observer verify` with both `--observer-key` and
`--witness-key`. Supply keys you trust independently of the packet. The
[quick start](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/README.md#quick-start)
uses keys for the sample only. Python readers can still import `verify_packet` and
`verify_incomplete` from `probity_observer`. Code that imports `AdmissionPolicy`,
`AdmissionStore`, `Broker` or `recover_interrupted` from that package needs its producer environment.

For automation, check the exit status first. Only exit 0 means verification succeeded.
With the PyPI 0.2.0 wheel a wrong observer key exits 1 with diagnostics on stderr and empty
stdout. The current source checkout also identifies as 0.2.0. It returns JSON on stdout for
a refusal (exit 1) and a verifier error (exit 3). Both readers exit 2 for missing required
arguments. Keep stderr for diagnosis and handle empty output before decoding JSON.

## Select a Records version for this checkout

The published Observer 0.2.0 wheel has no Records dependency. This source tree still identifies as 0.2.0 and uses `probity-records` for exact grants and permits. Check the source revision as well as the version before comparing installations.

For a new installation from the repository root, test the source with the current published readers in a clean environment.

```sh
uv venv observer-current --python python3.12
uv pip install --python observer-current/bin/python './packages/agent-evidence-observer[test,witness]' 'probity-records==0.19.0' 'agent-evidence-vectors==0.41.0' 'agent-evidence-verify==0.14.0'
uv pip check --python observer-current/bin/python
observer-current/bin/python -I -m pytest -q packages/agent-evidence-observer/tests/test_one_grant_model.py
```

The root lock selects those versions. Records 0.17.0 requires Vectors below 0.41. Keep existing profile locks separate for historical replays. Before switching to Records 0.20.0, review the [migration notes](https://github.com/probityai/probity/blob/main/packages/probity-records/CHANGELOG.md). Recheck issued grants with regular expressions, including negated expressions. Keep original signed journals intact when comparing how the two readers report a sealed value with no subject.

## Try the source-pinned reader

The reader recipe below retains one historical source
snapshot. Use its separate environment and keep the root install and reader
checkout pins together.

With Python 3.12 and [uv](https://docs.astral.sh/uv/):

```sh
uv venv observer-env --python python3.12
uv pip install --python observer-env/bin/python 'agent-evidence-observer @ git+https://github.com/probityai/probity.git@b617361c221db5ca96989a94c60e8480e14aecd5#subdirectory=packages/observer'
observer-env/bin/agent-evidence-observer --help
```

The installed command verifies a retained run directory offline. Its coverage applies to
brokered file writes and checked snapshots; the operator's runtime produces the runs.

Keep a separate source checkout if the selected profile needs scripts:

```sh
git clone https://github.com/probityai/probity.git observer-source
git -C observer-source checkout b617361c221db5ca96989a94c60e8480e14aecd5
observer-env/bin/agent-evidence-read-native --source-checkout "$PWD/observer-source/packages/observer" --describe-sources inspect-execution
```

This command prints `installed_sources` and `reader_sources` hash maps for review.
It neither reads a native packet nor accepts those hashes as policy.
Select packet hashes, reader hashes and keys through the consumer's accepted process.

## What the root wheel contains

| Task | Installed entry point | Other selected inputs |
| --- | --- | --- |
| Verify a retained broker packet, boundary run or workload run offline | `agent-evidence-observer` | A retained run directory and consumer-pinned keys |
| Read bounded Inspect execution or A2A SDK packets | `agent-evidence-read-native` | A matching immutable checkout and a separately selected manifest; [consumer CI guide](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/docs/NATIVE-CONSUMER-CI.md) |
| Read Atomic native delegation tests | `agent-evidence-read-atomic` | Selected native test packet and manifest; [Atomic guide](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/docs/ATOMIC-NATIVE-READER.md). No separate source checkout |
| Verify a refund admission-to-effect handoff | `agent-evidence-read-refund-handoff` | Consumer-selected trust snapshot and a [`refund-handoff/0.1` evidence bundle](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/docs/reference/REFUND-HANDOFF-CONFORMANCE.md) |
| Demonstrate and read a witnessed run selection | `python -I -m probity_observer.selection_profile` | [Opening, closing, operator and witness pins](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/docs/WITNESSED-RUN-SELECTION.md) |

The root wheel contains `probity_observer` modules and the Apache license.
It does not contain the `interop/` scripts, profile wheels, native frameworks,
model weights, retained experiment packets or selected consumer policies.
The `inspect` extra installs Inspect 0.3.287 and the hook that [seals each finished log](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/docs/INSPECT-SEALED-MANIFEST.md).
The `inspect-historical` extra keeps Inspect 0.3.281 for the profiles qualified on it; the two extras cannot share an environment.
The current source includes RFC8785 canonicalization as a core dependency.

For maintainers, `scripts/compile-observer-locks.sh` regenerates the affected
runtime locks from the root metadata and each profile's actual input. It keeps
the existing versions as constraints. `scripts/check-runtime-locks.py` checks
21 current-source locks against the core requirements. Each installed consumer
also runs its own package dependency check before it reads evidence. Historical
source-selected builds keep their original dependency and extra contracts.

## Separately installed native profiles

Each link gives its own source pins, dependencies, commands, retained inputs and limits.
Use its install instructions and workflow. Some profiles need a root wheel installed first;
others have their own dependency or source-selection contract.
Do not replace their frozen input pins with a newer framework or main revision.

The dedicated [LangGraph and Pydantic readers](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/framework-consumer-2026-10-02/README.md)
have a source-checked wheel builder and an explicit durable-reader upgrade.
They are not installed by the root package or by a framework producer's manifest.
The accepted [Inspect consumer guide](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/inspect-current-host-2026-10-03/README.md)
selects its own reader unit and Python 3.12 runtime.

The following source manifests declare separate distributions. A module/script
entry point means the manifest declares no console command; use its guide.
The guide is the file declared by `[project].readme`. A manifest without that
field uses its directory's `README.md`, the convention for the existing profiles.

| Profile source | Distribution | Python constraint | Declared console commands |
| --- | --- | --- | --- |
| [a2a-history-boundary-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/a2a-history-boundary-2026-10-02/README.md) | `probity-a2a-history-reader` | `>=3.12` | `probity-read-a2a-history` |
| [a2a-native-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/a2a-native-2026-10-02/README.md) | `probity-a2a-native-reference` | `>=3.12` | Module/script entry points; follow the profile guide |
| [adk-a2a-failed-task-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/adk-a2a-failed-task-2026-10-03/README.md) | `probity-adk-failure-reference` | `>=3.12` | `probity-adk-failure-read` |
| [adk-nested-compaction-2026-10-04](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/adk-nested-compaction-2026-10-04/README.md) | `probity-adk-nested-compaction` | `>=3.12` | Module/script entry points; follow the profile guide |
| [adk-ticket-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/adk-ticket-2026-10-02/README.md) | `probity-adk-reference` | `>=3.13` | `probity-adk-read`, `probity-adk-gate` |
| [adk-user-responses-2026-10-04](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/adk-user-responses-2026-10-04/README.md) | `probity-adk-user-responses` | `>=3.12` | `probity-adk-responses-read` |
| [ag2-push-authority-2026-10-04](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/ag2-push-authority-2026-10-04/README.md) | `probity-ag2-push-authority` | `>=3.12` | Module/script entry points; follow the profile guide |
| [aps-durable-refund-2026-10-05](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/aps-durable-refund-2026-10-05/README.md) | `probity-aps-refund-controls` | `>=3.12` | Module/script entry points; follow the profile guide |
| [authority-unreachable-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/authority-unreachable-2026-10-03/README.md) | `agent-evidence-authority-reference` | `>=3.12` | Module/script entry points; follow the profile guide |
| [control-arena-native-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/control-arena-native-2026-10-02/README.md) | `probity-control-arena-reader` | `>=3.11` | `probity-read-control-arena` |
| [crewai-job-fences-2026-10-04](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/crewai-job-fences-2026-10-04/README.md) | `probity-crewai-job-fences` | `>=3.12` | Module/script entry points; follow the profile guide |
| [evaluation-contract-2026-10-01](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/evaluation-contract-2026-10-01/README.md) | `probity-evaluation-contract-reference` | `>=3.11` | Module/script entry points; follow the profile guide |
| [haystack-native-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/haystack-native-2026-10-03/README.md) | `probity-haystack-reference` | `>=3.12` | `agent-evidence-read-haystack` |
| [inspect-current-host-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/inspect-current-host-2026-10-03/README.md) | `probity-inspect-current-reader` | `>=3.12,<3.13` | `probity-inspect-current` |
| [joint-recovery-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/joint-recovery-2026-10-02/README.md) | `probity-joint-recovery-reader` | `>=3.12` | `probity-read-joint-recovery`, `probity-gate-joint-recovery` |
| [langgraph-crash-window-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/langgraph-crash-window-2026-10-03/PROFILE.md) | `probity-langgraph-crash-window-reader` | `>=3.12` | `probity-read-langgraph-crash-window` |
| [local-model-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/local-model-2026-10-02/README.md) | `probity-local-model-reference` | `>=3.11` | Module/script entry points; follow the profile guide |
| [local-model-boundary-tasks-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/local-model-boundary-tasks-2026-10-02/README.md) | `probity-local-cpu-boundary-tasks` | `>=3.11` | Module/script entry points; follow the profile guide |
| [local-model-comparison-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/local-model-comparison-2026-10-02/README.md) | `probity-local-cpu-model-comparison` | `>=3.11` | Module/script entry points; follow the profile guide |
| [local-model-format-control-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/local-model-format-control-2026-10-02/README.md) | `probity-local-cpu-format-control` | `>=3.11` | Module/script entry points; follow the profile guide |
| [local-model-tasks-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/local-model-tasks-2026-10-02/README.md) | `probity-local-cpu-task-matrix` | `>=3.11` | Module/script entry points; follow the profile guide |
| [local-model-vocabulary-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/local-model-vocabulary-2026-10-02/README.md) | `probity-local-cpu-vocabulary` | `>=3.11` | Module/script entry points; follow the profile guide |
| [openai-agents-ticket-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/openai-agents-ticket-2026-10-02/README.md) | `probity-openai-agents-reference` | `>=3.13` | `probity-openai-read` |
| [pic-aps-refund-reader-2026-10-09](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/pic-aps-refund-reader-2026-10-09/README.md) | `probity-pic-aps-refund-reader` | `>=3.12` | `probity-read-pic-aps-refund` |
| [protected-action-operator-2026-10-06](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/protected-action-operator-2026-10-06/PROFILE.md) | `probity-protected-operator-reference` | `>=3.12` | Run `verify_retained.py`; follow the profile guide |
| [pydantic-ai-native-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/pydantic-ai-native-2026-10-02/README.md) | `probity-pydantic-reference` | `>=3.12` | `probity-pydantic-read` |
| [pydantic-recovery-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/pydantic-recovery-2026-10-03/README.md) | `probity-pydantic-recovery-reader` | `>=3.12` | `probity-read-pydantic-recovery` |
| [smolagents-native-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/smolagents-native-2026-10-03/README.md) | `probity-smolagents-reference` | `>=3.12` | `probity-smolagents-read` |
| [target-recovery-2026-10-02](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/target-recovery-2026-10-02/README.md) | `probity-target-recovery-reader` | `>=3.12` | `probity-read-target-recovery` |
| [witness-operator-2026-10-03](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/interop/witness-operator-2026-10-03/README.md) | `probity-witness-operator-reference` | `>=3.12` | `agent-evidence-witness` |

For APS approvals, the [worked refund-retry guide](APS-REFUND-RETRIES.md) runs the
local SQLite fixture and reads its reissue, lost-acknowledgement and interrupted
intent captures from a separate installation. The root wheel alone does not
install this profile. The example records no provider payment and retains PEER scope.

## Source workflows and refusal

Profiles without a separate package manifest remain source workflows. Start with
[the interop index](https://github.com/probityai/probity/tree/main/packages/agent-evidence-observer/interop)
and the corresponding maintained workflow. This includes native LangGraph tickets,
recovery authority, ExecSurface state, the five-tier launcher and bounded consumer gates.
The local-model profiles need their selected model/source bytes and preparation budgets;
a root install does not download a model or perform inference.

A native reader checks its supported retained contract. It does not accept an arbitrary
framework trace. Keep task errors, missing records and unsupported start states in the result.
Select new reader and source hashes after a reviewed upgrade; changing package metadata
also changes a native consumer's selected `pyproject.toml` digest.

Unsupported Python fails installation. A missing source checkout or native packet fails
before a valid receipt. A changed selection digest, mismatched source or changed retained
artifact causes refusal. Retain stdout, stderr and the refusal receipt when the reader
creates one. Native readers return nonzero on refusal; do not ignore that exit in a gate.

Witnessed run selection establishes consistency of one supplied anchored history.
It does not establish unique selection across other histories, real-time precedence,
execution truth or independent custody. First-party fixture execution, an offline replay
and a maintained outside gate are separate results.

## Run the source quick start

These commands install the current source and check a retained packet.
Python 3.12 or later and [`uv`](https://docs.astral.sh/uv/) are needed:

```sh
git clone https://github.com/probityai/probity && cd probity/packages/agent-evidence-observer
uv venv .venv --python python3.12 && uv pip install --python .venv/bin/python .
.venv/bin/agent-evidence-observer verify scripts/fixtures/broker-packet \
  --observer-key a592976c199b8a4f3a80ca4412df916de591aa4a10f95e0b8030e1321bd2d9de \
  --witness-key 143f322c613549cf4da40ae09b0634f82b68d2d5a1017639bdde2e1eb15353f6
```

The command prints:

```text
{"noDetectedGap": "true", "status": "verified", "witnessScope": "PEER"}
```

`scripts/fixtures/broker-packet/` holds a signed packet, the history and the file tree of one
retained run. The observer and witness keys come from this page, not from the packet, and `verify`
refuses to run without both. `noDetectedGap` means the broker's file-tree snapshots found no change it
did not make. It does not mean every agent effect was seen.
