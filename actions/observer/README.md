# Read a retained evidence packet

Use this GitHub Action to reconstruct a selected Inspect execution or A2A packet in a consumer workflow. It reads saved bytes without rerunning the underlying agent.

To inspect the reader options, start in the repository root with Python 3.12 in a fresh environment on Linux.

```sh
python -m pip install ./packages/agent-evidence-observer
agent-evidence-read-native --help
```

## Select the input

Use the [consumer build guide](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/docs/NATIVE-CONSUMER-CI.md) to create the selection before running the Action. Pin the Action to a reviewed commit.

| Input | Value |
| --- | --- |
| `packet` | Absolute path to the retained packet |
| `selection` | Absolute path to a consumer-selected manifest outside the packet |
| `selection-sha256` | Digest of the separately reviewed manifest bytes |
| `output` | Absolute path for a fresh receipt directory |
| `timeout` | Seconds allowed for reading, default 120 |

Keep the entire output directory. The `report` output gives the path to `report.json`. A consistent reconstruction establishes agreement with selected bytes. Capture independence and model quality require separate evidence.

[Action definition](https://github.com/probityai/probity/blob/main/actions/observer/action.yml)
