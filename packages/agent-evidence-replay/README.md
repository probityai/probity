# agent-evidence-replay

Replay a lab-produced agent action record: recompute its digest chain and flag a changed step (tamper) or a missing one (gap).

It is for evaluators and auditors who receive an action record from an AI lab and need to know the record is whole before they read it.

Use Python 3.12 or later in a virtual environment. The example uses a POSIX shell, `curl`, `mktemp` and `sed` to fetch a three-step test record and remove its middle step.

```sh
pip install agent-evidence-replay
work="$(mktemp -d)"
base=https://raw.githubusercontent.com/probityai/probity/1df377424678e6b99c5ef0a4e12109319a21d90f/packages/agent-evidence-replay/tests/fixtures/accept-3
curl -fsSL "$base/record.jsonl" -o "$work/record.jsonl"
curl -fsSL "$base/pin.json" -o "$work/pin.json"
agent-evidence-replay verify "$work"
sed '2d' "$work/record.jsonl" > "$work/gap.jsonl"
agent-evidence-replay verify "$work/gap.jsonl" --pin "$work/pin.json"
```

The intact record passes. The second verification deliberately exits 1. Its last step still matches the pin, but the missing middle step breaks the chain.

```text
intact: 3 steps, end proven
gap: 2 steps, end proven
  link_broken [gap] line 1 r3: previousHash is '7c6c5a39d12385841b159fa8852527343c9a3455e96fa32cbfd07b7f76ac9e5a', expected 'd85166b0870a7b1b82f5c9f43f2db1de992becdecf774e9353aeedaa94156970'; the pin names step 'r2' here
  step_missing [gap] r2: a pinned step is absent
```

The files come from the AI Agent Action conformance suite. The bundled pin makes the demo repeatable. In real use, keep an independent copy of a trusted pin.

Exit 0 means intact, 1 means tampered, gap or broken, 2 means the record cannot be read. `--json` prints the findings as JSON.

## How to use it

1. When you first receive a record, make a pin and keep it where the lab cannot reach: `agent-evidence-replay pin record.jsonl > pin.json`.
2. Replay every later copy against that pin: `agent-evidence-replay verify record.jsonl --pin pin.json --require-end`.
3. If someone can replace both a record and its pin, a successful replay cannot establish which record you received originally.

A chain alone shows where a link breaks. A pin that lists each step helps distinguish a missing step from an altered one.

## Status

Version 0.1.0 on [PyPI](https://pypi.org/project/agent-evidence-replay/). The digest chain, the pin and the tamper and gap findings work and are tested against a real record and edits of it. The chain is unsigned, so a whole new consistent chain replays intact; check the lab's signature separately. Re-running the recorded tool calls is not built yet.

## Documentation

| page | read it for |
| --- | --- |
| [Specification](https://github.com/probityai/probity/blob/main/packages/agent-evidence-replay/SPEC.md) | the record format, every check and finding code, the pin, and what a replay does not establish |
| [Fixtures](https://github.com/probityai/probity/blob/main/packages/agent-evidence-replay/tests/fixtures/README.md) | where the test records come from |

## Planned, not built yet

- ZIP bundles that also pin the artifacts a step names (SPEC section 8, layer 1): `agent-evidence-replay verify bundle.zip`.
- Signed pins and witness heads (layer 2).
- Re-execution of recorded tool calls against a recorded environment (layer 3).
