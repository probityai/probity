# probityai

[![PyPI](https://img.shields.io/pypi/v/probityai.svg)](https://pypi.org/project/probityai/)

The `probityai` command checks a claim about an AI agent against evidence bytes you pinned, offline, and prints a decision you can replay.

For platform engineers, auditors and incident reviewers, it shows which part of the evidence supports or contradicts a claim.

## Quick start

Use Python 3.12 or later in a virtual environment. The verifier includes a sample report, its source document and the policy to apply.

```sh
pip install probityai
samples="$(python -c 'from importlib.resources import files; print(files("agent_evidence_verify.samples"))')"
probityai verify "$samples/case.json" --policy "$samples/policy-june.json"
```

The decision begins with

```text
Probity decision packet v1
Case: "source-coverage-demo"
Claim: source_text_coverage/v1
Decision: contradicted
Reason: selected_span_missing_from_record
```

The source contains a passage that the report omits. For a complete report, use `case-complete.json` and `policy-complete.json`.

Every valid decision exits 0, including `contradicted` and `not_established`. Invalid input exits 2. In CI, add `--json` and read the `decision` field.

## Status

Alpha, Apache-2.0. See [PyPI](https://pypi.org/project/probityai/) for release history and run `probityai --version` to check your installed version.

## Commands

| Command | What it does | Documentation |
| --- | --- | --- |
| `probityai verify` | Checks a claim against pinned evidence or a DSSE envelope | [Verifier](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/README.md) |
| `probityai --help` | Lists commands in this environment | [How packages register a command](https://github.com/probityai/probity/blob/main/docs/architecture/MONOREPO.md#the-probityai-command) |

Packages add commands through the `probityai.cli_subcommands` entry point group. The [Agent Evidence repository](https://github.com/probityai/agent-evidence-vectors) publishes the shared conformance tests.

[Browse tools by task and language](https://probityai.org/tools/).
