# Probity

<p>
<a href="https://github.com/probityai/probity/actions/workflows/ci.yml"><img height="16" alt="CI" src="https://github.com/probityai/probity/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://pypi.org/project/agent-evidence-verify/"><img height="16" alt="Version" src="https://img.shields.io/pypi/v/agent-evidence-verify?style=flat-square&color=blue&label=&logo=pypi&logoColor=white&cacheSeconds=3600"></a>
<a href="https://pepy.tech/projects/agent-evidence-verify"><img height="16" alt="Downloads" src="https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-verify.svg"></a>
<a href="https://github.com/probityai/probity/blob/main/LICENSE"><img height="16" alt="License" src="https://raw.githubusercontent.com/probityai/probity/main/assets/badges/license.svg"></a>
<a href="https://github.com/probityai/probity/stargazers"><img height="16" alt="Stars" src="https://raw.githubusercontent.com/probityai/probity/main/assets/badges/stars.svg"></a>
</p>

Probity records what an AI agent did and checks claims about the run against evidence you select.

It's for auditors, incident reviewers and relying parties who need a decision they can replay, and for tool authors who want their records checked the same way.

## Quick start

Use Python 3.12 or later in a virtual environment. The verifier ships with a source document, reports and sample policies.

```sh
pip install agent-evidence-verify
samples="$(python -c 'from importlib.resources import files; print(files("agent_evidence_verify.samples"))')"
agent-evidence-verify "$samples/case.json" --policy "$samples/policy-june.json"
```

The decision begins with

```text
Probity decision packet v1
Case: "source-coverage-demo"
Claim: source_text_coverage/v1
Decision: contradicted
Reason: selected_span_missing_from_record
```

A selected passage is in the source capture but missing from the stored report. Swap in `policy-april.json` for `not_established`, or `case-complete.json` with `policy-complete.json` for `supported`.

A valid decision exits 0 even when the evidence contradicts the claim. For automation, pass `--json` and read `decision`.

[![The June capture contradicts the truncated report and supports the complete one. It falls outside the April policy window.](media/source-coverage.svg)](media/source-coverage.gif)

[Play the three outcomes once](media/source-coverage.gif) · [Inspect the sample files](https://github.com/probityai/probity/tree/agent-evidence-verify-v0.14.0/packages/agent-evidence-verify/examples/source-coverage)

Use `uv add agent-evidence-verify` to add the verifier to a project. For the `probityai verify` command, install `probityai` with `uv add probityai` or `pip install probityai`.

## Status

The `agent-evidence-*` packages provide shared formats and checks. The `probity*` tools build on them. Each package keeps its own version and release tag, `<name>-v<version>`.

**Evidence layer**

| package | registry | version | downloads |
| --- | --- | :---: | :---: |
| [agent&#8209;evidence&#8209;mcp](https://github.com/probityai/probity/blob/main/packages/agent-evidence-mcp/README.md) | PyPI | <img alt="agent-evidence-mcp PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-mcp?label="> | [![agent-evidence-mcp downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-mcp.svg)](https://pepy.tech/projects/agent-evidence-mcp) |
| [agent&#8209;evidence&#8209;observer](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/README.md) | PyPI | <img alt="agent-evidence-observer PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-observer?label="> | [![agent-evidence-observer downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-observer.svg)](https://pepy.tech/projects/agent-evidence-observer) |
| [agent&#8209;evidence&#8209;verify](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/README.md) | PyPI | <img alt="agent-evidence-verify PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-verify?label="> | [![agent-evidence-verify downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-verify.svg)](https://pepy.tech/projects/agent-evidence-verify) |
| [agent&#8209;evidence&#8209;a2a](https://github.com/probityai/probity/blob/main/packages/agent-evidence-a2a/README.md) | PyPI | <img alt="agent-evidence-a2a PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-a2a?label="> | - |
| [agent&#8209;evidence&#8209;replay](https://github.com/probityai/probity/blob/main/packages/agent-evidence-replay/README.md) | PyPI | <img alt="agent-evidence-replay PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-replay?label="> | - |

- `agent-evidence-mcp` runs a read-only MCP server that checks claims and replays conformance vectors offline.
- `agent-evidence-observer` checks retained write records and selected native reports offline.
- `agent-evidence-verify` reports whether the evidence supports, contradicts or fails to establish a claim.
- `agent-evidence-a2a` checks A2A card signatures against the served bytes and tests verifiers, canonicalizers and webhook filters.
- `agent-evidence-replay` flags changed or missing steps in a lab’s action record.

**Product**

| package | registry | version | downloads |
| --- | --- | :---: | :---: |
| [probityai](https://github.com/probityai/probity/blob/main/packages/probityai/README.md) | PyPI | <img alt="probityai PyPI version" src="https://img.shields.io/pypi/v/probityai?label="> | [![probityai downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probityai.svg)](https://pepy.tech/projects/probityai) |
| [probity&#8209;verify](https://github.com/probityai/probity/blob/main/packages/probity-verify/README.md) | PyPI | <img alt="probity-verify PyPI version" src="https://img.shields.io/pypi/v/probity-verify?label="> | [![probity-verify downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probity-verify.svg)](https://pepy.tech/projects/probity-verify) |
| [probity&#8209;ratchet](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/README.md) | PyPI | <img alt="probity-ratchet PyPI version" src="https://img.shields.io/pypi/v/probity-ratchet?label="> | [![probity-ratchet downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probity-ratchet.svg)](https://pepy.tech/projects/probity-ratchet) |
| [probity&#8209;ratchet&#8209;cases](https://github.com/probityai/probity/blob/main/packages/probity-ratchet-cases/README.md) | PyPI | <img alt="probity-ratchet-cases PyPI version" src="https://img.shields.io/pypi/v/probity-ratchet-cases?label="> | [![probity-ratchet-cases downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probity-ratchet-cases.svg)](https://pepy.tech/projects/probity-ratchet-cases) |
| [probity&#8209;effects](https://github.com/probityai/probity/blob/main/packages/probity-effects/README.md) | PyPI | <img alt="probity-effects PyPI version" src="https://img.shields.io/pypi/v/probity-effects?label="> | - |
| [probity&#8209;records](https://github.com/probityai/probity/blob/main/packages/probity-records/README.md) | PyPI | <img alt="probity-records PyPI version" src="https://img.shields.io/pypi/v/probity-records?label="> | - |

- `probityai` provides the `probityai verify` command.
- `probity-verify` installs `agent-evidence-verify` and keeps old imports working.
- `probity-ratchet` tests a proposed guard against past failures and fresh cases, then signs the decision.
- `probity-ratchet-cases` grades an agent’s work on final system state across a simulated company.
- `probity-records` signs a journal of tool calls so a reviewer can check approvals and outcomes offline.
- `probity-effects` tracks tool calls through lost replies and tests recovery scenarios.

For new projects, choose `agent-evidence-verify` over the compatibility package `probity-verify`. Record resolved versions in your lock file.

For Rust, [ssf-evidence](https://github.com/probityai/probity/blob/main/crates/ssf-evidence/README.md) checks the signed evidence behind identity events. The [Keycloak listener](https://github.com/probityai/probity/blob/main/integrations/keycloak-evidence-hook/README.md) records grants. The [conformance repository](https://github.com/probityai/agent-evidence-vectors) holds the shared test cases, vocabulary and admission rules.

[Node journal verifier](node/probity-records-verify/README.md) · [Observer Action](actions/observer/README.md) · [Identity vectors Action](actions/records-identity/README.md)

The Claude Code and Cursor plugins ship from [harnesses/agent-evidence-plugins](https://github.com/probityai/probity/blob/main/harnesses/agent-evidence-plugins/README.md).

## Work on the repository

```sh
uv sync --all-packages --all-extras
uv run python -m pytest
```

## Documentation

| page | read it for |
| --- | --- |
| [Tool directory](https://probityai.org/tools/) | browse by task and language |
| [Verifier installation guide](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/install.md) | install a specific version or run the sample from source |
| [Repository layout](https://github.com/probityai/probity/blob/main/docs/architecture/MONOREPO.md) | the workspace, the `probityai` command seam, CI and releases |
| [Agent instructions](https://github.com/probityai/probity/blob/main/AGENTS.md) | commands to run before a change |
| [Contributing](https://github.com/probityai/probity/blob/main/CONTRIBUTING.md) | reporting a problem and opening a pull request |

## License

Apache-2.0, per directory. Each member carries its own `LICENSE`.
