# probityai

<p>
<a href="https://github.com/probityai/probity/actions/workflows/ci.yml"><img height="16" alt="CI" src="https://github.com/probityai/probity/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://pypi.org/project/agent-evidence-verify/"><img height="16" alt="Version" src="https://img.shields.io/pypi/v/agent-evidence-verify?style=flat-square&color=blue&label=&logo=pypi&logoColor=white&cacheSeconds=3600"></a>
<a href="https://pepy.tech/projects/agent-evidence-verify"><img height="16" alt="Downloads" src="https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-verify.svg"></a>
<a href="https://github.com/probityai/probity/blob/main/LICENSE"><img height="16" alt="License" src="https://raw.githubusercontent.com/probityai/probity/main/assets/badges/license.svg"></a>
<a href="https://github.com/probityai/probity/stargazers"><img height="16" alt="Stars" src="https://raw.githubusercontent.com/probityai/probity/main/assets/badges/stars.svg"></a>
</p>

Open source tools to test AI agents, approve what they do, and check what they did. Each one is a small package that runs on your own machine.

They're for teams that let agents touch money, accounts or tickets, and for the auditors who check the work afterwards.

| You want to | Use | What it can't do |
| --- | --- | --- |
| Test an agent before it touches real accounts | [`probity-ratchet-cases`](https://github.com/probityai/probity/blob/main/packages/probity-ratchet-cases/README.md): 52 tasks in a simulated company, graded on what the agent changed | It tests in that company, not in your own systems |
| Approve one exact action, and be able to withdraw the permission | [`probity-records`](https://github.com/probityai/probity/blob/main/packages/probity-records/README.md): signed approvals, permissions that can only narrow when handed on, and withdrawals, all checkable offline | It records and checks. It doesn't stop a call by itself |
| Avoid a second email or payment when a reply is lost | [`probity-effects`](https://github.com/probityai/probity/blob/main/packages/probity-effects/README.md): asks the receiving service before anything is sent again | Supply the lookup. Multiple workers need `pip install "probity-effects>=0.3.0"` and one shared local journal. Across machines, the service must reject duplicate keys |
| Check what an agent says it did | [`agent-evidence-verify`](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/README.md): compares the claim with files you hold, and answers supported, contradicted or not established | It can't tell you about something nobody recorded, and checking your own files takes setup |
| Keep a failure from coming back | [`probity-ratchet`](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/README.md): turns the failure into a rule, kept only if ordinary work still passes | It changes the rules around a model, not the model |
| Give an assistant a checker | [`agent-evidence-mcp`](https://github.com/probityai/probity/blob/main/packages/agent-evidence-mcp/README.md): comes with a sample to try | Checking your own files still takes expert setup |
| Check the signature on an A2A agent card | [`agent-evidence-a2a`](https://github.com/probityai/probity/blob/main/packages/agent-evidence-a2a/README.md) | A valid signature doesn't make the agent trustworthy |
| Test your own record checker | [`agent-evidence-vectors`](https://github.com/probityai/agent-evidence-vectors): 288 records with known answers | It doesn't judge an agent. It's for people who write checkers |

Install other tools by name with `pip install`.

## Quick start

Check a sample claim, with Python 3.12 or later in a virtual environment.

```sh
pip install agent-evidence-verify
samples="$(python -c 'from importlib.resources import files; print(files("agent_evidence_verify.samples"))')"
agent-evidence-verify "$samples/case.json" --policy "$samples/policy-june.json"
```

It begins:

```text
Probity decision packet v1
Case: "source-coverage-demo"
Claim: source_text_coverage/v1
Decision: contradicted
Reason: selected_span_missing_from_record
```

The report leaves out a passage its source has. Swap in `policy-april.json` for `not_established`, or `case-complete.json` with `policy-complete.json` for `supported`.

[![The June capture contradicts the truncated report and supports the complete one.](media/source-coverage.svg)](media/source-coverage.gif)

[Inspect the sample files](https://github.com/probityai/probity/tree/agent-evidence-verify-v0.14.0/packages/agent-evidence-verify/examples/source-coverage)

## Status

`agent-evidence-*` holds shared formats and checks, and the `probity*` tools build on it. Each package has its own release tag, `<name>-v<version>`.

**Evidence layer**

| package | registry | version | downloads |
| --- | --- | :---: | :---: |
| [agent&#8209;evidence&#8209;mcp](https://github.com/probityai/probity/blob/main/packages/agent-evidence-mcp/README.md) | PyPI | <img alt="agent-evidence-mcp PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-mcp?label="> | [![agent-evidence-mcp downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-mcp.svg)](https://pepy.tech/projects/agent-evidence-mcp) |
| [agent&#8209;evidence&#8209;observer](https://github.com/probityai/probity/blob/main/packages/agent-evidence-observer/README.md) | PyPI | <img alt="agent-evidence-observer PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-observer?label="> | [![agent-evidence-observer downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-observer.svg)](https://pepy.tech/projects/agent-evidence-observer) |
| [agent&#8209;evidence&#8209;verify](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/README.md) | PyPI | <img alt="agent-evidence-verify PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-verify?label="> | [![agent-evidence-verify downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-verify.svg)](https://pepy.tech/projects/agent-evidence-verify) |
| [agent&#8209;evidence&#8209;a2a](https://github.com/probityai/probity/blob/main/packages/agent-evidence-a2a/README.md) | PyPI | <img alt="agent-evidence-a2a PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-a2a?label="> | - |
| [agent&#8209;evidence&#8209;replay](https://github.com/probityai/probity/blob/main/packages/agent-evidence-replay/README.md) | PyPI | <img alt="agent-evidence-replay PyPI version" src="https://img.shields.io/pypi/v/agent-evidence-replay?label="> | - |

- `agent-evidence-observer` checks a saved record of an agent run, offline.
- `agent-evidence-replay` finds a changed or missing step in an agent's action log.

**Tools**

| package | registry | version | downloads |
| --- | --- | :---: | :---: |
| [probityai](https://github.com/probityai/probity/blob/main/packages/probityai/README.md) | PyPI | <img alt="probityai PyPI version" src="https://img.shields.io/pypi/v/probityai?label="> | [![probityai downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probityai.svg)](https://pepy.tech/projects/probityai) |
| [probity&#8209;verify](https://github.com/probityai/probity/blob/main/packages/probity-verify/README.md) | PyPI | <img alt="probity-verify PyPI version" src="https://img.shields.io/pypi/v/probity-verify?label="> | [![probity-verify downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probity-verify.svg)](https://pepy.tech/projects/probity-verify) |
| [probity&#8209;ratchet](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/README.md) | PyPI | <img alt="probity-ratchet PyPI version" src="https://img.shields.io/pypi/v/probity-ratchet?label="> | [![probity-ratchet downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probity-ratchet.svg)](https://pepy.tech/projects/probity-ratchet) |
| [probity&#8209;ratchet&#8209;cases](https://github.com/probityai/probity/blob/main/packages/probity-ratchet-cases/README.md) | PyPI | <img alt="probity-ratchet-cases PyPI version" src="https://img.shields.io/pypi/v/probity-ratchet-cases?label="> | [![probity-ratchet-cases downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-probity-ratchet-cases.svg)](https://pepy.tech/projects/probity-ratchet-cases) |
| [probity&#8209;effects](https://github.com/probityai/probity/blob/main/packages/probity-effects/README.md) | PyPI | <img alt="probity-effects PyPI version" src="https://img.shields.io/pypi/v/probity-effects?label="> | - |
| [probity&#8209;records](https://github.com/probityai/probity/blob/main/packages/probity-records/README.md) | PyPI | <img alt="probity-records PyPI version" src="https://img.shields.io/pypi/v/probity-records?label="> | - |

- `probityai` is the command line, `probityai verify` today.
- `probity-verify` is the former name of `agent-evidence-verify`, and installs it.

Also here: [ssf-evidence](https://github.com/probityai/probity/blob/main/crates/ssf-evidence/README.md) for Rust, a [Keycloak listener](https://github.com/probityai/probity/blob/main/integrations/keycloak-evidence-hook/README.md), a [Node journal verifier](node/probity-records-verify/README.md), [Observer](actions/observer/README.md) and [identity vectors](actions/records-identity/README.md) Actions, and [Claude Code and Cursor plugins](https://github.com/probityai/probity/blob/main/harnesses/agent-evidence-plugins/README.md).

## Check repository tools and launcher

```sh
uv run --frozen --only-group dev ruff check .
uv run --frozen --only-group dev python -m pytest tests
(cd packages/probityai && uv run --frozen --extra test pytest)
```

## Documentation

| page | read it for |
| --- | --- |
| [Tool directory](https://probityai.org/tools/) | browse by task and language |
| [Verifier installation guide](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/install.md) | other versions, or from source |
| [Repository layout](https://github.com/probityai/probity/blob/main/docs/architecture/MONOREPO.md) | the workspace, CI and releases |
| [Agent instructions](https://github.com/probityai/probity/blob/main/AGENTS.md) | commands to run before a change |
| [Contributing](https://github.com/probityai/probity/blob/main/CONTRIBUTING.md) | problems and pull requests |

## License

Apache-2.0. Each directory carries its own `LICENSE`.
