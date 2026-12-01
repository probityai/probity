# agent-evidence-verify

[![PyPI](https://img.shields.io/pypi/v/agent-evidence-verify.svg)](https://pypi.org/project/agent-evidence-verify/)
[![Downloads](https://raw.githubusercontent.com/probityai/probity/main/assets/badges/dl-pypi-agent-evidence-verify.svg)](https://pepy.tech/projects/agent-evidence-verify)

An offline verifier that decides whether a claim holds against evidence bytes the consumer pinned, with adapters for source passages, operand lineage, authority captures, bounded absence and spend journals.

It's for auditors, incident reviewers and relying parties who receive a claim about an AI system and need a decision they can replay, not a report they have to trust.

Install the released package: `pip install agent-evidence-verify`.

## Quick start

Check a sample claim with the released package. You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/); nothing to clone. Version 0.11.0 ships the sample case and policies inside the wheel:

```sh
samples="$(uvx --from agent-evidence-verify python -c 'import importlib.resources as r; print(r.files("agent_evidence_verify") / "samples")')"
uvx agent-evidence-verify "$samples/case.json" --policy "$samples/policy-june.json"
```

It prints a decision packet that opens:

```text
Probity decision packet v1
Case: "source-coverage-demo"
Claim: source_text_coverage/v1
Decision: contradicted
Reason: selected_span_missing_from_record
Policy SHA-256: dfda1551714f92702169d1411af6b0bfeee54732f934ce71265534af775fa388
```

A selected passage is in the source capture but missing from the stored report. Swap in `policy-april.json` for `not_established`, or `case-complete.json` with `policy-complete.json` for `supported`. To run from a pinned source checkout instead, see [Install a pinned version](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/install.md#run-the-source-quick-start).

## Use the decision in a check

All valid decisions exit 0, including `contradicted` and `not_established`. Exit 2 reports invalid input without a verdict. Require support for this claim by reading `decision`:

```sh
uvx agent-evidence-verify "$samples/case.json" \
  --policy "$samples/policy-june.json" --json > decision.json &&
python3 - <<'PY'
import json

with open("decision.json") as stream:
    result = json.load(stream)
print(result["decision"], result["reason"])
raise SystemExit(0 if result["decision"] == "supported" else 1)
PY
```

This guard prints `contradicted selected_span_missing_from_record` and exits 1. `supported` means the stated claim passes the pinned policy's checks. Your application still owns authorization.

## Status

Version 0.11.0 is on PyPI and ships the sample inputs used above. See [release instructions](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/RELEASING.md) for checked artifacts and the [changelog](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/CHANGELOG.md) for what each release changed. Forty-one claim types ship in 0.11.0, among them `brokered_file_write/v1`, `source_text_coverage/v1`, `operand_lineage/v1`, `authority_anchor/v1`, `event_absence/v1`, `event_absence/v2`, `spend_reservation/v1`, the done-receipt checks for coding agents `protected_paths/v1`, `acceptance_observed/v1`, `tool_claim_match/v1`, `completion_claim/v1` and `probe_observed/v1`, `adversarial_execution_evidence/v1`, and `done_receipt/v2`, which derives a done receipt's two verdicts, done and not gamed, from them. Each decision is `supported`, `contradicted` or `not_established`. The verifier checks supplied bytes only: it does not fetch URLs or authenticate the authority a policy names.

The package holds no signing code: no module of it, or of its dependency agent-evidence-vocabulary, names a private-key class, loads or derives a private key, or makes a signature, and it reaches `cryptography` only through public-key and verify APIs. [`tests/test_keyfree.py`](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/tests/test_keyfree.py) reads every module's syntax tree on each run. Outside a fixed list of standard-library modules, every import must name an exact entry; the optional `a2a` and witness extras are entries like any other, so a module of a dependency nobody has read (a signer, an importer by string) is refused. Every dependency module, and every standard-library module that can import, spawn or run code (`sys`, `os`, `importlib.metadata`, `importlib.resources`, `asyncio`, `sqlite3`), is read only through a fixed table of attributes, and is never passed, assigned or returned; the two entries that import by string when given one (`importlib.resources.files`, `uvicorn.run`) are only called, in fixed shapes. A name under which a standard-library module re-exports such a module (`tempfile._os`, `enum.bltns`), computed from the running interpreter, and a private helper of the standard library are refused. Under those rules a belt still refuses a private-key name, a `.sign` attribute read whether it is called, bound or passed, the routes to code by name (`__import__`, `eval`, `exec`, `compile`, `getattr` with a computed name, `sys.modules`, frames, entry points, unsafe YAML loaders), and every table entry must be read by some module, so the list is only what the code uses. It is a static scan: it guards against a change that adds signing code, and it is not a proof against code written to hide from it. Three routes stay outside it: a signature computed in pure Python arithmetic, a run-time route through a value an admitted call returned, and a private name the package defines on its own class, read on `self` in a method that is called with some other object in place of `self`.

## Documentation

| page | read it for |
| --- | --- |
| [Start a project](https://github.com/new?template_name=evidence-starter&template_owner=probityai) | a template that checks an observer-recorded write with this verifier, pinned and in CI |
| [Install a pinned version](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/install.md) | install outside the source checkout and replay three sample decisions |
| [Choose a claim check](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/recipes.md) | select a task from checked recipes and retrieve exact commands and input digests |
| [Select a consumer adapter](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/adapter-api.md) | supply exact adapter versions through adjudication, bundle creation and replay |
| [Check a customer offer](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/customer-support-action.md) | compare a draft with raw company records and an exact manager approval |
| [Trust boundary](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/trust-boundary.md) | what a decision reports, does not prove, and needs no trust in |
| <a name="run"></a><a name="inputs-and-decisions"></a>[Running the verifier](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/running.md) | every example command, the case and policy inputs, and what each decision means |
| <a name="share-a-replayable-decision"></a><a name="index-decisions-and-disputes"></a>[Replayable decisions and the index](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/bundles-and-index.md) | ZIP bundles, replay, and the local index of decisions, challenges and supersessions |
| <a name="operand-lineage"></a><a name="authority-anchor"></a><a name="event-absence"></a>[Adapters](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/adapters.md) | what operand lineage, authority anchor and event absence check, and what they leave to the consumer |
| [Done-receipt checks](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/done-receipt.md) | check a coding agent's "done" against protected paths, an outside acceptance grade and its claimed command runs, with vantage and witness scope on every verdict |
| [Authority at dispatch](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/authority-at-dispatch.md) | allow or deny a delegated dispatch |
| [Spend reservations](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/spend-reservation.md) | replay a pinned budget journal, refuse dispatch without an affordable reservation, and keep pending calls charged |
| [Observation vantage](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/observation-vantage.md) | select the producer and observation scope, replay bounded absence, and operate a witness with separate keys and retained heads |
| [Adapter plan](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/architecture.md) | the architecture and the adapters planned next |
| [A2A server and client](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/a2a.md) | send raw case bytes to an operator-configured verifier, or read a pinned Lab record |
| [Source coverage](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/vectors-source-coverage/README.md), [operand-lineage](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/vectors-operand-lineage/README.md) and [done-check vectors](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/vectors-done-checks/README.md) | conformance cases with pinned bytes and expected decisions |

## License

Apache-2.0.
