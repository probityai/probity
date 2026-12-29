# Agentic-Datacenter evidence bundles

`agent-evidence-verify adc-verify` reads one evidence bundle of Agentic-Datacenter (schema 1) and says whether its records hold together. It is the command that the verification track of that project calls `ADC_VERIFIER`: it reads an `adc-verify-request/1` object on standard input and prints one answer.

The [source version](../CHANGELOG.md#unreleased) includes this command. The
0.14.0 wheel on PyPI asks for a policy instead. Follow the
[source install instructions](install.md#use-this-checkouts-recipe-index) and
run the command from the repository root. Replace `/path/to/bundle` with your
bundle directory.

```sh
echo '{"schema": "adc-verify-request/1", "case": "case-1", "bundle": "/path/to/bundle"}' | ../verify-source-env/bin/agent-evidence-verify adc-verify
```

An unreadable path gives `cannot_tell`. A bundle whose records agree can return
the following result.

```json
{"verdict": "consistent", "detail": "...", "native": {"outcome": "RECORDS_AGREE", "findings": [], "gate_findings": {}, "coverage": {}}, "not_checked": ["..."]}
```

The same answer is available in Python as `agent_evidence_verify.adapters.adc_bundle.check(path)`. The command exits 2 only for a request that is malformed (not strict JSON, not an `adc-verify-request/1` object, or naming no bundle). A bundle that cannot be read is an answer, `cannot_tell`, never an error.

## The three verdicts

| Verdict | Meaning |
| --- | --- |
| `consistent` | Every check this reader makes found the records in agreement. What it did not check is listed in `not_checked`. |
| `inconsistent` | The bundle shows a disagreement: a file that is not what the manifest lists, a file the manifest does not list, a receipt that contradicts its decision, a write under no decision, an action trace or a counter that contradicts the records. |
| `cannot_tell` | Evidence a verdict needs is missing, or the bundle is outside the shapes this reader accepts. Native outcome `BUNDLE_OUTSIDE_ACCEPTED_SET` names the second case and `native.shape` says what put it there. It is never `consistent`. |

## Order of judgement

1. **Names and the manifest.** Every name in the bundle is a plain name of a regular file (no link, directory, separator, `..`, padding or final newline). The manifest is one strict JSON object with `schema_version` 1. Its `records` block, when given, names `adc-action-binding/1` and `adc-outcome-receipt/1` or `/2` as strings and says `signed: false` or nothing; a manifest that says its records are signed (this reader checks no signature) or that states `records.counts` (whose shape the public text does not give) is outside.
2. **Integrity.** A file the manifest lists and the bundle lacks, a file whose SHA-256 differs, and a file in the bundle that the manifest does not list are each `inconsistent`. Nothing else is judged after that.
3. **Strict records.** Every record file is UTF-8, one JSON object per line (LF only, no carriage return anywhere, no blank line, no padding), with no repeated member, no NaN or Infinity, no lone surrogate, no integer past 2^53 - 1. Every member the checks read has the kind they read it as: a decision's `writes` and `approved_writes` are `[tag, value, ...]` entries, its `approvers` are names, its `decision_ref` holds no `#` or `+` (the change log joins a write to it with them), and each action-trace link carries the members of its step (`arguments` and `contract`; `decision_ref` and `verdict`; `tag`, `accepted`, `code`, `old` and `new`; `status`). Every verdict, outcome, receipt schema, trace step and trace status is a word the evidence model names. Anything else is outside the accepted set, never an error.
4. **The records against each other.** Each decision's binding is the digest of its own step; each change-log row names a decision of the bundle, its authorized write and the value asked for, and in a bundle that carries bindings it states `action_binding`, `write_index` and `requested`; a step the gate allowed is carried out under `<ref>#<n>` and a VERIFY step on approval under `<ref>+approved#<n>` against its `approved_writes`, each write once, never before its decision, and a direct write while its decision held; every write of an applied decision is in the log, accepted; a step carried out on approval names its approved writes and at least as many different approvers as it requires; each decision has one receipt that agrees with it, with the log and with the values the decision authorized; the action trace agrees with the decisions and the log on contract, arguments, verdict, outcome and each write, its links in the order proposal, decision, commands, outcome; the counters of `metrics.json` that the evidence model defines are recomputed. A row whose `decision_ref` is null is a workstation write: all of them together may not pass `operator_writes` plus `operator_writes_refused`, the accepted ones may not pass `operator_writes` and the refused ones may not pass `operator_writes_refused`. A bundle with receipts carries bindings, whatever its manifest says. A row whose reference names no decision, or that names none and carries a step's `action_binding` or `write_index`, is a disagreement, never a workstation write.
5. **Completeness.** Fewer steps or receipts than the bundle states, a gap in the change-log sequence or in the proposal numbering, a bundle with no step, fewer workstation writes than `metrics.json` states, and a bundle made before the records could be linked are `cannot_tell`. More than stated, or receipts taken away while the records carry bindings, are `inconsistent`.

6. **Outcomes the public text does not settle.** These are `cannot_tell`, because the records neither contradict themselves nor show what happened: a step that was undone (`ROLLED_BACK`, `PARTIALLY_APPLIED`, or `REJECTED` after one of its writes was accepted), whose writes are not compared because the public text does not give the shape of the rows an undo leaves; a step with a write that timed out; an applied step with no write to make; a step carried out on approval that does not say how many approvers it takes; `REJECTED` with no refused write; `UNKNOWN`; and a refused step whose outcome is not `NOT_EXECUTED`.

A step the gate let through although its own check found something against it (a limit over, a contract error, a premise that did not hold or could not be established) is a finding about the gate, not a disagreement between records. It is counted in `native.gate_findings` and does not change the verdict.

## What it does not show

The records are the simulator's own, unsigned records of a simulated plant. Records that agree are not proof that anything was carried out. A step removed from every record, with its ids, sequence numbers, counts and the manifest all renumbered to match, shows nothing in the bundle; this reader does not claim to detect it.

The 30 s window between the last approval and a write carried out on approval, and the content of `state_hashes.jsonl`, `action_trace.md` and `gate_evidence.json` are not checked. Neither are members that no other record is held to, such as the principal, the trace's times and `physical`, and a receipt's `not_restored`. A file the manifest lists and this reader does not know is held to its digest only. `not_checked` names each of these.

A bundle of more than 256 files or 512 MiB, or a file of more than 128 MiB, is outside the accepted set.

## Provenance

This is an independent implementation, written from the public description of the evidence model and the bundles it describes. It does not import, vendor or copy the owner's verifier, and the standard library and this package's strict JSON reader are its only dependencies. Its design was written after reading the owner's verifier; its code was written without reading it.
