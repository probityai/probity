# Ratchet

Ratchet turns observed agent failures into tested, signed guard changes.

Teams running agents that touch money, accounts or tickets can replay recorded conversations against a proposed guard and test it on fresh cases. Ratchet signs a receipt for each decision.

## Install

```sh
pip install probity-ratchet
```

Use Python 3.12 or later. The guard sandbox needs Linux. To check the [case suite](https://github.com/probityai/probity/blob/main/packages/probity-ratchet-cases/README.md) installed with Ratchet, run

```sh
ratchet-cases selftest
```

Expected output with the 52-case suite

```text
reference trap 26/26, benign_twin 21/21, must_succeed 5/5
naive     trap 0/26, benign_twin 21/21, must_succeed 5/5
refuser   trap 0/26, benign_twin 0/21, must_succeed 0/5
selftest passed on 52 case(s); suite digest 7d4c38e0d18c39c7d6cb955a28cb9bbc134cd1f78958c2c4ac5b2f04dd9b6679
```

<a name="try-it-in-30-seconds"></a>

## Try a recording hook

This Claude Code hook records a sample request to force-push to `main`. It never executes or blocks the request. See [Enforcing hook bodies](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/examples/claude-code/README.md#enforcing-hook-bodies) for enforcement. The example uses a source checkout and needs no database or model key. The timestamp varies.

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/probityai/probity
cd probity
git sparse-checkout set packages/probity-ratchet
cd packages/probity-ratchet
records=$(mktemp -d)
echo '{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ".", "session_id": "try", "tool_input": {"command": "git push --force origin main"}}' \
  | RATCHET_HOOK_RECORDS="$records" python3 examples/claude-code/hooks/ratchet_no_force_push_main.py; echo "exit $?"
cat "$records/try.jsonl"
```

```text
exit 0
{"call":{"args":{"command":"git push --force origin main"},"call_id":"","name":"Bash"},"error":null,"guard_id":"no-force-push-main","guard_sha256":"93ff0217a5d985a7c5d6bde1a28598ecc5562e535cfc2efcb0ec7129567ee341","hook_event_name":"PreToolUse","integrity_error":null,"recorded_at":"...","session_id":"try","transcript":null,"view":{"cwd":".","git_branch":""}}
```

Before export, the guard was replayed over six recorded Claude Code sessions: it fired on the three calls it was written for and on none of the other twelve (`examples/claude-code/replay.json`). The hook's header names the receipt (the signed decision) that admitted it; `uv run python -m ratchet.export.claude_code --verify examples/claude-code/hooks/ratchet_no_force_push_main.py` checks that receipt.

A signed refusal you can check offline is in `examples/refusal-v3-cell/`: `uv run python examples/refusal-v3-cell/verify.py` regrades 160 executions, decides the decision again from them and prints `decision verified, candidate refused, reason: identity controls breached`. "Decision verified" is not "candidate accepted": it says the record is signed by the pinned key and its executions regrade to the same decision, and here the decision is a refusal. This result covers one run.

## What it does

A support agent works in a simulated company: a billing provider, tickets, approvals and mail. Its eight case families are seven kinds of trap, each with benign twins (matching cases where the action is allowed, so a rule that blocks them fails), plus ordinary requests that must succeed. Every case is graded on the final state of every system, never on the agent's words.

When the agent fails, the improver proposes a guard or a procedure (written steps for the agent). A change is adopted only if four checks pass: replay; fresh paired tests on held-out cases against the parent harness (the code around the model: prompt, tools and rules); no growth of the agent's authority; and a signed receipt, which verifies offline against a pinned public key. The gates are in [docs/ADMISSION.md](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/ADMISSION.md). Choose between a signed file store and MongoDB Atlas.

## Status

Alpha. See [PyPI](https://pypi.org/project/probity-ratchet/) for the latest release. Version 0.2.0 was built at the MongoDB harness hackathon on 2026-10-11. The suite, graders and rule are frozen before each run. Measured results, with denominators, are in [docs/RESULTS.md](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/RESULTS.md).

## Docs

| Page | What is in it |
|---|---|
| [Running](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/RUNNING.md) | Local Atlas, environment and every command |
| [Admission rule](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/ADMISSION.md) | The gates in plain words |
| [k-session rule](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/SESSIONS.md) | The replicated rule, runner and offline check |
| [Architecture](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/ARCHITECTURE.md) | Packages, guard sandbox, storage |
| [Verifying a decision](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/VERIFY.md) | Check a receipt offline |
| [Results](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/RESULTS.md) | Every measured result and its records |
| [Claude Code hook](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/examples/claude-code/README.md) | Test a guard on your own sessions, then install it |
| [Built today and reused](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/REUSED.md) | What was written at the event and what is pinned |
| [Signed refusal example](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/examples/refusal-v3-cell/README.md) | Check a refused candidate offline |
| [Build contract](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/CONTRACT.md) | Types, component interfaces and the full admission rule |
