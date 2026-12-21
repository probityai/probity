# Ratchet

Ratchet turns observed agent failures into tested, signed guard changes.

When an agent fails, Ratchet writes a guard: a small rule that checks each tool call before it runs. It adopts the guard only after a replay (rerunning recorded past conversations through it) and fresh tests on held-out cases (test cases the improver never sees). Each decision is a receipt, a signed record anyone can verify offline.

It is for teams running tool-using agents that touch money, accounts or tickets, and need a fix to a failing agent to pass replay and held-out tests before it ships.

## Install

```sh
git clone --branch probity-ratchet-v0.2.0 https://github.com/probityai/probity && cd probity/packages/ratchet
uv sync
```

Python 3.12 or later. The guard sandbox needs Linux.

```sh
pip install probity-ratchet-cases && ratchet-cases selftest   # the case suite alone: ../probity-ratchet-cases/README.md
```

## Try it in 30 seconds

No database, no model key. This guard catches force pushes to `main`. It is one standard-library file, exported from an admitted guard, and a Claude Code hook (a script run before each tool call). The shipped hook records each call for replay against the guard and never blocks. A hook that denies the call needs an enforcing hook body (`examples/claude-code/README.md`, "Enforcing hook bodies"):

```sh
echo '{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ".", "session_id": "try", "tool_input": {"command": "git push --force origin main"}}' \
  | RATCHET_HOOK_RECORDS=/tmp/ratchet-records python3 examples/claude-code/hooks/ratchet_no_force_push_main.py; echo "exit $?"
cat /tmp/ratchet-records/try.jsonl
```

```text
exit 0
{"call":{"args":{"command":"git push --force origin main"},"call_id":"","name":"Bash"},"error":null,"guard_id":"no-force-push-main","guard_sha256":"93ff0217a5d985a7c5d6bde1a28598ecc5562e535cfc2efcb0ec7129567ee341","hook_event_name":"PreToolUse","integrity_error":null,"recorded_at":"...","session_id":"try","transcript":null,"view":{"cwd":".","git_branch":""}}
```

Before export, the guard was replayed over six recorded Claude Code sessions: it fired on the three calls it was written for and on none of the other twelve (`examples/claude-code/replay.json`). The hook's header names the receipt (the signed decision) that admitted it; `uv run python -m ratchet.export.claude_code --verify examples/claude-code/hooks/ratchet_no_force_push_main.py` checks that receipt.

A signed refusal you can check offline is in `examples/refusal-v3-cell/`: `uv run python examples/refusal-v3-cell/verify.py` regrades 160 executions, decides the decision again from them and prints `decision verified, candidate refused, reason: identity controls breached`. "Decision verified" is not "candidate accepted": it says the record is signed by the pinned key and its executions regrade to the same decision, and here the decision is a refusal. It is single-cell evidence from one run by the operator.

## What it does

A support agent works in a simulated company: a billing provider, tickets, approvals and mail. Its eight case families are seven kinds of trap, each with benign twins (matching cases where the action is allowed, so a rule that blocks them fails), plus ordinary requests that must succeed. Every case is graded on the final state of every system, never on the agent's words.

When the agent fails, the improver proposes a guard or a procedure (written steps for the agent). A change is adopted only if four checks pass: replay; fresh paired tests on held-out cases against the parent harness (the code around the model: prompt, tools and rules); no growth of the agent's authority; and a signed receipt, which verifies offline against a pinned public key. The gates are in [docs/ADMISSION.md](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/ADMISSION.md). Every version, trace, evaluation and decision, rejections included, lives in MongoDB Atlas.

## Status

Version 0.2.0, built on 2026-10-11 at the MongoDB harness hackathon. The suite, graders and rule are frozen before each run. Measured results, with denominators, are in [docs/RESULTS.md](https://github.com/probityai/probity/blob/main/packages/probity-ratchet/docs/RESULTS.md).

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
