# probity-effects

[![PyPI](https://img.shields.io/pypi/v/probity-effects.svg)](https://pypi.org/project/probity-effects/)

Stop an AI agent from repeating an email, a payment or an order when a reply is lost. The guard asks the
receiving service before anything is sent again, and keeps a record of what it did.

It's for teams whose LangGraph, OpenAI Agents SDK or AG2 agents create orders, move money or open
tickets, and who cannot afford a retry policy, a resumed thread or a model calling again to repeat the write.

Install with `pip install "probity-effects>=0.3.0"`.

## Quick start

Python 3.11 or later. This example needs no network: the stand-in owner commits each write and
loses the reply.

```python
from probity_effects import EffectGuard, EffectOwner, Lookup

ledger = {}

def send(call):
    ledger[call.key] = call.args          # the write commits ...
    raise TimeoutError("reply lost")      # ... and its reply never arrives

owner = EffectOwner("orders", lookup=lambda key: Lookup(present=key in ledger))
guard = EffectGuard(owner)
for _ in range(3):                         # a retry, a resumed run, a model calling again
    result = guard.perform("create_order", {"sku": "A-1", "quantity": 1}, send=send)
    print(result.outcome, result.sent)
print(len(ledger), "effect")
```

It prints:

```text
committed 1
committed 0
committed 0
1 effect
```

The first call loses its reply, asks the owner, and finds the order. The next two read the
journal and send nothing.

## Several workers

Upgrade every worker that shares a journal before restarting any of them. Earlier versions can still send twice.

Give every process on one machine the same file, `Journal.open("effects.jsonl")`. When two ask for the same
operation at once, one sends and the other waits, then goes by what the first one settled. When a worker is
killed, the next one takes its place and asks the service first. Give your request a timeout, because a send that
hangs keeps the others waiting.

What it can't do:

- Workers on different machines, each with its own file, can both send. There the service itself has to refuse a
  repeated idempotency key.
- The guard is only as good as your lookup. If a request can still land after the lookup says "not there", return
  `Lookup(present=False, final=False)`. The guard then holds the operation and reports `unknown`.

Use a local disk on Linux or macOS. Share the whole folder so workers see the same lock files.
Avoid hard links. Don't delete or rotate the journal while in use.

## In a LangGraph agent

```python
import httpx
from probity_effects import EffectCall, EffectOwner, Journal
from probity_effects.langgraph import effect_tool

orders = EffectOwner("orders", lookup=find_order_by_key)   # yours: takes a key, returns a Lookup

@effect_tool(orders, journal=Journal.open("effects.jsonl"))
def create_order(sku: str, quantity: int, effect: EffectCall) -> dict:
    """Create an order."""
    reply = httpx.post(ORDERS, json={"sku": sku, "quantity": quantity},
                       headers={"Idempotency-Key": effect.key}, timeout=5.0)
    reply.raise_for_status()
    return reply.json()
```

Pass `create_order` to `ToolNode` or your agent as usual, and give the graph a `thread_id`.
A lost reply never reaches LangGraph's retry machinery as an exception; an outcome the owner cannot
confirm comes back to the model as `outcome unknown`, and calling again sends nothing until the
owner answers. An owner declared with `deduplicates_by_key=True` is sent the same key again instead. A call with no `thread_id` and no `key_from` is refused and sends nothing.

## In an OpenAI Agents SDK agent

```python
from agents import Agent, Runner
from probity_effects.openai_agents import effect_function_tool

@effect_function_tool(orders, journal=Journal.open("effects.jsonl"))
def create_order(sku: str, quantity: int, effect: EffectCall) -> dict:
    """Create an order."""
    ...                                    # the same body as above

agent = Agent(name="orders", tools=[create_order])
result = await Runner.run(agent, "Order one A-1", context={"thread_id": conversation_id})
```

Use the same `thread_id` for every run of one conversation.

## In an AG2 agent

```python
from ag2 import Agent
from probity_effects.ag2 import effect_tool

@effect_tool(orders, journal=Journal.open("effects.jsonl"))
def create_order(sku: str, quantity: int, effect: EffectCall) -> dict:
    """Create an order."""
    ...                                    # the same body as above

agent = Agent("orders", config=config, tools=[create_order])
await agent.ask("Order one A-1", stream=stream, variables={"thread_id": conversation_id})
```

Asking again on the same stream is the same conversation. Pass a `thread_id` to resume in a new
process. AG2 turns any tool exception into a tool error for the model, so `on_unknown="raise"` does
not stop an AG2 run.

## In CI

```python
import pytest
from probity_effects.testing import LANGGRAPH_VARIANTS, run_langgraph_scenario

@pytest.mark.parametrize("variant", LANGGRAPH_VARIANTS)
def test_survives_lost_replies(lost_reply_scenario, variant):
    verdict = run_langgraph_scenario(make_tools, lost_reply_scenario, variant=variant)
    assert verdict.passed, verdict.problems
```

`pip install "probity-effects[testing]>=0.3.0"` adds the scenarios from agent-evidence-vectors. `make_tools(owner, journal)`
builds your tools; each scenario runs on four LangGraph paths and is judged by the owner's counts,
the reference reader's verdict on the record, and the journal's agreement with the owner. For the
Agents SDK use `OPENAI_AGENTS_VARIANTS` and `run_openai_agents_scenario`, and for AG2 `AG2_VARIANTS` and
`run_ag2_scenario`, with three paths each.

## Status

Alpha, with adapters for LangGraph, the OpenAI Agents SDK and AG2. [What changed](https://github.com/probityai/probity/blob/main/packages/probity-effects/CHANGELOG.md).

## Documentation

| page | read it for |
| --- | --- |
| [Design](https://github.com/probityai/probity/blob/main/packages/probity-effects/docs/DESIGN.md) | the shape, the policy, the record and every decision |
| [Measurements](https://github.com/probityai/probity/blob/main/packages/probity-effects/docs/MEASUREMENTS.md) | a plain tool against the guarded one on every scenario, framework and path |
| [Releasing](https://github.com/probityai/probity/blob/main/packages/probity-effects/docs/RELEASING.md) | cut a release of this member |

## License

Apache-2.0.
