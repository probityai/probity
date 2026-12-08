# Trust boundary

What a decision from agent-evidence-verify tells you, what it leaves open, and what you can check without trusting anyone.

| Topic | Reports | Does not prove | Needs no trust in |
| --- | --- | --- | --- |
| The claim | One decision for one stated claim: `supported`, `contradicted` or `not_established`, with a reason code | That a different claim about the same run holds | The party making the claim |
| The evidence | Every artifact binding and check, against the bytes you supplied and pinned | That those bytes are complete, or a true account of what happened; it checks supplied bytes only and fetches no URL | Whoever produced or sent the bytes: a changed byte changes the binding |
| The policy | The SHA-256 of the policy the decision was made under | That the policy is the right one for your use | A policy you did not pin: the digest shows which one ran |
| Authority | Whether the supplied records meet the authority checks the policy names | Who the named authority really is; the verifier does not authenticate it | An authority's own report of its decision |
| Observation | The producer and vantage the consumer pinned, for adapters that carry them ([observation vantage](observation-vantage.md)) | That an observer was independent of the operator, unless a witness with separate keys says so | The agent's own account of what it did |
| Running the check | The same decision on every replay of the same inputs, version and policy, and in `run_context` who ran it (`offline`, `self-host` or `hosted`) and where its policy came from (`consumer_file`, `request` or `operator_file`) | That your application should act: authorization stays with your application. `run_context` is the running code's declaration; the verifier cannot prove who operates it | A network or the issuer's code: it runs offline from a pinned release. A service you do not operate is not on this list: its answer rests on whoever ran it |

A `supported` decision means the stated claim passes the pinned policy's checks. Read it as that, and as nothing wider.

## Who holds the pins

The policy that pins witnesses and keys also states what the claim needs, so whoever chose the policy chose what counts as trusted. `run_context.trust_root_source` names that choice:

- `consumer_file`: the command line and bundle replay read a policy file you hold. The run is `offline`: you ran it on bytes you hold.
- `request`: a service that follows the [verifier service contract](verifier-service-contract.md) reads the policy you sent in the request, and decides under your pins whoever runs it.
- `operator_file`: the [A2A server](a2a.md) reads one policy file its operator configured at start. The pins are the operator's.

`run_context.deployment_mode` is `self-host` when a process your own organisation operates served the decision and `hosted` when a third party operates it. Under `hosted` with `operator_file`, a `supported` verdict says only that the operator's pins agree, so the verifier holds it as `not_established` with reason `trust_root_operator_held` and keeps the adapter's verdict in a `trust_root` check. A `contradicted` verdict stands. Only these pairs exist: `offline`/`consumer_file`, `self-host`/`operator_file`, `self-host`/`request`, `hosted`/`request` and `hosted`/`operator_file`.

Nothing in a case, a record, a policy, an artifact or a request sets either member, and an adapter that returns its own `run_context` is refused. A bundle replays as `offline`/`consumer_file`, so a bundled decision edited to claim another context differs from its replay.
