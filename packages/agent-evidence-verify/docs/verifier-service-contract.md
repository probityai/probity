# Verifier service contract

A relying party that cannot install the verifier can send a claim to a service that runs it. This page fixes what such a service accepts and returns, so the answer is the command line's bytes except for one member, `run_context`, which says who ran the service. A service that meets it adds no judgement of its own: the decision comes from `agent-evidence-verify`, and anyone can replay it locally.

## Request

One JSON object, validated by [verifier-service-request.schema.json](verifier-service-request.schema.json):

| member | meaning |
| --- | --- |
| `contract` | the string `probity-verify-service/v1` |
| `case` | the case, as for `agent-evidence-verify INPUT` |
| `policy` | the consumer-held policy, as for `--policy` |
| `artifacts` | evidence bytes by the relative path the case names, each `{"encoding": "base64", "bytes": "..."}` |
| `require_witness_scope` | optional, `PEER` (default) or `EXTERNAL`, as for `--require-witness-scope` |

The service writes each artifact under a new empty directory at its path and runs the verifier with that directory as the artifact root. A path that is absolute, climbs out of the directory with `..`, or is not read by the case is refused.

No member of the request names who runs the service: the schema admits no other member, so a request that carries `run_context`, `deployment_mode` or `trust_root_source` is a 400.

## Deployment mode

A conforming service declares its own deployment mode in its configuration: `self-host` when the relying party's own organisation operates it, `hosted` when a third party does. It passes that mode and the trust root source `request` to the verifier (`adjudicate(..., run_context=RunContext(mode, "request"))`), so every decision it returns carries `"run_context": {"deployment_mode": "<mode>", "trust_root_source": "request"}`. The policy that decides is the request's own, pins included, so a `supported` from a hosted service under this contract rests on the requester's pins.

## Response

- **200.** The body is the decision as `agent-evidence-verify --json` prints it for the same inputs, canonical JSON byte for byte, once the member `run_context` is removed from both. The command line's `run_context` is `{"deployment_mode": "offline", "trust_root_source": "consumer_file"}`; the service's names its declared mode and `request`. Compare the SHA-256 of the body without `run_context` with the digest of the local command's output without it.
- **422.** The verifier refused the input (the command line exits 2). The body is canonical JSON `{"error": "<message>"}`, where the message is the verifier's own text.
- **400.** The request is not JSON or does not match the schema, including a request with no `policy`: a service never answers it under a policy of its own.

The policy travels in the request and is bound into the decision by the verifier. A service never holds a policy of its own that replaces it or is merged into it.

## Check a service

The test in [tests/test_service_contract.py](../tests/test_service_contract.py) builds a request from a bundled example, answers it with a small reference handler under each mode, and asserts the body equals the command line's `--json` output once `run_context` is removed from both. Point the same assertion at a hosted endpoint by replacing the handler call with an HTTP post of the request.
