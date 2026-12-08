# Running the verifier

## Run

Python 3.12 or newer and [uv](https://docs.astral.sh/uv/):

```sh
uv sync --extra test
uv run pytest
uv run agent-evidence-verify examples/source-coverage/case.json \
  --policy examples/source-coverage/policy-june.json
uv run agent-evidence-verify examples/operand-lineage/case.json \
  --policy examples/operand-lineage/policy.json
uv run agent-evidence-verify examples/authority-anchor/case.json \
  --policy examples/authority-anchor/policy.json
uv run agent-evidence-verify examples/event-absence/case.json \
  --policy examples/event-absence/policy.json
```

Add `--json` for the full decision or `--packet decision.txt` to save
the text packet. The synthetic June case returns
`contradicted`: a selected passage appears in the source capture but not in
the stored report. Run with `policy-april.json` to get `not_established`:
the June capture cannot establish an April intake. `case-complete.json`
with `policy-complete.json` returns `supported`.

Adapters that report what their verdict rests on add it to the decision
line, for example `Decision: supported (vantage: independent,
witness_scope: PEER)`. `--require-witness-scope EXTERNAL` holds a `supported`
verdict that does not rest on EXTERNAL witness scope as `not_established` with
reason `witness_scope_below_required`, or `witness_scope_unwitnessed` when a
record claims EXTERNAL scope that no verified witness co-signature earned; a
`contradicted` verdict stands. The scope comes from the witness bundles, never
from a record's own field; see
[Earning EXTERNAL scope](done-receipt.md#earning-external-scope).

## Inputs and decisions

The case supplies local artifacts with relative paths, byte lengths, and
SHA-256 digests. A separate consumer policy pins witnesses and sets the
claim requirements. The case cannot change them.

| Decision | Meaning |
| --- | --- |
| `supported` | The stated claim passes its adapter's checks against the pinned bytes. |
| `contradicted` | Bound evidence conflicts with a claim requirement. |
| `not_established` | Required evidence or a rule needed to decide is unavailable. |

The verifier checks supplied bytes; it does not fetch URLs or authenticate
the authority named in a policy. The consumer must inspect and pin the
capture independently. HTML extraction reads `<article>` text and omits
scripts, styles, and templates. It does not evaluate CSS or infer what a
browser displayed. Text matching does not establish that the selected
passages are material or that the report is otherwise complete.

### Which verifier bytes decided

Every decision names the verifier that produced it as `reference.verifier`: the stable
`id` (`https://probityai.github.io/probity/verifiers/agent-evidence-verify`), the installed
`version`, and `package_sha256`, a digest of the files of the running
`agent_evidence_verify` package. The digest is SHA-256 over one `sha256sum`-style line per
file (`<file sha256>  agent_evidence_verify/<path>`), sorted, with bytecode left out. A relying
party that holds the wheel recomputes it and compares:

```bash
python -m agent_evidence_verify.identity agent_evidence_verify-0.6.1-py3-none-any.whl
```

A decision whose `package_sha256` differs from the wheel's says it came from other bytes, whatever its
`id` and `version` say. A match is the producer's own statement, not an authentication: any program can
print any digest, and the digest does not cover dependencies, `sitecustomize`, a `.pth` hook or
`__pycache__` bytecode. Read it as evidence of the bytes that ran only when the runner is one you trust to
report its own runtime, such as your own CI. `version` is named only when the running package is the
installed release's own files or an editable install's source tree; a checkout imported ahead of an
installed wheel names no version. Bundles written by releases that named the verifier by `id` alone (0.5.1 and
earlier) still replay: their decision must match in every other field. A bundle from a later release whose
decision lacks the version and digest has been altered and is refused. A bundle whose decision differs only in
`package_sha256` was written by other files of the same release, and the refusal says so.

### Who ran it and whose pins decided

Every decision also carries `run_context`. The command line and `probity-bundle` write
`{"deployment_mode": "offline", "trust_root_source": "consumer_file"}`: you ran the check on a policy file you
hold. The [A2A server](a2a.md) needs `--deployment-mode self-host` or `--deployment-mode hosted` and writes
`operator_file`, because its operator fixed the policy at start; a hosted server holds `supported` verdicts
as `not_established` with reason `trust_root_operator_held`. A service under the
[service contract](verifier-service-contract.md) writes `request`. The members are the running code's
declaration; [the trust boundary](trust-boundary.md#who-holds-the-pins) says what they do and do not prove.
Bundles written by 0.13.0 and earlier carry no `run_context` and still replay; a bundle from a later release
must carry the offline context, and one edited to claim another is refused as altered.

## Signed bundles

`probityai verify` reads its first argument as a probity case or as a DSSE
envelope. It decides the type from the JSON members. For an envelope, give the
case the payload belongs to and one or more trusted Ed25519 public keys (raw
32 bytes or PEM):

```sh
uv run probityai verify examples/dsse-bundle/valid.dsse.json \
  --case examples/done-receipt/honest/receipt.case.json \
  --policy examples/done-receipt/honest/receipt.policy.json \
  --key examples/dsse-bundle/signer.pub
```

The verifier computes `PAE(payloadType, payload)` and tries every signature
under every key. It never reads `keyid`. It refuses non-canonical base64, an
empty `payloadType` and an envelope with no signatures (exit 2). If no supplied
key accepts a signature, the decision is `not_established` with reason
`dsse_signature_unverified`. If the payload type is not the expected one
(`--payload-type`, default `application/vnd.in-toto+json`), the reason is
`dsse_payload_type_unexpected`. Otherwise the verified payload replaces the
case artifact pinned to its SHA-256, and the claim adapter decides as for the
bare case. The first check, `dsse_envelope`, names the payload digest and the
SHA-256 of each accepting key. A payload that the claim does not read refuses
with exit 2. The vectors and their byte-exact outputs are in
`examples/dsse-bundle/` (`generate.py --check`).

## Artifact read boundary

Verify opens artifact paths relative to directory descriptors. Each directory
and the final regular file must open without symlink traversal. It reads bounded
chunks and checks the declared length and SHA-256. A missing artifact can produce
`not_established`. Unsafe paths, nonregular files, changed files and declared
binding mismatches refuse with exit 2 and no verdict.

This path needs POSIX descriptor-relative `open` and `stat`, non-following `stat`,
and `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK` and `O_CLOEXEC`. Verify refuses
artifact reads when Python lacks these capabilities. There is no path-based
fallback. Tests exercise Linux directory and file descriptors, actual symlinks,
FIFOs, sockets, and replacements at open and read boundaries. These checks bind
the consumed inode and bytes. They do not authenticate the host or prove that
a directory stayed unchanged after its descriptor opened.
