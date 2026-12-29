# Install a pinned version and check a claim

Probity Verify checks a claim against local evidence and a consumer-held policy.
Use it when you need a decision you can replay from the same bytes.
Python 3.12 or newer and [uv](https://docs.astral.sh/uv/) are required.

Version 0.14.0 is published on [PyPI](https://pypi.org/project/agent-evidence-verify/0.14.0/).
Its wheel modules are identical to the source at tag `agent-evidence-verify-v0.14.0`, commit
`4667ba416503bfc0d9045b60f12980b5e9ca0091`, and the wheel carries the source-coverage
sample inputs as package resources. The [release guide](RELEASING.md) gives the
installed-resource recipe and the artifact checks.

## Install the published package

Run these commands from a new working directory:

```sh
uv venv --python 3.12 verify-env
uv pip install --python verify-env/bin/python agent-evidence-verify==0.14.0
samples="$(verify-env/bin/python -c 'import importlib.resources as r; print(r.files("agent_evidence_verify") / "samples")')"
verify-env/bin/agent-evidence-verify "$samples/case.json" --policy "$samples/policy-june.json"
```

Python 3.12 is the recipe's tested runtime. Choose another supported Python
version with `--python` when you create the environment.
The registry install uses the released wheel. The command uses that installed package, without
`uv run`, an editable install or a source checkout's Python path.
The case, policies and artifacts come from the installed package, so the package version
alone pins them.

The release files and their SHA-256 digests are recorded in [release.json](release.json):

| file | SHA-256 |
| --- | --- |
| `agent_evidence_verify-0.14.0-py3-none-any.whl` | `60e381134c3748d6c6445efd80900a73f46d071760485feec839e03087b88423` |
| `agent_evidence_verify-0.14.0.tar.gz` | `73e76251a687b989cce959f0c7a629d498fa10abe131e965e20737468f986036` |

### Require hashes for the wheel and its dependencies

For a checked install, start in a new directory and use this sequence in place of
the first two commands above. Keep the wheel's published hash in `verify.txt`.
The resolver writes the dependencies and their hashes to a separate file.

```sh
uv venv --python 3.12 verify-env
echo 'agent-evidence-verify==0.14.0 --hash=sha256:60e381134c3748d6c6445efd80900a73f46d071760485feec839e03087b88423' > verify.txt
uv pip compile --python verify-env/bin/python --generate-hashes \
  --no-emit-package agent-evidence-verify verify.txt --output-file deps.lock
```

Review the dependency versions and hashes before installing. Keep both files to
repeat this install on the same platform. Every dependency needs a hash.

```sh
uv pip install --python verify-env/bin/python --require-hashes -r verify.txt -r deps.lock
uv pip check --python verify-env/bin/python
```

Run the `samples=` and `verify-env/bin/agent-evidence-verify` commands above.

The packet includes:

```text
Case: "source-coverage-demo"
Claim: source_text_coverage/v1
Decision: contradicted
Reason: selected_span_missing_from_record
```

The retained source contains a selected passage that the report omits.
This decision concerns that passage and the supplied policy, not the entire report.

## Replay the other outcomes

Add `--json` for a structured decision:

```sh
verify-env/bin/agent-evidence-verify "$samples/case.json" \
  --policy "$samples/policy-april.json" --json
verify-env/bin/agent-evidence-verify "$samples/case-complete.json" \
  --policy "$samples/policy-complete.json" --json
```

The April policy returns `not_established`. A June capture cannot establish
what the source contained in April. The complete report returns `supported`.
All three valid decisions exit zero. A contradiction is a valid decision,
so a CI consumer must inspect the `decision` field if it needs a policy gate.

## Use this checkout's recipe index

The [recipe index](recipes.json) binds the case files, policies, artifacts,
implementation and install-relevant package metadata in its own source snapshot.
From the root of the probityai/probity checkout, install the verifier package into
a separate environment.

```sh
git rev-parse HEAD > ../verify-source-commit.txt
uv venv --python 3.12 ../verify-source-env
uv pip install --python ../verify-source-env/bin/python ./packages/agent-evidence-verify
../verify-source-env/bin/agent-evidence-verify packages/agent-evidence-verify/examples/source-coverage/case.json \
  --policy packages/agent-evidence-verify/examples/source-coverage/policy-june.json --json
```

Start from the exact reviewed source commit that contains the index, and retain
that commit with the installed artifact. The index's argument arrays use paths
relative to the package. Run them from `packages/agent-evidence-verify`, replacing
`agent-evidence-verify` with `../../../verify-source-env/bin/agent-evidence-verify`.
These instructions build a wheel from the selected source. A source
candidate can have newer package metadata than the latest registry release.
The index's `distribution.status` records that the package name has a public
release; `fixture_scope` separately records that its recipes use checkout files.
Neither field claims that a source candidate has been uploaded.

## Retained historical source recipe

The earlier installed-source recipe used commit
`4eb2bac542f784b68c524b99cac9eccb32b0e5cc` with Python 3.12. It built its own
wheel and replayed the three source-coverage outcomes shown above. That source
had six adapters and predates `brokered_file_write/v1`; it is not an install pin
for every recipe in the current index. To replay that historical source, use a
new directory and keep its code and inputs together:

```sh
git clone https://github.com/probityai/probity.git historical-source
git -C historical-source checkout --detach 4eb2bac542f784b68c524b99cac9eccb32b0e5cc
uv venv --python 3.12 historical-env
uv pip install --python historical-env/bin/python ./historical-source
historical-env/bin/agent-evidence-verify historical-source/examples/source-coverage/case.json \
  --policy historical-source/examples/source-coverage/policy-june.json
```

## Errors and scope

A missing file, invalid JSON or invalid case exits two and prints an error
to standard error without a verdict. An artifact digest mismatch refuses the
case; do not edit the pinned sample bytes to repair it. Reinstall the pinned
package version instead.

Run from the directory that contains `verify-env`.
The verifier resolves artifact paths from the case's directory by default.
Use `--artifact-root` only when you deliberately keep artifacts elsewhere.

The verifier checks local bytes. It does not fetch URLs or authenticate the
authority named by a policy. The consumer must choose and pin that authority.
See [Running the verifier](running.md) for input fields and adapter examples,
and [Replayable decisions](bundles-and-index.md) to share a checked packet.

## Run the source quick start

This is the README's earlier quick start, kept as written. It retains its historical code and input snapshot:

```sh
git clone https://github.com/probityai/probity && cd probity
git checkout 588db582c50558f3e2a928be89ffc135188afcdb
uv run agent-evidence-verify examples/source-coverage/case.json \
  --policy examples/source-coverage/policy-june.json
```

It prints the same decision packet as the installed package, with `Decision: contradicted` and `Reason: selected_span_missing_from_record`. `uv run pytest` runs the test suite.
