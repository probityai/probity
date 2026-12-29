# Contributing

Issues and pull requests are welcome. A record the verifier judges wrongly, a refusal you think is mistaken, or a report the observer cannot read are the most useful reports. Include the bytes, or a command that reproduces them.

Report a security problem privately, as [SECURITY.md](SECURITY.md) describes, rather than in an issue.

## Before you open a pull request

From the repository root, use [uv](https://docs.astral.sh/uv/) to run the same lint and repository tests as CI:

```sh
uv run --frozen --only-group dev ruff check .
uv run --frozen --only-group dev python -m pytest tests
python3 scripts/readme-lint.py README.md
```

The first two commands use the locked development tools. Keep the `tests` argument. Without it, pytest also collects independent package suites, some of which share test module names or require separate environments.

Run the tests for each package you change. For example, to test the launcher from the repository root:

```sh
(cd packages/probityai && uv run --frozen --extra test pytest)
```

For other packages, check their agent instructions where present and follow the corresponding [CI job](.github/workflows/ci.yml) for the working directory, extras and services. Effects and Records each have a separate lock. Observer's current and historical Inspect profiles pin different versions, so install them in separate environments.

A change that alters behaviour comes with a test that fails without it. A fix for a reported bug adds that report's bytes as a test case.

The merge queue runs checks once per batch. The required `ci-ok` check reports the outcome of the selected jobs. A skipped pull request workflow does not verify the change.

## Licence

Contributions are accepted under the Apache License 2.0, the licence of this repository. There is no contributor licence agreement to sign.
