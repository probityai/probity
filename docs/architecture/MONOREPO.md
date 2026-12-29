# Repository layout

The Python packages share a root uv workspace or keep their own lock. The Rust crates share a Cargo workspace. Each member keeps its own distribution
name, version, licence and release tag. This page records each layout decision and the reason for it.

## Layout

```
packages/<published-name>/  one published Python distribution each, named as on PyPI
harnesses/<name>/            tooling that ships from the repository, not a registry (the editor plugins)
crates/<crate>/              one Rust crate each
scripts/             repository tools: workspace.py, the shared README lint
tests/               tests of the repository tools
.github/workflows/   ci.yml (entry point), python-build.yml, release.yml
```

The [package directories](../../packages/) are the source of the distribution list. The change and release map includes packages with their own locks.

## Decisions

| Topic | Decision | Reason |
| --- | --- | --- |
| Member names | A member's directory, distribution, import package and tag prefix come from its own `pyproject.toml`. Nothing reads the repository name. | A repository rename or a renamed member changes one file. `scripts/workspace.py` finds members by scanning `packages/*/pyproject.toml`. |
| Locking | The root `uv.lock` covers the workspace. `probity-effects` and `probity-records` each keep a separate lock under `packages/`. | The framework and reader dependencies can resolve separately from the workspace. See the exclusions in the [root manifest](../../pyproject.toml). |
| Root project | The root `pyproject.toml` is not a package (`package = false`). It holds the workspace, the `dev` group, the root pytest configuration and the shared ruff configuration. | Nothing is published from the root, so no member inherits metadata by accident. |
| Lint and types | One `[tool.ruff]` table at the root, ruff's default rule set, run on the whole tree in CI. No type checker yet. | One configuration applies to every member. Widening the rule set (98 findings under E, F, W, I, B and UP on 2026-10-17) and adding a type checker are each one change to this table and its fixes. |
| Tests | Run the [root checks](../../CONTRIBUTING.md) for repository tools, then the relevant package jobs in their own environments. | Suites may share test module names. Optional profiles can require incompatible versions of the same dependency. |
| Licences | Each member and crate carries its own `LICENSE`, declared in its package metadata. The root `LICENSE` (Apache-2.0) covers repository files and is the one GitHub shows. | A scanner reads the same licence from a wheel as before. CC0 data and Apache-2.0 code can sit side by side. |
| Release toolchain | One hash-pinned `requirements-release.lock` at the root; every Python member builds with setuptools from it. | The build of every distribution is reproducible with one set of pinned tools. |
| Dependabot | The [update configuration](../../.github/dependabot.yml) lists each ecosystem and directory it checks. | A root uv update covers the root lock only. |
| CODEOWNERS | One line per member directory. | A member can get its own reviewers in one line. |
| Cargo | The root `Cargo.toml` includes `crates/*` and defines shared workspace lints. | Each crate can use the repository lint policy and root lock. |
| Go module | The vectors [Go module](https://github.com/probityai/agent-evidence-vectors/blob/main/go.mod) lives with the conformance cases. | Use that repository’s module path and releases when testing a Go reader. |

## The `probityai` command

`probityai` installs the `probityai` command, the word a user already typed to install it. The launcher holds no list of subcommands: each distribution adds its
own with an entry point in the `probityai.cli_subcommands` group.

```toml
[project.entry-points."probityai.cli_subcommands"]
verify = "agent_evidence_verify.cli:register"
```

The value is a callable `register(subparsers) -> None`. It adds a parser named after the entry point
and attaches its handler with `probityai.cli.register_leaf(parser, handler=...)`; the handler takes the
parsed arguments and returns the exit status. A distribution may register several subcommands, one
entry point each. The register-and-attach shape follows pytest-style plug-in discovery, so a
distribution with its own argparse subcommands can join with no change to them.

The launcher refuses, with exit 2 and the entry point's name, a subcommand that fails to import or to
register, two entry points with one name, a registration that replaces another subcommand, and a
registration that adds no parser of its own name. Nothing is skipped silently: a hidden subcommand looks the same as one never installed.

`agent-evidence-verify` keeps its `agent-evidence-verify` console script: it is the released command of a released
distribution, not an alias added here.

## CI

Use the [CI workflow](../../.github/workflows/ci.yml) to find the working directory,
dependencies and services for each package. The `lint` job runs the repository tests.
For a batch or push, `scripts/ci_select.py` selects jobs using the package dependencies
from `scripts/workspace.py` and the paths and tiers in `scripts/ci_jobs.toml`.
The required `ci-ok` check fails if a needed job failed or was cancelled.

## Releases

The [release workflow](../../.github/workflows/release.yml) runs when a maintainer publishes a GitHub release.
For a Python package, use a non-prerelease with a tag of the form `<distribution>-v<version>`.
The resolver checks the full name and version against the package manifest. For example,
`probity-ratchet` and `probity-ratchet-cases` have distinct tags and publish jobs.

Tag a commit on `main`. For a fix to an older series, the workflow also accepts a commit on
`maint/<distribution>-<major>.<minor>` for that distribution and series. If PyPI already lists
the version, the workflow skips the build and upload. Otherwise the [build job](../../.github/workflows/python-build.yml)
produces and checks a wheel and source distribution.

### What a release file may contain

A release file is built from the committed tree of one commit and from nothing else. CI does this
with a fresh checkout; any build outside CI runs `python3 scripts/build-from-tag.py <tag>`, which
exports the tag with `git archive` (tracked files only, so a file hidden by `.git/info/exclude` or
left untracked is absent) and builds from the export. `python-build.yml` then runs
`scripts/check-dist-clean.py` over `dist/`: it opens every wheel and source distribution and fails
on a private path (`TODO*.md`, `research/`, `.handoff/`, `.claude/`), on a private name in any file,
and on any path that `scripts/dist-allowlist.toml` does not list for that distribution. The private
names are not in the repository: they come from the `DIST_CLEAN_PRIVATE_NAMES` repository secret
(one name per line, also set as a Dependabot secret), the script pins the SHA-256 of the sorted
list, and a missing or altered list stops the check with exit 2, so a run without the secret fails
rather than passes. A finding names the list entry by number. A local `build-from-tag.py` run needs
the same variable in its environment. A new
member needs its own table in the allowlist (a test pins this). A PyPI file cannot be replaced, so
this check is the only point at which a leak is cheap to fix.

A release build (`release.yml`, and `build-from-tag.py`) also passes `--freeze
scripts/release-freeze.toml`, which lists paths no release may carry. A wheel or source
distribution that still holds one is refused, so a member whose tree still carries a listed file
cannot be released until that file leaves it. Pull-request builds do not read the freeze file, so
the tree can change in steps while `main` stays green.

### Publishing to PyPI

Before upload, the [family check](../../scripts/family_resolves.py) compares the wheel’s requirements
with published packages in both directions. It also tries the candidate alongside the latest family
releases. If that fails, it runs the published releases alone to distinguish a new conflict from an existing one.

Each distribution has its own job in `release.yml`. The job checks the build’s commit and file digests,
creates a GitHub build attestation and tries PyPI trusted publishing from the `pypi` environment.
If that upload fails, the workflow can use an API token from the same environment. That fallback
does not submit PyPI attestations. The last step compares the uploaded files’ digests with the build.

### Installing the verifier and launcher

The [quick start](../../README.md#quick-start) uses `pip install agent-evidence-verify`.
For the `probityai verify` command, use `pip install probityai`. The [launcher manifest](../../packages/probityai/pyproject.toml)
declares its supported verifier range. Keep the resolved versions in your project’s lock file.
