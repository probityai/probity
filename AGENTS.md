# Agent instructions

- Before every commit, run `uv run --frozen --only-group dev ruff check .` and `uv run --frozen --only-group dev python -m pytest tests` from the root.
- Run each affected package's tests separately with the extras, working directory and services in its [CI job](.github/workflows/ci.yml). See [CONTRIBUTING.md](CONTRIBUTING.md) for an example. Observer's two Inspect profiles require separate environments.
- Run `python3 scripts/readme-lint.py <README>` after editing any README. Keep each under 600 prose words; detail goes in `docs/`.
- Never edit `scripts/readme-lint.py` or `scripts/readme-lint-test.py`; they are shared byte-for-byte with sibling repositories.
- Run `python3 scripts/public-voice-lint.py` after editing any README or docs page: public text is written for an outside reader, with no internal process notes, tracker ids or bracketed statuses. A legitimate match goes in `scripts/public-voice-allowlist.txt` with its reason; `scripts/public-voice-lint.py` is shared byte-for-byte with sibling repositories.
- Check for `AGENTS.md` in the package you change.
- A new member is a directory under `packages/` with its own `pyproject.toml`, `README.md` and `LICENSE`. `scripts/workspace.py` finds it; add its CI job to `.github/workflows/ci.yml` and to the `needs` of `ci-ok`, and a path-selected job also gets a row in `scripts/ci_jobs.toml` (`tests/test_ci_select.py` checks the two agree).
- A new `probityai` subcommand is an entry point in the `probityai.cli_subcommands` group; never add a name to the launcher.
- Build release files only through CI or `python3 scripts/build-from-tag.py <tag>`, never from a working tree; `scripts/check-dist-clean.py` and `scripts/dist-allowlist.toml` hold what a file may contain (see `docs/architecture/MONOREPO.md`, "What a release file may contain").
