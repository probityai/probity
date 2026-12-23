# Release the root Python package

The root distribution is `agent-evidence-observer` 0.3.0. It installs the
`probity_observer` modules and six declared console commands. Separate
`interop/` distributions keep their own names, dependencies, source pins and
qualification. Publishing the root wheel does not publish those profiles.
See [installation and profile selection](INSTALLATION.md).

## Check the artifacts

The `Python distribution` workflow runs on pushes, pull requests and manual
runs. It uses hash-pinned release tools, then builds a wheel and source
distribution. Existing distribution checks compare package metadata, commands,
dependencies, license, module bytes, every RECORD hash and declared profile
routes. Their refusal controls remain part of the check.

The release-tool lock selects setuptools 84.0.0 for these release checks. The
project's compatible backend minimum remains `setuptools>=77.0.3`, so the
separate profiles can keep their tested, hash-pinned build environments.

The workflow installs the wheel in a separate environment and runs
`scripts/check-installed.py` from an outside directory. The installed
`agent-evidence-observer verify` command must verify the committed retained
broker packet under `scripts/fixtures/broker-packet/` with the observer and witness
keys pinned on the command line and report `verified`
with `witnessScope: PEER`; verifying must leave the packet's files unchanged.
A temporary copy with one byte appended to a retained effect must fail with a
nonzero exit and no verified result. The workflow rebuilds and installs the
source distribution, then repeats the same installed consumer. The packet was
produced once by the operator's runtime; the repository holds only its retained
bytes and the public verifier.

The successful result retains `witnessScope: PEER`. The two local keys share
one operator. `noDetectedGap` concerns the broker's checked file-tree snapshots;
it does not establish complete agent coverage or an independently operated
witness. The release checks do not run every separate framework profile.

The retained workflow artifact contains both distributions, their hashes, the
source commit, install reports and consumer results. A successful build is
neither registry publication nor outside adoption.

The build job has read access only. On a push to this repository's main branch,
a separate job signs build provenance for the same checked wheel and source
distribution. It checks their hashes after transfer and does not rebuild them.
That job receives only `contents: read`, `id-token: write` and
`attestations: write`. The signed bundle is retained in the separate
`python-build-provenance` artifact; the `python-distributions` artifact keeps
its original files. Verify each distribution with
[`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify),
binding the repository, workflow and exact source commit. A GitHub build
attestation is separate from a PyPI Publish attestation and registry publication.

## Publish with a bound source tag

Only a non-prerelease GitHub release can reach the publish job. Its `agent-evidence-observer-v0.3.0`
tag must match the root metadata and point to a commit on main. The publish job
downloads the checked files from the build job. It receives `contents: read`
and `id-token: write`. When trusted publishing fails, it uploads the same files with the `PYPI_API_TOKEN` secret of the `pypi` environment and reads every digest back.

Configure an [existing or pending PyPI trusted publisher](https://docs.pypi.org/trusted-publishers/)
with owner `probityai`, repository `probity`, workflow
`release.yml`, and environment `pypi`. The pinned PyPA action uploads
the wheel, source distribution and [PyPI attestations](https://docs.pypi.org/attestations/producing-attestations/).
The workflow's existence does not prove that the account binding is configured.

The release body is the version's section of [CHANGELOG.md](../CHANGELOG.md).

After publication, read the registry metadata, download both artifacts, compare
their hashes and run the installed consumer again. Confirm provenance through
PyPI's integrity API. Update current install instructions to the actual registry
version. Historical source-selected profile recipes keep their original pins.

Regenerate the release-tool lock with:

```sh
uv pip compile --python-version 3.12 --generate-hashes --no-header --no-annotate \
  requirements-release.in --output-file requirements-release.lock
```
