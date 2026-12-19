# Check the identity vectors in a workflow

`python -m probity_records identity-vectors` prints the conformance vectors for the four-principal block and the identity assertion grant credentials: fixed keys, fixed times, and for each vector the problems, grade and token checks the code computes. `identity-vectors --check FILE` recomputes them and exits 1 when any vector in `FILE` states an outcome the code does not compute. The output is `{"differ": ["ID1"]}`, naming the vectors that differ, or `{"differ": []}` when none do.

The composite action `actions/records-identity` runs that check in a workflow. It creates a virtual environment, installs every dependency as a wheel from the hash-pinned `requirements.txt` the action ships (exported from `packages/probity-records/uv.lock`) and the build backend from its hash-pinned `build-requirements.txt`, builds the `probity-records` source from the same commit with no package index, and checks the file you name. The code that recomputes the vectors and every package it imports are therefore fixed by the commit you pin, and a change to the code that moves a verdict turns the step red until the vectors are regenerated.

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
    with:
      python-version: '3.12'
  - uses: probityai/probity/actions/records-identity@REVIEWED_40_CHARACTER_COMMIT
    with:
      vectors: path/to/identity.json
```

Set up Python 3.12 first, on a Linux or macOS runner. The workflow that tests this action runs it on Python 3.12 on an x86_64 Linux runner. The pinned files also carry wheels for Python 3.13 and 3.14, but those versions are not tested. `cel-expr-python` publishes no source distribution, and its wheels cover glibc Linux (x86_64 and aarch64), macOS and Windows x86_64 for CPython 3.12 to 3.14 without free threading. On musl Linux (Alpine containers), Windows ARM64 or Python 3.15, pip finds no file it may install, stops with an error and installs nothing in its place. Windows runners do not work in any case: the steps call the environment's `bin/python`. Pin every `uses:` to a reviewed 40-character commit, as the example pins `actions/checkout` and `actions/setup-python`; a tag can be moved after you review it. The input `vectors` is the only one, and it is required. The output `python` is the interpreter of the environment the check ran in, with `probity-records` installed, for a later step that needs the same code. The action reads the file you name and changes nothing else. It downloads the pinned wheels from the package index, refuses any file whose hash the pinned files do not list, runs pip without your pip environment variables, user pip configuration or `PYTHONPATH`, and runs `pip check` on the result. Because pip runs with `--isolated`, it ignores `PIP_INDEX_URL`, `PIP_CERT` and the user's `pip.conf`, so a self-hosted runner that reaches PyPI only through a mirror set in one of those cannot run the action; `HTTPS_PROXY`, `REQUESTS_CA_BUNDLE`, the system-wide `pip.conf` and a file that `PIP_CONFIG_FILE` names still apply.

The check compares each vector in the file with the recomputed vector of the same id, and a vector id the code does not produce counts as a difference. It does not require the file to hold every vector, so a file that drops one passes. The committed file is `packages/probity-records/vectors/shared/identity.json`, written by `packages/probity-records/scripts/gen_shared_vectors.py`, and the workflow that tests this action also feeds the check a tampered copy and requires the exit status 1.
