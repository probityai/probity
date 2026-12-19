# Check the identity vectors in a workflow

`python -m probity_records identity-vectors` prints the conformance vectors for the four-principal block and the identity assertion grant credentials: fixed keys, fixed times, and for each vector the problems, grade and token checks the code computes. `identity-vectors --check FILE` recomputes them and exits 1 unless `FILE` holds exactly the recomputed vectors. The output is `{"differ": ["ID1"]}`, naming the vectors that differ or are missing, or `{"differ": []}` when none do.

The composite action `actions/records-identity` runs that check in a workflow. It creates a virtual environment, installs the `probity-records` source from the same commit as the action, and checks the file you name. The recomputation and the file therefore come from one reviewed commit, and a change to the code that moves a verdict turns the step red until the vectors are regenerated.

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v5
  - uses: actions/setup-python@v5
    with:
      python-version: '3.12'
  - uses: probityai/probity/actions/records-identity@REVIEWED_40_CHARACTER_COMMIT
    with:
      vectors: path/to/identity.json
```

Set up Python 3.12 or later first; `probity-records` requires it. Pin `uses:` to a reviewed 40-character commit. The input `vectors` is the only one, and it is required. The output `python` is the interpreter of the environment the check ran in, with `probity-records` installed, for a later step that needs the same code. The action reads the file you name and changes nothing else. It installs the package and its declared dependencies from the package index at run time. A consumer that locks its environment runs the command line from that environment instead.

The check compares each vector in the file whole with the recomputed vector of the same id: its inputs (`approvers`, `at`, `jwks`, `pins`, `principals`, `tokens`, and on the vectors that carry them `counted`, `sponsors` and `standingGrants`), its `description` and its `expected` outcome. The comparison is of canonical JSON text, so the types must match too: `false` in place of `0`, or `true` in place of `1`, is a difference, and so is an integer written as `0.0`, `1.0` or `1e0`, though JSON reads it as the same number. A changed input fails even when `expected` is kept, because a consumer that feeds its own implementation the file's inputs would otherwise pass conformance on a weakened input. A vector id the code does not produce counts as a difference, and so does an id the file holds twice, even when both copies are whole, and every recomputed vector the file lacks: an empty file, or one that drops a vector, fails and names the vectors it lacks. A file that is missing or that the package's strict JSON reader refuses (a syntax error, a duplicate member, `NaN`) also exits 1, with one line such as `{"differ": ["ID1", ...], "error": "vectors_unreadable:jcs_refused:Syntax"}` that names every vector, since the file holds none; the exit status 1 is the one `verify-export` and `compare-seals` use for an input they cannot read. The committed file is `packages/probity-records/vectors/shared/identity.json`, written by `packages/probity-records/scripts/gen_shared_vectors.py`, and the workflow that tests this action also feeds the check a tampered copy and requires the exit status 1.
