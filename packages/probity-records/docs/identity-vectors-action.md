# Check the identity vectors in a workflow

`python -m probity_records identity-vectors` prints the conformance vectors for the four-principal block and the identity assertion grant credentials: fixed keys, fixed times, and for each vector the problems, grade and token checks the code computes. `identity-vectors --check FILE` recomputes them and exits 1 when any vector in `FILE` states an outcome the code does not compute. The output is `{"differ": ["ID1"]}`, naming the vectors that differ, or `{"differ": []}` when none do.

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

The check compares each vector in the file with the recomputed vector of the same id, and a vector id the code does not produce counts as a difference. It does not require the file to hold every vector, so a file that drops one passes. The committed file is `packages/probity-records/vectors/shared/identity.json`, written by `packages/probity-records/scripts/gen_shared_vectors.py`, and the workflow that tests this action also feeds the check a tampered copy and requires the exit status 1.
