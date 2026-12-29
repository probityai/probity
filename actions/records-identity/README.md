# Check identity vectors in CI

Use this composite GitHub Action when you maintain a reference file for the four-principal or identity assertion grant cases in Probity Records. It compares your file with outcomes recomputed by the Records source at the same commit as the Action.

Follow the [workflow guide](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/identity-vectors-action.md) on a Linux runner with Python 3.12. Pin the Action to a reviewed commit. Set the required `vectors` input to the path of your reviewed JSON file. The path may be absolute or relative to the workspace.

When every case matches, the check reports the following result.

```json
{"differ":[]}
```

Differences produce a nonzero exit and a list of affected identifiers. Inspect the changed cases before accepting a new reference. The `python` output identifies the interpreter used for the check.

[Action definition](https://github.com/probityai/probity/blob/main/actions/records-identity/action.yml)
