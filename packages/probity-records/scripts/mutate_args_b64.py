"""Mutation check of the argsB64 vectors: loosen each twin's reader in turn; the shared vectors must turn red.

Run from the repository root: ``python3 packages/probity-records/scripts/mutate_args_b64.py``. Each mutant rewrites
one guard of ``unb64`` (the one strict reader of an ``argsB64`` member) in a twin, runs that twin's check of the shared
journal vectors, and restores the file. Exit 0 when every mutant is killed (the check failed), 1 when one survives or
its target text is not in the file exactly once, 2 when the unmutated check is not green.

The Python twin writes the vectors, so its check is the reproducibility test: a looser reader changes the expected
block the generator writes, and the committed file no longer matches. The TypeScript twin reads the committed
expected block, so its check is the shared runner.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PY = Path("packages/probity-records")
TS = Path("node/probity-records-verify")
PY_CHECK = (PY, ["uv", "run", "--frozen", "python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x",
                 "tests/test_shared_vectors_reproducible.py::test_every_committed_file_is_the_generators_output"])
TS_CHECK = (TS, ["node", "--test", "test/shared.test.ts"])
BOUND_S = 900

ROUND_TRIP = '    if _b64(data) != text:\n        raise NoncanonicalBase64("expected canonical base64")\n'
MUTANTS = {
    "py-reader-skips-the-canonical-round-trip": (PY / "src/probity_records/core.py", ROUND_TRIP, "    pass\n", PY_CHECK),
    "py-reader-is-lenient": (
        PY / "src/probity_records/core.py",
        '        data = base64.b64decode(text, validate=True)\n',
        "        data = base64.b64decode(text)\n        return data\n",
        PY_CHECK,
    ),
    "ts-reader-skips-the-canonical-round-trip": (
        TS / "src/verify.ts",
        '  if (data.toString("base64") !== text) throw new Error("expected canonical base64");\n',
        "",
        TS_CHECK,
    ),
}


def passes(check: tuple[Path, list[str]]) -> bool:
    cwd, argv = check
    try:
        return subprocess.run(argv, cwd=cwd, capture_output=True, timeout=BOUND_S, check=False).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def main() -> int:
    if not (passes(PY_CHECK) and passes(TS_CHECK)):
        print("the unmutated checks are not green")
        return 2
    survived = 0
    for name, (path, old, new, check) in MUTANTS.items():
        text = path.read_text()
        if text.count(old) != 1:
            print(f"{name}: target text appears {text.count(old)} times in {path}")
            survived += 1
            continue
        path.write_text(text.replace(old, new))
        try:
            killed = not passes(check)
        finally:
            path.write_text(text)
        print(f"{name}: {'killed' if killed else 'SURVIVED'}")
        survived += 0 if killed else 1
    print(f"MUTANTS total={len(MUTANTS)} survived={survived}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
