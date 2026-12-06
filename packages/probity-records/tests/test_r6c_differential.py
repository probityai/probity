"""The differential of the two verified-identities readers, run end to end.

``gen_cases.py`` judges every generated case with the Python reader, ``judge_ts.ts`` judges the same cases with the
TypeScript twin, and ``compare.py`` fails on any case the two judge differently, any raise, any grammar production
without an accepted and a refused case in each language, and any registered refusal code of ``verified_identities.py``
and ``possession.py`` that no case reaches in either language. Before this test nothing ran ``compare.py``: the other
tests run the generator (``test_r6f_verify_attacks``) or the twin on a few cases (``test_r6g_verify_attacks``,
``test_r9b_verify_attacks``), so a disagreement on a case no test named went unseen.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
PARITY = PACKAGE / "tests" / "parity_r6c"
VECTORS = PACKAGE / "vectors" / "shared" / "verified_identities.json"


def test_the_two_readers_agree_on_every_generated_case_and_every_code_is_reached(tmp_path: Path) -> None:
    cases, twin = tmp_path / "cases.json", tmp_path / "ts.json"
    subprocess.run([sys.executable, str(PARITY / "gen_cases.py"), str(VECTORS), str(cases)],
                   check=True, cwd=PACKAGE, capture_output=True)  # fmt: skip
    ran = subprocess.run(["node", str(PARITY / "judge_ts.ts"), str(cases), str(twin)],
                         cwd=PACKAGE, capture_output=True, text=True, check=False)  # fmt: skip
    assert ran.returncode == 0, f"the TypeScript twin did not run (npm ci in node/probity-records-verify?): {ran.stderr[-800:]}"
    compared = subprocess.run([sys.executable, str(PARITY / "compare.py"), str(cases), str(twin)],
                              cwd=PACKAGE, capture_output=True, text=True, check=False)  # fmt: skip
    report = [line for line in compared.stdout.splitlines() if not line.startswith(("  CODE", "  PRODUCTION"))]
    assert compared.returncode == 0, "the readers differ or a code is unreached:\n" + "\n".join(report[:40])
    assert any(line.startswith("PARITY ") and " differ=0 " in line for line in report), report
    assert "PARITY_UNREACHED 0" in report, report
