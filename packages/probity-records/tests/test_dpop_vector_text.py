"""A received DPoP proof that is not ASCII is ``dpop_malformed``, never a raise, on every shared row that carries one.

Each case is a shared vector row whose proof has one non-ASCII character added to its header or claims segment. An
earlier ``check_dpop`` built the signing input with ``.encode("ascii")`` after its size check and before it read the
claims, so these rows raised UnicodeEncodeError. The TypeScript twin gives the same code for the same rows (the
differential in tests/parity_r6c).

A row whose request also carries a ``pop`` message signature is refused ``possession_proof_ambiguous`` on the presence
of both proof forms, before either is read, so altering its DPoP text changes nothing: those rows are held to that.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from probity_records.possession import carries_message_signature
from probity_records.verified_identities_vectors import judge

ROWS = json.loads((Path(__file__).parents[1] / "vectors" / "shared" / "verified_identities.json").read_text())
PROOF_ROWS = [row for row in ROWS
              if isinstance(dpop := (row.get("request") or {}).get("dpop"), str) and dpop.count(".") == 2]
BOTH_FORMS = [row for row in PROOF_ROWS if carries_message_signature(row["request"].get("headers"))]


def _cases(rows: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any], int]]:
    return [(f"{row['id']}/{segment}", row, segment) for row in rows for segment in (0, 1)]


CASES = _cases([row for row in PROOF_ROWS if row not in BOTH_FORMS])
AMBIGUOUS = _cases(BOTH_FORMS)


def _altered(row: dict[str, Any], segment: int) -> dict[str, Any]:
    r = copy.deepcopy(row)
    parts = r["request"]["dpop"].split(".")
    parts[segment] += "é"
    r["request"]["dpop"] = ".".join(parts)
    return r


def test_the_cases_cover_every_row_with_a_proof() -> None:
    assert len(CASES) + len(AMBIGUOUS) == 2 * len(PROOF_ROWS) > len(AMBIGUOUS) > 0


@pytest.mark.parametrize(("name", "row", "segment"), CASES, ids=[c[0] for c in CASES])
def test_a_dpop_segment_that_is_not_ascii_is_dpop_malformed(name: str, row: dict[str, Any], segment: int) -> None:
    try:
        got = judge(_altered(row, segment))
    except Exception as exc:  # noqa: BLE001 - a raise on received text is the defect this test names
        pytest.fail(f"{name}: a non-ASCII DPoP proof raised {type(exc).__name__} instead of being refused")
    assert got == {"refused": "dpop_malformed"}, name


@pytest.mark.parametrize(("name", "row", "segment"), AMBIGUOUS, ids=[c[0] for c in AMBIGUOUS])
def test_a_request_with_both_proof_forms_is_ambiguous_whatever_its_dpop_text(
        name: str, row: dict[str, Any], segment: int) -> None:
    assert row["expected"] == {"refused": "possession_proof_ambiguous"}, name
    assert judge(_altered(row, segment)) == row["expected"], name
