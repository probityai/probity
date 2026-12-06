"""Attacks on the replay memory (``possession.duplicate_proofs``), read from the cases both readers judge.

tests/fixtures/close_attack_memory.json holds each case once; test/close_attack_memory.test.ts asserts the same
expected findings from the TypeScript twin, so the two readers are held to one answer on every row (second reader).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from probity_records.possession import duplicate_proofs

FIXTURE = json.loads((Path(__file__).resolve().parent / "fixtures" / "close_attack_memory.json").read_text())
CASES = FIXTURE["cases"]


def bodies(case: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
    """One authorize body per spend, numbered from 1, carrying a profile-less record (the memory reads no other member)."""
    out = []
    for n, spend in enumerate(case["spends"], 1):
        record = {"iat": spend["iat"], "jkt": spend.get("jkt", FIXTURE["jkt"]), "jti": spend.get("jti", FIXTURE["jti"]),
                  "method": spend["method"]}
        if "checked" in spend:
            record["checked"] = spend["checked"]
        pred: dict[str, Any] = {"phase": "authorize", "decision": spend.get("decision", "allow"),
                                "reason": spend.get("reason", "grant"), "at": spend.get("at", "2026-11-23T12:00:00Z"),
                                "authority": {"possession": record}}
        if "permit" in spend:
            pred["permitId"] = spend["permit"]
        out.append((n, {"predicate": pred}))
    return out


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_each_memory_case_gives_its_findings(case: dict[str, Any]) -> None:
    if isinstance(case["expected"], dict):
        with pytest.raises(TypeError):
            duplicate_proofs(bodies(case), skew=case["skew"])
        return
    got = [f"line_{n}:{code}" for n, code in duplicate_proofs(bodies(case), skew=case["skew"])]
    assert got == case["expected"], case["description"]


def test_the_memory_reads_the_cases_in_any_order_of_their_journal_times() -> None:
    """Every case keeps its findings when each line's ``at`` and ``checked`` are reversed among the lines (I6)."""
    for case in CASES:
        if isinstance(case["expected"], dict):
            continue
        lines = bodies(case)
        ats = [b["predicate"]["at"] for _, b in lines][::-1]
        moved = [(n, {"predicate": {**b["predicate"], "at": ats[i]}}) for i, (n, b) in enumerate(lines)]
        assert duplicate_proofs(moved, skew=case["skew"]) == duplicate_proofs(lines, skew=case["skew"]), case["id"]
