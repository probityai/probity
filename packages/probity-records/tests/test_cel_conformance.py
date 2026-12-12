"""The CEL conformance vectors pin the Python verifier's answer to every case, and the file's classes to the answers.

``vectors/shared/cel_conformance.json`` is the cel-expr/cel-conformance suite at one pinned commit, cut to the grant
environment by ``scripts/make_cel_conformance_vectors.py`` and recorded against both twins. The TypeScript twin holds
itself to its recorded answer in ``test/cel-conformance.test.ts``. A case is ``agree`` (both twins give the
specification's answer), ``outside`` (both give the same answer and it is not the specification's: a function or form the
grant environment does not enable, which both refuse) or ``split`` (the twins differ: a signed condition one verifier
admits and the other refuses). A split is an open defect, tracked by the board row CEL-TWIN-EVALUATION-SPLITS; this test
fails when a split closes or opens until the file is recorded again.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from probity_records.celexpr import holds

PATH = (
    Path(__file__).resolve().parents[1] / "vectors" / "shared" / "cel_conformance.json"
)
PINNED_COMMIT = "549243b8796f7256d9a454c07c5faf0de220d850"
DOCUMENT = json.loads(PATH.read_text())
CASES = DOCUMENT["cases"]


def test_the_file_names_the_commit_it_was_cut_from() -> None:
    assert DOCUMENT["commit"] == PINNED_COMMIT
    assert DOCUMENT["source"] == "https://github.com/cel-expr/cel-conformance"
    assert len(CASES) >= 1500, (
        "the read path works: a short file would report no deviation"
    )
    assert sum(DOCUMENT["kept"].values()) == len(CASES)


def test_every_exclusion_names_its_reason_and_count() -> None:
    assert DOCUMENT["excluded"], (
        "the cut excludes the tests the grant environment cannot state"
    )
    assert all(": " in key and n > 0 for key, n in DOCUMENT["excluded"].items())


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_python_gives_its_recorded_answer(case: dict[str, Any]) -> None:
    assert holds(case["expr"], {}) is case["python"]


def test_each_case_class_follows_from_its_answers() -> None:
    for c in CASES:
        derived = (
            "split"
            if c["python"] != c["ts"]
            else "agree"
            if c["python"] == c["expected"]
            else "outside"
        )
        assert c["class"] == derived, c["id"]


def test_the_open_splits_are_the_recorded_ones() -> None:
    """The twins disagree on exactly these cases: a fix that closes one, or a change that opens another, shows here."""
    counts = Counter(c["class"] for c in CASES)
    assert counts["split"] == 51
    assert counts["agree"] + counts["outside"] + counts["split"] == len(CASES)
