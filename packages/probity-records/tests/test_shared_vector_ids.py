"""Every case list under ``vectors/shared`` names each case by an id that no other case in the list uses.

A repeated id makes a failing case ambiguous in both twins' reports (the TypeScript runner names a test by
``id description``, and ``node:test`` accepts two tests of one name), and a fix that renumbers one of two cases
can silently drop the other. The check reads every list of cases in every file: the top-level list, or a member
of the top-level object that is a list of objects carrying ``id``. The TypeScript twin runs the same check in
``node/probity-records-verify/test/shared.test.ts``.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[1] / "vectors" / "shared"


def case_lists(document: object) -> dict[str, list[dict]]:
    """The lists of cases a vector file holds, by path ('' for the top-level list): each is a non-empty list
    whose members are all objects, with an ``id`` member in at least one."""
    if isinstance(document, list):
        candidates: dict[str, object] = {"": document}
    elif isinstance(document, dict):
        candidates = {k: v for k, v in document.items() if isinstance(v, list)}
    else:
        candidates = {}
    return {
        path: members
        for path, members in candidates.items()
        if isinstance(members, list)
        and members
        and all(isinstance(m, dict) for m in members)
        and any("id" in m for m in members)
    }


def repeated_ids(members: list[dict]) -> list[str]:
    counts = Counter(json.dumps(m["id"]) for m in members if "id" in m)
    return sorted(i for i, n in counts.items() if n > 1)


def test_every_vector_file_is_read() -> None:
    files = sorted(SHARED.glob("*.json"))
    assert len(files) >= 25, "the read path works: an empty listing would report no duplicate"
    assert sum(len(case_lists(json.loads(f.read_text()))) for f in files) >= 25


@pytest.mark.parametrize("path", sorted(SHARED.glob("*.json")), ids=lambda p: p.name)
def test_case_ids_are_unique_within_each_list(path: Path) -> None:
    for where, members in case_lists(json.loads(path.read_text())).items():
        missing = [n for n, m in enumerate(members) if "id" not in m]
        assert missing == [], f"{path.name}[{where}]: cases at {missing} carry no id"
        assert repeated_ids(members) == [], f"{path.name}[{where}]: repeated ids"


def test_the_check_names_a_repeated_id() -> None:
    """The duplicate grant_bodies carried (GB62 twice) is what the check above exists to refuse."""
    lists = case_lists([{"id": "GB62"}, {"id": "GB61"}, {"id": "GB62"}])
    assert repeated_ids(lists[""]) == ['"GB62"']
