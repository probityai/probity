"""``identity-vectors --check``: a file passes only when it holds every recomputed vector, each one whole.

A consumer's conformance run feeds its own implementation the file's inputs, so an input the check never read could
be weakened (a key swapped in ``jwks``, a token altered, a pin dropped) while ``expected`` stays as it was. The check
therefore compares each vector whole, inputs and description included, and names every vector the file lacks."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from probity_records.__main__ import main
from probity_records.identity_vectors import check, vectors

COMMITTED = Path(__file__).resolve().parents[1] / "vectors" / "shared" / "identity.json"


def _file() -> list[dict[str, Any]]:
    return json.loads(COMMITTED.read_text(encoding="utf-8"))


def _changed(member: str, change: Any) -> list[dict[str, Any]]:
    vs = _file()
    change(vs[0]) if callable(change) else vs[0].__setitem__(member, change)
    return vs


@pytest.mark.parametrize(
    ("member", "change"),
    [
        ("at", "2026-11-08T12:00:01Z"),
        ("description", "another description"),
        ("tokens", lambda v: v["tokens"].__setitem__("agent", v["tokens"]["agent"] + "x")),
        ("jwks", lambda v: v["jwks"]["keys"].append(copy.deepcopy(v["jwks"]["keys"][0]))),
        ("pins", lambda v: v.__setitem__("pins", {})),
        ("principals", lambda v: v["principals"].pop("approver")),
        ("approvers", None),
        ("extra member", lambda v: v.__setitem__("note", "x")),
    ],
)
def test_a_changed_input_with_the_expected_outcome_kept_differs(member: str, change: Any) -> None:
    vs = _changed(member, change)
    assert vs[0]["expected"] == _file()[0]["expected"]
    assert check(vs) == [vs[0]["id"]], member


@pytest.mark.regression_guard("the committed file passed before the check read inputs")
def test_the_committed_file_passes() -> None:
    assert check(_file()) == []


def test_an_empty_file_or_a_subset_names_every_vector_it_lacks() -> None:
    ids = [v["id"] for v in vectors()]
    assert check([]) == ids
    assert check(_file()[1:]) == ids[:1]


def test_a_vector_the_code_does_not_produce_differs() -> None:
    vs = _file()
    assert check([*vs, {**vs[0], "id": "ID999"}]) == ["ID999"]
    assert check([*vs, "ID1"]) == [f"#{len(vs)}"]
    assert check([*vs, {"id": ["ID1"]}, {"id": {"ID1": 1}}]) == [f"#{len(vs)}", f"#{len(vs) + 1}"]
    assert check([*vs, {"id": "ID999", "x": {1, 2}}]) == ["ID999"]
    assert check([*vs[1:], {**vs[0], "x": {1, 2}}]) == [vs[0]["id"]]


def test_a_repeated_vector_is_named_even_when_both_copies_are_whole() -> None:
    vs = _file()
    assert check([*vs, copy.deepcopy(vs[0])]) == [vs[0]["id"]]
    assert check([copy.deepcopy(vs[1]), *vs]) == [vs[1]["id"]]


def _grant_body(vs: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    v = next(v for v in vs if v.get("standingGrants"))
    return v["id"], next(iter(v["standingGrants"].values()))


@pytest.mark.parametrize(
    "swap",
    [lambda body: body.__setitem__("maxDepth", False),
     lambda body: body["tools"]["refund"]["args"]["amount_cents"].__setitem__("min", True)],
    ids=["0 to false", "1 to true"],
)
def test_a_boolean_in_place_of_a_number_differs(tmp_path: Path, swap: Any,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    vs = _file()
    vid, body = _grant_body(vs)
    assert body["maxDepth"] == 0 and body["tools"]["refund"]["args"]["amount_cents"]["min"] == 1
    swap(body)
    assert check(vs) == [vid]
    path = tmp_path / "identity.json"
    path.write_text(json.dumps(vs), encoding="utf-8")
    assert main(["identity-vectors", "--check", str(path)]) == 1
    assert json.loads(capsys.readouterr().out) == {"differ": [vid]}


@pytest.mark.parametrize(("body", "error"), [("not json", "vectors_unreadable:jcs_refused:Syntax"),
                                             ('[{"id": "ID1", "id": "ID2"}]',
                                              "vectors_unreadable:jcs_refused:DuplicateMember"),
                                             (None, "vectors_unreadable:FileNotFoundError")])
def test_an_unreadable_or_missing_file_prints_one_line_and_fails(tmp_path: Path, body: str | None, error: str,
                                                                  capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "identity.json"
    if body is not None:
        path.write_text(body, encoding="utf-8")
    assert main(["identity-vectors", "--check", str(path)]) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert json.loads(out) == {"differ": [v["id"] for v in vectors()], "error": error}


@pytest.mark.parametrize("body", ["[]", '[{"id": "ID1"}]'])
def test_the_command_line_fails_an_incomplete_file(tmp_path: Path, body: str,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "identity.json"
    path.write_text(body, encoding="utf-8")
    assert main(["identity-vectors", "--check", str(path)]) == 1
    assert json.loads(capsys.readouterr().out)["differ"][:1] == ["ID1"]
