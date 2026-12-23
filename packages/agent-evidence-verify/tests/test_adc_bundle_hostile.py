"""The Agentic-Datacenter bundle reader against hostile values: valid JSON of the wrong kind, forms of a reference
that switch a check off, counters used as an allowance, members left out so a comparison is skipped, and order.

Every bundle here is synthetic (tests/adc_bundle_gen.py); none is copied from the owner's repository. Each test
asserts the finding or the shape that decides it, not only the verdict, so a test fails when its check is removed.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from adc_bundle_gen import (
    CANNOT_TELL,
    CONSISTENT,
    INCONSISTENT,
    TAGS,
    binding,
    dump_rows,
    load_rows,
    make_bundle,
    mutated,
    rehash,
)
from agent_evidence_verify.adapters.adc_bundle import OUTSIDE, VERDICTS, check

APPROVED_KINDS = ("applied_limit", "verify_approved", "applied", "deny")


@pytest.fixture
def approved(tmp_path: Path) -> Path:
    """A bundle with one step that waited for approval and was carried out on it; as made, it is consistent."""
    root = tmp_path / "approved"
    make_bundle(root, 11, steps=4, kinds=APPROVED_KINDS)
    answer = check(root)
    assert answer["verdict"] == CONSISTENT, answer["detail"]
    assert any("+approved" in r["decision_ref"] for r in load_rows(root / "change_log.jsonl"))
    return root


def copy_of(src: Path, tmp_path: Path, name: str) -> Path:
    dst = tmp_path / name
    import shutil

    shutil.copytree(src, dst)
    return dst


def edit_rows(root: Path, name: str, change: Callable[[list[dict[str, Any]]], None]) -> None:
    rows = load_rows(root / name)
    change(rows)
    dump_rows(root / name, rows)
    rehash(root)


def edit_json(root: Path, name: str, change: Callable[[dict[str, Any]], None], *, hashed: bool = True) -> None:
    data = json.loads((root / name).read_text(encoding="utf-8"))
    change(data)
    (root / name).write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    if hashed:
        rehash(root)


def details(answer: dict[str, Any]) -> list[str]:
    return [f"[{f['check']}] {f['detail']}" for f in answer["native"].get("findings", [])]


def has_finding(answer: dict[str, Any], check_id: str, text: str) -> bool:
    return any(f["check"] == check_id and text in f["detail"] for f in answer["native"].get("findings", []))


def outside(answer: dict[str, Any], shape: str) -> bool:
    return answer["verdict"] == CANNOT_TELL and answer["native"]["outcome"] == OUTSIDE and answer["native"]["shape"] == shape


def decision_of(root: Path, row: dict[str, Any]) -> dict[str, Any]:
    base = row["decision_ref"].split("#")[0].removesuffix("+approved")
    return next(d for d in load_rows(root / "decisions.jsonl") if d["decision_ref"] == base)


# ---- valid JSON of the wrong kind never crashes the reader -------------------------------------------------------------


@pytest.mark.parametrize("member", ["outcome_receipt", "action_binding"])
@pytest.mark.parametrize("value", [[], {}, [[]], ["adc-outcome-receipt/1"], 1, 1.5, True])
def test_records_block_member_of_another_kind_is_outside(approved: Path, tmp_path: Path, member: str, value: Any) -> None:
    root = copy_of(approved, tmp_path, "records")
    edit_json(root, "manifest.json", lambda m: m["records"].__setitem__(member, value), hashed=False)
    answer = check(root)
    assert outside(answer, "manifest-shape"), answer


@pytest.mark.parametrize(("value", "shape"), [(True, "records-signed"), ("false", "manifest-shape"), (0, "manifest-shape")])
def test_records_block_signed_is_false_or_absent(approved: Path, tmp_path: Path, value: Any, shape: str) -> None:
    """The reader checks no signature, so a bundle that says its records are signed is outside, never consistent."""
    root = copy_of(approved, tmp_path, "signed")
    edit_json(root, "manifest.json", lambda m: m["records"].__setitem__("signed", value), hashed=False)
    assert outside(check(root), shape)


def test_records_block_counts_are_never_ignored(approved: Path, tmp_path: Path) -> None:
    """The public text counts steps against records.counts when the manifest gives it; its shape is not given, so a
    bundle that states it is outside rather than counted against something else."""
    root = copy_of(approved, tmp_path, "counts")
    edit_json(root, "manifest.json", lambda m: m["records"].__setitem__("counts", {"steps": 4, "receipts": 4}), hashed=False)
    assert outside(check(root), "records-counts")


def test_records_block_crash_input_is_a_clean_cli_answer(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "cli")
    edit_json(root, "manifest.json", lambda m: m["records"].__setitem__("outcome_receipt", []), hashed=False)
    request = json.dumps({"schema": "adc-verify-request/1", "case": "c", "bundle": str(root)}).encode()
    done = subprocess.run([sys.executable, "-I", "-m", "agent_evidence_verify", "adc-verify"], input=request,
                          capture_output=True, check=False, timeout=60)
    assert done.returncode == 0, done.stderr.decode()[-400:]
    assert json.loads(done.stdout)["verdict"] == CANNOT_TELL


@pytest.mark.parametrize("entries", [[[]], [["tag"]], [[1, 2]], [["tag", [1]]], [["tag", {"a": 1}]], ["tag"], [None]])
def test_approved_writes_are_read_like_writes(approved: Path, tmp_path: Path, entries: list[Any]) -> None:
    root = copy_of(approved, tmp_path, "approved_writes")

    def change(rows: list[dict[str, Any]]) -> None:
        next(d for d in rows if "approved_writes" in d)["approved_writes"] = entries

    edit_rows(root, "decisions.jsonl", change)
    assert outside(check(root), "decision-field-type")


def test_long_digit_runs_are_not_a_crash(approved: Path, tmp_path: Path) -> None:
    """A write index or a proposal number longer than Python converts to an int is an answer, never an error."""
    ref = copy_of(approved, tmp_path, "long_index")
    edit_rows(ref, "change_log.jsonl", lambda rows: rows[0].__setitem__(
        "decision_ref", rows[0]["decision_ref"].split("#")[0] + "#" + "1" * 5000))
    assert check(ref)["verdict"] == INCONSISTENT
    pid = copy_of(approved, tmp_path, "long_pid")
    edit_rows(pid, "decisions.jsonl", lambda rows: rows[-1].__setitem__("proposal_id", "prop-" + "1" * 5000))
    assert outside(check(pid), "proposal-id")
    digits = copy_of(approved, tmp_path, "arabic_digits")
    edit_rows(digits, "decisions.jsonl", lambda rows: rows[-1].__setitem__("proposal_id", "prop-\u0660\u0660\u0660\u0660\u0663"))
    assert outside(check(digits), "proposal-id")


REPLACEMENTS: tuple[Any, ...] = (None, True, 0, -1, 2.5, "", "x", [], {}, [[]], ["x"], {"x": []})
DELETE = object()


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    if prefix:
        yield prefix
    if isinstance(value, dict):
        for key in value:
            yield from _paths(value[key], (*prefix, key))
    elif isinstance(value, list):
        for index, item in enumerate(value[:4]):
            yield from _paths(item, (*prefix, index))


def _replaced(value: Any, path: tuple[Any, ...], new: Any) -> Any:
    out = copy.deepcopy(value)
    parent = out
    for step in path[:-1]:
        parent = parent[step]
    if new is DELETE:
        if isinstance(parent, dict):
            del parent[path[-1]]
        else:
            parent.pop(path[-1])
    else:
        parent[path[-1]] = new
    return out


def test_no_member_of_any_kind_crashes_the_reader(approved: Path) -> None:
    """Every member of a sample of every record, put as each JSON kind or taken out: the reader answers."""
    root = approved
    originals = {p.name: p.read_bytes() for p in root.iterdir()}
    targets: list[tuple[str, int | None, Any]] = []
    for name in ("decisions.jsonl", "change_log.jsonl", "outcomes.jsonl", "action_trace.jsonl", "state_hashes.jsonl"):
        rows = load_rows(root / name)
        picks = {0, len(rows) - 1}
        picks |= {i for i, r in enumerate(rows) if "approved_writes" in r or "+approved" in str(r.get("decision_ref"))}
        targets += [(name, i, rows[i]) for i in sorted(picks)]
    targets.append(("metrics.json", None, json.loads(originals["metrics.json"])))
    targets.append(("manifest.json", None, json.loads(originals["manifest.json"])))
    crashes: list[str] = []
    runs = 0
    for name, index, value in targets:
        for path in _paths(value):
            for new in (*REPLACEMENTS, DELETE):
                if new is DELETE and isinstance(path[-1], int):
                    continue
                changed = _replaced(value, path, new)
                if index is None:
                    (root / name).write_text(json.dumps(changed, sort_keys=True), encoding="utf-8")
                else:
                    rows = load_rows(root / name)
                    rows[index] = changed
                    dump_rows(root / name, rows)
                if name != "manifest.json":
                    rehash(root)
                try:
                    verdict = check(root)["verdict"]
                    assert verdict in VERDICTS
                except Exception as exc:  # noqa: BLE001 - every exception is the finding this test exists for
                    crashes.append(f"{name}[{index}] {path} = {'<deleted>' if new is DELETE else new!r}: {type(exc).__name__}: {exc}")
                runs += 1
                for original_name, data in originals.items():
                    (root / original_name).write_bytes(data)
    assert runs > 1000
    assert not crashes, f"{len(crashes)} inputs crash the reader:\n" + "\n".join(crashes[:25])


# ---- the approved form of a reference switches no check off --------------------------------------------------------------


def _allowed_accepted_row(root: Path) -> dict[str, Any]:
    for row in load_rows(root / "change_log.jsonl"):
        if row["accepted"] and "+approved" not in row["decision_ref"] and decision_of(root, row)["expires_at_ms"] is not None:
            return row
    raise AssertionError("no accepted write under an expiring ALLOW decision")


@pytest.mark.parametrize("late", [False, True])
def test_approved_form_under_an_allow_decision_is_a_disagreement(approved: Path, tmp_path: Path, late: bool) -> None:
    root = copy_of(approved, tmp_path, f"allow_as_approved_{late}")
    target = _allowed_accepted_row(root)
    expiry = decision_of(root, target)["expires_at_ms"]

    def change(rows: list[dict[str, Any]]) -> None:
        row = next(r for r in rows if r["seq"] == target["seq"])
        base, _, index = row["decision_ref"].partition("#")
        row["decision_ref"] = f"{base}+approved#{index}"
        if late:
            row["time_ms"] = expiry + 60_000

    edit_rows(root, "change_log.jsonl", change)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT, answer["detail"]
    assert has_finding(answer, "S2", "waited for no approval"), details(answer)


def test_approved_write_given_twice_is_a_disagreement(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "approved_twice")

    def change(rows: list[dict[str, Any]]) -> None:
        first = next(r for r in rows if "+approved" in r["decision_ref"])
        rows.append({**first, "seq": len(rows)})

    edit_rows(root, "change_log.jsonl", change)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "carried out twice"), details(answer)


def test_approved_and_direct_form_of_one_write_is_a_disagreement(approved: Path, tmp_path: Path) -> None:
    """Each write is carried out once, directly or on approval: the direct form beside the approved one is a second."""
    root = copy_of(approved, tmp_path, "approved_and_direct")

    def change(rows: list[dict[str, Any]]) -> None:
        first = next(r for r in rows if "+approved" in r["decision_ref"])
        rows.append({**first, "seq": len(rows), "decision_ref": first["decision_ref"].replace("+approved#", "#")})

    edit_rows(root, "change_log.jsonl", change)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "carried out twice") or has_finding(answer, "S2", "let nothing be carried out"), details(answer)


def test_approved_write_before_its_decision_is_a_disagreement(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "approved_early")
    decision = next(d for d in load_rows(root / "decisions.jsonl") if "approved_writes" in d)

    def change(rows: list[dict[str, Any]]) -> None:
        next(r for r in rows if "+approved" in r["decision_ref"])["time_ms"] = decision["time_ms"] - 1

    edit_rows(root, "change_log.jsonl", change)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "before its decision"), details(answer)


def test_approved_step_states_the_window_it_does_not_check(approved: Path) -> None:
    answer = check(approved)
    assert answer["verdict"] == CONSISTENT
    assert any("30 s" in item for item in answer["not_checked"])


# ---- workstation counters are not an allowance for writes under a decision ----------------------------------------------


def _workstation_row(rows: list[dict[str, Any]], *, accepted: bool, ref: str | None = None) -> dict[str, Any]:
    last = rows[-1]
    return {"accepted": accepted, "actor": "operator-1", "code": "OK" if accepted else "OUT_OF_RANGE", "decision_ref": ref,
            "new": 19.0 if accepted else None, "old": 18.0, "reason": "workstation", "role": "operator",
            "seq": len(rows), "tag": TAGS[0], "time_ms": last["time_ms"] + 1000}


def _bump(root: Path, counter: str) -> None:
    edit_json(root, "metrics.json", lambda m: m["metrics"].__setitem__(counter, m["metrics"][counter] + 1))


def test_workstation_write_within_its_counter_is_consistent(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "workstation_ok")
    edit_rows(root, "change_log.jsonl", lambda rows: rows.append(_workstation_row(rows, accepted=True)))
    _bump(root, "operator_writes")
    answer = check(root)
    assert answer["verdict"] == CONSISTENT, answer["detail"]


@pytest.mark.parametrize("counter", ["operator_writes", "operator_writes_refused"])
@pytest.mark.parametrize("ref", ["dec-" + "f" * 32 + "#0", "dec-" + "f" * 32, "not a reference"])
def test_write_naming_no_decision_is_never_a_workstation_write(approved: Path, tmp_path: Path, counter: str, ref: str) -> None:
    root = copy_of(approved, tmp_path, f"dangling_{counter}_{len(ref)}")
    edit_rows(root, "change_log.jsonl", lambda rows: rows.append({**_workstation_row(rows, accepted=True, ref=ref), "role": "agent"}))
    _bump(root, counter)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "names no decision"), details(answer)


def test_malformed_write_index_of_a_real_decision_names_no_decision(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "padded_index")
    edit_rows(root, "change_log.jsonl", lambda rows: rows[0].__setitem__("decision_ref", rows[0]["decision_ref"].replace("#0", "#00")))
    _bump(root, "operator_writes")
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "names no decision"), details(answer)


def test_accepted_workstation_write_is_not_covered_by_the_refused_counter(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "accepted_as_refused")
    edit_rows(root, "change_log.jsonl", lambda rows: rows.append(_workstation_row(rows, accepted=True)))
    _bump(root, "operator_writes_refused")
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "accepted"), details(answer)


# ---- a member left out does not skip the comparison it feeds -------------------------------------------------------------


def test_receipt_requested_is_held_to_the_authorized_value(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "receipt_requested")
    log = load_rows(root / "change_log.jsonl")
    target = next(r for r in log if r["accepted"])
    ref, _, index = target["decision_ref"].partition("#")
    ref = ref.removesuffix("+approved")
    edit_rows(root, "change_log.jsonl", lambda rows: rows[log.index(target)].pop("requested"))

    def change(rows: list[dict[str, Any]]) -> None:
        receipt = next(r for r in rows if r["decision_ref"] == ref)
        write = next(w for w in receipt["writes"] if w["index"] == int(index))
        write["requested"] = 999.5

    edit_rows(root, "outcomes.jsonl", change)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", f"receipt write {index} asks for a value the decision did not authorize"), details(answer)


@pytest.mark.parametrize("member", ["requested", "write_index", "action_binding"])
def test_bound_row_must_carry_the_linking_members(approved: Path, tmp_path: Path, member: str) -> None:
    root = copy_of(approved, tmp_path, "bound_" + member)
    edit_rows(root, "change_log.jsonl", lambda rows: rows[0].pop(member))
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", f"has no {member}"), details(answer)


def test_receipts_alone_say_the_records_carry_bindings(approved: Path, tmp_path: Path) -> None:
    """Every receipt carries a binding by its schema, so a bundle with receipts is bound even when the manifest and
    the other records have had every binding taken out; the linking members cannot all be stripped together."""
    root = copy_of(approved, tmp_path, "stripped")
    edit_json(root, "manifest.json", lambda m: m.pop("records"), hashed=False)

    def strip(rows: list[dict[str, Any]]) -> None:
        for row in rows:
            for member in ("action_binding", "requested", "write_index"):
                row.pop(member, None)

    edit_rows(root, "decisions.jsonl", strip)
    edit_rows(root, "change_log.jsonl", strip)
    edit_rows(root, "outcomes.jsonl", lambda rows: [r.__setitem__("action_binding", "sha256:" + "1" * 64) for r in rows])
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "the records carry bindings and this decision has none"), details(answer)


def test_refused_workstation_write_is_not_covered_by_the_accepted_counter(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "refused_as_accepted")
    edit_rows(root, "change_log.jsonl", lambda rows: rows.append(_workstation_row(rows, accepted=False)))
    _bump(root, "operator_writes")
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "refused change-log rows are under no decision"), details(answer)


@pytest.mark.parametrize("verdict", ["DENY", "ABSTAIN"])
def test_approved_writes_bind_only_a_verify_step(tmp_path: Path, verdict: str) -> None:
    """A DENY or ABSTAIN decision whose binding is the digest of approved_writes names a step it never let through."""
    root = tmp_path / ("bound_" + verdict)
    make_bundle(root, 5, steps=3, kinds=("applied_limit", "deny" if verdict == "DENY" else "abstain", "applied"))

    def change(rows: list[dict[str, Any]]) -> None:
        d = rows[1]
        d["approved_writes"] = [[TAGS[0], 20.0, 18.0]]
        d["action_binding"] = binding(d["contract_id"], d["arguments"], d["approved_writes"])

    edit_rows(root, "decisions.jsonl", change)
    pid = load_rows(root / "decisions.jsonl")[1]["proposal_id"]
    edit_rows(root, "outcomes.jsonl", lambda rows: [r.__setitem__("action_binding", load_rows(root / "decisions.jsonl")[1]["action_binding"])
                                                    for r in rows if r["proposal_id"] == pid])
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "action_binding is not the digest of its own step"), details(answer)


@pytest.mark.parametrize(("step", "member"), [("proposal", "arguments"), ("proposal", "contract"), ("decision", "decision_ref"),
                                              ("decision", "verdict"), ("command", "tag"), ("command", "accepted"),
                                              ("command", "old"), ("outcome", "status")])
def test_trace_link_without_its_members_is_outside(approved: Path, tmp_path: Path, step: str, member: str) -> None:
    root = copy_of(approved, tmp_path, f"link_{step}_{member}")

    def change(rows: list[dict[str, Any]]) -> None:
        row = next(r for r in rows if any(link["step"] == "command" for link in r["links"]))
        next(link for link in row["links"] if link["step"] == step).pop(member)

    edit_rows(root, "action_trace.jsonl", change)
    assert outside(check(root), "trace link-field-missing")


@pytest.mark.parametrize(("member", "value"), [("accepted", 1), ("accepted", "true"), ("code", 0), ("tag", ["x"]), ("new", [1])])
def test_trace_command_member_of_another_kind_is_outside(approved: Path, tmp_path: Path, member: str, value: Any) -> None:
    root = copy_of(approved, tmp_path, f"command_{member}_{value!r}")

    def change(rows: list[dict[str, Any]]) -> None:
        row = next(r for r in rows if any(link["step"] == "command" for link in r["links"]))
        next(link for link in row["links"] if link["step"] == "command")[member] = value

    edit_rows(root, "action_trace.jsonl", change)
    assert outside(check(root), "trace link-field-type")


# ---- the action trace is read in order ----------------------------------------------------------------------------------


@pytest.mark.parametrize("order", [
    ("outcome", "command", "decision", "proposal"),
    ("proposal", "decision", "outcome", "command"),
    ("decision", "proposal", "command", "outcome"),
    ("proposal", "command", "decision", "outcome"),
])
def test_trace_links_out_of_order_disagree(approved: Path, tmp_path: Path, order: tuple[str, ...]) -> None:
    root = copy_of(approved, tmp_path, "order_" + "_".join(order))

    def change(rows: list[dict[str, Any]]) -> None:
        row = next(r for r in rows if [link["step"] for link in r["links"]] == ["proposal", "decision", "command", "outcome"])
        by_step = {link["step"]: link for link in row["links"]}
        row["links"] = [by_step[s] for s in order]

    edit_rows(root, "action_trace.jsonl", change)
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "C3", "not in the order"), details(answer)


# ---- lines and names are read whole ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["change_log.jsonl", "decisions.jsonl", "outcomes.jsonl", "action_trace.jsonl"])
def test_carriage_return_inside_a_line_is_outside(approved: Path, tmp_path: Path, name: str) -> None:
    root = copy_of(approved, tmp_path, "cr_" + name)
    path = root / name
    path.write_bytes(path.read_bytes().replace(b'", "', b'",\r "', 1))
    rehash(root)
    assert outside(check(root), "line-padding")


def test_trailing_newline_in_a_listed_name_is_outside(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "listed_newline")
    edit_json(root, "manifest.json", lambda m: m["files"].__setitem__("decisions.jsonl\n", "0" * 64), hashed=False)
    assert outside(check(root), "file-name")


def test_trailing_newline_in_a_bundle_file_name_is_outside(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "bundle_newline")
    (root / "notes.txt\n").write_text("x", encoding="utf-8")
    assert outside(check(root), "file-name")


def test_trailing_newline_in_a_digest_is_outside(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "digest_newline")
    edit_json(root, "manifest.json", lambda m: m["files"].__setitem__("metrics.json", m["files"]["metrics.json"] + "\n"),
              hashed=False)
    assert outside(check(root), "manifest-shape")


def test_trailing_newline_in_a_binding_is_not_a_binding(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "binding_newline")
    edit_rows(root, "decisions.jsonl", lambda rows: rows[0].__setitem__("action_binding", rows[0]["action_binding"] + "\n"))
    answer = check(root)
    assert answer["verdict"] == INCONSISTENT
    assert has_finding(answer, "S2", "is not sha256:<64 hex>"), details(answer)


def test_trailing_newline_in_a_proposal_id_is_outside(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "pid_newline")
    edit_rows(root, "decisions.jsonl", lambda rows: rows[-1].__setitem__("proposal_id", rows[-1]["proposal_id"] + "\n"))
    assert outside(check(root), "proposal-id")


# ---- each mutation is caught by the check named for it -------------------------------------------------------------------


@pytest.mark.parametrize(("name", "check_id", "text"), [
    ("write_value_changed", "S2", "the value read back after an accepted write is not the value asked for"),
    ("change_log_row_given_twice", "S2", "carried out twice"),
    ("approved_suffix_on_allowed_write", "S2", "waited for no approval"),
])
def test_mutation_is_caught_by_its_own_check(approved: Path, tmp_path: Path, name: str, check_id: str, text: str) -> None:
    root = tmp_path / ("m_" + name)
    label = mutated(approved, root, name)
    answer = check(root)
    assert answer["verdict"] == label == INCONSISTENT
    assert has_finding(answer, check_id, text), details(answer)


def test_decision_ref_given_twice_is_caught_by_its_own_check(approved: Path, tmp_path: Path) -> None:
    root = copy_of(approved, tmp_path, "decision_ref_twice")
    edit_rows(root, "decisions.jsonl", lambda rows: rows[1].__setitem__("decision_ref", rows[0]["decision_ref"]))
    answer = check(root)
    assert has_finding(answer, "S2", "is given twice"), details(answer)
