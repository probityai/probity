"""The Agentic-Datacenter bundle reader against records that agree with one another and contradict themselves.

Each case changes the decision, the change log, the receipt and the trace together, so no comparison of one record
with another finds anything: only the check of what an outcome means against its own writes does. The bundles are
synthetic (tests/adc_bundle_gen.py), and each test asserts the finding that decides it.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from adc_bundle_gen import (
    CANNOT_TELL,
    CONSISTENT,
    INCONSISTENT,
    dump_rows,
    load_rows,
    make_bundle,
    rehash,
)
from agent_evidence_verify.adapters import adc_bundle
from agent_evidence_verify.adapters.adc_bundle import OUTSIDE, check, main

#: Extreme exponents: ``Decimal`` raises on them where ``float`` answers 0.0.
EXTREME = ("1e-9999999999999999999", "0e99999999999999999999999", "-1E-99999999999999999999")


class Step:
    """One step of a bundle, seen in every record that holds it."""

    def __init__(self, root: Path, index: int) -> None:
        self.root = root
        self.names = ("decisions.jsonl", "change_log.jsonl", "outcomes.jsonl", "action_trace.jsonl")
        self.rows = {name: load_rows(root / name) for name in self.names}
        self.decision = self.rows["decisions.jsonl"][index]
        self.receipt = self.rows["outcomes.jsonl"][index]
        self.links = self.rows["action_trace.jsonl"][index]["links"]

    def log(self) -> list[dict[str, Any]]:
        ref = self.decision["decision_ref"]
        return [r for r in self.rows["change_log.jsonl"] if (r["decision_ref"] or "").startswith(ref)]

    def outcome(self, word: str, *, not_restored: list[Any] | None = None) -> None:
        self.decision["outcome"] = self.receipt["outcome"] = self.links[-1]["status"] = word
        if word == "PARTIALLY_APPLIED":
            self.receipt["schema"] = "adc-outcome-receipt/2"
            self.receipt["not_restored"] = not_restored or []

    def keep(self, wanted: Callable[[int], bool]) -> None:
        """Take the writes whose index is not ``wanted`` out of the log, the receipt and the trace."""
        gone = {r["seq"] for r in self.log() if not wanted(r["write_index"])}
        self.rows["change_log.jsonl"] = [r for r in self.rows["change_log.jsonl"] if r["seq"] not in gone]
        for seq, row in enumerate(self.rows["change_log.jsonl"]):
            row["seq"] = seq
        self.receipt["writes"] = [w for w in self.receipt["writes"] if wanted(w["index"])]
        commands = [link for link in self.links if link["step"] == "command"]
        dropped = [id(c) for k, c in enumerate(commands) if not wanted(k)]
        self.links[:] = [link for link in self.links if id(link) not in dropped]

    def refuse(self, index: int, code: str) -> None:
        row = next(r for r in self.log() if r["write_index"] == index)
        command = [link for link in self.links if link["step"] == "command"][index]
        write = next(w for w in self.receipt["writes"] if w["index"] == index)
        row.update(accepted=False, code=code, new=None)
        command.update(accepted=False, code=code, new=None)
        write.update(accepted=False, code=code, read_back=None)

    def metrics(self, **counters: int) -> None:
        path = self.root / "metrics.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["metrics"].update(counters)
        path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")

    def save(self) -> dict[str, Any]:
        for name in self.names:
            dump_rows(self.root / name, self.rows[name])
        rehash(self.root)
        return check(self.root)


def bundle(tmp_path: Path, kind: str, *, writes: int = 1) -> Step:
    """A consistent bundle whose second step is of ``kind`` and authorizes ``writes`` writes."""
    for seed in range(200):
        root = tmp_path / f"seed{seed}"
        make_bundle(root, seed, steps=3, kinds=("applied_limit", kind, "deny"))
        step = Step(root, 1)
        if len(step.decision.get("approved_writes") or step.decision["writes"]) == writes or kind == "deny":
            assert check(root)["verdict"] == CONSISTENT
            return step
        shutil.rmtree(root)
    raise AssertionError("no seed gives the step")


def found(answer: dict[str, Any], kind: str, text: str) -> bool:
    return any(f["kind"] == kind and text in f["detail"] for f in answer["native"].get("findings", []))


# ---- a number no reader can hold ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("token", EXTREME)
@pytest.mark.parametrize("name", ["decisions.jsonl", "change_log.jsonl", "outcomes.jsonl", "action_trace.jsonl",
                                  "state_hashes.jsonl", "metrics.json", "manifest.json"])
def test_an_extreme_exponent_is_an_answer(tmp_path: Path, name: str, token: str) -> None:
    root = bundle(tmp_path, "applied").root
    text = (root / name).read_text(encoding="utf-8")
    (root / name).write_text(text.replace("{", '{"zz": ' + token + ", ", 1), encoding="utf-8")
    if name != "manifest.json":
        rehash(root)
    answer = check(root)
    assert answer["verdict"] == CANNOT_TELL and answer["native"]["shape"] == "not-strict-json", answer


@pytest.mark.parametrize("token", EXTREME)
def test_an_extreme_exponent_in_the_request_exits_2(token: str, capsys: pytest.CaptureFixture[str]) -> None:
    raw = b'{"schema": "adc-verify-request/1", "bundle": "x", "n": ' + token.encode() + b"}"
    assert main([], stdin=lambda: raw) == 2
    assert capsys.readouterr().out == ""


# ---- an outcome and its own writes --------------------------------------------------------------------------------------


@pytest.mark.parametrize("approved_writes", [None, []])
def test_an_approved_step_carried_out_with_no_write_disagrees(tmp_path: Path, approved_writes: list[Any] | None) -> None:
    step = bundle(tmp_path, "verify_approved")
    step.keep(lambda _: False)
    if approved_writes is None:
        del step.decision["approved_writes"]
    else:
        step.decision["approved_writes"] = approved_writes
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, "names no approved write"), answer


@pytest.mark.parametrize(("approvers", "required"), [([], 1), ([], 0), (["operator-1"], 2)])
def test_a_step_carried_out_without_its_approvals_disagrees(tmp_path: Path, approvers: list[str], required: int) -> None:
    step = bundle(tmp_path, "verify_approved")
    step.decision.update(approvers=approvers, required_approvers=required)
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, "approver"), answer


def test_an_allowed_step_applied_with_no_write_cannot_be_told(tmp_path: Path) -> None:
    step = bundle(tmp_path, "applied")
    step.keep(lambda _: False)
    step.decision["writes"] = []
    bound = adc_bundle.expected_binding(step.decision)[0]
    step.decision["action_binding"] = step.receipt["action_binding"] = bound
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "authorizes no write"), answer


@pytest.mark.parametrize("second", [True, False])
def test_an_applied_step_with_a_write_that_timed_out_cannot_be_told(tmp_path: Path, second: bool) -> None:
    step = bundle(tmp_path, "applied", writes=2)
    step.refuse(0, "TIMEOUT")
    if not second:
        step.keep(lambda k: k == 0)
    answer = step.save()
    assert answer["verdict"] != CONSISTENT and found(answer, CANNOT_TELL, "timed out"), answer


@pytest.mark.parametrize("word", ["REJECTED", "UNKNOWN"])
@pytest.mark.parametrize("kept", [True, False])
def test_an_outcome_its_writes_do_not_bear_out_cannot_be_told(tmp_path: Path, word: str, kept: bool) -> None:
    step = bundle(tmp_path, "applied")
    if not kept:
        step.keep(lambda _: False)
    step.outcome(word)
    step.metrics(executed_on_stale_premises=0)
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL, answer


@pytest.mark.parametrize("word", ["REJECTED", "UNKNOWN"])
def test_a_refused_step_with_another_outcome_word_cannot_be_told(tmp_path: Path, word: str) -> None:
    step = bundle(tmp_path, "deny")
    step.outcome(word)
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "carried nothing out"), answer


# ---- a step that was undone: the public text does not give the shape of its undo rows ------------------------------------


@pytest.mark.parametrize("word", ["ROLLED_BACK", "PARTIALLY_APPLIED"])
@pytest.mark.parametrize("undo", [None, "{ref}+undo#0", "{ref}+rollback#0", "{ref}#0", "{ref}", "null"])
def test_an_undone_step_cannot_be_told_however_its_undo_is_logged(tmp_path: Path, word: str, undo: str | None) -> None:
    step = bundle(tmp_path, "applied")
    step.outcome(word, not_restored=["x"])
    step.metrics(rolled_back=int(word == "ROLLED_BACK"))
    if undo is not None:
        row = step.log()[0]
        ref = None if undo == "null" else undo.format(ref=step.decision["decision_ref"])
        log = step.rows["change_log.jsonl"]
        log.append({**row, "decision_ref": ref, "new": row["old"], "old": row["new"], "requested": row["old"], "seq": len(log)})
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "undone"), answer


def test_an_undone_step_excuses_no_other_step(tmp_path: Path) -> None:
    step = bundle(tmp_path, "applied")
    step.outcome("ROLLED_BACK")
    step.metrics(rolled_back=1)
    other = step.rows["change_log.jsonl"][0]
    assert not other["decision_ref"].startswith(step.decision["decision_ref"])
    other["new"] = 1234.5
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, "read back"), answer


# ---- workstation writes -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("counter", ["operator_writes", "operator_writes_refused"])
def test_fewer_workstation_rows_than_stated_cannot_be_told(tmp_path: Path, counter: str) -> None:
    step = bundle(tmp_path, "applied")
    step.metrics(**{counter: 5})
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "workstation"), answer


@pytest.mark.parametrize("member", ["action_binding", "write_index"])
def test_a_row_of_a_step_is_never_a_workstation_write(tmp_path: Path, member: str) -> None:
    step = bundle(tmp_path, "applied")
    log = step.rows["change_log.jsonl"]
    row = {**step.log()[0], "decision_ref": None, "seq": len(log)}
    for name in ("action_binding", "write_index"):
        if name != member:
            del row[name]
    log.append(row)
    step.metrics(operator_writes=1)
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, "under no decision and carry"), answer


# ---- what the answer says it did not read, and how much it reads ----------------------------------------------------------


def test_a_listed_file_this_reader_does_not_know_is_named(tmp_path: Path) -> None:
    root = bundle(tmp_path, "applied").root
    (root / "revocations.jsonl").write_text("garbage", encoding="utf-8")
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    manifest["files"]["revocations.jsonl"] = ""
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    rehash(root)
    answer = check(root)
    assert answer["verdict"] == CONSISTENT and any("revocations.jsonl" in item for item in answer["not_checked"])


@pytest.mark.parametrize("member", ["principal", "at_ms", "physical", "stopped_by", "escalated", "not_restored", "actor"])
def test_members_the_reader_does_not_compare_are_named(tmp_path: Path, member: str) -> None:
    assert any(member in item for item in check(bundle(tmp_path, "applied").root)["not_checked"])


def test_the_whole_bundle_is_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = bundle(tmp_path, "applied").root
    size = sum(p.stat().st_size for p in root.iterdir())
    monkeypatch.setattr(adc_bundle, "MAX_BUNDLE_BYTES", size)
    assert check(root)["verdict"] == CONSISTENT
    monkeypatch.setattr(adc_bundle, "MAX_BUNDLE_BYTES", size - 1)
    assert check(root)["native"]["shape"] == "bundle-too-large"
    monkeypatch.setattr(adc_bundle, "MAX_BUNDLE_BYTES", size)
    monkeypatch.setattr(adc_bundle, "MAX_FILES", len(list(root.iterdir())) - 1)
    assert check(root)["native"]["shape"] == "bundle-too-large"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on this platform")
def test_a_pipe_put_in_place_of_a_file_never_blocks(tmp_path: Path) -> None:
    fifo = tmp_path / "decisions.jsonl"
    os.mkfifo(fifo)
    with pytest.raises(adc_bundle.Outside, match="not-a-regular-file"):
        adc_bundle._read_exact(fifo)


def test_a_path_the_system_refuses_is_an_answer() -> None:
    assert check("a\0b")["native"]["outcome"] == OUTSIDE


def test_a_finding_is_bounded(tmp_path: Path) -> None:
    step = bundle(tmp_path, "applied")
    step.receipt["proposal_id"] = "x" * 100_000
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and len(json.dumps(answer)) < 20_000


def test_an_unsigned_note_alone_does_not_say_the_records_are_bound(tmp_path: Path) -> None:
    """A bundle made before the records could be linked, whose manifest says only that they are unsigned."""
    step = bundle(tmp_path, "applied")
    for name in ("decisions.jsonl", "change_log.jsonl"):
        for row in step.rows[name]:
            for key in ("action_binding", "requested", "write_index"):
                row.pop(key, None)
    step.save()
    root = step.root
    (root / "outcomes.jsonl").unlink()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    del manifest["files"]["outcomes.jsonl"]
    manifest["records"] = {"signed": False}
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    answer = check(root)
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "before the records could be linked"), answer


# ---- one record against another: one case for each comparison, asserted by the finding it makes ----------------------------


def _set(target: Callable[[Step], dict[str, Any]], member: str, value: Any) -> Callable[[Step], None]:
    return lambda step: target(step).__setitem__(member, value)


def _write(step: Step) -> dict[str, Any]:
    return step.receipt["writes"][0]


def _command(step: Step) -> dict[str, Any]:
    return step.links[2]


def _row(step: Step) -> dict[str, Any]:
    return step.log()[0]


def _retag(step: Step) -> None:
    _row(step)["tag"] = _write(step)["tag"] = _command(step)["tag"] = "power.other"


def _refused_with_a_value(step: Step) -> None:
    step.refuse(0, "OUT_OF_RANGE")
    _row(step)["new"] = _write(step)["read_back"] = _command(step)["new"] = 1.0


def _index(step: Step) -> None:
    _row(step).update(decision_ref=step.decision["decision_ref"] + "#7", write_index=7)
    _write(step)["index"] = 7


def _schema(step: Step) -> None:
    step.receipt.update(schema="adc-outcome-receipt/2", not_restored=[])


def _nothing_written(step: Step) -> None:
    step.keep(lambda _: False)
    step.outcome("ROLLED_BACK")
    step.metrics(rolled_back=1)


def _sent_after_a_timeout(step: Step) -> None:
    step.refuse(0, "TIMEOUT")


APPLIED_CASES: dict[str, tuple[Callable[[Step], None], str]] = {
    "write missing": (lambda s: s.keep(lambda k: k == 0), "write 1 is not in the change log"),
    "write refused": (lambda s: s.refuse(1, "OUT_OF_RANGE"), "write 1 was not accepted"),
    "write sent after a timeout": (_sent_after_a_timeout, "a write was sent after write 0 timed out"),
    "refused with a value read back": (_refused_with_a_value, "a refused write carries a value read back"),
    "rolled back with no write": (_nothing_written, "no write was carried out"),
    "write under NOT_EXECUTED": (lambda s: s.outcome("NOT_EXECUTED"), "a write under a decision whose outcome is NOT_EXECUTED"),
    "allowed and not executed": (lambda s: (s.keep(lambda _: False), s.outcome("NOT_EXECUTED"))[0], "an ALLOW with outcome NOT_EXECUTED"),
    "index not authorized": (_index, "write 7 is not one the decision authorized"),
    "tag not authorized": (_retag, "is not the authorized"),
    "row asks for another value": (_set(_row, "requested", 99.5), "the requested value is not the authorized one"),
    "receipt tag": (_set(_write, "tag", "zz"), "is not what the change log holds of it"),
    "receipt accepted": (_set(_write, "accepted", False), "is not what the change log holds of it"),
    "receipt code": (_set(_write, "code", "ZZ"), "is not what the change log holds of it"),
    "receipt read_back": (_set(_write, "read_back", 99.5), "is not what the change log holds of it"),
    "receipt omits a write": (lambda s: s.receipt["writes"].pop() and None, "the receipt lists writes"),
    "receipt schema": (_schema, "does not fit outcome APPLIED"),
    "trace omits a write": (lambda s: s.links.pop(3) and None, "the trace shows 1 writes"),
    "trace verdict": (lambda s: s.links[1].__setitem__("verdict", "DENY"), "the trace's verdict DENY"),
    "trace arguments": (lambda s: s.links[0].__setitem__("arguments", {}), "the trace's arguments are not"),
    "trace code": (_set(_command, "code", "ZZ"), "trace write 0 is not what the change log holds"),
}


@pytest.mark.parametrize("name", APPLIED_CASES)
def test_each_comparison_of_an_applied_step_disagrees(tmp_path: Path, name: str) -> None:
    change, text = APPLIED_CASES[name]
    step = bundle(tmp_path, "applied", writes=2)
    change(step)
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, text), details(answer)


def details(answer: dict[str, Any]) -> list[str]:
    return [f["detail"] for f in answer["native"].get("findings", [])]


def test_a_denied_step_carried_out_disagrees(tmp_path: Path) -> None:
    step = bundle(tmp_path, "deny")
    step.outcome("APPLIED")
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, "a DENY was carried out as APPLIED"), details(answer)


def test_a_missing_receipt_and_a_missing_trace_row_cannot_be_told(tmp_path: Path) -> None:
    for name, text in (("outcomes.jsonl", "have no receipt"), ("action_trace.jsonl", "the action trace has 2 rows for 3 steps")):
        step = bundle(tmp_path / name, "applied")
        step.rows[name].pop()
        answer = step.save()
        assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, text), details(answer)


@pytest.mark.parametrize("counter", ["verdict_allow", "verdict_deny", "verdict_verify", "verdict_abstain", "rolled_back",
                                     "escalations", "executed_over_limit", "executed_on_stale_premises"])
def test_each_counter_is_recomputed(tmp_path: Path, counter: str) -> None:
    step = bundle(tmp_path, "applied")
    data = json.loads((step.root / "metrics.json").read_text(encoding="utf-8"))
    step.metrics(**{counter: data["metrics"][counter] + 1})
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, f"metrics.{counter} is"), details(answer)


def test_a_file_past_its_own_cap_is_outside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = bundle(tmp_path, "applied").root
    monkeypatch.setattr(adc_bundle, "MAX_FILE_BYTES", max(p.stat().st_size for p in root.iterdir()) - 1)
    assert check(root)["native"]["shape"] == "file-too-large"


# ---- the second review's cases ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("ref", ["dec+1", "dec#1", "dec+approved", "+", "#0"])
def test_a_decision_ref_that_reads_two_ways_is_outside(tmp_path: Path, ref: str) -> None:
    step = bundle(tmp_path, "applied")
    old = step.decision["decision_ref"]
    for row in step.log():
        row["decision_ref"] = row["decision_ref"].replace(old, ref)
    step.decision["decision_ref"] = step.receipt["decision_ref"] = step.links[1]["decision_ref"] = ref
    assert step.save()["native"]["shape"] == "decision-ref"


@pytest.mark.parametrize("value", ["2", 2.5, -1, None, True, [2], {"a": 1}])
def test_required_approvers_of_another_kind_is_outside(tmp_path: Path, value: Any) -> None:
    step = bundle(tmp_path, "verify_approved")
    step.decision["required_approvers"] = value
    assert step.save()["native"]["outcome"] == OUTSIDE


@pytest.mark.parametrize("names", [[None], [{}], [""], [["operator-1"]]])
def test_an_approver_that_is_no_name_is_outside(tmp_path: Path, names: list[Any]) -> None:
    step = bundle(tmp_path, "verify_approved")
    step.decision["approvers"] = names
    assert step.save()["native"]["outcome"] == OUTSIDE


def test_one_approver_named_twice_is_one(tmp_path: Path) -> None:
    step = bundle(tmp_path, "verify_approved")
    step.decision.update(approvers=["operator-1", "operator-1"], required_approvers=2)
    assert found(step.save(), INCONSISTENT, "with 1 approvers where it takes 2")
    step.decision.update(approvers=["operator-1", "operator-2"])
    assert step.save()["verdict"] == CONSISTENT


def test_an_approved_step_that_states_no_number_of_approvers_cannot_be_told(tmp_path: Path) -> None:
    step = bundle(tmp_path, "verify_approved")
    del step.decision["required_approvers"]
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "how many approvers"), details(answer)


def test_a_refused_write_sent_without_its_approvals_disagrees(tmp_path: Path) -> None:
    step = bundle(tmp_path, "verify_approved")
    step.refuse(0, "OUT_OF_RANGE")
    step.outcome("REJECTED")
    assert step.save()["verdict"] == CONSISTENT
    step.decision["approvers"] = []
    assert found(step.save(), INCONSISTENT, "with 0 approvers")


def test_a_rejected_step_whose_write_timed_out_cannot_be_told(tmp_path: Path) -> None:
    step = bundle(tmp_path, "applied")
    step.refuse(0, "TIMEOUT")
    step.outcome("REJECTED")
    answer = step.save()
    assert answer["verdict"] == CANNOT_TELL and found(answer, CANNOT_TELL, "timed out"), details(answer)


def test_a_rejected_step_that_lacks_an_earlier_write_disagrees(tmp_path: Path) -> None:
    step = bundle(tmp_path, "applied", writes=2)
    step.refuse(1, "OUT_OF_RANGE")
    step.keep(lambda k: k == 1)
    step.outcome("REJECTED")
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, "lacks an earlier one"), details(answer)


@pytest.mark.parametrize(("accepted", "new", "text"), [(True, 99.0, "is not the value asked for"), (False, 5.0, "carries a value read back")])
def test_a_workstation_row_that_contradicts_itself_disagrees(tmp_path: Path, accepted: bool, new: float, text: str) -> None:
    step = bundle(tmp_path, "applied")
    log = step.rows["change_log.jsonl"]
    row = {**step.log()[0], "decision_ref": None, "seq": len(log), "accepted": accepted, "requested": 5.0, "new": new}
    del row["action_binding"], row["write_index"]
    log.append(row)
    step.metrics(**{"operator_writes" if accepted else "operator_writes_refused": 1})
    answer = step.save()
    assert answer["verdict"] == INCONSISTENT and found(answer, INCONSISTENT, text), details(answer)
    row["new"] = 5.0 if accepted else None
    assert step.save()["verdict"] == CONSISTENT
