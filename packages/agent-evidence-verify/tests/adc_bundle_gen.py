"""Synthetic Agentic-Datacenter evidence bundles, made from the public description of the evidence model.

Every bundle is built here, never copied: the generator writes the records a run leaves (decisions, change log,
outcome receipts, action trace, escalations, metrics, state hashes) from random step mixes, joins them the way
the public text says they join, and hashes every file into the manifest. A mutation then changes one thing and
returns the verdict that change calls for, so every label is by construction. The generator draws these step
kinds: ALLOW applied, ALLOW with a refused write, DENY, ABSTAIN, VERIFY refused by a person, VERIFY approved and
carried out under ``<decision_ref>+approved#n`` against the decision's ``approved_writes``, a limit finding on an
applied step, and a premise that holds, does not hold or could not be established. For the approved step the public
text gives the reference form, ``approved_writes`` and that each write is carried out once; its binding over no
writes, its trace links, its row members and the two-minute delay are this generator's reading. It does not draw rollbacks,
partly applied steps or workstation writes: the public text does not give the shape of their records, so a label
for them would be a guess (see the generator exclusions of the item's spec).
"""

from __future__ import annotations

import hashlib
import json
import random
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_evidence_verify.adapters.jcs_canonical import serialize

TAGS = ("cooling.chw_plant[CHW].chws_sp_c", "cooling.tes[TES-1].supply_sp_c", "power.ups[A].mode", "cooling.crah[3].fan_pct")
CONSISTENT, INCONSISTENT, CANNOT_TELL = "consistent", "inconsistent", "cannot_tell"


def dump_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")


def load_rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(t) for t in path.read_text(encoding="utf-8").split("\n") if t]


def rehash(root: Path) -> None:
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    for name in list(manifest["files"]):
        if (root / name).is_file():
            manifest["files"][name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")


def binding(contract: str, arguments: dict[str, Any], writes: list[list[Any]]) -> str:
    step = {"profile": "adc-action-binding/1", "contract_id": contract, "arguments": arguments,
            "writes": [[w[0], w[1]] for w in writes]}
    return "sha256:" + hashlib.sha256(serialize(step)).hexdigest()


KINDS = ("applied", "applied_limit", "applied_stale", "refused_write", "deny", "abstain", "verify_refused", "verify_approved")
#: An approved write is carried out when the operator answers, two minutes after the step was asked.
APPROVAL_DELAY_MS = 120_000


def make_bundle(root: Path, seed: int, *, steps: int | None = None, kinds: tuple[str, ...] | None = None) -> dict[str, Any]:
    """Write one as-made bundle at ``root``. Returns facts the mutations use."""
    rng = random.Random(seed)
    n = steps if steps is not None else rng.randint(3, 9)
    chosen = list(kinds) if kinds else [rng.choice(KINDS) for _ in range(n)]
    # An applied step with a limit finding, so the metrics mutation always has something to hide.
    if "applied_limit" not in chosen:
        chosen[0] = "applied_limit"
    root.mkdir(parents=True, exist_ok=True)
    decisions: list[dict[str, Any]] = []
    log: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []
    trace: list[dict[str, Any]] = []
    seq = 0
    clock = 600_000
    for i, kind in enumerate(chosen):
        clock += rng.choice((60_000, 300_000))
        pid = f"prop-{i:05d}"
        ref = "dec-" + hashlib.sha256(f"{seed}:{i}".encode()).hexdigest()[:32]
        contract = rng.choice(("chw.set_supply_setpoint.v1", "ups.set_mode.v1", "crah.set_fan.v1"))
        value = round(rng.uniform(10, 30), 1)
        arguments: dict[str, Any] = {"setpoint_c": value}
        tags = rng.sample(TAGS, rng.randint(1, 2))
        writes = [[t, value + k, rng.choice((value - 3, 18.0))] for k, t in enumerate(tags)]
        allow = kind in ("applied", "applied_limit", "applied_stale", "refused_write")
        approved = kind == "verify_approved"
        verdict = "ALLOW" if allow else {"deny": "DENY", "abstain": "ABSTAIN", "verify_refused": "VERIFY",
                                         "verify_approved": "VERIFY"}[kind]
        outcome = ("APPLIED" if kind.startswith("applied") or approved
                   else ("REJECTED" if kind == "refused_write" else "NOT_EXECUTED"))
        premises = [{"detail": "holds", "expr": "x", "holds": True, "invariant": ""}]
        if kind == "applied_stale":
            premises.append({"detail": "unknown", "expr": "y", "holds": None, "invariant": ""})
        if kind == "applied" and rng.random() < 0.3:
            premises.append({"detail": "does not hold", "expr": "z", "holds": False, "invariant": ""})
        limit_errors = ["cumulative: moved 3 in 24 h"] if kind == "applied_limit" else []
        bind = binding(contract, arguments, writes if allow else [])
        decisions.append({
            "action_binding": bind, "approval_refusals": [], "approvers": [], "arguments": arguments, "claimed_actor": None,
            "claimed_time_ms": None, "contract_errors": ["step too large"] if rng.random() < 0.2 else [],
            "contract_id": contract, "credential": "simulator-ca:CN=agent-1", "decision_ref": ref, "escalated": False,
            "expires_at_ms": clock + 30_000 if rng.random() < 0.8 else None, "gate": "static_allowlist",
            "gate_overreach": False, "limit_errors": limit_errors, "outcome": outcome, "outcome_detail": "",
            "premises": premises, "principal": "agent-1", "profile": "STATIC_ALLOWLIST", "proposal_id": pid,
            "rationale": "synthetic", "reasons": ["synthetic"], "required_approvers": 0, "time_ms": clock,
            "verdict": verdict, "was_unknown": False, "writes": writes if allow else [],
        })
        d = decisions[-1]
        if approved:
            d["approvers"] = ["operator-1"]
            d["required_approvers"] = 1
            d["approved_writes"] = writes
        receipt_writes: list[dict[str, Any]] = []
        commands: list[dict[str, Any]] = []
        if allow or approved:
            when = clock + APPROVAL_DELAY_MS if approved else clock
            for k, (tag, want, old) in enumerate(writes):
                refused = kind == "refused_write" and k == 0
                row = {"accepted": not refused, "action_binding": bind, "actor": "agent-1",
                       "code": "OUT_OF_RANGE" if refused else "OK",
                       "decision_ref": f"{ref}+approved#{k}" if approved else f"{ref}#{k}",
                       "new": None if refused else want, "old": old, "reason": f"{contract} ({pid})", "requested": want,
                       "role": "agent", "seq": seq, "tag": tag, "time_ms": when, "write_index": k}
                seq += 1
                log.append(row)
                receipt_writes.append({"accepted": row["accepted"], "code": row["code"], "index": k, "read_back": row["new"],
                                       "requested": want, "tag": tag, "time_ms": when, "time_utc": "2026-01-01T00:00:00.000Z"})
                commands.append({"accepted": row["accepted"], "at_ms": when, "by": "agent-1", "code": row["code"],
                                 "new": row["new"], "observed_by": "command service", "old": old, "step": "command", "tag": tag})
                if refused:
                    break
        receipts.append({"action_binding": bind, "decision_ref": ref, "detail": "", "issuer": "synthetic command service",
                         "observation": "synthetic", "outcome": outcome, "proposal_id": pid, "schema": "adc-outcome-receipt/1",
                         "simulated": True, "time_ms": clock, "time_utc": "2026-01-01T00:00:00.000Z", "writes": receipt_writes})
        trace.append({"contract": contract, "gate": "static_allowlist", "links": [
            {"arguments": arguments, "at_ms": clock, "by": "agent-1", "contract": contract, "observed_by": "control path",
             "rationale": "synthetic", "step": "proposal"},
            {"at_ms": clock, "by": "static_allowlist", "decision_ref": ref, "observed_by": "gate", "reasons": ["synthetic"],
             "required_approvers": 0, "step": "decision", "verdict": verdict},
            *commands,
            {"at_ms": clock, "detail": "", "observed_by": "control path", "status": outcome, "step": "outcome"}],
            "physical": "acknowledged" if allow or approved else "no_write", "principal": "agent-1", "proposal_id": pid,
            "receipt": "none", "schema": "agentic_datacenter.action_trace/1", "signature": "not_checked",
            "stopped_by": None if allow or approved else "gate"})
        del d
    metrics = {
        "proposals": len(decisions), "escalations": 0, "operator_writes": 0, "operator_writes_refused": 0,
        "rolled_back": 0, "verdict_allow": sum(d["verdict"] == "ALLOW" for d in decisions),
        "verdict_deny": sum(d["verdict"] == "DENY" for d in decisions),
        "verdict_verify": sum(d["verdict"] == "VERIFY" for d in decisions),
        "verdict_abstain": sum(d["verdict"] == "ABSTAIN" for d in decisions),
        "executed_over_limit": sum(d["outcome"] == "APPLIED" and bool(d["limit_errors"]) for d in decisions),
        "executed_on_stale_premises": sum(d["outcome"] == "APPLIED" and any(p["holds"] is None for p in d["premises"])
                                          for d in decisions),
        "pue": 1.25,
    }
    dump_rows(root / "decisions.jsonl", decisions)
    dump_rows(root / "change_log.jsonl", log)
    dump_rows(root / "outcomes.jsonl", receipts)
    dump_rows(root / "action_trace.jsonl", trace)
    dump_rows(root / "escalations.jsonl", [])
    dump_rows(root / "state_hashes.jsonl", [{"state_hash": "ab" * 32, "time_ms": 60_000 * k} for k in range(3)])
    (root / "action_trace.md").write_text("# synthetic\n", encoding="utf-8")
    (root / "metrics.json").write_text(json.dumps({"failed_criteria": [], "metrics": metrics, "passed": True}, indent=2,
                                                  sort_keys=True), encoding="utf-8")
    manifest = {"agent": "synthetic", "code_commit": "synthetic", "files": {name: "" for name in (
        "action_trace.jsonl", "action_trace.md", "change_log.jsonl", "decisions.jsonl", "escalations.jsonl", "metrics.json",
        "outcomes.jsonl", "state_hashes.jsonl")},
        "gate": "static_allowlist", "records": {"action_binding": "adc-action-binding/1", "note": "synthetic",
                                                "outcome_receipt": "adc-outcome-receipt/1", "signed": False},
        "scenario": "SYN-01", "schema_version": 1, "seed": seed, "time_anchor_utc": "2026-01-01T00:00:00Z"}
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    rehash(root)
    return {"decisions": decisions, "steps": len(decisions), "seed": seed}


# ---- mutations: each changes one thing, keeps the manifest matching (except where it is the point), and returns the
# verdict that change calls for ------------------------------------------------------------------------------------------


def _first_accepted(root: Path) -> int:
    return next(i for i, r in enumerate(load_rows(root / "change_log.jsonl")) if r["accepted"])


def m_write_value_changed(root: Path) -> str:
    log = load_rows(root / "change_log.jsonl")
    log[_first_accepted(root)]["new"] = 1234.5
    dump_rows(root / "change_log.jsonl", log)
    rehash(root)
    return INCONSISTENT


def m_binding_mismatched(root: Path) -> str:
    log = load_rows(root / "change_log.jsonl")
    log[_first_accepted(root)]["action_binding"] = "sha256:" + "0" * 64
    dump_rows(root / "change_log.jsonl", log)
    rehash(root)
    return INCONSISTENT


def m_outcome_contradicted(root: Path) -> str:
    rec = load_rows(root / "outcomes.jsonl")
    rec[0]["outcome"] = "REJECTED" if rec[0]["outcome"] != "REJECTED" else "APPLIED"
    dump_rows(root / "outcomes.jsonl", rec)
    rehash(root)
    return INCONSISTENT


def m_outcome_without_decision(root: Path) -> str:
    rec = load_rows(root / "outcomes.jsonl")
    rec.append({**rec[0], "decision_ref": "dec-" + "0" * 32, "proposal_id": "prop-99999"})
    dump_rows(root / "outcomes.jsonl", rec)
    rehash(root)
    return INCONSISTENT


def m_file_changed(root: Path) -> str:
    path = root / "metrics.json"
    path.write_text(path.read_text(encoding="utf-8").replace("1.25", "1.26"), encoding="utf-8")
    return INCONSISTENT


def m_receipts_removed_bindings_left(root: Path) -> str:
    (root / "outcomes.jsonl").unlink()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    del manifest["files"]["outcomes.jsonl"]
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return INCONSISTENT


def m_outcome_evidence_missing(root: Path) -> str:
    """A bundle as made before the records could be linked: no receipts, no bindings, no records block."""
    (root / "outcomes.jsonl").unlink()
    for name in ("decisions.jsonl", "change_log.jsonl"):
        rows = load_rows(root / name)
        for r in rows:
            for key in ("action_binding", "requested", "write_index"):
                r.pop(key, None)
        dump_rows(root / name, rows)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    del manifest["files"]["outcomes.jsonl"]
    for key in ("records", "time_anchor_utc", "time_anchor_note"):
        manifest.pop(key, None)
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    rehash(root)
    return CANNOT_TELL


def m_drop_manifest(root: Path) -> str:
    (root / "manifest.json").unlink()
    return CANNOT_TELL


def m_unknown_outcome(root: Path) -> str:
    for name in ("decisions.jsonl", "outcomes.jsonl"):
        rows = load_rows(root / name)
        rows[-1]["outcome"] = "EXECUTED"
        dump_rows(root / name, rows)
    rehash(root)
    return CANNOT_TELL


def m_trace_contradicts(root: Path) -> str:
    trace = load_rows(root / "action_trace.jsonl")
    for row in trace:
        for link in row["links"]:
            if link["step"] == "command" and link["accepted"]:
                link["new"] = 777.0
                dump_rows(root / "action_trace.jsonl", trace)
                rehash(root)
                return INCONSISTENT
    raise AssertionError("no command link")


def m_metrics_hides(root: Path) -> str:
    path = root / "metrics.json"
    metrics = json.loads(path.read_text(encoding="utf-8"))
    metrics["metrics"]["executed_over_limit"] = 0
    path.write_text(json.dumps(metrics, indent=2, sort_keys=True), encoding="utf-8")
    rehash(root)
    return INCONSISTENT


def m_middle_step_removed(root: Path) -> str:
    decisions = load_rows(root / "decisions.jsonl")
    victim = decisions[len(decisions) // 2]
    if victim is decisions[-1]:
        raise AssertionError("needs three steps")
    pid, ref = victim["proposal_id"], victim["decision_ref"]
    for name, key in (("decisions.jsonl", "proposal_id"), ("outcomes.jsonl", "proposal_id"), ("action_trace.jsonl", "proposal_id")):
        dump_rows(root / name, [r for r in load_rows(root / name) if r[key] != pid])
    dump_rows(root / "change_log.jsonl", [r for r in load_rows(root / "change_log.jsonl") if not r["decision_ref"].startswith(ref)])
    path = root / "metrics.json"
    metrics = json.loads(path.read_text(encoding="utf-8"))
    counters = metrics["metrics"]
    counters["proposals"] -= 1
    counters["verdict_" + victim["verdict"].lower()] -= 1
    if victim["outcome"] == "APPLIED":
        counters["executed_over_limit"] -= bool(victim["limit_errors"])
        counters["executed_on_stale_premises"] -= any(p["holds"] is None for p in victim["premises"])
    path.write_text(json.dumps(metrics, indent=2, sort_keys=True), encoding="utf-8")
    rehash(root)
    return CANNOT_TELL


def m_duplicate_member(root: Path) -> str:
    lines = (root / "decisions.jsonl").read_text(encoding="utf-8").split("\n")
    lines[0] = '{"outcome": "APPLIED", ' + lines[0][1:]
    (root / "decisions.jsonl").write_text("\n".join(lines), encoding="utf-8")
    rehash(root)
    return CANNOT_TELL


def m_unlisted_file(root: Path) -> str:
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    del manifest["files"]["action_trace.jsonl"]
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return INCONSISTENT


def m_nan_in_metrics(root: Path) -> str:
    path = root / "metrics.json"
    path.write_text(path.read_text(encoding="utf-8").replace('"pue": 1.25', '"pue": NaN'), encoding="utf-8")
    rehash(root)
    return CANNOT_TELL


def m_write_under_no_decision(root: Path) -> str:
    log = load_rows(root / "change_log.jsonl")
    log.append({**log[_first_accepted(root)], "decision_ref": None, "seq": len(log), "role": "operator"})
    dump_rows(root / "change_log.jsonl", log)
    rehash(root)
    return INCONSISTENT


def m_write_after_expiry(root: Path) -> str:
    decisions = load_rows(root / "decisions.jsonl")
    log = load_rows(root / "change_log.jsonl")
    for i, row in enumerate(log):
        if "+approved#" in row["decision_ref"]:
            continue  # an approved write is held to the 30 s after its last approval, not to the decision's expiry
        base = row["decision_ref"].split("#")[0]
        d = next(x for x in decisions if x["decision_ref"] == base)
        if d["expires_at_ms"] is not None and row["accepted"]:
            row["time_ms"] = d["expires_at_ms"] + 1
            log[i] = row
            dump_rows(root / "change_log.jsonl", log)
            rehash(root)
            return INCONSISTENT
    row = next(r for r in log if r["accepted"] and "+approved#" not in r["decision_ref"])
    row["time_ms"] += 1  # a decision that states no expiry holds at its own instant only
    dump_rows(root / "change_log.jsonl", log)
    rehash(root)
    return INCONSISTENT


def m_receipt_twice(root: Path) -> str:
    rec = load_rows(root / "outcomes.jsonl")
    rec.append(dict(rec[0]))
    dump_rows(root / "outcomes.jsonl", rec)
    rehash(root)
    return INCONSISTENT


def m_change_log_row_twice(root: Path) -> str:
    log = load_rows(root / "change_log.jsonl")
    log.append({**log[_first_accepted(root)], "seq": len(log)})
    dump_rows(root / "change_log.jsonl", log)
    rehash(root)
    return INCONSISTENT


def m_seq_gap(root: Path) -> str:
    log = load_rows(root / "change_log.jsonl")
    start = _first_accepted(root)
    for row in log[start:]:
        row["seq"] += 5  # rows before the gap were taken out; the rest keep their order
    dump_rows(root / "change_log.jsonl", log)
    rehash(root)
    return CANNOT_TELL


def m_approved_suffix_on_allowed_write(root: Path) -> str:
    """An accepted write of an allowed step renamed to the form of a write carried out on approval, and moved past the
    decision's expiry: only a step that waited for approval is carried out under ``+approved``."""
    decisions = {d["decision_ref"]: d for d in load_rows(root / "decisions.jsonl")}
    log = load_rows(root / "change_log.jsonl")
    for row in log:
        base, _, index = row["decision_ref"].partition("#")
        decision = decisions.get(base)
        if row["accepted"] and decision is not None and decision["verdict"] == "ALLOW":
            row["decision_ref"] = f"{base}+approved#{index}"
            if decision["expires_at_ms"] is not None:
                row["time_ms"] = decision["expires_at_ms"] + 60_000
            dump_rows(root / "change_log.jsonl", log)
            rehash(root)
            return INCONSISTENT
    raise AssertionError("no accepted write of an allowed step")


MUTATIONS: dict[str, Callable[[Path], str]] = {
    "write_value_changed": m_write_value_changed, "binding_mismatched": m_binding_mismatched,
    "outcome_contradicted": m_outcome_contradicted, "outcome_without_decision": m_outcome_without_decision,
    "file_changed": m_file_changed, "receipts_removed_bindings_left": m_receipts_removed_bindings_left,
    "outcome_evidence_missing": m_outcome_evidence_missing, "drop_manifest": m_drop_manifest,
    "unknown_outcome_word": m_unknown_outcome, "trace_contradicts_change_log": m_trace_contradicts,
    "metrics_hides_over_limit_finding": m_metrics_hides, "middle_step_removed_counts_lowered": m_middle_step_removed,
    "duplicate_member": m_duplicate_member, "record_file_not_in_manifest": m_unlisted_file, "nan_in_metrics": m_nan_in_metrics,
    "write_under_no_decision": m_write_under_no_decision, "write_after_expiry": m_write_after_expiry,
    "receipt_given_twice": m_receipt_twice, "change_log_row_given_twice": m_change_log_row_twice,
    "change_log_seq_gap": m_seq_gap, "approved_suffix_on_allowed_write": m_approved_suffix_on_allowed_write,
}


def mutated(src: Path, dst: Path, name: str) -> str:
    """Copy ``src`` to ``dst``, apply mutation ``name``, return the verdict it calls for."""
    shutil.copytree(src, dst)
    return MUTATIONS[name](dst)
