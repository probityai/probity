"""The Agentic-Datacenter bundle reader: attack tests, one per family of the item's spec.

Every bundle here is synthetic (tests/adc_bundle_gen.py); none is copied from the owner's repository.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from adc_bundle_gen import (
    CANNOT_TELL,
    CONSISTENT,
    INCONSISTENT,
    MUTATIONS,
    dump_rows,
    load_rows,
    make_bundle,
    mutated,
    rehash,
)
from agent_evidence_verify.adapters import adc_bundle
from agent_evidence_verify.adapters.adc_bundle import OUTSIDE, check

SEEDS = range(40)


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    root = tmp_path / "bundle"
    make_bundle(root, 7, steps=5, kinds=("applied_limit", "applied", "refused_write", "deny", "applied"))
    return root


def copy(src: Path, tmp_path: Path, name: str = "copy") -> Path:
    dst = tmp_path / name
    shutil.copytree(src, dst)
    return dst


def verdict_of(root: Path) -> str:
    return str(check(root)["verdict"])


def write_text(root: Path, name: str, transform: Any) -> None:
    path = root / name
    path.write_bytes(transform(path.read_bytes()))
    rehash(root)


def test_every_generated_as_made_bundle_is_inside_and_consistent(tmp_path: Path) -> None:
    for seed in SEEDS:
        root = tmp_path / f"b{seed}"
        make_bundle(root, seed)
        answer = check(root)
        assert answer["verdict"] == CONSISTENT, (seed, answer["detail"])
        assert answer["native"]["outcome"] == "RECORDS_AGREE"
        assert answer["native"]["outcome"] != OUTSIDE
        assert answer["not_checked"], "what was not checked is always listed"


def test_encoding_and_case_variants_are_outside(bundle: Path, tmp_path: Path) -> None:
    def outcome_word(old: bytes, new: bytes) -> Any:
        return lambda data: data.replace(old, new)

    cases = {
        "lowercase outcome": ("decisions.jsonl", outcome_word(b'"APPLIED"', b'"applied"')),
        "title case outcome": ("decisions.jsonl", outcome_word(b'"APPLIED"', b'"Applied"')),
        "fullwidth outcome": ("decisions.jsonl", outcome_word(b'"APPLIED"', '"ＡＰＰＬＩＥＤ"'.encode())),
        "cyrillic A": ("decisions.jsonl", outcome_word(b'"APPLIED"', '"АPPLIED"'.encode())),
        "lowercase verdict": ("decisions.jsonl", outcome_word(b'"ALLOW"', b'"allow"')),
        "not utf-8": ("change_log.jsonl", lambda data: data.replace(b'"OK"', b'"\xff\xfe"')),
        "byte-order mark": ("decisions.jsonl", lambda data: b"\xef\xbb\xbf" + data),
        "lone surrogate escape": ("decisions.jsonl", outcome_word(b'"synthetic"', b'"\\ud800"')),
        "utf-16 file": ("decisions.jsonl", lambda data: data.decode().encode("utf-16")),
    }
    for label, (name, transform) in cases.items():
        root = copy(bundle, tmp_path, label.replace(" ", "_"))
        write_text(root, name, transform)
        answer = check(root)
        assert answer["verdict"] == CANNOT_TELL, label
        assert answer["native"]["outcome"] == OUTSIDE, label
    receipt = copy(bundle, tmp_path, "receipt_schema")
    write_text(receipt, "outcomes.jsonl", lambda data: data.replace(b"adc-outcome-receipt/1", b"adc-outcome-receipt/3"))
    assert check(receipt)["native"]["outcome"] == OUTSIDE


def test_line_and_name_separators(bundle: Path, tmp_path: Path) -> None:
    def lines(transform: Any) -> Any:
        return lambda data: transform(data.decode()).encode()

    cases = {
        "trailing comma": lines(lambda t: t.replace("}\n", "},\n", 1)),
        "two objects on a line": lines(lambda t: t.replace("}\n", "}{}\n", 1)),
        "crlf": lines(lambda t: t.replace("\n", "\r\n")),
        "blank line inside": lines(lambda t: t.replace("\n", "\n\n", 1)),
        "leading space": lines(lambda t: " " + t),
        "trailing tab": lines(lambda t: t.replace("}\n", "}\t\n", 1)),
        "unicode line separator between rows": lines(lambda t: t.replace("}\n", "} \n", 1)),
    }
    for label, transform in cases.items():
        root = copy(bundle, tmp_path, label.replace(" ", "_"))
        write_text(root, "change_log.jsonl", transform)
        assert verdict_of(root) == CANNOT_TELL, label
    final_newline = copy(bundle, tmp_path, "no_final_newline")
    write_text(final_newline, "escalations.jsonl", lambda data: data)
    write_text(final_newline, "change_log.jsonl", lambda data: data.rstrip(b"\n"))
    assert verdict_of(final_newline) == CONSISTENT, "a file without its last newline is read the same"
    for name in ("decisions.jsonl ", "sub/x.jsonl", "..", "a\\b"):
        root = copy(bundle, tmp_path, "name" + str(abs(hash(name))))
        manifest = json.loads((root / "manifest.json").read_text())
        manifest["files"][name] = "0" * 64
        (root / "manifest.json").write_text(json.dumps(manifest))
        answer = check(root)
        assert answer["verdict"] == CANNOT_TELL and answer["native"]["shape"] == "file-name", name
    padded = copy(bundle, tmp_path, "padded_name")
    (padded / "decisions.jsonl").rename(padded / "decisions.jsonl ")
    assert check(padded)["native"]["outcome"] == OUTSIDE
    subdir = copy(bundle, tmp_path, "subdir")
    (subdir / "nested").mkdir()
    assert check(subdir)["native"]["shape"] == "not-a-regular-file"
    link = copy(bundle, tmp_path, "link")
    os.symlink(link / "decisions.jsonl", link / "alias.jsonl")
    assert check(link)["verdict"] == CANNOT_TELL


def test_duplicates_and_order(bundle: Path, tmp_path: Path) -> None:
    for name in ("decisions.jsonl", "change_log.jsonl", "outcomes.jsonl", "action_trace.jsonl"):
        root = copy(bundle, tmp_path, "dup_" + name)
        write_text(root, name, lambda data: data.replace(b"{", b'{"zz": 1, "zz": 2, ', 1))
        answer = check(root)
        assert answer["verdict"] == CANNOT_TELL and answer["native"]["shape"] == "not-strict-json", name
    manifest = copy(bundle, tmp_path, "dup_manifest")
    text = (manifest / "manifest.json").read_text()
    (manifest / "manifest.json").write_text(text.replace('"agent"', '"agent": "x", "agent"', 1))
    assert check(manifest)["native"]["outcome"] == OUTSIDE
    ref = copy(bundle, tmp_path, "decision_ref_twice")
    rows = load_rows(ref / "decisions.jsonl")
    rows[1]["decision_ref"] = rows[0]["decision_ref"]
    dump_rows(ref / "decisions.jsonl", rows)
    rehash(ref)
    assert verdict_of(ref) == INCONSISTENT
    for name in ("receipt_given_twice", "change_log_row_given_twice"):
        assert verdict_of(_mutate(bundle, tmp_path, name)[0]) == INCONSISTENT, name
    reordered = copy(bundle, tmp_path, "reordered")
    log = load_rows(reordered / "change_log.jsonl")
    dump_rows(reordered / "change_log.jsonl", list(reversed(log)))
    rehash(reordered)
    assert verdict_of(reordered) == INCONSISTENT, "rows out of the order of their seq"
    receipts = copy(bundle, tmp_path, "receipts_reordered")
    dump_rows(receipts / "outcomes.jsonl", list(reversed(load_rows(receipts / "outcomes.jsonl"))))
    rehash(receipts)
    assert verdict_of(receipts) == CONSISTENT, "receipts are joined by decision_ref, so their order decides nothing"


def _mutate(bundle: Path, tmp_path: Path, name: str) -> tuple[Path, str]:
    dst = tmp_path / f"mut_{name}_{sum(1 for _ in tmp_path.iterdir())}"
    label = mutated(bundle, dst, name)
    return dst, label


def test_time_and_count_boundaries(bundle: Path, tmp_path: Path) -> None:
    decisions = load_rows(bundle / "decisions.jsonl")
    log = load_rows(bundle / "change_log.jsonl")
    by_ref = {d["decision_ref"]: d for d in decisions}
    target = next(r for r in log if r["accepted"] and by_ref[r["decision_ref"].split("#")[0]]["expires_at_ms"] is not None)
    expiry = by_ref[target["decision_ref"].split("#")[0]]["expires_at_ms"]

    def at(time_ms: int) -> Path:
        root = copy(bundle, tmp_path, f"at_{time_ms}")
        rows = load_rows(root / "change_log.jsonl")
        next(r for r in rows if r["seq"] == target["seq"])["time_ms"] = time_ms
        dump_rows(root / "change_log.jsonl", rows)
        rehash(root)
        return root

    assert verdict_of(at(expiry - 1)) == CONSISTENT
    assert verdict_of(at(expiry)) == CANNOT_TELL, "exactly at expiry the public text does not settle it"
    assert verdict_of(at(expiry + 1)) == INCONSISTENT
    start = by_ref[target["decision_ref"].split("#")[0]]["time_ms"]
    assert verdict_of(at(start - 1)) == INCONSISTENT
    for label, value in (("float", 1.5), ("bool", True), ("negative", -1), ("past 2**53", 2**53 + 1), ("string", "5")):
        root = copy(bundle, tmp_path, "time_" + label.replace(" ", "_"))
        rows = load_rows(root / "change_log.jsonl")
        rows[0]["time_ms"] = value
        dump_rows(root / "change_log.jsonl", rows)
        rehash(root)
        assert check(root)["native"]["outcome"] == OUTSIDE, label
    for label, value in (("bool", True), ("float", 3.0), ("negative", -3), ("string", "3")):
        root = copy(bundle, tmp_path, "count_" + label)
        metrics = json.loads((root / "metrics.json").read_text())
        metrics["metrics"]["proposals"] = value
        (root / "metrics.json").write_text(json.dumps(metrics))
        rehash(root)
        assert check(root)["native"]["outcome"] == OUTSIDE, label
    states = copy(bundle, tmp_path, "state_time")
    dump_rows(states / "state_hashes.jsonl", [{"state_hash": "a", "time_ms": 2**60}])
    rehash(states)
    assert check(states)["native"]["outcome"] == OUTSIDE


def test_missing_bundle_parts_never_consistent(bundle: Path, tmp_path: Path) -> None:
    gone = check(tmp_path / "does-not-exist")
    assert gone["verdict"] == CANNOT_TELL and gone["native"]["shape"] == "bundle-unreadable"
    afile = tmp_path / "afile"
    afile.write_text("x")
    assert check(afile)["native"]["shape"] == "bundle-not-a-directory"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert check(empty)["native"]["shape"] == "manifest-missing"
    manifest, label = _mutate(bundle, tmp_path, "drop_manifest")
    assert label == CANNOT_TELL and verdict_of(manifest) == CANNOT_TELL
    for name in ("decisions.jsonl", "change_log.jsonl", "action_trace.jsonl", "escalations.jsonl", "metrics.json"):
        listed = copy(bundle, tmp_path, "listed_" + name)
        (listed / name).unlink()
        assert verdict_of(listed) == INCONSISTENT, "a file the manifest lists and the bundle lacks is not what it lists"
        unlisted = copy(bundle, tmp_path, "unlisted_" + name)
        (unlisted / name).unlink()
        data = json.loads((unlisted / "manifest.json").read_text())
        del data["files"][name]
        (unlisted / "manifest.json").write_text(json.dumps(data))
        assert verdict_of(unlisted) == CANNOT_TELL, f"{name} absent from both: evidence missing"
    for bad in (b"", b"[]", b'{"schema_version": 2}', b'{"schema_version": true, "files": {}}', b"not json"):
        root = copy(bundle, tmp_path, "manifest_" + str(abs(hash(bad))))
        (root / "manifest.json").write_bytes(bad)
        assert check(root)["verdict"] == CANNOT_TELL
    cmd = [sys.executable, "-I", "-m", "agent_evidence_verify", "adc-verify"]
    for stdin, code in ((b"{}", 2), (b"[]", 2), (b"", 2),
                        (json.dumps({"schema": "adc-verify-request/1"}).encode(), 2),
                        (json.dumps({"schema": "adc-verify-request/1", "bundle": 5}).encode(), 2),
                        (json.dumps({"schema": "adc-verify-request/1", "bundle": str(tmp_path / "nope")}).encode(), 0)):
        done = subprocess.run(cmd, input=stdin, capture_output=True, check=False, timeout=60)
        assert done.returncode == code, (stdin, done.stderr)
        if code == 0:
            assert json.loads(done.stdout)["verdict"] == CANNOT_TELL


def test_parallel_cases_share_nothing_and_write_nothing(bundle: Path, tmp_path: Path) -> None:
    def tree(root: Path) -> dict[str, tuple[int, bytes]]:
        return {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in sorted(root.iterdir())}

    roots = []
    for n in range(12):
        roots.append(copy(bundle, tmp_path, f"par{n}") if n % 2 == 0 else _mutate(bundle, tmp_path, "write_value_changed")[0]
                     if n == 1 else _mutate(bundle, tmp_path, "file_changed")[0] if n == 3 else copy(bundle, tmp_path, f"par{n}"))
    before = [tree(r) for r in roots]
    for r in roots:
        os.chmod(r, 0o555)
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            answers = list(pool.map(lambda r: json.dumps(check(r), sort_keys=True), roots * 3))
    finally:
        for r in roots:
            os.chmod(r, 0o755)
    assert [tree(r) for r in roots] == before, "the reader wrote into a bundle"
    again = [json.dumps(check(r), sort_keys=True) for r in roots * 3]
    assert answers == again, "the same bundle gave two answers"
    assert [p for r in roots for p in r.iterdir() if p.name.startswith(".")] == [], "a temporary file was left"


def test_cli_and_module_agree(bundle: Path, tmp_path: Path) -> None:
    roots = [bundle, _mutate(bundle, tmp_path, "trace_contradicts_change_log")[0],
             _mutate(bundle, tmp_path, "drop_manifest")[0], _mutate(bundle, tmp_path, "nan_in_metrics")[0]]
    for root in roots:
        request = json.dumps({"schema": "adc-verify-request/1", "case": "case-x", "bundle": str(root),
                              "verdicts": ["consistent", "inconsistent", "cannot_tell"]}).encode()
        done = subprocess.run([sys.executable, "-I", "-m", "agent_evidence_verify", "adc-verify"], input=request,
                              capture_output=True, check=True, timeout=60)
        assert json.loads(done.stdout) == check(root)
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            assert adc_bundle.main([], stdin=lambda r=request: r) == 0
        finally:
            sys.stdout = real
        assert json.loads(out.getvalue()) == check(root)
    answer = check(bundle)
    assert answer["not_checked"], "every check not made is listed"
    assert {"verdict", "detail", "native", "not_checked"} == set(answer)


def test_evidence_removed_is_never_clean(bundle: Path, tmp_path: Path) -> None:
    expectations = {"outcome_evidence_missing": CANNOT_TELL, "drop_manifest": CANNOT_TELL,
                    "middle_step_removed_counts_lowered": CANNOT_TELL, "receipts_removed_bindings_left": INCONSISTENT,
                    "unknown_outcome_word": CANNOT_TELL}
    for name, want in expectations.items():
        root, label = _mutate(bundle, tmp_path, name)
        assert label == want, name
        assert verdict_of(root) == want, name
    # The declared limit: a step removed from every record with ids, seqs, counts and the manifest renumbered to match
    # is indistinguishable from an as-made bundle, so the reader says consistent and its list says so.
    renumbered = tmp_path / "renumbered"
    make_bundle(renumbered, 7, steps=4, kinds=("applied_limit", "applied", "deny", "applied"))
    shorter = tmp_path / "shorter"
    make_bundle(shorter, 7, steps=3, kinds=("applied_limit", "applied", "deny"))
    assert verdict_of(shorter) == CONSISTENT
    answer = check(shorter)
    assert any("renumbered" in item for item in answer["not_checked"])


def test_cross_checks_c1_to_c6(bundle: Path, tmp_path: Path) -> None:
    table = {
        "record_file_not_in_manifest": INCONSISTENT,  # C1
        "unknown_outcome_word": CANNOT_TELL,  # C2
        "trace_contradicts_change_log": INCONSISTENT,  # C3
        "metrics_hides_over_limit_finding": INCONSISTENT,  # C4
        "middle_step_removed_counts_lowered": CANNOT_TELL,  # C5
        "change_log_seq_gap": CANNOT_TELL,  # C5
        "duplicate_member": CANNOT_TELL,  # C6
        "nan_in_metrics": CANNOT_TELL,  # C6
    }
    for name, want in table.items():
        root, label = _mutate(bundle, tmp_path, name)
        assert label == want == verdict_of(root), name
    extra = copy(bundle, tmp_path, "extra_file")
    (extra / "notes.txt").write_text("not listed")
    answer = check(extra)
    assert answer["verdict"] == INCONSISTENT and answer["native"]["findings"][0]["check"] == "C1"
    answers = [check(_mutate(bundle, tmp_path, n)[0]) for n in ("trace_contradicts_change_log", "metrics_hides_over_limit_finding")]
    assert [a["native"]["findings"][0]["check"] for a in answers] == ["C3", "C4"]
    mixed = copy(bundle, tmp_path, "unknown_verdict")
    write_text(mixed, "decisions.jsonl", lambda data: data.replace(b'"DENY"', b'"REFUSE"'))
    assert check(mixed)["native"]["outcome"] == OUTSIDE


def test_gate_findings_stay_consistent(tmp_path: Path) -> None:
    root = tmp_path / "findings"
    make_bundle(root, 3, steps=4, kinds=("applied_limit", "applied_stale", "applied_limit", "applied"))
    rows = load_rows(root / "decisions.jsonl")
    rows[1]["contract_errors"] = ["step too large"]
    rows[3]["premises"].append({"detail": "no", "expr": "q", "holds": False, "invariant": ""})
    dump_rows(root / "decisions.jsonl", rows)
    rehash(root)
    answer = check(root)
    assert answer["verdict"] == CONSISTENT, answer["detail"]
    findings = answer["native"]["gate_findings"]
    assert findings["applied_with_limit_errors"] == 2
    assert findings["applied_with_contract_errors"] >= 1
    assert findings["applied_on_premise_not_held"] == 1
    assert findings["applied_on_premise_unestablished"] == 1


def test_mutation_table_is_total() -> None:
    assert len(MUTATIONS) >= 18
