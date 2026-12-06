"""Attacks on replay across reasons, decisions and writers, through real Journal writers and ``verify_journal``.

The memory cases C1 to C9 of tests/fixtures/close_attack_memory.json pin the same rule at the record level in both
readers (allow and quorum in both orders included); these run it end to end where a journal writer can write the line.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.grants import verify_grant_allow
from probity_records.journal import Journal, verify_journal
from probity_records.records import TOOL_CALL_RECORD, tool_call_predicate

_SPEC = importlib.util.spec_from_file_location(
    "gen_shared_vectors_close_reasons", Path(__file__).resolve().parents[1] / "scripts" / "gen_shared_vectors.py")
assert _SPEC is not None and _SPEC.loader is not None
gsv = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gsv)
SEC_NS = 1_000_000_000
CALLS = [{"amount_cents": 3500, "currency": "USD", "note": "ticket-9"},
         {"amount_cents": 2000, "currency": "EUR", "note": None}]
PROOF = gsv.httpsig_use("pop-close-reasons")


def authorize(j: Journal, n: int, decision: str, possession: dict[str, Any]) -> None:
    """An authorize line of call ``n`` (its own permit) carrying ``possession``, then, for an allow, its intent."""
    args, grants = CALLS[n], gsv.chain()
    pid = gsv.permit_id("p", f"c{n}", gsv.args_sha256(args))
    common = {"run_id": "r1", "tool_call_id": f"c{n}", "tool": "refund", "args_sha256_hex": gsv.args_sha256(args),
              "permit_id": pid}
    digest = verify_grant_allow(grants, "refund", args, gsv.AT, {gsv.ROOT.key_id}, ctx=gsv.CTX)["grantDigest"]
    j.append(TOOL_CALL_RECORD, f"tool-call:c{n}", gsv.args_sha256(args),
             tool_call_predicate(phase="authorize", decision=decision, reason=gsv.GRANT_ALLOW,
                                 authority=gsv.evidence_with(grants, args, gsv.CTX, possession), grant_digest=digest,
                                 **common))
    if decision == "allow":
        j.append(TOOL_CALL_RECORD, f"tool-call:c{n}", gsv.args_sha256(args),
                 tool_call_predicate(phase="intent", grant_digest=digest, **common))


def failures(tmp_path: Path, j: Journal) -> list[str]:
    trust = Trust(grant_root_key_ids=frozenset({gsv.ROOT.key_id}), waive_revocation=True)
    report = verify_journal(tmp_path, [gsv.GATE.public_pem()], j.checkpoint(), trust=trust)
    return [f for f in report["failures"] if "possession" in f or "proof" in f]


def test_a_replay_across_an_allow_and_a_deny_is_found_in_both_orders(tmp_path: Path) -> None:
    for first, second in (("allow", "deny"), ("deny", "allow")):
        path = tmp_path / first
        j = Journal(path, gsv.GATE, clock=FixedClock(from_datetime(gsv.RECORDED_AT)))
        authorize(j, 0, first, PROOF)
        authorize(j, 1, second, PROOF)
        later = 3 if first == "allow" else 2
        assert [f for f in failures(path, j) if "replayed" in f] == [f"line_{later}:httpsig_proof_replayed:1"], first


def test_a_replay_whose_check_time_is_outside_its_window_gets_both_findings(tmp_path: Path) -> None:
    """On an allow the window refuses the record and the memory names the replay; neither hides the other."""
    j = Journal(tmp_path, gsv.GATE, clock=FixedClock(from_datetime(gsv.RECORDED_AT)))
    authorize(j, 0, "allow", PROOF)
    authorize(j, 1, "allow", {**PROOF, "checked": gsv.CHECKED + 15})
    assert sorted(failures(tmp_path, j)) == ["line_3:httpsig_proof_replayed:1", "line_3:possession_iat_outside_skew"]


def test_a_replay_on_a_deny_line_outside_its_window_is_still_found(tmp_path: Path) -> None:
    j = Journal(tmp_path, gsv.GATE, clock=FixedClock(from_datetime(gsv.RECORDED_AT)))
    authorize(j, 0, "allow", PROOF)
    authorize(j, 1, "deny", {**PROOF, "checked": gsv.CHECKED + 9999})
    assert [f for f in failures(tmp_path, j) if "replayed" in f] == ["line_3:httpsig_proof_replayed:1"]


def test_two_writers_whose_clocks_put_the_replay_first_give_one_finding(tmp_path: Path) -> None:
    """A writer 30 s ahead journals the replay before the honest writer journals the first use: journal order alone
    decides which line is later, so the finding lands on the honest line, and there is exactly one."""
    start = from_datetime(gsv.RECORDED_AT)
    authorize(Journal(tmp_path, gsv.GATE, clock=FixedClock(start + 30 * SEC_NS)), 1, "allow", PROOF)
    j = Journal(tmp_path, gsv.GATE, clock=FixedClock(start))
    authorize(j, 0, "allow", PROOF)
    assert failures(tmp_path, j) == ["line_3:httpsig_proof_replayed:1"]
