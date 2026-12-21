"""Attacks on the call-site window through real Journal writers: a held write, a second writer ahead, a step back.

An honest profile-named record is checked at ``RECORDED_AT`` and written with an ``at`` the journal moved: its verdict
never moves (the record carries ``checked``). The earlier DPoP form carries no ``checked``: a held write or a writer
ahead puts ``at`` at or after its check, so it is refused only when its ``iat`` lies past ``at + skew``, which no check
at or before the write admits. A step back past every ``at`` in the file puts ``at`` before the check: the remaining
false refusal of that form, pinned below. A replayed proof of any form is found under every move (the replay memory
reads no clock).
"""

from __future__ import annotations

import base64
import importlib.util
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.grants import verify_grant_allow
from probity_records.journal import Journal, verify_journal
from probity_records.records import TOOL_CALL_RECORD, tool_call_predicate

_SPEC = importlib.util.spec_from_file_location(
    "gen_shared_vectors_close_window", Path(__file__).resolve().parents[1] / "scripts" / "gen_shared_vectors.py")
assert _SPEC is not None and _SPEC.loader is not None
gsv = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gsv)
SEC_NS = 1_000_000_000
USD = {"amount_cents": 3500, "currency": "USD", "note": "ticket-9"}
EUR = {"amount_cents": 2000, "currency": "EUR", "note": None}


def append_call(j: Journal, n: int, args: dict[str, Any], possession: dict[str, Any]) -> None:
    grants = gsv.chain()
    pid = gsv.permit_id("p", f"c{n}", gsv.args_sha256(args))
    common = {"run_id": "r1", "tool_call_id": f"c{n}", "tool": "refund", "args_sha256_hex": gsv.args_sha256(args),
              "permit_id": pid}
    digest = verify_grant_allow(grants, "refund", args, gsv.AT, {gsv.ROOT.key_id}, ctx=gsv.CTX)["grantDigest"]
    j.append(TOOL_CALL_RECORD, f"tool-call:c{n}", gsv.args_sha256(args),
             tool_call_predicate(phase="authorize", decision="allow", reason=gsv.GRANT_ALLOW,
                                 authority=gsv.evidence_with(grants, args, gsv.CTX, possession), grant_digest=digest,
                                 **common))
    j.append(TOOL_CALL_RECORD, f"tool-call:c{n}", gsv.args_sha256(args),
             tool_call_predicate(phase="intent", grant_digest=digest, **common))


def honest(form: str) -> dict[str, Any]:
    if form == "httpsig":
        return gsv.httpsig_use("pop-close-0001")
    legacy = gsv.dpop_use("dpop-close-0001")
    if form == "legacy-dpop":
        return legacy
    return {**legacy, "binding": "dpop-content-digest", "checked": gsv.CHECKED, "freshness": "clock"}


def journal_with_move(tmp_path: Path, move: str, record: dict[str, Any], *,
                      first: dict[str, Any] | None = None) -> Journal:
    """Line 3 carries ``record``, checked at RECORDED_AT, written after the journal moved its ``at`` by ``move``; line 1
    carries ``first`` (another call's proof by default)."""
    start = from_datetime(gsv.RECORDED_AT)
    other = first if first is not None else gsv.dpop_use("other-call")
    ahead = other if first is not None else {**other, "iat": gsv.CHECKED + 30}  # the other call checked 30 s later
    if move.startswith("hold-"):
        clock = FixedClock(start)
        j = Journal(tmp_path, gsv.GATE, clock=clock)
        append_call(j, 0, USD, other)
        clock.advance(int(move.removeprefix("hold-").removesuffix("s")) * SEC_NS)
        append_call(j, 1, EUR, record)
        return j
    if move == "writer-ahead-30s":
        append_call(Journal(tmp_path, gsv.GATE, clock=FixedClock(start + 30 * SEC_NS)), 0, USD, ahead)
        j = Journal(tmp_path, gsv.GATE, clock=FixedClock(start))
        append_call(j, 1, EUR, record)
        return j
    clock = FixedClock(start + 30 * SEC_NS)  # step-back-30s: a wall clock stepped back 30 s between the two calls
    j = Journal(tmp_path, gsv.GATE, clock=clock)
    append_call(j, 0, USD, ahead)
    clock.step_wall(-30 * SEC_NS)
    append_call(j, 1, EUR, record)
    return j


def possession_failures(tmp_path: Path, j: Journal) -> list[str]:
    trust = Trust(grant_root_key_ids=frozenset({gsv.ROOT.key_id}), waive_revocation=True)
    report = verify_journal(tmp_path, [gsv.GATE.public_pem()], j.checkpoint(), trust=trust)
    return [f for f in report["failures"] if "possession" in f or "proof" in f]


def line_at(j: Journal, n: int) -> str:
    lines = [t for t in j.path.read_text().splitlines() if t.strip()]
    return str(json.loads(base64.b64decode(json.loads(lines[n - 1])["payload"]))["predicate"]["at"])


MOVES = ["hold-21s", "hold-121s", "hold-3600s", "writer-ahead-30s", "step-back-30s"]


@pytest.mark.parametrize("move", MOVES)
@pytest.mark.parametrize("form", ["httpsig", "dpop"])
def test_an_honest_profile_record_keeps_its_verdict_under_every_journal_move(tmp_path: Path, form: str,
                                                                            move: str) -> None:
    j = journal_with_move(tmp_path, move, honest(form))
    assert line_at(j, 3) > gsv.RECORDED_AT.isoformat().replace("+00:00", "Z")  # the move reached the honest line
    assert possession_failures(tmp_path, j) == []


@pytest.mark.parametrize("move", MOVES)
def test_an_honest_earlier_dpop_record_is_held_when_a_move_puts_at_after_the_check(tmp_path: Path, move: str) -> None:
    """The legacy form checked at its ``iat`` and written after a held write, a second writer ahead or a step back
    behind a later line is admitted: here the move put ``at`` later than the check."""
    j = journal_with_move(tmp_path, move, honest("legacy-dpop"))
    assert line_at(j, 3) > gsv.RECORDED_AT.isoformat().replace("+00:00", "Z")
    assert possession_failures(tmp_path, j) == []


@pytest.mark.parametrize("move", MOVES)
def test_an_earlier_dpop_record_made_past_its_write_and_the_skew_is_refused(tmp_path: Path, move: str) -> None:
    """A legacy proof whose ``iat`` lies more than the skew past the line's ``at`` was admitted by no check at or before
    the write; one second less is the last such ``iat`` a check could have admitted."""
    for ahead, want in ((121, ["line_3:possession_iat_outside_skew"]), (120, [])):
        path = tmp_path / str(ahead)
        j = journal_with_move(path, move, honest("legacy-dpop"))
        at = int(datetime.fromisoformat(line_at(j, 3)).timestamp())
        late = journal_with_move(tmp_path / f"{ahead}-late", move, {**honest("legacy-dpop"), "iat": at + ahead})
        assert possession_failures(tmp_path / f"{ahead}-late", late) == want, (move, ahead)
        assert possession_failures(path, j) == []


@pytest.mark.parametrize(("ahead", "want"), [(91, ["line_1:possession_iat_outside_skew"]), (90, [])])
def test_a_step_back_past_every_at_still_refuses_an_honest_earlier_dpop_record(tmp_path: Path, ahead: int,
                                                                               want: list[str]) -> None:
    """The remaining false refusal of the legacy form, fail-closed: the wall clock steps back 30 s between the check
    and the first line, so ``at`` lands before the check, and a proof the check admitted 91 s ahead is 121 s past it."""
    clock = FixedClock(from_datetime(gsv.RECORDED_AT))
    j = Journal(tmp_path, gsv.GATE, clock=clock)
    clock.step_wall(-30 * SEC_NS)
    append_call(j, 0, USD, {**honest("legacy-dpop"), "iat": gsv.CHECKED + ahead})
    assert line_at(j, 1) == "2026-08-31T23:59:30.000000Z"  # before the check
    assert possession_failures(tmp_path, j) == want


@pytest.mark.parametrize("move", MOVES)
@pytest.mark.parametrize("form", ["httpsig", "dpop", "legacy-dpop"])
def test_a_replayed_proof_is_found_under_every_journal_move(tmp_path: Path, form: str, move: str) -> None:
    """One honest proof spent by a second permit after the journal moved: the replay memory reads no clock, so the
    second spend is found in every form, and the call-site window refuses nothing else."""
    j = journal_with_move(tmp_path, move, honest(form), first=honest(form))
    method = "httpsig" if form == "httpsig" else "dpop"
    assert possession_failures(tmp_path, j) == [f"line_3:{method}_proof_replayed:1"]


@pytest.mark.parametrize("form", ["httpsig", "dpop"])
def test_a_record_no_online_check_could_have_written_is_refused_under_every_move(tmp_path: Path, form: str) -> None:
    """A ``checked`` one second past the online bound is refused however the journal moved (the window, not ``at``)."""
    past = {"httpsig": 15, "dpop": 121}[form]
    for move in MOVES:
        record = {**honest(form), "checked": gsv.CHECKED + past}
        path = tmp_path / move
        j = journal_with_move(path, move, record)
        assert possession_failures(path, j) == ["line_3:possession_iat_outside_skew"], move
