"""Attacks on the spelling of ``checked`` through the production loader, the record check, the label printer and a
signed journal line. test/close_attack_spellings.test.ts holds the TypeScript twin to the same table."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import JsonRefused, admitted_loads
from probity_records.grants import verify_grant_allow
from probity_records.journal import Journal, verify_journal
from probity_records.possession import possession_label, possession_record_problem
from probity_records.records import TOOL_CALL_RECORD, tool_call_predicate

JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY"
RECORD = {"binding": "dpop-content-digest", "checked": 0, "freshness": "clock", "iat": 1, "jkt": JKT, "jti": "j-1",
          "method": "dpop"}
SIGNED = {**RECORD, "binding": "httpsig-content-digest", "method": "httpsig"}
#: Spellings an exact integer reader holds: the record is well formed (the window then judges the value).
EXACT = {"-5": -5, "-0": 0, "9007199254740991": 2**53 - 1, "-9007199254740991": -(2**53 - 1)}
#: Spellings that are no exact integer: possession_record_malformed in both readers, and no label.
INEXACT = ["1.0", "1e3", "1E3", "10e-1", "1.5", "-0.0", "true", "false", "null", '"1"', '"\\u0661"', "[1]", "{}"]


def read(record: dict[str, Any], spelling: str) -> Any:
    return admitted_loads(json.dumps(record).replace('"checked": 0', f'"checked": {spelling}'))


@pytest.mark.parametrize("base", [RECORD, SIGNED], ids=["dpop", "httpsig"])
def test_every_exact_spelling_is_read_and_every_other_is_malformed(base: dict[str, Any]) -> None:
    for spelling, value in EXACT.items():
        got = read(base, spelling)
        assert got["checked"] == value and possession_record_problem(got, {"jkt": JKT}) is None, spelling
        assert possession_label(got).startswith("holder-bound, arguments bound"), spelling
    for spelling in INEXACT:
        got = read(base, spelling)
        assert possession_record_problem(got, {"jkt": JKT}) == "possession_record_malformed", spelling
        with pytest.raises(ValueError):
            possession_label(got)


#: The loader refuses these before any reader sees them; 2**53 either side of zero is outside the I-JSON profile.
@pytest.mark.parametrize("text", ['"checked": 1, "checked": 2', '"checked": ١', '"checked": 01', '"checked": +1',
                                  '"checked": 9007199254740992', '"checked": -9007199254740992'])
def test_a_spelling_the_loader_refuses_never_reaches_a_reader(text: str) -> None:
    with pytest.raises(JsonRefused):
        admitted_loads(json.dumps(RECORD).replace('"checked": 0', text))


def test_checked_on_a_form_that_has_none_is_malformed() -> None:
    legacy = {"checked": 1, "iat": 1, "jkt": JKT, "jti": "j-1", "method": "dpop"}
    mtls = {"binding": "mtls", "checked": 1, "method": "mtls", "x5t#S256": "A" * 43}
    assert possession_record_problem(legacy, {"jkt": JKT}) == "possession_record_malformed"
    assert possession_record_problem(mtls, {"x5t#S256": "A" * 43}) == "possession_record_malformed"
    for record in (legacy, mtls):
        with pytest.raises(ValueError):
            possession_label(record)


_SPEC = importlib.util.spec_from_file_location(
    "gen_shared_vectors_close_spellings", Path(__file__).resolve().parents[1] / "scripts" / "gen_shared_vectors.py")
assert _SPEC is not None and _SPEC.loader is not None
gsv = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gsv)


@pytest.mark.parametrize("checked", ["1788220800", True, None, [1], 1788220800.5])
def test_a_signed_line_whose_checked_is_no_integer_is_refused_end_to_end(tmp_path: Path, checked: Any) -> None:
    """The gate's own writer signs what it is given; the verifier reads it with the production loader."""
    record = {**gsv.httpsig_use("pop-close-spell"), "checked": checked}
    args, grants = {"amount_cents": 2000, "currency": "EUR", "note": None}, gsv.chain()
    pid = gsv.permit_id("p", "c0", gsv.args_sha256(args))
    digest = verify_grant_allow(grants, "refund", args, gsv.AT, {gsv.ROOT.key_id}, ctx=gsv.CTX)["grantDigest"]
    j = Journal(tmp_path, gsv.GATE, clock=FixedClock(from_datetime(gsv.RECORDED_AT)))
    j.append(TOOL_CALL_RECORD, "tool-call:c0", gsv.args_sha256(args),
             tool_call_predicate(phase="authorize", decision="allow", reason=gsv.GRANT_ALLOW,
                                 authority=gsv.evidence_with(grants, args, gsv.CTX, record), grant_digest=digest,
                                 run_id="r1", tool_call_id="c0", tool="refund",
                                 args_sha256_hex=gsv.args_sha256(args), permit_id=pid))
    trust = Trust(grant_root_key_ids=frozenset({gsv.ROOT.key_id}), waive_revocation=True)
    report = verify_journal(tmp_path, [gsv.GATE.public_pem()], j.checkpoint(), trust=trust)
    assert [f for f in report["failures"] if "possession" in f] == ["line_1:possession_record_malformed"]
