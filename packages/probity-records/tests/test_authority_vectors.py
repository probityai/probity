"""The per-record authority check against its shared vectors, and the rules each vector family pins.

``authority.json``, ``exceptions.json`` and ``authority_fuzz.json`` hold what ``check_signed_record`` returns; a second
reader (the verifier's authority reader, the TypeScript twin) is held to the same files. The seeded-defect test shows
that the fuzz file can see a defect both readers could share: regenerated under the ``url_safe`` this package had
before 8b65ed35 (the reverse of that commit's ``constraints.py`` hunks, a patch fixture), it differs from the committed
file on named cases.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from probity_records.authority import (
    ALLOW,
    ALLOW_WAIVED,
    DENY,
    NOT_ESTABLISHED,
    Trust,
    check_signed_record,
)
from probity_records.authority_vectors import GATE, judge, trust_doc
from probity_records.revocation import RevocationState

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / "vectors" / "shared"
FILES = ("authority.json", "exceptions.json", "authority_fuzz.json")
CASES = {name: json.loads((SHARED / name).read_text()) for name in FILES}


def _by_id(name: str) -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in CASES[name]}


AUTH = _by_id("authority.json")


@pytest.mark.parametrize(("name", "vid"), [(n, c["id"]) for n in FILES for c in CASES[n]])
def test_every_vector_is_this_readers_verdict(name: str, vid: str) -> None:
    c = _by_id(name)[vid]
    assert judge(c["record"], c["delegations"], c["trust"]) == c["expected"]


def test_the_files_reach_every_decision_and_no_case_raised() -> None:
    """A file of one decision, or one whose cases a raised check decided, proves nothing about the readers."""
    found = [c["expected"] for name in FILES for c in CASES[name]]
    assert {e["decision"] for e in found} == {ALLOW, ALLOW_WAIVED, DENY, NOT_ESTABLISHED}
    assert not [e for e in found if any(p.startswith("record_check_raised") for p in e["problems"])]
    assert len(CASES["authority_fuzz.json"]) >= 600


# The rule each named case pins: (case id, decision, reason). A change in any of these is a change of contract.
PINNED = [
    ("RA02", DENY, "grant_deny:grant_revoked:0"),
    ("RA03", DENY, "grant_deny:grant_revoked:0"),
    ("RA04", DENY, "grant_deny:grant_issuer_key_revoked:0"),
    ("RA05", DENY, "quorum_pending"),
    ("RA07", DENY, "authority_args_are_not_the_call_arguments"),
    ("RA08", DENY, "grant_digest_differs_from_record"),
    ("RA09", DENY, "grant_needs_approval:approval_required"),
    ("RA10", DENY, "possession_record_malformed"),
    ("RA16", DENY, "grant_deny:grant_revoked:0"),
    ("RA17", NOT_ESTABLISHED, "reason_out_of_scope:rule"),
    ("RA19", NOT_ESTABLISHED, "phase_out_of_scope"),
    ("RA20", NOT_ESTABLISHED, "decision_out_of_scope"),
    ("RS01", ALLOW, None), ("RS02", DENY, "record_signature_unverified"), ("RS03", DENY, "record_signature_unverified"),
    ("RS04", DENY, "record_signature_unverified"), ("RS05", ALLOW, None),
    ("RS06", DENY, "session_key_used_outside_its_certified_window"), ("RS07", DENY, "record_delegation_invalid"),
    ("RSK1", DENY, "signer_key_revoked"), ("RSK2", DENY, "signer_key_revoked"), ("RSK3", ALLOW, None),
    ("RSP1", DENY, "permit_revoked"), ("RSP2", DENY, "permit_revoked"), ("RSP3", ALLOW, None),
    ("RSR1", DENY, "signer_root_key_revoked"), ("RSR2", DENY, "signer_root_key_revoked"), ("RSR3", ALLOW, None),
    ("RC01", NOT_ESTABLISHED, "revocation_not_current"), ("RC02", ALLOW, None),
    ("RC03", DENY, "grant_deny:grant_issuer_key_revoked:0"), ("RC04", ALLOW, None), ("RC05", ALLOW, None),
    ("RC06", NOT_ESTABLISHED, "revocation_not_current"), ("RC07", ALLOW, None),
    ("RC08", DENY, "grant_deny:grant_issuer_key_revoked:0"), ("RC09", NOT_ESTABLISHED, "revocation_not_pinned"),
    ("RC10", ALLOW_WAIVED, None), ("RC11", NOT_ESTABLISHED, "revocation_not_current"),
    ("RQ01", DENY, "grant_approval_failed:quorum_policy_differs_from_pinned"), ("RQ02", ALLOW, None),
    ("RQ03", ALLOW, None), ("RQ04", DENY, "grant_approval_failed:quorum_policy_differs_from_pinned"),
    ("RQ05", DENY, "grant_approval_failed:quorum_policy_differs_from_pinned"),
    ("RT01", ALLOW, None), ("RT02", DENY, "grant_deny:grant_outside_window:0"), ("RT03", ALLOW, None),
    ("RT04", DENY, "grant_deny:grant_outside_window:0"), ("RT05", DENY, "grant_deny:grant_review_overdue:0"),
    ("RT06", ALLOW, None), ("RT07", DENY, "grant_deny:grant_issuer_key_revoked:0"),
    ("RT08", DENY, "grant_deny:grant_issuer_key_revoked:0"), ("RT09", ALLOW, None),
    ("RT10", DENY, "quorum_vote_invalid:vote_key_revoked"), ("RT11", DENY, "quorum_vote_invalid:vote_key_revoked"),
    ("RT12", ALLOW, None), ("RT13", ALLOW, None), ("RT14", ALLOW, None),
    ("RT15", ALLOW, None), ("RT16", DENY, "possession_iat_outside_skew"),
    ("RT17", DENY, "grant_deny:grant_issuer_key_revoked:1"), ("RT18", DENY, "grant_deny:grant_issuer_key_revoked:2"),
]


@pytest.mark.parametrize(("vid", "decision", "reason"), PINNED, ids=[p[0] for p in PINNED])
def test_each_named_case_pins_its_rule(vid: str, decision: str, reason: str | None) -> None:
    expected = AUTH[vid]["expected"]
    assert (expected["decision"], expected["reason"]) == (decision, reason)
    assert judge(AUTH[vid]["record"], AUTH[vid]["delegations"], AUTH[vid]["trust"])["decision"] == decision


def test_an_allow_names_the_head_it_holds_as_of() -> None:
    """The retroactive case: lists 1 to 4 pinned, list 5 (not pinned) revokes before at. The allow is as of seq 4."""
    head = AUTH["RC07"]["expected"]["revocationHead"]
    lists = AUTH["RC07"]["trust"]["revocations"]["lists"]
    assert head["seq"] == 4 and head["issuedAt"] == lists[-1]["body"]["issuedAt"]
    assert AUTH["RC10"]["expected"]["revocationHead"] is None and AUTH["RC10"]["expected"]["revocation"] == "waived"


def test_a_trust_never_both_pins_and_waives_revocation() -> None:
    with pytest.raises(ValueError, match="revocation_waived_and_pinned"):
        Trust(revocations=RevocationState(roots=frozenset(), list_id="rl"), waive_revocation=True)
    assert (Trust().revocation_status, Trust(waive_revocation=True).revocation_status) == ("not_pinned", "waived")


@pytest.mark.parametrize(("issued_at", "at", "current"), [
    ("2026-06-01T00:00:00Z", "2026-06-01T00:00:00.000000Z", True),
    ("2026-06-01T00:00:00Z", "2026-06-01T00:00:00.000001Z", False),
    ("2026-06-01T00:00:00Z", "2026-06-01T02:00:00+02:00", True),
    ("2026-06-01T00:00:00Z", "2026-05-31T20:00:01-04:00", False),
    ("2026-06-01T00:00:00Z", "2026-06-01 00:00:00Z", False),
    ("2026-06-01T00:00:00Z", 7, False),
])
def test_currency_compares_instants_never_texts(issued_at: str, at: Any, current: bool) -> None:
    from probity_records.authority_vectors import RLROOT, chain_of

    state = RevocationState.from_lists(chain_of((issued_at, [])), [RLROOT.key_id], list_id="rl")
    assert Trust(revocations=state).revocation_current(at) is current


def test_the_per_record_check_needs_a_trust() -> None:
    with pytest.raises(TypeError):
        check_signed_record(AUTH["RS01"]["record"], [GATE.public_pem()], [], None)  # type: ignore[arg-type]


@pytest.mark.parametrize("record", ["", "[]", "{}", "null", b"\xff", 7, [1], {"payload": 1}])
def test_any_record_gives_a_verdict(record: Any) -> None:
    out = check_signed_record(record, [GATE.public_pem()], [], Trust(waive_revocation=True))
    assert out["decision"] == DENY


@pytest.mark.parametrize("delegation", [7, "x", [], {"body": {}, "sig": ""}, None])
def test_a_supplied_certificate_that_is_not_one_is_refused(delegation: Any) -> None:
    c = AUTH["RS05"]
    assert judge(c["record"], [delegation], c["trust"])["reason"] == "record_delegation_invalid"


def test_the_signer_checks_of_the_journal_and_the_record_are_one_function() -> None:
    import inspect

    from probity_records import journal

    assert "signer_problems(" in inspect.getsource(journal._line_problems)
    # The per-record check judges the statement, once its envelope verified, in _judge_statement.
    assert "signer_problems(" in inspect.getsource(sys.modules["probity_records.authority"]._judge_statement)


def test_a_record_the_journal_verifies_gets_the_same_signer_verdict(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """RSK1's record as a one-line journal: the journal and the per-record check name the same signer refusal."""
    from probity_records.authority_vectors import trust_from_doc
    from probity_records.journal import verify_journal

    c = AUTH["RSK1"]
    (tmp_path / "journal.jsonl").write_text(c["record"] + "\n")
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=trust_from_doc(c["trust"]))
    assert report["failures"][0] == "line_1:" + c["expected"]["reason"]


def test_a_stale_chain_keeps_a_journal_from_pass(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from probity_records.authority_vectors import trust_from_doc
    from probity_records.journal import verify_journal

    c = AUTH["RC01"]
    (tmp_path / "journal.jsonl").write_text(c["record"] + "\n")
    report = verify_journal(tmp_path, [GATE.public_pem()], trust=trust_from_doc(c["trust"]))
    assert (report["verdict"], report["notEstablished"]) == ("NOT_ESTABLISHED", ["line_1:revocation_not_current"])
    assert report["revocationHead"]["seq"] == 3
    unpinned = verify_journal(tmp_path, [GATE.public_pem()], trust=trust_from_doc(trust_doc()))
    assert (unpinned["verdict"], unpinned["revocation"]) == ("NOT_ESTABLISHED", "not_pinned")
    assert verify_journal(tmp_path, [GATE.public_pem()])["revocation"] == "not_pinned"


# ---- the seeded defect: the fuzz file can see a defect two readers could share --------------------------------------

PATCH = Path(__file__).with_name("fixtures") / "d24-8b65ed35-constraints.patch"


def _fuzz_under_pre_fix_url_safe(tmp_path: Path) -> list[dict[str, Any]]:
    copy = tmp_path / "pkg"
    shutil.copytree(ROOT / "src", copy / "src")
    subprocess.run(["git", "apply", "-R", "-p3", str(PATCH)], cwd=copy, check=True, capture_output=True)
    out = tmp_path / "fuzz.json"
    script = ("import json, sys; sys.path.insert(0, sys.argv[1]);"
              "from probity_records.authority_fuzz_vectors import fuzz_vectors;"
              "open(sys.argv[2], 'w').write(json.dumps(fuzz_vectors()))")
    subprocess.run([sys.executable, "-I", "-c", script, str(copy / "src"), str(out)], check=True,
                   capture_output=True)
    return json.loads(out.read_text())


def test_the_pre_fix_url_safe_changes_named_fuzz_cases(tmp_path) -> None:  # type: ignore[no-untyped-def]
    seeded = _fuzz_under_pre_fix_url_safe(tmp_path)
    clean = CASES["authority_fuzz.json"]
    assert [c["id"] for c in seeded] == [c["id"] for c in clean]
    assert seeded != clean  # the switch did something (a seeded run equal to the clean one tests nothing)
    moved = {a["id"]: (a["expected"]["decision"], b["expected"]["decision"])
             for a, b in zip(seeded, clean, strict=True) if a["expected"] != b["expected"]}
    # an address literal under url_safe: the pre-fix reader allowed it; the committed file says deny
    assert moved["AF0005"] == (ALLOW, DENY)
    assert all(clean_decision == DENY for _, clean_decision in moved.values())


def test_many_threads_judging_the_vectors_at_once_give_each_its_verdict() -> None:
    """The chain structure cache is a module dict shared by every thread: a race there must never turn a verdict."""
    from concurrent.futures import ThreadPoolExecutor

    cases = [c for name in ("authority.json", "exceptions.json") for c in CASES[name]] * 4
    with ThreadPoolExecutor(max_workers=8) as pool:
        got = list(pool.map(lambda c: judge(c["record"], c["delegations"], c["trust"]), cases))
    assert [g for g, c in zip(got, cases, strict=True) if g != c["expected"]] == []


# A statement the I-JSON profile refuses is named by its defect, as the journal names the same line (CHANGELOG: the verify
# report names who signed each line); the base reader called it record_statement_malformed. These vectors, and only these,
# hold the new name; each is checked against the base verdict with that one code swapped, so the rest of the verdict
# stays the base reader's own and the entry cannot outlive the change it records.
STATEMENT_NAMED_BY_ITS_DEFECT = {("exceptions.json", "EX21"): "jcs_refused:UnsafeInteger"}


@pytest.mark.regression_guard("the verdicts are the base reader's own")
def test_every_base_authority_verdict_is_unchanged_under_the_pin() -> None:
    from probity_records import authority_vectors

    assert RevocationState.from_lists(authority_vectors.FRESH, [authority_vectors.RLROOT.key_id], list_id="rl").seq == 2
    assert authority_vectors.trust_doc(lists=[])["revocations"]["listId"] == "rl"
    base = json.loads((ROOT / "tests" / "data" / "revocation-verdicts-base.json").read_text())["authority"]
    assert set(base) == set(FILES)
    for name in FILES:
        cases = {c["id"]: c for c in json.loads((SHARED / name).read_text())}
        assert set(base[name]) <= set(cases), name
        for vid, verdict in base[name].items():
            named = STATEMENT_NAMED_BY_ITS_DEFECT.get((name, vid))
            if named is not None:
                assert verdict["problems"] == ["record_statement_malformed"], (name, vid)
                verdict = {**verdict, "problems": [named], "reason": named}
            case = cases[vid]
            if "revocations" in case["trust"]:
                assert case["trust"]["revocations"]["listId"] == "rl", vid
            got = judge(case["record"], case["delegations"], case["trust"])
            assert {k: got[k] for k in ("decision", "problems", "reason")} == verdict, (name, vid)


def test_a_trust_document_without_a_list_id_is_refused() -> None:
    from probity_records import authority_vectors

    doc = trust_doc(lists=authority_vectors.FRESH)
    assert authority_vectors.trust_from_doc(doc).revocations is not None
    for spoiled in ("absent", None, "rl ", "", 7, " rl", "r\tl"):
        bad = json.loads(json.dumps(doc))
        if spoiled == "absent":
            bad["revocations"].pop("listId", None)
        else:
            bad["revocations"]["listId"] = spoiled
        with pytest.raises(ValueError, match="revocations.listId is required"):
            authority_vectors.trust_from_doc(bad)
        with pytest.raises(ValueError, match="revocations.listId is required"):
            judge({}, [], bad)
    other = json.loads(json.dumps(doc))
    other["revocations"]["listId"] = "probity-revocations"
    with pytest.raises(ValueError, match="revocation_list_other_chain"):
        authority_vectors.trust_from_doc(other)
