"""The authority-at-dispatch reader: the 14 vector cases, one published suite, and every break.

Each break of the published suite is made in a copy and must be reported against the record or
file it was made in, with every other record still read and still on its own row.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import portable_proof_builder as pb
import pytest
from agent_evidence_verify import authority_dispatch as ad
from agent_evidence_verify import corpus

DATA = Path(__file__).parent / "data" / "authority-dispatch"
VECTORS = DATA / "vectors"
SUITE = DATA / "proofable-2026-11-23"
SOURCES = json.loads((DATA / "SOURCES.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((VECTORS / "MANIFEST.json").read_text(encoding="utf-8"))
SIGNER = "0xa41494e1e5f9e5eaf786961e6ef84cd1a3071eec"
PINS = frozenset({SIGNER})
LIMIT = 60
CORPUS_ORDER = ("contract_id_missing", "contract_id_unknown", "evidence_age_inconsistent",
                "authority_evidence_stale", "grant_revoked", "grant_expired", "scope_amplified",
                "dispatch_not_approved")


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=1), encoding="utf-8")


def _edit(path: Path, change) -> None:
    value = _json(path)
    change(value)
    _write(path, value)


def _resum(suite: Path) -> None:
    names = [line.split("  ", 1)[1] for line in
             (suite / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if line.strip()]
    (suite / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((suite / n).read_bytes()).hexdigest()}  {n}\n" for n in names
        if (suite / n).is_file()), encoding="utf-8")


@pytest.fixture
def suite(tmp_path: Path) -> Path:
    copy_ = tmp_path / "suite"
    shutil.copytree(SUITE, copy_)
    return copy_


def _report(suite: Path, expect: int | None = 8, pins: frozenset[str] = PINS) -> dict:
    return ad.read_suite(suite, pins, expect, LIMIT)


def _failing(report: dict) -> dict[str, list[str]]:
    return {Path(r["record"]).parent.name: r["problems"] for r in report["rows"] if not r["agrees"]}


# --- the vendored inputs -------------------------------------------------------------------------

def test_vendored_files_are_the_published_bytes():
    for group, root in (("proofable-2026-11-23", SUITE), ("vectors", VECTORS)):
        files = SOURCES[group]["files"]
        held = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        assert held == set(files)
        for name, pin in files.items():
            raw = (root / name).read_bytes()
            assert (len(raw), hashlib.sha256(raw).hexdigest()) == (pin["bytes"], pin["sha256"])


def test_vector_manifest_digest_recomputes():
    entries = MANIFEST["vectors"]
    rendered = (json.dumps(entries, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()
    assert hashlib.sha256(rendered).hexdigest() == MANIFEST["corpusDigest"]
    assert len(entries) == 14 and MANIFEST["suite"] == ad.SUITE
    assert MANIFEST["contractId"] == ad.CONTRACT_ID


def test_without_a_selected_limit_the_order_is_the_corpus_order():
    assert ad.checks() == CORPUS_ORDER
    assert ad.checks(60) == ad.CHECKS


# --- the 14 vector cases -------------------------------------------------------------------------

@pytest.mark.parametrize("entry", MANIFEST["vectors"], ids=[e["id"] for e in MANIFEST["vectors"]])
def test_every_vector_case_gives_its_expected_answer(entry, capsys):
    path = VECTORS / entry["path"] / "record.json"
    assert ad.judge(path) == (entry["expected"]["decision"], entry["expected"]["reason"])
    code = ad.main([str(path), "--json"])
    answer = json.loads(capsys.readouterr().out)
    assert {k: answer[k] for k in ("decision", "reason")} == entry["expected"]
    assert code == ad.EXIT_FOR[entry["expected"]["decision"]]
    deciding = answer["decidingCheck"]
    if entry["expected"]["decision"] == ad.DENY:
        assert deciding == {"position": ad.CHECKS.index(entry["expected"]["reason"]) + 1,
                            "code": entry["expected"]["reason"]}
    else:
        assert deciding is None


def test_the_text_answer_names_decision_reason_and_detail(capsys):
    assert ad.main([str(VECTORS / "cases" / "grant-expired" / "record.json")]) == 1
    assert capsys.readouterr().out.startswith("deny grant_expired: the decision time is outside")


def test_corpus_mode_answers_every_vector_case():
    lines = corpus.lines(VECTORS)
    assert [(line["vector"], line["verdict"], line["reason"]) for line in lines] == [
        (e["id"], "accept" if e["expected"]["decision"] == "allow" else "reject",
         e["expected"]["reason"]) for e in MANIFEST["vectors"]]


def test_the_console_command_runs_the_reader():
    path = VECTORS / "cases" / "allow-direct" / "record.json"
    out = subprocess.run([sys.executable, "-m", "agent_evidence_verify.cli", "authority-at-dispatch",
                          str(path), "--json"], capture_output=True, text=True, check=False)
    assert out.returncode == 0
    assert json.loads(out.stdout)["reason"] == "authorized"


# --- the freshness limit -------------------------------------------------------------------------

def _case(tmp_path: Path, name: str = "allow-direct") -> Path:
    target = tmp_path / name
    shutil.copytree(VECTORS / "cases" / name, target)
    return target / "record.json"


def test_a_selected_limit_equal_to_the_record_is_allowed(tmp_path):
    path = _case(tmp_path)
    limit = _json(path)["authorityEvidence"]["maxAgeSeconds"]
    assert ad.judge(path, limit) == ("allow", "authorized")


def test_a_selected_limit_other_than_the_record_is_denied(tmp_path, capsys):
    path = _case(tmp_path)
    assert ad.judge(path, 60) == ("deny", "freshness_limit_not_selected")
    assert ad.main([str(path), "--freshness-limit", "60", "--json"]) == 1
    answer = json.loads(capsys.readouterr().out)
    assert answer["decidingCheck"] == {"position": 4, "code": "freshness_limit_not_selected"}


def test_the_contract_field_name_for_the_limit_is_read(tmp_path):
    path = _case(tmp_path, "stale-authority-evidence")
    _edit(path, lambda r: r["authorityEvidence"].update(
        freshnessLimitSeconds=r["authorityEvidence"].pop("maxAgeSeconds")))
    assert ad.judge(path) == ("deny", "authority_evidence_stale")


def test_evidence_observed_after_the_decision_is_inconsistent(tmp_path):
    path = _case(tmp_path)
    _edit(path, lambda r: r["authorityEvidence"].update(observedAt="2026-10-03T12:00:30Z",
                                                        evidenceAgeSeconds=-30))
    assert ad.judge(path) == ("deny", "evidence_age_inconsistent")


def test_two_different_limits_are_refused(tmp_path):
    path = _case(tmp_path)
    _edit(path, lambda r: r["authorityEvidence"].update(freshnessLimitSeconds=1))
    with pytest.raises(ad.RecordError, match="differ"):
        ad.judge(path)


def test_a_bad_selected_limit_is_a_usage_error():
    with pytest.raises(SystemExit) as stop:
        ad.main([str(VECTORS / "cases" / "allow-direct" / "record.json"), "--freshness-limit", "-1"])
    assert stop.value.code == 2


# --- records that cannot be judged ---------------------------------------------------------------

MALFORMED = [
    ("a list for the record", lambda p: _write(p, [1, 2]), "holds a JSON list"),
    ("a repeated member", lambda p: p.write_text('{"contractId": "a", "contractId": "b"}',
                                                  encoding="utf-8"), "not strict JSON"),
    ("a scope given as a string", lambda p: _edit(p, lambda r: r["delegation"][0].update(
        scope="ticket.create")), "delegation[0].scope is not a list of strings"),
    ("a time with no zone", lambda p: _edit(p, lambda r: r.update(
        decisionTime="2026-10-03T12:00:00")), "decisionTime is not an RFC 3339 time with a zone"),
    ("a date for a time", lambda p: _edit(p, lambda r: r.update(decisionTime="2026-10-03")),
     "decisionTime is not an RFC 3339 time"),
    ("an impossible time", lambda p: _edit(p, lambda r: r.update(
        decisionTime="2026-13-03T12:00:00Z")), "decisionTime is not a valid time"),
    ("a boolean for an age", lambda p: _edit(p, lambda r: r["authorityEvidence"].update(
        evidenceAgeSeconds=True)), "evidenceAgeSeconds is not a finite number"),
    ("no limit", lambda p: _edit(p, lambda r: r["authorityEvidence"].pop("maxAgeSeconds")),
     "neither maxAgeSeconds nor freshnessLimitSeconds"),
    ("an empty chain", lambda p: _edit(p, lambda r: r.update(delegation=[])),
     "delegation is not a non-empty list"),
    ("a hop that is a list", lambda p: _edit(p, lambda r: r.update(delegation=[["grant-1"]])),
     "delegation[0] is not an object"),
    ("a revocation that is a string", lambda p: _edit(p, lambda r: r["authorityEvidence"].update(
        revokedGrants=["grant-1"])), "authorityEvidence.revokedGrants[0] is not an object"),
    ("revocations that are an object", lambda p: _edit(p, lambda r: r["authorityEvidence"].update(
        revokedGrants={})), "revokedGrants is not a list"),
    ("an evidence list", lambda p: _edit(p, lambda r: r.update(authorityEvidence=[])),
     "authorityEvidence is not an object"),
    ("a tool that is a number", lambda p: _edit(p, lambda r: r["approvedAction"].update(tool=7)),
     "approvedAction.tool is not a string"),
    ("an absolute payload path", lambda p: _edit(p, lambda r: r["dispatch"].update(
        payloadFile=str(p.parent.resolve() / "dispatched.bin"))), "not a path relative to the record"),
    ("a payload path that climbs out", lambda p: _edit(p, lambda r: r["dispatch"].update(
        payloadFile="../dispatched.bin")), "outside the record's directory"),
    ("a payload path that names the directory", lambda p: _edit(p, lambda r: r["dispatch"].update(
        payloadFile=".")), "outside the record's directory"),
    ("no payload path", lambda p: _edit(p, lambda r: r["dispatch"].pop("payloadFile")),
     "dispatch.payloadFile is not a non-empty string"),
    ("a missing payload", lambda p: _edit(p, lambda r: r["dispatch"].update(payloadFile="gone.bin")),
     "dispatch.payloadFile is not a regular file"),
    ("no dispatch", lambda p: _edit(p, lambda r: r.pop("dispatch")), "dispatch is not an object"),
    ("a record that is a directory", lambda p: (p.unlink(), p.mkdir()), "record.json is not a regular file"),
]


@pytest.mark.parametrize(("label", "change", "message"), MALFORMED, ids=[m[0] for m in MALFORMED])
def test_a_malformed_record_is_named_and_never_decided(tmp_path, capsys, label, change, message):
    path = _case(tmp_path)
    change(path)
    with pytest.raises(ad.RecordError) as raised:
        ad.judge(path)
    assert message in str(raised.value)
    assert ad.main([str(path), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "not judged" in captured.err


def test_a_record_without_a_contract_is_denied_before_its_shape_is_read(tmp_path):
    path = _case(tmp_path)
    _edit(path, lambda r: (r.pop("contractId"), r.update(delegation="broken")))
    assert ad.judge(path) == ("deny", "contract_id_missing")
    _edit(path, lambda r: r.update(contractId=["not", "a", "string"]))
    assert ad.judge(path) == ("deny", "contract_id_unknown")


def test_a_large_record_is_refused(tmp_path, monkeypatch):
    path = _case(tmp_path)
    monkeypatch.setattr(ad, "MAX_RECORD_BYTES", 10)
    with pytest.raises(ad.RecordError, match="larger than 10 bytes"):
        ad.judge(path)


def test_decide_refuses_a_value_that_is_not_an_object():
    with pytest.raises(ad.RecordError, match="not a JSON object"):
        ad.decide([], b"")


def test_a_corpus_member_that_cannot_be_judged_is_an_error_line(tmp_path):
    root = tmp_path / "corpus"
    shutil.copytree(VECTORS, root)
    (root / "cases" / "allow-direct" / "record.json").write_text("[]", encoding="utf-8")
    first = corpus.lines(root)[0]
    assert first["vector"] == "allow-direct" and first["verdict"] == "error"


# --- the published suite -------------------------------------------------------------------------

def test_every_published_record_is_tied_to_its_signed_outcome():
    report = _report(SUITE)
    assert report["problems"] == []
    assert report["counts"] == {"records": 8, "agreeing": 8, "envelopes": 15, "decisionEnvelopes": 10}
    for row in report["rows"]:
        assert row["agrees"] and row["envelope"]["status"] == "tied", row
        assert row["envelope"]["signer"] == SIGNER
        assert "dispatch.payloadFile bytes = argsDigest" in row["envelope"]["bound"]
    by_name = {Path(r["record"]).parent.name: r for r in report["rows"]}
    allowed = by_name["hosted_allow"]["envelope"]
    assert "delegation[-1].scope = grant.allowedActions" in allowed["bound"]
    refused = by_name["revoke_before_dispatch"]["envelope"]
    assert "delegation[-1].scope" in refused["unsigned"]
    assert {r["reason"] for r in report["rows"] if r["case"] == "stale_authority"} == {"grant_revoked"}


def test_a_signer_the_consumer_did_not_pin_fails_every_record():
    report = _report(SUITE, pins=frozenset({pb.address(pb.KEY)}))
    assert len(report["rows"]) == 8
    assert all(any("is not a pinned signer" in p for p in r["problems"]) for r in report["rows"])


def _envelopes(suite: Path) -> list:
    return _json(suite / "portable-proofs.json")


def _qhash(suite: Path, record: str) -> str:
    return _json(suite / "cases" / record / "record.json")["proofable"]["signedDecision"]["qHash"]


def _break_reader(suite):
    def revoke(r):
        grant = r["delegation"][0]
        r["authorityEvidence"]["revokedGrants"] = [
            {"grantId": grant["grantId"], "revokedAt": grant["notBefore"]}]
    _edit(suite / "cases" / "hosted_allow" / "record.json", revoke)


def _other_case_envelope(suite):
    _edit(suite / "cases" / "hosted_allow" / "record.json", lambda r: r["proofable"][
        "signedDecision"].update(qHash=_qhash(suite, "post_dispatch_revoke-dispatch")))


def _same_case_envelope(suite):
    _edit(suite / "cases" / "stale_authority-replay-2" / "record.json", lambda r: r["proofable"][
        "signedDecision"].update(qHash=_qhash(suite, "stale_authority-replay-1")))


def _publish_twice(suite):
    envelopes = _envelopes(suite)
    envelopes.append(next(e for e in envelopes if e["qHash"] == _qhash(suite, "hosted_allow")))
    _write(suite / "portable-proofs.json", envelopes)


def _flip_outcome(suite):
    _edit(suite / "cases" / "binding_veto" / "record.json",
          lambda r: r["proofable"]["signedDecision"].update(outcome="DENY"))


def _list_outcome(suite):
    _edit(suite / "cases" / "binding_veto" / "record.json",
          lambda r: r["proofable"]["signedDecision"].update(outcome=["ALLOW"]))


def _absolute_payload(suite):
    outside = str((suite / "cases" / "hosted_allow" / "dispatched.bin").resolve())
    _edit(suite / "cases" / "binding_veto" / "record.json",
          lambda r: r["dispatch"].update(payloadFile=outside))


def _record_directory(suite):
    path = suite / "cases" / "binding_veto" / "record.json"
    path.unlink()
    path.mkdir()


def _repeated_member(suite):
    path = suite / "cases" / "binding_veto" / "record.json"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"decisionTime"', '"decisionTime": "2026-11-23T01:05:00Z",\n  '
                                 '"decisionTime"', 1), encoding="utf-8")


def _flip_signature(suite):
    envelopes = _envelopes(suite)
    target = next(e for e in envelopes if e["qHash"] == _qhash(suite, "hosted_allow"))
    raw = bytearray.fromhex(target["signature"][2:])
    raw[5] ^= 0x40
    target["signature"] = "0x" + raw.hex()
    _write(suite / "portable-proofs.json", envelopes)


def _resigned_by_another(suite):
    envelopes = _envelopes(suite)
    qhash = _qhash(suite, "hosted_allow")
    target = next(e for e in envelopes if e["qHash"] == qhash)
    wallet = pb.address(pb.OTHER_KEY)
    target.update(walletAddress=wallet, did=f"did:pkh:eip155:8453:{wallet}")
    pb.seal(target, pb.OTHER_KEY)
    _edit(suite / "cases" / "hosted_allow" / "record.json",
          lambda r: r["proofable"]["signedDecision"].update(qHash=target["qHash"]))
    trace = (suite / "trace.jsonl").read_text(encoding="utf-8").replace(qhash, target["qHash"])
    (suite / "trace.jsonl").write_text(trace, encoding="utf-8")
    _write(suite / "portable-proofs.json", envelopes)


def _payload_changed(suite):
    (suite / "cases" / "hosted_allow" / "dispatched.bin").write_bytes(b"{}")


def _stale_trace_delegation(suite):
    lines = (suite / "trace.jsonl").read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines if line.strip()]
    for entry in entries:
        if entry["case_id"] == "hosted_allow":
            entry["delegation_qHash"] = "0x" + "1" * 64
    (suite / "trace.jsonl").write_text("".join(json.dumps(e) + "\n" for e in entries),
                                       encoding="utf-8")


# (break, the records it must fail, the suite problems it must raise, re-sum SHA256SUMS)
BREAKS = [
    ("the reader disagrees with the signed outcome", _break_reader, {"hosted_allow"}, [], True),
    ("a record names another case's envelope with the same outcome", _other_case_envelope,
     {"hosted_allow", "post_dispatch_revoke-dispatch"}, [], True),
    ("a record names another record's envelope in its own case", _same_case_envelope,
     {"stale_authority-replay-1", "stale_authority-replay-2"}, [], True),
    ("an envelope is published twice", _publish_twice, {"hosted_allow"},
     ["portable-proofs.json: envelope", "portable-proofs.json: 16 envelopes"], True),
    ("a record's outcome differs from its envelope", _flip_outcome, {"binding_veto"}, [], True),
    ("a record's outcome is a list", _list_outcome, {"binding_veto"}, [], True),
    ("a record names an absolute payload path", _absolute_payload, {"binding_veto"}, [], True),
    ("a record.json is a directory", _record_directory, {"binding_veto"},
     ["cases/binding_veto/record.json: not listed"], True),
    ("a record repeats a member", _repeated_member, {"binding_veto"}, [], True),
    ("an envelope's signature is altered", _flip_signature, {"hosted_allow"}, [], True),
    ("an envelope is re-signed by an unpinned key", _resigned_by_another, {"hosted_allow"}, [], True),
    ("a payload is not the signed bytes", _payload_changed, {"hosted_allow"}, [], True),
    ("trace.jsonl names another delegation", _stale_trace_delegation, {"hosted_allow"}, [], True),
    ("a record changed after SHA256SUMS", lambda s: _edit(
        s / "cases" / "hosted_allow" / "record.json", lambda r: None), set(),
     ["cases/hosted_allow/record.json: does not match"], False),
    ("a payload is not listed in SHA256SUMS", lambda s: (s / "SHA256SUMS").write_text("".join(
        line for line in (s / "SHA256SUMS").read_text(encoding="utf-8").splitlines(True)
        if not line.rstrip().endswith("cases/hosted_allow/dispatched.bin")), encoding="utf-8"),
     set(), ["cases/hosted_allow/dispatched.bin: not listed"], False),
]


@pytest.mark.parametrize(("label", "apply", "records", "suite_problems", "resum"), BREAKS,
                         ids=[b[0] for b in BREAKS])
def test_each_break_is_reported_against_what_it_broke(suite, label, apply, records,
                                                       suite_problems, resum):
    apply(suite)
    if resum:
        _resum(suite)
    report = _report(suite)
    assert len(report["rows"]) == 8
    assert set(_failing(report)) == records, _failing(report)
    for prefix in suite_problems:
        assert any(p.startswith(prefix) for p in report["problems"]), report["problems"]
    if not suite_problems:
        assert report["problems"] == []


def test_a_missing_record_is_counted_and_named(suite):
    shutil.rmtree(suite / "cases" / "hosted_allow")
    _resum(suite)
    report = _report(suite)
    assert len(report["rows"]) == 7 and all(r["agrees"] for r in report["rows"])
    assert any(p.startswith("suite: 7 records") for p in report["problems"])
    assert "trace.jsonl: lists cases/hosted_allow/record.json, which the suite does not hold" in (
        report["problems"])


def test_a_record_no_case_lists_is_named(suite):
    shutil.copytree(suite / "cases" / "hosted_allow", suite / "cases" / "extra")
    _resum(suite)
    report = _report(suite, expect=None)
    failing = _failing(report)
    assert "no case in trace.jsonl lists this record" in failing["extra"]
    assert any("also named by" in p for p in failing["hosted_allow"])


def test_unreadable_suite_files_are_named_and_every_record_is_still_read(suite):
    (suite / "manifest.json").write_text("[]", encoding="utf-8")
    (suite / "trace.jsonl").write_text('{"case_id": 1}\nnot json\n', encoding="utf-8")
    (suite / "SHA256SUMS").write_text("zz  manifest.json\n", encoding="utf-8")
    (suite / "portable-proofs.json").write_text("{}", encoding="utf-8")
    report = _report(suite)
    assert len(report["rows"]) == 8 and not any(r["agrees"] for r in report["rows"])
    joined = "\n".join(report["problems"])
    for text in ("manifest.json: holds a JSON list", "trace.jsonl: line 1 is not a case entry",
                 "trace.jsonl: line 2 is not a case entry", "SHA256SUMS: line 1",
                 "portable-proofs.json: portable-proofs.json holds a JSON dict"):
        assert text in joined


def test_missing_suite_files_are_named(suite):
    for name in ("SHA256SUMS", "trace.jsonl"):
        (suite / name).unlink()
    report = _report(suite)
    joined = "\n".join(report["problems"])
    assert "SHA256SUMS: SHA256SUMS is not a regular file" in joined
    assert "trace.jsonl: trace.jsonl is not a regular file" in joined


def test_a_repeated_sums_line_and_a_listed_missing_file_are_named(suite):
    sums = (suite / "SHA256SUMS").read_text(encoding="utf-8")
    first = sums.splitlines(True)[1]
    (suite / "SHA256SUMS").write_text(sums + first + "0" * 64 + "  cases/hosted_allow/x.bin\n",
                                      encoding="utf-8")
    report = _report(suite)
    assert any("is listed more than once" in p for p in report["problems"])


def test_a_trace_case_listing_one_record_twice_is_named(suite):
    lines = (suite / "trace.jsonl").read_text(encoding="utf-8")
    first = lines.splitlines(True)[0]
    (suite / "trace.jsonl").write_text(lines + first, encoding="utf-8")
    _resum(suite)
    report = _report(suite)
    assert "trace.jsonl: cases/hosted_allow/record.json is listed by more than one case" in (
        report["problems"])


# --- signed outcomes the published suite does not carry ------------------------------------------

def _signed_case(tmp_path: Path, content_change=None, record_change=None, name="allow-direct"):
    """A vector case with a signed decision envelope bound to it, under the builder's key."""
    path = _case(tmp_path, name)
    record = _json(path)
    payload = (path.parent / "dispatched.bin").read_bytes()
    decided = ad._ms(ad._time(record["decisionTime"], "t"))
    hops = record["delegation"]
    content = {
        "kind": ad.DECISION_KIND, "outcome": "ALLOW", "reason": None,
        "principal": pb.address(pb.KEY), "agentWallet": pb.address(pb.OTHER_KEY),
        "delegationQHash": hops[-1]["grantId"], "argsDigest": hashlib.sha256(payload).hexdigest(),
        "requestedAtMs": decided,
        "statusReadAtMs": ad._ms(ad._time(record["authorityEvidence"]["observedAt"], "t")),
        "maxStatusAgeMs": record["authorityEvidence"]["maxAgeSeconds"] * 1000,
        "grant": {"qHash": hops[-1]["grantId"], "controllerWallet": pb.address(pb.KEY),
                  "agentWallet": pb.address(pb.OTHER_KEY), "allowedActions": hops[-1]["scope"],
                  "expiresAt": ad._ms(ad._time(hops[-1]["expiresAt"], "t"))},
    }
    if content_change:
        content_change(content)
    envelope = pb.envelope(content, signed_ms=decided)
    hops[0]["grantor"] = f"did:pkh:eip155:8453:{pb.address(pb.KEY)}"
    hops[-1]["grantee"] = f"did:pkh:eip155:8453:{pb.address(pb.OTHER_KEY)}"
    record["proofable"] = {"signedDecision": {"qHash": envelope["qHash"],
                                              "outcome": content["outcome"],
                                              "reason": content["reason"]}}
    if record_change:
        record_change(record)
    _write(path, record)
    envelopes = tmp_path / "envelopes.json"
    _write(envelopes, [envelope])
    return path, envelopes


def _compare(path: Path, envelopes: Path) -> dict:
    found = ad.read_envelopes(envelopes.read_bytes(), frozenset({pb.address(pb.KEY)}))
    return ad.compare([path], found)[0]


def test_a_signed_case_is_tied(tmp_path, capsys):
    path, envelopes = _signed_case(tmp_path)
    row = _compare(path, envelopes)
    assert row["agrees"] and row["envelope"]["status"] == "tied", row
    assert len(row["envelope"]["bound"]) == 14
    code = ad.main([str(path), "--envelopes", str(envelopes), "--signer", pb.address(pb.KEY),
                    "--expect", "1"])
    assert code == 0
    assert capsys.readouterr().out.startswith("1 of 1 records agree; 1 envelopes, 1 of them")


def test_a_step_up_outcome_agrees_with_no_decision(tmp_path):
    path, envelopes = _signed_case(tmp_path, lambda c: c.update(outcome="STEP_UP"))
    row = _compare(path, envelopes)
    assert not row["agrees"]
    assert any("'STEP_UP' is neither ALLOW nor DENY" in p for p in row["problems"])


def test_a_list_for_the_signed_outcome_is_named(tmp_path):
    path, envelopes = _signed_case(tmp_path, lambda c: c.update(outcome=["ALLOW"]),
                                   lambda r: r["proofable"]["signedDecision"].update(outcome="ALLOW"))
    row = _compare(path, envelopes)
    assert not row["agrees"]
    assert "the signed outcome is a JSON list, not a string" in row["problems"]
    assert any("neither ALLOW nor DENY" in p for p in row["problems"])


def test_a_signed_grant_that_differs_from_the_chain_is_named(tmp_path):
    path, envelopes = _signed_case(tmp_path, lambda c: c["grant"].update(
        allowedActions=["ticket.read"], expiresAt=1))
    problems = _compare(path, envelopes)["problems"]
    assert any(p.startswith("delegation[-1].scope gives") for p in problems)
    assert any(p.startswith("delegation[-1].expiresAt gives") for p in problems)


def test_a_statement_of_another_kind_is_not_a_decision(tmp_path):
    path, envelopes = _signed_case(tmp_path, lambda c: c.update(kind="agent-job"))
    problems = _compare(path, envelopes)["problems"]
    assert f"envelope {_json(path)['proofable']['signedDecision']['qHash']} is not an " \
           f"{ad.DECISION_KIND} statement" in problems


def test_a_time_finer_than_a_millisecond_is_not_bound(tmp_path):
    def finer(record):
        record["decisionTime"] = "2026-10-03T12:00:00.0005Z"
        evidence = record["authorityEvidence"]
        evidence["evidenceAgeSeconds"] = (
            ad._time(record["decisionTime"], "t") - ad._time(evidence["observedAt"], "t")
        ).total_seconds()

    path, envelopes = _signed_case(tmp_path, record_change=finer)
    assert ad.judge(path) == ("allow", "authorized")
    problems = _compare(path, envelopes)["problems"]
    assert any(p.startswith("decisionTime gives None") for p in problems)


@pytest.mark.parametrize(("change", "problem"), [
    (lambda r: r.pop("proofable"), "the record carries no proofable.signedDecision"),
    (lambda r: r.update(proofable="signed"), "the record carries no proofable.signedDecision"),
    (lambda r: r["proofable"]["signedDecision"].update(qHash=7),
     "proofable.signedDecision.qHash is not a string"),
    (lambda r: r["proofable"]["signedDecision"].update(qHash="0x" + "2" * 64),
     f"no envelope 0x{'2' * 64} is published"),
])
def test_a_record_with_no_usable_signed_outcome_is_named(tmp_path, change, problem):
    path, envelopes = _signed_case(tmp_path, record_change=change)
    row = _compare(path, envelopes)
    assert not row["agrees"] and problem in row["problems"]


def test_envelope_sets_that_cannot_be_read(tmp_path):
    with pytest.raises(ad.SuiteError, match="not strict JSON"):
        ad.read_envelopes(b"[", PINS)
    with pytest.raises(ad.SuiteError, match="not a list"):
        ad.read_envelopes(b"{}", PINS)
    found = ad.read_envelopes(b'[{"no": "qHash"}, {"qHash": "0x1", "data": {"content": "["}}]', PINS)
    assert found.problems == ["envelopes: envelope 0 has no qHash"]
    assert found.contents["0x1"] is None and not found.verdicts["0x1"]["valid"]


# --- the command line around many records --------------------------------------------------------

def test_many_records_without_envelopes_report_each(tmp_path, capsys):
    good = _case(tmp_path)
    bad = _case(tmp_path, "grant-expired")
    bad.write_text("[]", encoding="utf-8")
    assert ad.main([str(good), str(bad)]) == 1
    out = capsys.readouterr().out
    assert "1 of 2 records agree" in out and f"FAIL {bad}: not judged" in out


def test_the_suite_command_writes_its_summary(tmp_path, capsys):
    summary = tmp_path / "summary.md"
    assert ad.main(["--suite", str(SUITE), "--signer", SIGNER, "--expect", "8",
                    "--freshness-limit", "60", "--summary", str(summary)]) == 0
    assert "8 of 8 records agree" in capsys.readouterr().out
    assert "| cases/hosted_allow/record.json | hosted_allow | allow |" in summary.read_text()


def test_the_suite_command_fails_and_names_each_failure(suite, capsys):
    _flip_outcome(suite)
    _resum(suite)
    summary = suite.parent / "summary.md"
    assert ad.main(["--suite", str(suite), "--signer", SIGNER, "--json",
                    "--summary", str(summary)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and report["counts"]["agreeing"] == 7
    assert "- FAIL cases/binding_veto/record.json: the record says 'DENY'" in summary.read_text()


def test_a_run_short_of_its_expected_count_fails(tmp_path, capsys):
    path, envelopes = _signed_case(tmp_path)
    assert ad.main([str(path), "--envelopes", str(envelopes), "--signer", pb.address(pb.KEY),
                    "--expect", "2"]) == 1
    assert "FAIL run: 1 records, expected 2" in capsys.readouterr().out


def test_an_unreadable_envelope_file_stops_the_run(tmp_path, capsys):
    path, envelopes = _signed_case(tmp_path)
    envelopes.write_text("{}", encoding="utf-8")
    assert ad.main([str(path), "--envelopes", str(envelopes), "--signer", pb.address(pb.KEY)]) == 2
    assert "NOT RUN" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [
    ["--suite", "x", "--signer", SIGNER, "record.json"],
    ["--suite", "x"],
    ["--envelopes", "x", "record.json"],
    ["--signer", "0x12"],
    [],
])
def test_usage_errors(argv):
    with pytest.raises(SystemExit) as stop:
        ad.main(argv)
    assert stop.value.code == 2
