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
from agent_evidence_verify import corpus, portable_proof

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

def test_vendored_files_match_their_capture_pins():
    """The pins in SOURCES.json were taken from the published bytes when they were captured."""
    for group, root in (("proofable-2026-11-23", SUITE), ("vectors", VECTORS)):
        files = SOURCES[group]["files"]
        held = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        assert held == set(files)
        for name, pin in files.items():
            raw = (root / name).read_bytes()
            assert (len(raw), hashlib.sha256(raw).hexdigest()) == (pin["bytes"], pin["sha256"])


def test_vendored_suite_files_match_the_publishers_own_sums():
    """Every vendored suite file carries the digest the publisher's SHA256SUMS gives it."""
    sums = dict(reversed(line.split("  ", 1)) for line in
                (SUITE / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if line.strip())
    held = [p for p in SUITE.rglob("*") if p.is_file() and p.name != "SHA256SUMS"]
    assert len(held) == 19
    for path in held:
        name = path.relative_to(SUITE).as_posix()
        assert sums[name] == hashlib.sha256(path.read_bytes()).hexdigest(), name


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
    ("a payload that is a symlink loop", lambda p: (
        (p.parent / "loop.bin").symlink_to("loop.bin"),
        _edit(p, lambda r: r["dispatch"].update(payloadFile="loop.bin"))),
     "dispatch.payloadFile"),
    ("a payload that is a link out of the directory", lambda p: (
        (p.parent / "out.bin").symlink_to(p.parent.parent / "elsewhere.bin"),
        (p.parent.parent / "elsewhere.bin").write_bytes(b"{}"),
        _edit(p, lambda r: r["dispatch"].update(payloadFile="out.bin"))),
     "outside the record's directory"),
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


def test_a_link_that_cannot_be_resolved_is_refused_on_every_python(tmp_path, monkeypatch, capsys):
    """Python 3.11 and 3.12 raise RuntimeError on a symlink loop; 3.13 raises OSError or none."""
    path = _case(tmp_path)

    def loop(self, strict=False):
        raise RuntimeError(f"Symlink loop from {self}")

    monkeypatch.setattr(Path, "resolve", loop)
    with pytest.raises(ad.RecordError, match=r"cannot be resolved \(RuntimeError\)"):
        ad.judge(path)
    assert ad.main([str(path)]) == 2
    assert "not judged" in capsys.readouterr().err


def test_a_file_that_cannot_be_opened_is_refused(tmp_path, monkeypatch):
    path = _case(tmp_path)
    real = Path.open

    def denied(self, *args, **kwargs):
        if self.name == "dispatched.bin":
            raise PermissionError(13, "Permission denied")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied)
    with pytest.raises(ad.RecordError, match=r"dispatch.payloadFile cannot be read \(PermissionError\)"):
        ad.judge(path)


def test_format_checks_refuse_a_trailing_newline(tmp_path):
    path = _case(tmp_path)
    _edit(path, lambda r: r.update(decisionTime=r["decisionTime"] + "\n"))
    with pytest.raises(ad.RecordError, match="decisionTime is not an RFC 3339 time"):
        ad.judge(path)
    envelope = pb.envelope({"kind": ad.DECISION_KIND})
    assert portable_proof.verify(envelope, frozenset({pb.address(pb.KEY)}))["valid"]
    for member in ("signature", "qHash", "walletAddress", "did"):
        broken = dict(envelope, **{member: envelope[member] + "\n"})
        assert not portable_proof.verify(broken, frozenset({pb.address(pb.KEY)}))["valid"], member
    assert portable_proof.normal_address(pb.address(pb.KEY) + "\n") is None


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
    assert report["counts"] == {"records": 8, "agreeing": 8, "envelopes": 15, "decisionEnvelopes": 10,
                                "failedEnvelopes": 0}
    for row in report["rows"]:
        assert row["agrees"] and row["envelope"]["status"] == "tied", row
        assert row["envelope"]["signer"] == SIGNER
        assert "dispatch.payloadFile bytes = argsDigest" in row["envelope"]["bound"]
    by_name = {Path(r["record"]).parent.name: r for r in report["rows"]}
    allowed = by_name["hosted_allow"]["envelope"]
    assert "delegation[-1].scope = grant.allowedActions less grant.deniedActions" in allowed["bound"]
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


# (break, {record it must fail: text its problems must hold}, the suite problems it must raise,
#  re-sum SHA256SUMS)
BREAKS = [
    ("the reader disagrees with the signed outcome", _break_reader,
     {"hosted_allow": "the reader decides deny grant_revoked, the signed outcome is ALLOW"}, [], True),
    ("a record names another case's envelope with the same outcome", _other_case_envelope,
     {"hosted_allow": "approvedAction.payloadSha256 gives",
      "post_dispatch_revoke-dispatch": "is also named by ['cases/hosted_allow/record.json']"}, [], True),
    ("a record names another record's envelope in its own case", _same_case_envelope,
     {"stale_authority-replay-1": "is also named by ['cases/stale_authority-replay-2/record.json']",
      "stale_authority-replay-2": "decisionTime gives"}, [], True),
    ("an envelope is published twice", _publish_twice,
     {"hosted_allow": "is published more than once"},
     ["portable-proofs.json: envelope", "portable-proofs.json: 16 envelopes"], True),
    ("a record's outcome differs from its envelope", _flip_outcome,
     {"binding_veto": "the record says 'DENY' None, the envelope signs 'ALLOW' None"}, [], True),
    ("a record's outcome is a list", _list_outcome,
     {"binding_veto": "proofable.signedDecision.outcome is a JSON list, not a string"}, [], True),
    ("a record names an absolute payload path", _absolute_payload,
     {"binding_veto": "is not a path relative to the record"}, [], True),
    ("a record.json is a directory", _record_directory,
     {"binding_veto": "not judged: record.json is not a regular file"},
     ["cases/binding_veto/record.json: not listed"], True),
    ("a record repeats a member", _repeated_member,
     {"binding_veto": "member 'decisionTime' appears more than once"}, [], True),
    ("an envelope's signature is altered", _flip_signature,
     {"hosted_allow": "no public key recovers from the signature"},
     ["portable-proofs.json: envelope 1 (0x023012ea"], True),
    ("an envelope is re-signed by an unpinned key", _resigned_by_another,
     {"hosted_allow": "is not a pinned signer"}, ["portable-proofs.json: envelope 1 (0x"], True),
    ("a payload is not the signed bytes", _payload_changed,
     {"hosted_allow": "dispatch.payloadFile bytes gives"}, [], True),
    ("trace.jsonl names another delegation", _stale_trace_delegation,
     {"hosted_allow": "trace.jsonl names delegation 0x" + "1" * 64}, [], True),
    ("a record changed after SHA256SUMS", lambda s: _edit(
        s / "cases" / "hosted_allow" / "record.json", lambda r: None), {},
     ["cases/hosted_allow/record.json: does not match"], False),
    ("a payload is not listed in SHA256SUMS", lambda s: (s / "SHA256SUMS").write_text("".join(
        line for line in (s / "SHA256SUMS").read_text(encoding="utf-8").splitlines(True)
        if not line.rstrip().endswith("cases/hosted_allow/dispatched.bin")), encoding="utf-8"),
     {}, ["cases/hosted_allow/dispatched.bin: not listed"], False),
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
    failing = _failing(report)
    assert set(failing) == set(records), failing
    for name, text in records.items():
        assert any(text in p for p in failing[name]), (name, failing[name])
    for prefix in suite_problems:
        assert any(p.startswith(prefix) for p in report["problems"]), report["problems"]
    if not suite_problems:
        assert report["problems"] == []


def _add_case(suite: Path, name: str, change, qhash: str | None = None) -> None:
    """Copy hosted_allow to ``name`` as its own trace case and list it everywhere a publisher would."""
    shutil.copytree(suite / "cases" / "hosted_allow", suite / "cases" / name)
    _edit(suite / "cases" / name / "record.json", change)
    lines = (suite / "trace.jsonl").read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry.update(case_id=name, v1_records=[f"cases/{name}/record.json"],
                 authority_decision_qHashes=[qhash or _qhash(suite, name)])
    (suite / "trace.jsonl").write_text("\n".join([*lines, json.dumps(entry)]) + "\n",
                                       encoding="utf-8")
    with (suite / "SHA256SUMS").open("a", encoding="utf-8") as sums:
        for member in ("record.json", "dispatched.bin"):
            sums.write(f"{'0' * 64}  cases/{name}/{member}\n")
    _resum(suite)


def test_one_signed_message_under_a_second_qhash_ties_neither_record(suite):
    """The qHash covers the did and the signer message does not, and the did's address is read
    without regard to case. So a publisher can re-list one signed decision under a second qHash."""
    envelopes = _envelopes(suite)
    original = next(e for e in envelopes if e["qHash"] == _qhash(suite, "hosted_allow"))
    twin = dict(original, did=original["did"][:-40] + original["did"][-40:].upper())
    twin["qHash"] = portable_proof.qhash(twin)
    assert twin["qHash"] != original["qHash"] and portable_proof.verify(twin, PINS)["valid"]
    _write(suite / "portable-proofs.json", [*envelopes, twin])

    def other_action(record):
        for member in ("approvedAction", "dispatch"):
            record[member].update(tool="run_command", target="agent:other")
        record["proofable"]["signedDecision"]["qHash"] = twin["qHash"]

    _edit(suite / "manifest.json", lambda m: (m["case_coverage"].update(expected=9),
                                              m["portable_proofs"].update(count=16)))
    _add_case(suite, "hosted_allow_2", other_action, twin["qHash"])
    report = _report(suite, expect=9)
    failing = _failing(report)
    assert set(failing) == {"hosted_allow", "hosted_allow_2"}, failing
    for problems in failing.values():
        assert any("is published more than once" in p for p in problems), problems
    assert any("carry one signed message under different qHashes" in p for p in report["problems"])


def test_a_case_directory_linked_out_of_the_suite_is_refused_on_its_row(suite, tmp_path):
    outside = tmp_path / "outside" / "evil"
    shutil.copytree(suite / "cases" / "hosted_allow", outside)
    (suite / "cases" / "evil").symlink_to(outside, target_is_directory=True)
    report = _report(suite)
    failing = _failing(report)
    assert failing["evil"] == [("not judged: the record's directory resolves outside the suite "
                                "directory"), "no case in trace.jsonl lists this record"]
    assert len(report["rows"]) == 9 and sum(r["agrees"] for r in report["rows"]) == 8


def test_a_record_linked_out_of_the_suite_is_refused_on_its_row(suite, tmp_path):
    outside = tmp_path / "elsewhere.json"
    shutil.copy(suite / "cases" / "hosted_allow" / "record.json", outside)
    (suite / "cases" / "hosted_allow" / "record.json").unlink()
    (suite / "cases" / "hosted_allow" / "record.json").symlink_to(outside)
    failing = _failing(_report(suite))
    assert failing["hosted_allow"] == ["not judged: record.json resolves outside the suite directory"]


def test_a_case_directory_that_loops_is_not_a_record(suite):
    (suite / "cases" / "loop").symlink_to("loop", target_is_directory=True)
    report = _report(suite)
    assert len(report["rows"]) == 8 and report["problems"] == []


def test_a_suite_file_that_cannot_be_opened_is_named_and_the_run_completes(suite, monkeypatch):
    real = Path.open

    def denied(self, *args, **kwargs):
        if self.name in ("trace.jsonl", "dispatched.bin") and self.parent.name in (
                "suite", "binding_veto"):
            raise PermissionError(13, "Permission denied")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied)
    report = _report(suite)
    assert len(report["rows"]) == 8 and not any(r["agrees"] for r in report["rows"])
    assert "trace.jsonl: listed in SHA256SUMS, but trace.jsonl cannot be read (PermissionError)" in (
        report["problems"])
    assert "not judged: dispatch.payloadFile cannot be read (PermissionError)" in (
        _failing(report)["binding_veto"])


def test_a_suite_that_is_not_a_directory_is_not_run(tmp_path, capsys):
    with pytest.raises(ad.SuiteError, match="is not a directory"):
        ad.read_suite(tmp_path / "absent", PINS, 8)
    assert ad.main(["--suite", str(tmp_path / "absent"), "--signer", SIGNER, "--expect", "8"]) == 2
    assert "NOT RUN" in capsys.readouterr().err


def test_a_suite_with_no_records_never_passes(tmp_path, capsys):
    empty = tmp_path / "empty"
    (empty / "cases").mkdir(parents=True)
    _write(empty / "manifest.json", {"case_coverage": {"expected": 0},
                                     "portable_proofs": {"count": 0}})
    _write(empty / "portable-proofs.json", [])
    (empty / "trace.jsonl").write_text("", encoding="utf-8")
    _resum_all(empty)
    report = ad.read_suite(empty, PINS, 0)
    assert report["rows"] == [] and "suite: holds no cases/*/record.json" in report["problems"]
    assert ad.main(["--suite", str(empty), "--signer", SIGNER, "--expect", "0"]) == 1
    capsys.readouterr()


def _resum_all(suite: Path) -> None:
    names = sorted(p.relative_to(suite).as_posix() for p in suite.rglob("*")
                   if p.is_file() and p.name != "SHA256SUMS")
    (suite / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((suite / n).read_bytes()).hexdigest()}  {n}\n" for n in names),
        encoding="utf-8")


@pytest.mark.parametrize(("member", "value", "problem"), [
    ("case_coverage", {"expected": True}, "manifest.json: case_coverage.expected is True, not an integer"),
    ("case_coverage", {"expected": "8"}, "manifest.json: case_coverage.expected is '8', not an integer"),
    ("portable_proofs", {"count": True}, "portable-proofs.json: 15 envelopes, manifest.json declares True"),
])
def test_a_declared_count_must_be_an_integer(suite, member, value, problem):
    _edit(suite / "manifest.json", lambda m: m.update({member: value}))
    _resum(suite)
    assert problem in _report(suite)["problems"]


@pytest.mark.parametrize(("change", "problem"), [
    (lambda e: e.update(authority_decision_qHashes="0x" + "a" * 64), "line 1 is not a case entry"),
    (lambda e: e.update(authority_decision_qHashes={"0x": 1}), "line 1 is not a case entry"),
    (lambda e: e.update(v1_records="cases/hosted_allow/record.json"), "line 1 is not a case entry"),
    (lambda e: e.pop("delegation_qHash"),
     "line 1 lists records but its delegation_qHash is None, not a string"),
])
def test_a_trace_entry_of_the_wrong_shape_is_named(suite, change, problem):
    lines = (suite / "trace.jsonl").read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    change(first)
    (suite / "trace.jsonl").write_text("\n".join([json.dumps(first), *lines[1:]]) + "\n",
                                       encoding="utf-8")
    _resum(suite)
    report = _report(suite)
    assert f"trace.jsonl: {problem}" in report["problems"]
    assert "hosted_allow" in _failing(report)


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


def test_a_repeated_sums_line_is_named(suite):
    """A listed file the reader does not read (the suite's README.md, its scripts) is not checked."""
    sums = (suite / "SHA256SUMS").read_text(encoding="utf-8")
    first = sums.splitlines(True)[1]
    (suite / "SHA256SUMS").write_text(sums + first, encoding="utf-8")
    report = _report(suite)
    assert report["problems"] == ["SHA256SUMS: manifest.json is listed more than once"]


def test_a_trace_case_listing_one_record_twice_is_named(suite):
    lines = (suite / "trace.jsonl").read_text(encoding="utf-8")
    first = lines.splitlines(True)[0]
    (suite / "trace.jsonl").write_text(lines + first, encoding="utf-8")
    _resum(suite)
    report = _report(suite)
    assert "trace.jsonl: cases/hosted_allow/record.json is listed by more than one case" in (
        report["problems"])


# --- signed outcomes the published suite does not carry ------------------------------------------

def _signed_case(tmp_path: Path, content_change=None, record_change=None, name="allow-direct",
                 signed_shift: int = 0):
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
    envelope = pb.envelope(content, signed_ms=decided + signed_shift)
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
    assert capsys.readouterr().out.startswith(
        "1 of 1 records agree; 1 envelopes checked, 0 failed, against the pinned signers; "
        "1 of the 1 are authority decisions\n")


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


OTHER = "0x" + "7" * 40


@pytest.mark.parametrize(("change", "shift", "problem"), [
    (None, 1, "decisionTime gives {decided}, the signed signedTimestamp is {shifted}"),
    (lambda c: c.update(requestedAtMs=c["requestedAtMs"] + 1), 0,
     "decisionTime gives {decided}, the signed requestedAtMs is {shifted}"),
    (lambda c: c.update(argsDigest="0" * 64), 0, "approvedAction.payloadSha256 gives"),
    (lambda c: c.update(statusReadAtMs=c["statusReadAtMs"] + 1), 0,
     "authorityEvidence.observedAt gives"),
    (lambda c: c.update(maxStatusAgeMs=c["maxStatusAgeMs"] + 1), 0, "freshness limit (ms) gives"),
    (lambda c: c.update(delegationQHash="grant-other"), 0,
     "the signed delegationQHash is 'grant-other'"),
    (lambda c: c.update(principal=OTHER), 0, f"the signed principal is '{OTHER}'"),
    (lambda c: c.update(agentWallet=OTHER), 0, f"the signed agentWallet is '{OTHER}'"),
    (lambda c: c["grant"].update(qHash="grant-other"), 0, "the signed grant.qHash is 'grant-other'"),
    (lambda c: c["grant"].update(controllerWallet=OTHER), 0,
     f"the signed grant.controllerWallet is '{OTHER}'"),
    (lambda c: c["grant"].update(agentWallet=OTHER), 0, f"the signed grant.agentWallet is '{OTHER}'"),
    (lambda c: c["grant"].update(expiresAt=c["grant"]["expiresAt"] + 1), 0,
     "delegation[-1].expiresAt gives"),
    (lambda c: c["grant"].update(deniedActions=c["grant"]["allowedActions"][:1]), 0,
     "delegation[-1].scope gives"),
    (lambda c: c["grant"].update(deniedActions="none"), 0, "delegation[-1].scope gives"),
], ids=["signedTimestamp", "requestedAtMs", "argsDigest", "statusReadAtMs", "maxStatusAgeMs",
        "delegationQHash", "principal", "agentWallet", "grant.qHash", "grant.controllerWallet",
        "grant.agentWallet", "grant.expiresAt", "grant.deniedActions", "grant.deniedActions-type"])
def test_each_binding_alone_breaks_the_tie(tmp_path, change, shift, problem):
    path, envelopes = _signed_case(tmp_path, change, signed_shift=shift)
    decided = ad._ms(ad._time(_json(path)["decisionTime"], "t"))
    row = _compare(path, envelopes)
    assert not row["agrees"] and row["envelope"]["status"] == "not_tied"
    # argsDigest is bound twice: to the approved digest and to the dispatched bytes.
    unbound = 2 if problem.startswith("approvedAction.payloadSha256") else 1
    assert len(row["problems"]) == unbound, row["problems"]
    assert problem.format(decided=decided, shifted=decided + 1) in row["problems"][0]
    assert len(row["envelope"]["bound"]) == 14 - unbound


def test_a_grant_that_denies_an_action_the_chain_does_not_hold_still_ties(tmp_path):
    path, envelopes = _signed_case(tmp_path, lambda c: c["grant"].update(
        allowedActions=[*c["grant"]["allowedActions"], "ticket.delete"],
        deniedActions=["ticket.delete"]))
    assert _compare(path, envelopes)["agrees"]


@pytest.mark.parametrize(("hops", "granted", "extra"), [
    (1, True, []),
    (1, False, ["delegation[-1].scope", "delegation[-1].expiresAt"]),
    (2, True, ["delegation[0].grantId", "delegation[0].grantee", "delegation[0].scope",
               "delegation[0].expiresAt"]),
    (2, False, ["delegation[0].grantId", "delegation[0].grantee", "delegation[0].scope",
                "delegation[0].expiresAt", "delegation[-1].scope", "delegation[-1].expiresAt",
                "delegation[-1].grantor"]),
    (3, True, ["delegation[0].grantId", "delegation[0].grantee", "delegation[0].scope",
               "delegation[0].expiresAt", "delegation[1:-1] (every member)"]),
])
def test_the_unsigned_members_name_every_unbound_hop_member(hops, granted, extra):
    always = ["contractId", "authorityEvidence.evidenceAgeSeconds", "authorityEvidence.revokedGrants",
              "delegation[*].notBefore", "approvedAction.tool", "approvedAction.target",
              "dispatch.tool", "dispatch.target"]
    assert ad.unsigned_members(hops, granted) == always + extra


def test_a_two_hop_record_lists_its_first_hop_as_unsigned(tmp_path):
    def two_hops(record):
        first = dict(record["delegation"][0], grantId="grant-0")
        record["delegation"].insert(0, first)

    path, envelopes = _signed_case(tmp_path, record_change=two_hops)
    row = _compare(path, envelopes)
    assert row["agrees"], row["problems"]
    assert "delegation[0].grantee" in row["envelope"]["unsigned"]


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
    assert found.problems[0] == "envelopes: envelope 0 has no qHash"
    assert found.problems[1].startswith("envelopes: envelope 1 (0x1) fails its checks: ")
    assert "data.content is not a JSON statement (RecordError)" in found.problems[1]
    assert len(found.problems) == 2 and found.failed == 2
    assert found.contents["0x1"] is None and not found.verdicts["0x1"]["valid"]


# --- every envelope the run reads is judged -------------------------------------------------------

# Envelopes of the vendored suite that no record names: two agent-job statements and one authority
# decision. Their signatures are checked like every other envelope's, so a failure fails the run.
UNNAMED = {"agent-job 0": 0, "agent-job 12": 12, "authority decision 5": 5}


def _flip_signature_digit(envelope: dict) -> None:
    raw = bytearray.fromhex(envelope["signature"][2:])
    raw[5] ^= 0x40
    envelope["signature"] = "0x" + raw.hex()


def _alter_owner(envelope: dict) -> None:
    owner = envelope["data"]["owner"]
    envelope["data"]["owner"] = owner[:-1] + ("1" if owner[-1] == "0" else "0")


ALTERATIONS = {"signature": _flip_signature_digit, "data": _alter_owner}


def _alter(suite: Path, index: int, change) -> str:
    """Change envelope ``index`` of the suite copy, re-sum every digest, and return its qHash."""
    envelopes = _envelopes(suite)
    change(envelopes[index])
    _write(suite / "portable-proofs.json", envelopes)
    _resum(suite)
    return envelopes[index]["qHash"]


def _run_suite(suite: Path, capsys) -> tuple[int, str]:
    code = ad.main(["--suite", str(suite), "--signer", SIGNER, "--expect", "8",
                    "--freshness-limit", "60"])
    return code, capsys.readouterr().out


def test_the_unaltered_suite_passes_and_counts_every_envelope(capsys):
    code, out = _run_suite(SUITE, capsys)
    assert code == 0, out
    assert out.startswith("8 of 8 records agree; 15 envelopes checked, 0 failed, against the "
                          "pinned signers; 10 of the 15 are authority decisions\n")
    assert _report(SUITE)["counts"]["failedEnvelopes"] == 0


@pytest.mark.parametrize("alteration", sorted(ALTERATIONS))
@pytest.mark.parametrize("which", sorted(UNNAMED))
def test_an_altered_envelope_no_record_names_fails_the_run(suite, capsys, which, alteration):
    qhash = _alter(suite, UNNAMED[which], ALTERATIONS[alteration])
    report = _report(suite)
    # Every record still agrees: the failure is the envelope's own, reported against its file.
    assert report["counts"]["agreeing"] == 8
    assert report["counts"]["failedEnvelopes"] == 1
    named = [p for p in report["problems"] if qhash in p]
    assert named and named[0].startswith(
        f"portable-proofs.json: envelope {UNNAMED[which]} ({qhash}) fails its checks: "), named
    code, out = _run_suite(suite, capsys)
    assert code == 1, out
    assert out.startswith("8 of 8 records agree; 15 envelopes checked, 1 failed,")
    assert f"FAIL portable-proofs.json: envelope {UNNAMED[which]} ({qhash}) fails its checks" in out


@pytest.mark.parametrize("alteration", sorted(ALTERATIONS))
def test_an_altered_envelope_a_record_names_still_fails_the_run(suite, capsys, alteration):
    qhash = _qhash(suite, "hosted_allow")
    index = next(i for i, e in enumerate(_envelopes(suite)) if e["qHash"] == qhash)
    _alter(suite, index, ALTERATIONS[alteration])
    report = _report(suite)
    assert set(_failing(report)) == {"hosted_allow"}
    assert report["counts"]["failedEnvelopes"] == 1
    assert any(p.startswith(f"portable-proofs.json: envelope {index} ({qhash}) fails its checks")
               for p in report["problems"]), report["problems"]
    code, out = _run_suite(suite, capsys)
    assert code == 1
    assert out.startswith("7 of 8 records agree; 15 envelopes checked, 1 failed,")


def test_the_summary_counts_each_failed_envelope(suite, capsys):
    for index in UNNAMED.values():
        _alter(suite, index, _flip_signature_digit)
    summary = suite.parent / "summary.md"
    assert ad.main(["--suite", str(suite), "--signer", SIGNER, "--expect", "8",
                    "--summary", str(summary)]) == 1
    head = "8 of 8 records agree; 15 envelopes checked, 3 failed, against the pinned signers"
    assert capsys.readouterr().out.startswith(head)
    text = summary.read_text(encoding="utf-8")
    assert text.startswith(head)
    assert text.count("- FAIL portable-proofs.json: envelope ") == 3


def test_a_copy_of_an_envelope_under_its_own_qhash_is_checked_too(suite):
    # A second entry under a qHash already read is a repeat, and its own signature is still judged.
    envelopes = _envelopes(suite)
    copy_ = json.loads(json.dumps(envelopes[0]))
    _flip_signature_digit(copy_)
    _write(suite / "portable-proofs.json", [*envelopes, copy_])
    _resum(suite)
    report = _report(suite)
    assert report["counts"]["failedEnvelopes"] == 1
    assert any(p.startswith(f"portable-proofs.json: envelope 15 ({copy_['qHash']}) fails its checks")
               for p in report["problems"]), report["problems"]


def _with_an_unnamed_envelope(tmp_path: Path, change=None) -> tuple[Path, Path, str]:
    """A signed case and a second, valid agent-job envelope that no record names."""
    path, envelopes = _signed_case(tmp_path)
    job = pb.envelope({"kind": "agent-job", "jobId": "job-1", "action": "ticket.update"},
                      signed_ms=1_795_395_900_000)
    if change:
        change(job)
    _write(envelopes, [*_json_list(envelopes), job])
    return path, envelopes, job["qHash"]


def _json_list(path: Path) -> list:
    return json.loads(path.read_text(encoding="utf-8"))


def test_envelopes_given_with_records_are_each_checked(tmp_path, capsys):
    path, envelopes, _ = _with_an_unnamed_envelope(tmp_path)
    argv = [str(path), "--envelopes", str(envelopes), "--signer", pb.address(pb.KEY)]
    assert ad.main(argv) == 0
    assert capsys.readouterr().out.startswith(
        "1 of 1 records agree; 2 envelopes checked, 0 failed, against the pinned signers; "
        "1 of the 2 are authority decisions\n")


@pytest.mark.parametrize("alteration", [_flip_signature_digit,
                                        lambda e: e["data"].update(owner="0x" + "0" * 40)],
                         ids=["signature", "data"])
def test_an_altered_envelope_given_with_records_fails_the_run(tmp_path, capsys, alteration):
    path, envelopes, qhash = _with_an_unnamed_envelope(tmp_path, alteration)
    argv = [str(path), "--envelopes", str(envelopes), "--signer", pb.address(pb.KEY), "--json"]
    assert ad.main(argv) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and report["counts"]["agreeing"] == 1
    assert report["counts"]["failedEnvelopes"] == 1
    assert any(p.startswith(f"envelopes.json: envelope 1 ({qhash}) fails its checks")
               for p in report["problems"]), report["problems"]


# --- the command line around many records --------------------------------------------------------

def test_many_records_without_envelopes_report_each(tmp_path, capsys):
    good = _case(tmp_path)
    bad = _case(tmp_path, "grant-expired")
    bad.write_text("[]", encoding="utf-8")
    assert ad.main([str(good), str(bad)]) == 2
    out = capsys.readouterr().out
    assert "1 of 2 records allowed" in out and f"FAIL {bad}: not judged" in out
    assert "| tied | allowed |" in out


DENIED = VECTORS / "cases" / "grant-expired" / "record.json"
ALLOWED = VECTORS / "cases" / "allow-direct" / "record.json"


@pytest.mark.parametrize("extra", [["--summary", "SUMMARY"], ["--expect", "1"], [str(ALLOWED)],
                                   [str(DENIED)], ["--json", "--summary", "SUMMARY"]],
                         ids=["summary", "expect", "with-an-allow", "two-denies", "json-summary"])
def test_a_deny_without_envelopes_never_exits_0(tmp_path, capsys, extra):
    summary = tmp_path / "summary.md"
    argv = [str(DENIED), *(str(summary) if a == "SUMMARY" else a for a in extra)]
    assert ad.main(argv) == 1
    out = capsys.readouterr().out
    assert "denied grant_expired: the decision time is outside" in out
    if summary.exists():
        assert f"- FAIL {DENIED}: denied grant_expired" in summary.read_text(encoding="utf-8")


def test_allowed_records_without_envelopes_exit_0_with_a_summary(tmp_path, capsys):
    summary = tmp_path / "summary.md"
    assert ad.main([str(ALLOWED), "--summary", str(summary), "--expect", "1"]) == 0
    assert "1 of 1 records allowed" in capsys.readouterr().out
    assert "1 of 1 records allowed" in summary.read_text(encoding="utf-8")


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
    assert ad.main(["--suite", str(suite), "--signer", SIGNER, "--json", "--expect", "8",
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
    ["--suite", "x", "--signer", SIGNER],
    ["--envelopes", "x", "record.json"],
    ["--signer", "0x12"],
    [],
])
def test_usage_errors(argv):
    with pytest.raises(SystemExit) as stop:
        ad.main(argv)
    assert stop.value.code == 2
