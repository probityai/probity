"""The verify report names the key that signed each line, so a caller can hold a claimed actor to it.

``verify_journal`` reports ``signers``: one entry per line, in order, with the key whose signature verified the line,
the pinned root it rests on and, for a session key, the certificate that chains it to that root. ``check_signed_record``
reports the same ``signer`` for one record. The key id is the one the signature check found, never the envelope's
unsigned ``keyid``; a line no accepted key verifies names no signer; a refused signer is still named, and the failures
say why it is refused.
"""

from __future__ import annotations

import base64
import itertools
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from probity_records import Journal, Signer, authority, verify_journal
from probity_records import authority_vectors as vectors
from probity_records.authority import Trust, check_signed_record, signer_report
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import pae, sign_envelope
from probity_records.journal import JOURNAL_FILE, KEYS_FILE
from probity_records.signing import DelegationScope, delegate

START = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
CLOCK = FixedClock(from_datetime(START + timedelta(seconds=1)))
RECORD = DelegationScope("record", "ours", "tenant-a", 600)
TYPE = "https://example.test/t"
WAIVED = Trust(waive_revocation=True)


def _note(journal: Journal, i: int) -> None:
    journal.append(TYPE, f"s{i}", "0" * 64, {"phase": "note", "i": i})


def _lines(directory: Path) -> list[bytes]:
    return (directory / JOURNAL_FILE).read_bytes().splitlines()


def _certificates(directory: Path) -> list[Any]:
    return [json.loads(line) for line in (directory / KEYS_FILE).read_bytes().splitlines()]


def _certified(root: Signer, key: Any) -> dict[str, Any]:
    body = key.certificate["body"]
    return {"custody": "ours", "hierarchy": "record", "notAfter": body["notAfter"], "notBefore": body["notBefore"],
            "rootKeyId": root.key_id, "sessionKeyId": key.key_id, "tenant": "tenant-a", "windowS": 600}


def test_a_line_signed_by_a_pinned_key_names_that_key_as_its_own_root(tmp_path: Path) -> None:
    root = Signer.generate()
    journal = Journal(tmp_path, root, clock=CLOCK)
    for i in range(3):
        _note(journal, i)
    report = verify_journal(tmp_path, [root.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert report["verdict"] == "PASS"
    own = {"delegation": None, "keyId": root.key_id, "rootKeyId": root.key_id}
    assert report["signers"] == [{"line": n, "signer": own} for n in (1, 2, 3)]


def test_each_line_names_the_session_key_that_signed_it_and_the_certificate_that_chains_it(tmp_path: Path) -> None:
    root = Signer.generate()
    first = delegate(root, RECORD, now=START)
    second = delegate(root, RECORD, now=START)
    journal = Journal(tmp_path, first, clock=CLOCK)
    _note(journal, 0)
    journal.rotate(second)
    _note(journal, 1)
    journal.rotate(root)  # the root signs a line itself
    _note(journal, 2)
    report = verify_journal(tmp_path, [root.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert report["verdict"] == "PASS", report["failures"]
    assert report["signers"] == [
        {"line": 1, "signer": {"delegation": _certified(root, first), "keyId": first.key_id,
                               "rootKeyId": root.key_id}},
        {"line": 2, "signer": {"delegation": _certified(root, second), "keyId": second.key_id,
                               "rootKeyId": root.key_id}},
        {"line": 3, "signer": {"delegation": None, "keyId": root.key_id, "rootKeyId": root.key_id}},
    ]
    assert first.key_id != second.key_id != root.key_id


def test_a_line_no_accepted_key_verifies_names_no_signer_and_the_list_stays_aligned(tmp_path: Path) -> None:
    root, outsider = Signer.generate(), Signer.generate()
    journal = Journal(tmp_path, root, clock=CLOCK)
    _note(journal, 0)
    journal.rotate(outsider)
    _note(journal, 1)
    journal.rotate(root)
    _note(journal, 2)
    report = verify_journal(tmp_path, [root.public_pem()], trust=WAIVED)
    assert report["verdict"] == "FAIL"
    assert "line_2:signature_unverified" in report["failures"]
    assert [entry["line"] for entry in report["signers"]] == [1, 2, 3]
    assert [entry["signer"] and entry["signer"]["keyId"] for entry in report["signers"]] == [
        root.key_id, None, root.key_id]
    assert len(report["signers"]) == report["records"]


def test_a_line_whose_payload_is_no_statement_still_names_the_key_that_signed_it(tmp_path: Path) -> None:
    root = Signer.generate()
    envelope = sign_envelope(root, b"[1, 2]")
    (tmp_path / JOURNAL_FILE).write_text(json.dumps(envelope) + "\n")
    report = verify_journal(tmp_path, [root.public_pem()], trust=WAIVED)
    assert report["failures"] == ["line_1:record_statement_malformed"]
    assert report["signers"] == [{"line": 1, "signer": {"delegation": None, "keyId": root.key_id,
                                                        "rootKeyId": root.key_id}}]


def test_the_unsigned_keyid_of_an_envelope_names_nobody(tmp_path: Path) -> None:
    root, other = Signer.generate(), Signer.generate()
    journal = Journal(tmp_path, root, clock=CLOCK)
    _note(journal, 0)
    envelope = json.loads(_lines(tmp_path)[0])
    envelope["signatures"][0]["keyid"] = other.key_id  # the claim a forger would write; the signature does not cover it
    (tmp_path / JOURNAL_FILE).write_text(json.dumps(envelope) + "\n")
    report = verify_journal(tmp_path, [root.public_pem(), other.public_pem()], trust=WAIVED)
    assert report["signers"][0]["signer"]["keyId"] == root.key_id
    verdict = check_signed_record(json.dumps(envelope), [root.public_pem(), other.public_pem()], [], WAIVED)
    assert verdict["signer"]["keyId"] == root.key_id


def test_a_refused_signer_is_still_named_and_the_failure_says_why(tmp_path: Path) -> None:
    root = Signer.generate()
    key = delegate(root, RECORD, now=START)
    late = FixedClock(from_datetime(START + timedelta(seconds=600)))  # notAfter: outside the half-open window
    journal = Journal(tmp_path, key, clock=late)
    _note(journal, 0)
    report = verify_journal(tmp_path, [root.public_pem()], trust=WAIVED)
    assert report["failures"] == ["line_1:session_key_used_outside_its_certified_window"]
    assert report["signers"][0]["signer"] == {"delegation": _certified(root, key), "keyId": key.key_id,
                                              "rootKeyId": root.key_id}


def test_the_journal_and_the_per_record_check_name_one_signer_for_every_line(tmp_path: Path) -> None:
    root, outsider = Signer.generate(), Signer.generate()
    key = delegate(root, RECORD, now=START)
    journal = Journal(tmp_path, key, clock=CLOCK)
    _note(journal, 0)
    journal.rotate(root)
    _note(journal, 1)
    journal.rotate(outsider)
    _note(journal, 2)
    report = verify_journal(tmp_path, [root.public_pem()], trust=WAIVED)
    certificates = _certificates(tmp_path)
    per_record = [check_signed_record(line, [root.public_pem()], certificates, WAIVED)["signer"]
                  for line in _lines(tmp_path)]
    assert per_record == [entry["signer"] for entry in report["signers"]]
    assert per_record[2] is None


def test_a_record_refused_before_its_signature_is_read_names_no_signer() -> None:
    root = Signer.generate()
    assert check_signed_record("not json", [root.public_pem()], [], WAIVED)["signer"] is None
    assert check_signed_record(b"{}", [root.public_pem()], [{"body": {}, "sig": ""}], WAIVED)["signer"] is None


def test_signer_report_is_plain_json() -> None:
    root = Signer.generate()
    key = delegate(root, RECORD, now=START)
    from probity_records.signing import verify_session_key

    delegation = verify_session_key(key.certificate, [root.public], "record")
    report = signer_report(key.key_id, delegation)
    assert json.loads(json.dumps(report)) == report
    assert report == {"delegation": _certified(root, key), "keyId": key.key_id, "rootKeyId": root.key_id}
    assert signer_report(root.key_id, None) == {"delegation": None, "keyId": root.key_id, "rootKeyId": root.key_id}


# -- the two readers name one signer whatever the signed payload holds -------------------------------------------------


@pytest.mark.parametrize(("payload", "refusal"), [
    (b"\xff\xfe{}", "jcs_refused:Syntax"),  # not UTF-8
    (b'{"predicate":{},"predicate":{}}', "jcs_refused:DuplicateMember"),
    # main's reader reads under the I-JSON profile, which refuses a magnitude past the double-safe range as
    # UnsafeInteger before any finiteness check (journal refresh spec D13 (b): 10**400 reads the same way)
    (b'{"predicate":{"n":1e400}}', "jcs_refused:UnsafeInteger"),
])
def test_a_signed_payload_that_is_not_admissible_json_names_one_signer_in_both_readers(
        tmp_path: Path, payload: bytes, refusal: str) -> None:
    root = Signer.generate()
    line = json.dumps(sign_envelope(root, payload))
    (tmp_path / JOURNAL_FILE).write_text(line + "\n")
    report = verify_journal(tmp_path, [root.public_pem()], trust=WAIVED)
    verdict = check_signed_record(line, [root.public_pem()], [], WAIVED)
    own = {"delegation": None, "keyId": root.key_id, "rootKeyId": root.key_id}
    assert report["failures"] == [f"line_1:{refusal}"]
    assert report["signers"] == [{"line": 1, "signer": own}]
    assert (verdict["decision"], verdict["problems"], verdict["signer"]) == ("deny", [refusal], own)


def test_a_check_that_raises_after_the_signature_verified_names_one_signer_in_both_readers(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    line = vectors.line(vectors.grant_predicate(vectors.one_grant(), vectors.AT), vectors.AT)
    (tmp_path / JOURNAL_FILE).write_text(line + "\n")

    def raises(*args: Any) -> None:
        raise RuntimeError("a check that raised")

    monkeypatch.setitem(authority.CHECKS, authority.GRANT_ALLOW, raises)
    pinned = [vectors.GATE.public_pem()]
    report = verify_journal(tmp_path, pinned, trust=WAIVED)
    verdict = check_signed_record(line, pinned, [], WAIVED)
    own = {"delegation": None, "keyId": vectors.GATE.key_id, "rootKeyId": vectors.GATE.key_id}
    assert "line_1:record_check_raised:RuntimeError" in report["failures"]
    assert report["signers"] == [{"line": 1, "signer": own}]
    assert (verdict["decision"], verdict["reason"], verdict["signer"]) == (
        "deny", "record_check_raised:RuntimeError", own)


def test_a_refused_certificate_beside_the_record_does_not_hide_its_signer(tmp_path: Path) -> None:
    """A certificate the readers refuse adds no key and is reported, and the key an accepted certificate or a pin
    vouches for is still named: a pinned root, or a session key whose own certificate is valid."""
    root, stranger = Signer.generate(), Signer.generate()
    session = delegate(root, RECORD, now=START)
    refused = {"stranger": delegate(stranger, RECORD, now=START).certificate,  # no pinned root signed it
               "identity": delegate(root, DelegationScope("identity", "ours", "tenant-a", 600), now=START).certificate}
    for signer in (root, session):
        for what, bad in refused.items():
            directory = tmp_path / f"{'root' if signer is root else 'session'}-{what}"
            journal = Journal(directory, signer, clock=CLOCK)
            _note(journal, 0)
            with (directory / KEYS_FILE).open("a") as fh:
                fh.write(json.dumps(bad) + "\n")
            report = verify_journal(directory, [root.public_pem()], trust=WAIVED)
            verdict = check_signed_record(_lines(directory)[0], [root.public_pem()], _certificates(directory), WAIVED)
            named = report["signers"][0]["signer"]
            assert named is not None and named["keyId"] == signer.key_id and named["rootKeyId"] == root.key_id
            assert [f for f in report["failures"] if ":session_key_delegation_invalid:" in f], report["failures"]
            assert (verdict["decision"], verdict["problems"], verdict["signer"]) == (
                "deny", ["record_delegation_invalid"], named)


def test_two_accepted_signatures_name_the_first_key_in_reader_order(tmp_path: Path) -> None:
    """Reader order is the pinned keys in the order given, then the session keys they certify; the order of the
    envelope's signatures never decides, and both readers name the same key."""
    first, second = Signer.generate(), Signer.generate()
    session = delegate(first, RECORD, now=START)
    journal = Journal(tmp_path, session, clock=CLOCK)
    _note(journal, 0)
    signed = json.loads(_lines(tmp_path)[0])
    statement = base64.b64decode(signed["payload"])
    by = {k.key_id: {"keyid": k.key_id, "sig": base64.b64encode(k.sign(pae(signed["payloadType"], statement))).decode()}
          for k in (first, second)}
    by[session.key_id] = signed["signatures"][0]
    certificates = _certificates(tmp_path)

    def both(envelope: dict[str, Any], pinned: list[Signer]) -> dict[str, Any]:
        (tmp_path / JOURNAL_FILE).write_text(json.dumps(envelope) + "\n")
        pems = [k.public_pem() for k in pinned]
        named = verify_journal(tmp_path, pems, trust=WAIVED)["signers"][0]["signer"]
        assert check_signed_record(json.dumps(envelope), pems, certificates, WAIVED)["signer"] == named
        return named

    for order in itertools.permutations(by):
        envelope = {**signed, "signatures": [by[k] for k in order]}
        assert both(envelope, [first, second]) == signer_report(first.key_id, None)
        assert both(envelope, [second, first]) == signer_report(second.key_id, None)
    for order in itertools.permutations((session.key_id, second.key_id)):
        named = both({**signed, "signatures": [by[k] for k in order]}, [first])  # second is pinned by nobody here
        assert (named["keyId"], named["rootKeyId"]) == (session.key_id, first.key_id)


# -- the census of the shared vectors ----------------------------------------------------------------------------------

SHARED = Path(__file__).resolve().parents[1] / "vectors" / "shared"
CENSUS_FILES = ("authority.json", "exceptions.json", "authority_fuzz.json")
CENSUS_MIN_INPUTS = 600
UNNAMED_MAX_SHARE = 0.05


def test_census_of_the_shared_vectors_bounds_the_unnamed_signer_share() -> None:
    """Every committed case names the signer this reader names, an unnamed signer always comes with a refusal, and
    the share of cases no accepted key signed stays small: the files exercise the signer, not its absence."""
    cases = [c for name in CENSUS_FILES for c in json.loads((SHARED / name).read_text(encoding="utf-8"))]
    assert len(cases) >= CENSUS_MIN_INPUTS
    unnamed = 0
    for c in cases:
        found = vectors.judge(c["record"], c["delegations"], c["trust"])
        assert found["signer"] == c["expected"]["signer"], c["id"]
        if found["signer"] is None:
            unnamed += 1
            assert found["problems"], c["id"]
    assert unnamed / len(cases) <= UNNAMED_MAX_SHARE, (unnamed, len(cases))
