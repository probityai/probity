"""The verify report names the key that signed each line, so a caller can hold a claimed actor to it.

``verify_journal`` reports ``signers``: one entry per line, in order, with the key whose signature verified the line,
the pinned root it rests on and, for a session key, the certificate that chains it to that root. ``check_signed_record``
reports the same ``signer`` for one record. The key id is the one the signature check found, never the envelope's
unsigned ``keyid``; a line no accepted key verifies names no signer; a refused signer is still named, and the failures
say why it is refused.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from probity_records import Journal, Signer, verify_journal
from probity_records.authority import Trust, check_signed_record, signer_report
from probity_records.clock import FixedClock, from_datetime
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
    from probity_records.core import sign_envelope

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
