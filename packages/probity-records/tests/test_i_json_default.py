"""Received bytes are read under the I-JSON profile (RFC 7493) by default, in both twins.

A number whose value has magnitude 2**53 or more has no one reading: RFC 8785 prints it as a double, so 2**53 and
2**53 + 1 have one canonical form and a signature over one would hold for the other. ``admitted_loads`` refuses it,
and a Unicode noncharacter, and the canonical writer and the journal writer refuse to print one. The cases are in
``node/probity-records-verify/test/fixtures/i-json-numbers.json``, which the TypeScript twin's
``i-json-default.test.ts`` reads too.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from probity_records import Journal, Signer
from probity_records.clock import FixedClock
from probity_records.core import (
    JsonRefused,
    admitted_loads,
    canonical,
    canonical_of_received,
)

FIXTURE = Path(__file__).resolve().parents[3] / "node/probity-records-verify/test/fixtures/i-json-numbers.json"
CASES = json.loads(FIXTURE.read_text("utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["raw"] for c in CASES])
def test_received_bytes_are_read_as_i_json(case: dict) -> None:
    raw = case["raw"].encode("utf-8")
    if "refused" in case:
        with pytest.raises(JsonRefused) as caught:
            admitted_loads(raw)
        assert str(caught.value) == case["refused"]
        with pytest.raises(JsonRefused) as caught:
            canonical_of_received(raw)
        assert str(caught.value) == case["refused"]
    else:
        assert canonical_of_received(raw) == case["canonical"].encode("utf-8")


@pytest.mark.parametrize("value", [2**53, -(2**53), 1e16, 9007199254740992.0, 1.5e300, {"a": [1e20]}])
def test_the_writer_refuses_a_number_no_reader_holds(value: object) -> None:
    with pytest.raises(ValueError):
        canonical(value)


def test_bytes_read_with_i_json_off_still_print_no_unsafe_number() -> None:
    raw = b'{"amount":12345678901234567890,"n":1e21}'
    assert admitted_loads(raw, i_json=False) == {"amount": 12345678901234567890, "n": 1e21}
    with pytest.raises(ValueError):
        canonical(admitted_loads(b'{"n":1e21}', i_json=False))


@pytest.mark.parametrize("value", [2**53, 1e16, 9007199254740991.5, "a\uffffb"])
def test_the_journal_writer_refuses_what_the_reader_refuses(tmp_path: Path, value: object) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=FixedClock(1_790_000_000_000_000_000))
    with pytest.raises(ValueError):
        journal.append("https://example.com/predicate", "call", "sha256:" + "00" * 32, {"n": value})
    assert not any(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())


def test_the_journal_signs_no_checkpoint_its_reader_refuses(tmp_path: Path) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=FixedClock(1_790_000_000_000_000_000), run="r\uffff")
    with pytest.raises(ValueError):
        journal.checkpoint()
