"""A field that must match a pattern has to match it whole and in ASCII digits.

``$`` also matches before a final newline and ``\\d`` takes any Unicode decimal digit, so a pattern
written with them accepts a value that its grammar, and every reader in another language, refuses.
"""

from __future__ import annotations

import importlib
import re

import pytest

HEX64 = "ab" * 32
TIME = "2026-11-29T23:30:00Z"
WHOLE_VALUE = [
    ("adapters.observed_effect", "TIMESTAMP_GRAMMAR", TIME),
    ("adapters.payment_mandate", "HEX64", HEX64),
    ("adapters.payment_mandate", "_ADDRESS", "0x" + "ab" * 20),
    ("adapters.payment_mandate", "_NONCE", "0x" + HEX64),
    ("adapters.payment_mandate", "_SIGNATURE", "0x" + "ab" * 65),
    ("adapters.payment_mandate", "_DECIMAL", "10"),
    ("adapters.proof_of_control", "_DIGEST", "sha-256:" + HEX64),
    ("adapters.proof_of_control", "_HEX", "ab"),
    ("decision_record", "_TIME", TIME),
    ("decision_record", "_DIGEST", HEX64),
    ("decision_record", "_STAGE_ID", "stage-1"),
    ("decision_record", "_DECISION_ID", "DR-2026-001"),
    ("decision_record", "_SEALED_AT", TIME),
    ("evmsig", "_ADDRESS", "0x" + "ab" * 20),
    ("evmsig", "_BYTES32", "0x" + HEX64),
    ("evmsig", "_UINT", "10"),
    ("ocsf_decision", "_HEX64", HEX64),
    ("ocsf_decision", "_B64", "YWI="),
    ("ocsf_decision", "_B64URL", "YWI"),
]
ASCII_DIGITS = [
    ("adapters.token_grant_receipt", "_INSTANT", TIME),
    ("authority_dispatch", "_TIME", "2026-11-29T23:30:00.250+01:00"),
    ("dnssec", "_DS_TEXT", "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"),
]


def _module(name: str):
    return importlib.import_module(f"agent_evidence_verify.{name}")


@pytest.mark.parametrize(("module", "name", "value"), WHOLE_VALUE)
def test_a_final_newline_is_refused(module: str, name: str, value: str) -> None:
    pattern = getattr(_module(module), name)
    assert pattern.match(value)
    assert not pattern.match(value + "\n")


def _in_other_digits(value: str) -> list[str]:
    return [value[: m.start()] + chr(0x660 + int(m.group())) + value[m.end() :]
            for m in re.finditer("[0-9]", value)]


@pytest.mark.parametrize(("module", "name", "value"), ASCII_DIGITS)
def test_a_digit_outside_ascii_is_refused(module: str, name: str, value: str) -> None:
    pattern = getattr(_module(module), name)
    assert pattern.fullmatch(value)
    assert [other for other in _in_other_digits(value) if pattern.fullmatch(other)] == []


def test_an_instant_with_a_digit_outside_ascii_is_a_case_error() -> None:
    common = _module("common")
    common._instant(TIME, "at")
    for other in _in_other_digits(TIME):
        with pytest.raises(common.CaseError):
            common._instant(other, "at")


def test_a_type_number_with_a_digit_outside_ascii_is_refused() -> None:
    rrtype = _module("dnssec").rrtype
    assert rrtype("TYPE64") == 64
    for other in ["TYPE6\u0664", "TYPE64\n"]:
        with pytest.raises(ValueError, match="expected a record type"):
            rrtype(other)


@pytest.mark.parametrize("tail", ["00004\u00b2", "00004\u0662", "000042\n", "9" * 5000])
def test_a_record_uid_tail_int_cannot_read_has_no_sequence(tail: str) -> None:
    seq = _module("ocsf_decision")._seq
    assert seq("chain-000042", "chain") == 42
    assert seq("chain-" + tail, "chain") is None


@pytest.mark.parametrize("value", ["9" * 5000, str(2**256), "010", "1\n"])
def test_a_token_amount_past_a_uint256_is_no_amount(value: str) -> None:
    decimal = _module("adapters.payment_mandate")._decimal
    assert decimal(str(2**256 - 1)) == 2**256 - 1
    assert decimal(value) is None


@pytest.mark.parametrize("port", ["9" * 5000, "65536", ""])
def test_a_served_port_past_16_bits_is_no_port(port: str) -> None:
    records = _module("adapters.declared_versus_acted")._records
    event = {"name": "agent.example.com", "svcb": [f"1 . port={port}", "1 . port=00443"]}
    assert [record["port"] for record in records(event, "example.com")] == [None, 443]


def test_a_long_fraction_of_a_second_is_read_to_its_last_digit() -> None:
    instant = _module("decision_record").instant
    whole, digits = TIME[:-1], "0" * 5000 + "1"
    assert instant(f"{whole}.{digits}Z").seconds > instant(f"{whole}.0Z").seconds
    assert instant(f"{whole}.{'0' * 5000}Z").seconds == instant(TIME).seconds


@pytest.mark.parametrize(("literal", "kind"), [
    ("1e" + "9" * 5000, "UNSAFE_INTEGER"),
    ("1e-" + "9" * 5000, "NON_INTEGER"),
    ("9" * 5000, "UNSAFE_INTEGER"),
])
def test_a_number_of_thousands_of_digits_is_a_strict_profile_fault(literal: str, kind: str) -> None:
    reader = _module("execution_evidence")
    with pytest.raises(reader.JSONError) as caught:
        reader.parse_strict(b'{"a":' + literal.encode() + b"}")
    assert caught.value.kind == getattr(reader, kind)
    assert reader.parse_strict(b'{"a":1e' + b"0" * 5000 + b"2}") is not None


def test_a_release_number_of_thousands_of_digits_is_a_later_release() -> None:
    bundle = _module("bundle")
    assert bundle._writes_run_context("1.2." + "9" * 5000)
    assert not bundle._names_verifier_by_id_only("1.2." + "9" * 5000)


@pytest.mark.parametrize("literal", ["-0", "9" * 5000, "9007199254740992", "-" + "9" * 17])
def test_a_credential_number_outside_the_exact_range_has_one_refusal(literal: str) -> None:
    reader = _module("adapters.capability_credential")
    with pytest.raises(reader.Refused) as caught:
        reader._integer(literal)
    assert caught.value.code == "noncanonical_number"
    assert reader._integer("-9007199254740991") == -(2**53 - 1)


def test_an_interpreter_name_ends_where_the_argument_does() -> None:
    interpreter = _module("adapters.done_argv").INTERPRETER
    assert interpreter.match("python3.12")
    assert not interpreter.match("python3.12\n")


@pytest.mark.parametrize("value", ["2026-W45-1T00:00:00Z", "20261102T000000Z", "2026-11-02 00:00:00Z",
                                   "2026-11-02T00:00:00,5Z", "2026-11-02T00:00:00+05:99"])
def test_an_export_time_outside_rfc_3339_is_a_case_error(value: str) -> None:
    read = _module("adapters.idp_log_witness")._instant
    assert read(TIME, "at").year == 2026
    with pytest.raises(_module("common").CaseError):
        read(value, "at")
