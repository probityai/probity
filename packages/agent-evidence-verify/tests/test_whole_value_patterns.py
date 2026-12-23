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
