"""A payment record whose members have the wrong type, or are absent on both sides, is never accepted."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify.adapters import payment_mandate as pm

CASES = Path(__file__).resolve().parent / "data" / "payment-mandate" / "cases"
ABSENT = object()


def _judge(name: str, path: str, value: Any) -> tuple[str, str]:
    """The verdict on an accepted case with one member replaced and every digest made to agree with it."""
    record = json.loads((CASES / name / "case.json").read_bytes())
    assert pm.decide(record) == (pm.ACCEPTED, pm.ACCEPT_REASON)
    for one in path.split(" "):
        node, *rest = one.split(".")
        target = record[node]
        for part in rest[:-1]:
            target = target[part]
        if value is ABSENT:
            target.pop(rest[-1], None)
        else:
            target[rest[-1]] = value
    record["mandate"]["digest"] = pm.digest_of(record["mandate"]["terms"])
    for part in ("credential", "receipt"):
        record[part]["mandate_digest"] = record["mandate"]["digest"]
    record["receipt"]["execution_digest"] = pm.digest_of(record["execution"])
    return pm.decide(record)


CARD = "authorized-at-exact-limit"
CHAIN = "x402-exact-evm-settled-once"


@pytest.mark.parametrize("value", ["\u0663", "1_0", "10", 1.9, True, None, ABSENT, [1], 12901])
def test_an_amount_that_is_no_whole_number_is_over_the_limit(value: Any) -> None:
    assert _judge(CARD, "execution.amount_minor", value) == (pm.REJECTED, "amount_over_limit")


@pytest.mark.parametrize("value", ["12900", 12900.0, None, ABSENT, True])
def test_a_limit_that_is_no_whole_number_allows_nothing(value: Any) -> None:
    assert _judge(CARD, "mandate.terms.max_amount_minor", value) == (pm.REJECTED, "amount_over_limit")


@pytest.mark.parametrize("value", ["", None, ABSENT, "later", "2026-W45-1T00:00:00Z", 5])
@pytest.mark.parametrize("path", ["execution.executed_at", "mandate.terms.expires_at"])
def test_a_time_that_names_no_instant_is_not_before_the_expiry(path: str, value: Any) -> None:
    assert _judge(CARD, path, value) == (pm.REJECTED, "mandate_expired")


def test_times_are_compared_as_instants_and_not_as_text() -> None:
    late = "2026-11-29T23:30:00-01:00"  # half an hour after the expiry, and earlier as text
    assert _judge(CARD, "execution.executed_at", late) == (pm.REJECTED, "mandate_expired")
    early = "2026-11-30T00:30:00+01:00"  # half an hour before it, and later as text
    assert _judge(CARD, "execution.executed_at", early) == (pm.ACCEPTED, pm.ACCEPT_REASON)


@pytest.mark.parametrize(("path", "reason"), [
    ("execution.currency mandate.terms.currency", "currency_mismatch"),
    ("execution.merchant mandate.terms.merchant", "merchant_mismatch"),
    ("execution.token_id credential.token_id", "token_not_the_executed_token"),
])
@pytest.mark.parametrize("value", [ABSENT, None, "", 5])
def test_a_member_both_sides_lack_is_no_agreement(path: str, reason: str, value: Any) -> None:
    assert _judge(CARD, path, value) == (pm.REJECTED, reason)


@pytest.mark.parametrize("value", ["tok-0002", [5], [""], {"tok-0002": 1}, 7])
def test_a_list_of_spent_tokens_that_cannot_be_read_shows_nothing_unspent(value: Any) -> None:
    assert _judge(CARD, "credential.consumed_token_ids", value) == (pm.REJECTED, "single_use_token_replayed")


@pytest.mark.parametrize("value", ["0xab", [5], {"0xab": 1}])
def test_a_list_of_spent_nonces_that_cannot_be_read_shows_nothing_unspent(value: Any) -> None:
    assert _judge(CHAIN, "execution.nonces_used_before", value) == (pm.REJECTED, "single_use_token_replayed")


@pytest.mark.parametrize("value", [ABSENT, None, "", 5])
def test_a_settlement_that_names_no_transaction_binds_no_receipt(value: Any) -> None:
    path = "execution.transaction receipt.settlement_response.transaction"
    assert _judge(CHAIN, path, value) == (pm.REJECTED, "receipt_not_bound_to_execution")


@pytest.mark.parametrize("value", [None, 10000, "010000", "9999"])
def test_a_settlement_amount_is_optional_but_never_unreadable(value: Any) -> None:
    path = "receipt.settlement_response.amount"
    assert _judge(CHAIN, path, ABSENT) == (pm.ACCEPTED, pm.ACCEPT_REASON)
    assert _judge(CHAIN, path, value) == (pm.REJECTED, "receipt_not_bound_to_execution")
