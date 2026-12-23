"""settled.transaction is the empty string exactly when settled.amount is 0.

Section 5.9 of draft-gilda-audit-agent-audit-record-04 says the string is empty when the amount is 0
and calls the empty string beside another amount malformed; the corpus reads it both ways. Release 0.14.0 refused the
empty string beside another amount (CS51) and accepted a transaction named beside 0.
tests/data/audit-record-zero-settlement copies member CS57 of corpora/vectors-agent-audit-record of
probityai/agent-evidence-vectors at 6fe07d1004. Its parent CS50 names no transaction, is valid, and
is judged in test_audit_record.py.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify.adapters import _audit_record_reader as reader
from agent_evidence_verify.adapters import audit_record
from test_audit_record import DATA as PUBLISHED_DATA
from test_audit_record import MEMBERS as PUBLISHED_MEMBERS
from test_audit_record import _decide, _decide_bytes, _signed, problems_of

DATA = Path(__file__).parent / "data" / "audit-record-zero-settlement"
MEMBERS = {entry["draftId"]: entry
           for entry in json.loads((DATA / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"]}
TRANSACTION = "0x823dfbc9ed38d0c4d3c907a45d4cad46acde0800ad227bc7a91b7ab5b26d8de2"


def _settled(amount: Any, transaction: Any) -> bytes:
    """CS50 with the settled amount and transaction given, signed by the corpus's test key."""
    envelope = json.loads((PUBLISHED_DATA / PUBLISHED_MEMBERS["CS50"]["file"]).read_bytes())
    statement = json.loads(base64.b64decode(envelope["payload"]))
    entry = next(e for e in statement["predicate"]["evaluation"]["inputs"] if "consumption" in e)
    entry["consumption"]["settled"].update(amount=amount, transaction=transaction)
    return _signed(statement)


def test_the_corpus_member_is_refused() -> None:
    assert sorted(MEMBERS) == ["CS57"]
    found = _decide(MEMBERS["CS57"], DATA)
    assert problems_of(MEMBERS["CS57"], found["checks"][0]) == []
    assert (found["decision"], found["reason"]) == ("contradicted", "consumption-value-invalid")


@pytest.mark.parametrize("amount, transaction, reason", [
    (0, "", "record_conforms"),
    (0, TRANSACTION, "consumption-value-invalid"),
    (0, " ", "consumption-value-invalid"),
    (0, None, "consumption-value-invalid"),
    (1, "", "consumption-value-invalid"),
    (1, TRANSACTION, "record_conforms"),
])
def test_the_amount_decides_whether_a_transaction_is_named(
        amount: int, transaction: Any, reason: str, tmp_path: Path) -> None:
    found = _decide_bytes(_settled(amount, transaction), "envelope", tmp_path)
    assert found["reason"] == reason
    assert found["decision"] == ("supported" if reason == "record_conforms" else "contradicted")


@pytest.mark.parametrize("text", [reader.TEXT_PUBLISHED, reader.TEXT_PROPOSED_05])
@pytest.mark.parametrize("shape, refusal", [
    ("envelope", "consumption-value-invalid"), ("set", "set-record-malformed")])
def test_both_texts_refuse_it_alone_and_in_a_set(shape: str, refusal: str, text: str) -> None:
    trust = json.loads((PUBLISHED_DATA / "MANIFEST.json").read_text(encoding="utf-8"))
    predicate_type = PUBLISHED_MEMBERS["CS50"].get("predicateType")

    def judge(transaction: str) -> dict[str, Any]:
        record = _settled(0, transaction)
        body = b'{"records": [' + record + b"]}" if shape == "set" else record
        return audit_record.judge(body, trust, reader.tree_heads(trust), shape, predicate_type, text)

    assert judge("")["status"] == "pass"
    refused = judge(TRANSACTION)
    assert (refused["status"], refused["first_code"]) == ("fail", refusal)


def test_only_the_new_rule_refuses_the_member(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without the rule CS57 is accepted, as 0.14.0 accepted it, so no other rule hides it."""
    monkeypatch.setattr(reader, "CONSUMPTION_CHECKS", reader.CONSUMPTION_CHECKS - {"transaction-at-zero"})
    assert _decide(MEMBERS["CS57"], DATA)["decision"] == "supported"
