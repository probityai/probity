"""The published refund J01 trust packet: its bytes, its selection and the run window it must cover."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from agent_evidence_vectors.run_vectors import ed25519_public_key

from checkout_runner import sandbox_executor as ex
from checkout_runner import sandbox_signer as sg

PACKET = Path(__file__).resolve().parents[1] / "connected" / "interop" / "refund-j01-2026-12-15"
# The public test signer of connected/run_connected.py.
SEED = hashlib.sha256(b"refund-j01-connected test-only handoff signer").digest()
KEY_ID = "runner-handoff-signer-1"
RUN_START = datetime(2026, 12, 15, 14, 0, 0, tzinfo=timezone.utc)
RUN_END = datetime(2026, 12, 16, 22, 0, 0, tzinfo=timezone.utc)
NOT_BEFORE = datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc)
NOT_AFTER = datetime(2026, 12, 18, 0, 0, 0, tzinfo=timezone.utc)
SECOND = timedelta(seconds=1)


def _load(name: str) -> dict:
    return ex.strict_loads((PACKET / "trust" / name).read_bytes())


def _record(at: datetime) -> dict:
    ref = "sha256:" + "0" * 64
    return {
        "schema": sg.ADMISSION, "contract_revision": sg.CONTRACT_REVISION,
        "workflow_id": "wf-refund-193", "admission_issuer": "runner-admission-standin",
        "provider_namespace": "sim-local", "decision_id": "dec-1", "operation_id": "op-1", "approval_ref": "rcpt-1",
        **{name: ref for name in sg.INPUT_REFS},
        "tool": "refund", "arguments": {"payment_id": "pay_A", "amount_minor": 4000, "currency": "EUR"},
        "state": "committed", "committed_at": sg.fmt_ts(at), "valid_until": sg.fmt_ts(at + timedelta(minutes=5)),
    }


def test_manifest_matches_the_raw_bytes() -> None:
    manifest = json.loads((PACKET / "MANIFEST.json").read_text())
    assert [f["path"] for f in manifest["files"]] == ["trust/handoff-evaluation.json", "trust/handoff-issuance.json"]
    for entry in manifest["files"]:
        data = (PACKET / entry["path"]).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (entry["size"], entry["sha256"])


def test_evaluation_accepts_exactly_the_issuance_snapshot() -> None:
    issuance, evaluation = _load("handoff-issuance.json"), _load("handoff-evaluation.json")
    ref = sg.check_trust_snapshot(issuance)
    ex.check_evaluation(evaluation, issuance)
    assert evaluation["accepted_issuance_snapshots"] == [ref]
    assert evaluation["keys"] == issuance["keys"]
    assert issuance["keys"][0]["public_key_hex"] == ed25519_public_key(SEED).hex()
    assert NOT_BEFORE <= sg.parse_ts(evaluation["selected_at"]) < RUN_START


@pytest.mark.parametrize("at", [NOT_BEFORE, RUN_START, RUN_END, NOT_AFTER - SECOND])
def test_a_handoff_signs_and_verifies_inside_the_window(at: datetime) -> None:
    issuance, record = _load("handoff-issuance.json"), _record(at)
    envelope = sg.sign_handoff(record, issuance, KEY_ID, SEED, at)
    assert sg.verify_envelope(sg.HANDOFF, envelope, record, issuance)["issued_at"] == sg.fmt_ts(at)


@pytest.mark.parametrize("at", [NOT_BEFORE - SECOND, NOT_AFTER])
def test_a_handoff_is_refused_outside_the_window(at: datetime) -> None:
    with pytest.raises(sg.SignerRefusal) as err:
        sg.sign_handoff(_record(at), _load("handoff-issuance.json"), KEY_ID, SEED, at)
    assert err.value.code == "key-validity"
