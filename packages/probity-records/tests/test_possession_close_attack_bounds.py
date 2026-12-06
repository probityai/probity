"""Attacks on the named bounds, the integer limits, the vector census and a failing stage, in the Python reader.

The memory rows E1 to E8 (nonce reuse inside and just outside the joined interval), L1 to L7 (skew and iat limits),
P1 to P4 (permits) and N1 to N5 (case and separators) live in tests/fixtures/close_attack_memory.json and run in
test_possession_close_attack_memory.py and its TypeScript twin; these cover what a fixture row cannot.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from probity_records import journal, possession
from probity_records.authority import Trust, _iat_problem
from probity_records.identifiers import same_identifier
from probity_records.possession import (
    admit_window,
    check_dpop,
    check_message_signature,
    cnf_for_jwk,
    duplicate_proofs,
    possession_record,
    public_jwk,
    sign_message_signature,
)
from probity_records.records import TOOL_CALL_RECORD

SHARED = Path(__file__).resolve().parents[1] / "vectors" / "shared"
HOLDER = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
JWK = public_jwk(HOLDER)
CNF = cnf_for_jwk(JWK)
URL, BODY, T = "https://gw.example.com/mcp/refund", b'{"amount_cents":100}', 1_795_435_200


def _iso(sec: int) -> str:
    return datetime.fromtimestamp(sec, UTC).isoformat()


def test_a_short_lived_signature_checked_after_its_expires_passes_offline_as_the_docstrings_say() -> None:
    """Named bound: the record carries no ``expires``, so the offline window is the widest any signature of that
    ``created`` has. The online check refuses at ``created + 3`` a signature that lives 3 s; a record that claims a
    check there passes offline. Both docstrings and the CHANGELOG state the bound."""
    fields = sign_message_signature(HOLDER, method="POST", target_uri=URL, body=BODY, authorization="Bearer t",
                                    created=T, ttl_seconds=3, nonce="pop-short-0001")
    args = {"method": "POST", "target_uri": URL, "body": BODY, "cnf": CNF, "jwk": JWK}
    good = check_message_signature(list(fields.items()), at=_iso(T + 2), **args)[0]
    assert good is not None and check_message_signature(list(fields.items()), at=_iso(T + 3), **args)[0] is None
    late = {**possession_record(good), "checked": T + 3}
    assert _iat_problem(late, "1970-01-01T00:00:00Z", 120) is None
    assert _iat_problem({**late, "checked": T + 15}, "1970-01-01T00:00:00Z", 120) == "possession_iat_outside_skew"
    assert "short-lived signature checked after its own ``expires`` is not refused offline" in \
        " ".join((admit_window.__doc__ or "").split())
    changelog = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text()
    docs = (Path(__file__).resolve().parents[1] / "docs" / "verified-identities.md").read_text()
    assert "short-lived signature checked after its own `expires` is not refused offline" in " ".join(docs.split())
    assert "not refused offline" in " ".join(changelog.split())


@pytest.mark.parametrize("skew", [-1, -200, 2**53, True, False, 1.5, "120", None])
def test_a_skew_no_window_can_be_built_from_is_refused_by_every_entry(skew: Any) -> None:
    """A negative skew inverts every window and blinds the memory; 2**53 and up has two readings in TypeScript; a
    boolean, a fraction, text or None is no whole number of seconds. Each entry refuses it rather than judge."""
    with pytest.raises(TypeError):
        admit_window("dpop", T, skew)
    with pytest.raises(TypeError):
        admit_window("httpsig", T, skew)  # the pop window ignores the skew, never a skew no reader can hold
    with pytest.raises(TypeError):
        Trust(grant_root_key_ids=frozenset(), possession_skew_seconds=skew)
    with pytest.raises(TypeError):  # the online check holds its skew to the same range (TypeScript has no skew: row S5)
        check_dpop("a.b.c", "POST", URL, _iso(T), expected_jkt=CNF["jkt"], access_token=None, skew=skew)
    spend = {"predicate": {"phase": "authorize", "permitId": "A",
                           "authority": {"possession": {"iat": T, "jkt": "K", "jti": "n", "method": "dpop"}}}}
    with pytest.raises(TypeError):
        duplicate_proofs([(1, spend)], skew=skew)


def test_the_largest_skew_both_readers_hold_is_admitted_everywhere() -> None:
    top = 2**53 - 1
    assert Trust(grant_root_key_ids=frozenset(), possession_skew_seconds=top).possession_skew_seconds == top
    assert admit_window("dpop", 0, top) == (-top, top)
    assert admit_window("httpsig", 0, top) == (-5, 14)


def _lines(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Each line's statement body; a line that is no envelope of a JSON object (a torn or junk line some rows pin, such
    as RV2) is an empty body here, as it is no verified record for either reader."""
    out: list[dict[str, Any]] = []
    for t in row["journal"]:
        try:
            body = json.loads(base64.b64decode(json.loads(t)["payload"]))
        except (ValueError, TypeError, KeyError):
            body = {}
        out.append(body if isinstance(body, dict) else {})
    return out


def test_the_vector_census_agrees_with_the_window_and_the_memory_on_every_row() -> None:
    """Every profile-named record of every journal vector: a record whose ``checked`` lies outside its window carries a
    possession finding on its line, one inside carries no ``possession_iat_outside_skew``; and the memory, re-run on
    the row's own lines, gives exactly the row's replay findings."""
    seen = 0
    for path in sorted(SHARED.glob("*.json")):
        rows = json.loads(path.read_text())
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("journal"), list) or not isinstance(
                    row.get("expected"), dict):
                continue
            failures = [f for f in row["expected"].get("failures", []) if isinstance(f, str)]
            skew = (row.get("trust") or {}).get("possessionSkewSeconds", possession.DEFAULT_SKEW)
            bodies = list(enumerate(_lines(row), 1))
            for n, body in bodies:
                pred = body.get("predicate")
                pred = pred if isinstance(pred, dict) else {}
                record = pred["authority"].get("possession") if isinstance(pred.get("authority"), dict) else None
                if not isinstance(record, dict) or not isinstance(record.get("checked"), int) or not isinstance(record.get("iat"), int):
                    continue
                if pred.get("phase") != "authorize" or pred.get("decision") != "allow":
                    continue
                seen += 1
                lo, hi = admit_window(record["method"], record["iat"], skew)
                mine = [f for f in failures if f.startswith(f"line_{n}:possession_")]
                if lo <= record["checked"] <= hi:
                    assert f"line_{n}:possession_iat_outside_skew" not in mine, (path.name, row["id"], n)
                else:
                    assert mine, (path.name, row["id"], n)
            calls = [(n, b) for n, b in bodies if same_identifier(b.get("predicateType"), TOOL_CALL_RECORD)]
            replays = [f"line_{n}:{code}" for n, code in duplicate_proofs(calls, skew=skew)]
            assert replays == [f for f in failures if "_proof_" in f], (path.name, row["id"])
    assert seen >= 17


def test_a_memory_that_raises_refuses_the_run_never_passes_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dependency failure: a stage of the cross checks that raises (here the memory) is ``record_check_raised``, so a
    run whose replay check could not finish is never PASS. GV45 (an honest record held 60 s) is the run."""
    row = next(r for r in json.loads((SHARED / "grants.json").read_text()) if r["id"] == "GV45")
    (tmp_path / journal.JOURNAL_FILE).write_text("".join(t + "\n" for t in row["journal"]))
    trust = Trust(grant_root_key_ids=frozenset(row["trust"]["grantRootKeyIds"]), waive_revocation=True)
    keys = [k.encode() for k in row["keys"]]
    before = journal.verify_journal(tmp_path, keys, row["checkpoint"], trust=trust)
    assert not [f for f in before["failures"] if "proof" in f or "possession" in f or "raised" in f]

    def broken(*_: Any, **__: Any) -> list[tuple[int, str]]:
        raise RuntimeError("memory unavailable")

    monkeypatch.setattr(journal, "duplicate_proofs", broken)
    report = journal.verify_journal(tmp_path, keys, row["checkpoint"], trust=trust)
    assert "record_check_raised:RuntimeError" in report["failures"]
    assert report["verdict"] != "PASS"
