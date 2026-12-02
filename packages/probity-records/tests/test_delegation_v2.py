"""probity-key-delegation/v2: explicit scope members, a half-open window, held to the shared vectors and the spec."""

from __future__ import annotations

import base64
import json
import random
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from probity_records import Journal, Signer, sign_permit, verify_journal, verify_permit
from probity_records import delegation_vectors as dv
from probity_records.authority import Trust
from probity_records.clock import FixedClock, from_datetime
from probity_records.delegation_vectors import CASES, FULL_RANGE_S, check, vectors
from probity_records.signing import (
    DELEGATION_CODES,
    DelegationScope,
    SigningError,
    delegate,
    verify_delegation,
)

PACKAGE = Path(__file__).resolve().parents[1]
SHARED = PACKAGE / "vectors" / "shared" / "delegation.json"
SPEC = PACKAGE / "docs" / "key-delegation.md"
START = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
RECORD = DelegationScope("record", "ours", "tenant-a", 600)


def test_every_vector_judges_as_expected_and_the_shared_file_is_current() -> None:
    rows = vectors()
    assert json.loads(SHARED.read_text()) == json.loads(json.dumps(rows))
    assert check(json.loads(SHARED.read_text())) == []
    assert {code for *_, code in CASES} - {None} == set(DELEGATION_CODES)


def test_the_spec_lists_exactly_the_codes_the_reader_raises_in_its_order() -> None:
    listed = re.findall(
        r"^\| \d+ \| `(delegation_[a-z_]+)` \|", SPEC.read_text(), re.MULTILINE
    )
    assert tuple(listed) == DELEGATION_CODES


def test_a_round_trip_returns_the_scope_the_root_certified() -> None:
    root = Signer.generate()
    key = delegate(
        root, DelegationScope("authority", "customer", "acme", 3600), now=START
    )
    body = key.certificate["body"]
    assert body["format"] == "probity-key-delegation/v2"
    assert {k: body[k] for k in ("custody", "hierarchy", "tenant", "windowS")} == {
        "custody": "customer",
        "hierarchy": "authority",
        "tenant": "acme",
        "windowS": 3600,
    }
    d = verify_delegation(key.certificate, [root.public])
    assert d.scope == DelegationScope("authority", "customer", "acme", 3600)
    assert d.scope.members() == {
        "custody": "customer",
        "hierarchy": "authority",
        "tenant": "acme",
        "windowS": 3600,
    }
    assert d.session_key_id == key.key_id and d.root_key_id == root.key_id


def test_the_window_is_half_open() -> None:
    root = Signer.generate()
    d = verify_delegation(delegate(root, RECORD, now=START).certificate, [root.public])
    assert d.covers("2026-11-23T12:00:00.000000Z")
    assert d.covers("2026-11-23T12:09:59.999999Z")
    assert not d.covers("2026-11-23T12:10:00.000000Z")
    assert not d.covers("2026-11-23T11:59:59.999999Z")
    assert not d.covers("not a time")


def test_the_root_never_certifies_a_window_longer_than_declared_or_an_empty_one() -> (
    None
):
    root = Signer.generate()
    with pytest.raises(SigningError):
        delegate(root, RECORD, now=START, lifetime=timedelta(seconds=601))
    with pytest.raises(SigningError):
        delegate(root, RECORD, now=START, lifetime=timedelta(0))
    shorter = delegate(root, RECORD, now=START, lifetime=timedelta(seconds=60))
    assert shorter.certificate["body"]["notAfter"] == "2026-11-23T12:01:00.000000Z"


@pytest.mark.parametrize(
    ("scope", "code"),
    [
        (
            ("record", "customer", "acme", 600),
            "delegation_record_root_customer_custody",
        ),
        (("witness", "ours", "acme", 600), "delegation_hierarchy_invalid"),
        (("record", "tenant", "acme", 600), "delegation_custody_invalid"),
        (("record", "ours", "", 600), "delegation_tenant_invalid"),
        (("record", "ours", "acme", 0), "delegation_window_invalid"),
        (("record", "ours", "acme", True), "delegation_window_invalid"),
    ],
)
def test_a_scope_no_root_may_certify_cannot_be_built(scope: tuple, code: str) -> None:
    with pytest.raises(ValueError, match=f"^{code}$"):
        DelegationScope(*scope)


FIRST_INSTANT = datetime(1, 1, 1, tzinfo=UTC)


def _at(instant: datetime) -> str:
    return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")


def test_a_window_over_the_whole_timestamp_range_is_held_to_the_microsecond() -> None:
    # limits-integer-time: the whole range a timestamp spells is 315537897599 s, far past 2**53 microseconds
    root = Signer.generate()
    whole = DelegationScope("record", "ours", "tenant-a", FULL_RANGE_S)
    d = verify_delegation(delegate(root, whole, now=FIRST_INSTANT).certificate, [root.public])
    assert (d.not_before, d.not_after) == ("0001-01-01T00:00:00.000000Z", "9999-12-31T23:59:59.000000Z")
    assert d.covers("0001-01-01T00:00:00Z") and d.covers("9999-12-31T23:59:58.999999Z")
    assert not d.covers("9999-12-31T23:59:59Z") and not d.covers("0001-01-01T00:00:00+00:01")
    with pytest.raises(SigningError, match="at most its declared window"):
        delegate(root, whole, now=FIRST_INSTANT, lifetime=timedelta(seconds=FULL_RANGE_S, microseconds=1))
    widest = DelegationScope("record", "ours", "tenant-a", 2**53 - 1)
    lifetime = timedelta(seconds=FULL_RANGE_S)
    assert verify_delegation(delegate(root, widest, now=FIRST_INSTANT, lifetime=lifetime).certificate,
                             [root.public]).covers("5000-01-01T00:00:00Z")  # fmt: skip
    with pytest.raises(SigningError, match="ends after the last instant"):
        delegate(root, widest, now=datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC), lifetime=timedelta(seconds=1))


TS_DELEGATION = PACKAGE.parents[1] / "node" / "probity-records-verify" / "src" / "delegation.ts"
TS_JUDGE = """import { readFileSync, writeFileSync } from "node:fs";
import { covers, verifyDelegation } from %s;
const [cases, out] = process.argv.slice(2);
writeFileSync(out, JSON.stringify(JSON.parse(readFileSync(cases, "utf8")).map((c: any) => {
  try {
    const d = verifyDelegation(c.certificate, c.roots.map((r: string) => Buffer.from(r, "base64")));
    return { accepted: c.instants.map((at: string) => covers(d, at)) };
  } catch (e) { return { refused: (e as Error).message }; }
})));
"""


def _window_cases(seed: int, count: int) -> list[dict[str, Any]]:
    """Certificates whose window is its declared length, one microsecond short of it or one past it, at any length
    from 1 s to the whole range and any start the range leaves room for, with the instants at both edges."""
    rng = random.Random(seed)
    last_us = FULL_RANGE_S * 10**6
    root = base64.b64encode(dv.ROOT.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    cases = []
    while len(cases) < count:
        window_s = rng.choice([rng.randint(1, 600), rng.randint(1, 2**32), rng.randint(1, FULL_RANGE_S)])
        span_us = window_s * 10**6 + rng.choice([-1, 0, 1])
        if span_us > last_us:
            continue
        start = FIRST_INSTANT + timedelta(microseconds=rng.randint(0, last_us - span_us))
        instants = [_at(start + timedelta(microseconds=k)) for k in (0, span_us - 1, span_us)]
        cert = dv.signed(dv.body(notBefore=instants[0], notAfter=instants[2], windowS=window_s))
        cases.append({"certificate": cert, "instants": instants, "roots": [root]})
    return cases


def _python_verdict(case: dict[str, Any]) -> dict[str, Any]:
    try:
        d = verify_delegation(case["certificate"], [dv.ROOT.public_key()])
    except ValueError as exc:
        return {"refused": str(exc)}
    return {"accepted": [d.covers(at) for at in case["instants"]]}


def test_both_readers_judge_every_window_at_its_declared_length_alike(tmp_path: Path) -> None:
    # second-reader: the TypeScript twin compares the same windows in whole microseconds (bigint), as Python does
    cases = _window_cases(20261201, 400)
    want = [_python_verdict(c) for c in cases]
    assert {"refused": "delegation_window_exceeds_declared"} in want and {"accepted": [True, True, False]} in want
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    (tmp_path / "judge.ts").write_text(TS_JUDGE % json.dumps(TS_DELEGATION.as_uri()))
    subprocess.run(["node", str(tmp_path / "judge.ts"), str(tmp_path / "cases.json"), str(tmp_path / "ts.json")],
                   check=True, capture_output=True)  # fmt: skip
    got = json.loads((tmp_path / "ts.json").read_text())
    differ = [(c["certificate"]["body"]["windowS"], c["instants"][0], w, g)
              for c, w, g in zip(cases, want, got, strict=True) if w != g]  # fmt: skip
    assert not differ, differ[:5]


def test_a_record_signed_at_the_notafter_instant_is_outside_the_window(
    tmp_path: Path,
) -> None:
    root = Signer.generate()
    key = delegate(root, RECORD, now=START)
    clock = FixedClock(from_datetime(START + timedelta(seconds=600)))
    journal = Journal(tmp_path, key, clock=clock)
    journal.append("https://example.test/t", "s", "0" * 64, {"phase": "note"})
    out = verify_journal(tmp_path, [root.public_pem()], journal.checkpoint())
    assert any(
        "session_key_used_outside_its_certified_window" in f for f in out["failures"]
    )
    inside = tmp_path / "inside"
    early = Journal(
        inside, key, clock=FixedClock(from_datetime(START + timedelta(seconds=599)))
    )
    early.append("https://example.test/t", "s", "0" * 64, {"phase": "note"})
    assert (
        verify_journal(inside, [root.public_pem()], early.checkpoint(), trust=Trust(waive_revocation=True))[
            "verdict"
        ]
        == "PASS"
    )


def test_a_permit_issued_at_notafter_is_refused() -> None:
    root = Signer.generate()
    key = delegate(
        root, DelegationScope("authority", "ours", "tenant-a", 600), now=START
    )
    assert (
        verify_permit(
            sign_permit(
                key, {"issuedAt": "2026-11-23T12:09:59.999999Z", "permitId": "p"}
            ),
            root.public_pem(),
        )
        is not None
    )
    assert (
        verify_permit(
            sign_permit(
                key, {"issuedAt": "2026-11-23T12:10:00.000000Z", "permitId": "p"}
            ),
            root.public_pem(),
        )
        is None
    )


def test_a_v1_certificate_in_a_journal_is_a_failure_named_by_its_format(
    tmp_path: Path,
) -> None:
    rows = {r["id"]: r for r in vectors()}
    (tmp_path / "keys.jsonl").write_text(json.dumps(rows["DG04"]["certificate"]) + "\n")
    root = Signer.generate()
    journal = Journal(tmp_path / "j", root, clock=FixedClock(from_datetime(START)))
    journal.append("https://example.test/t", "s", "0" * 64, {"phase": "note"})
    (tmp_path / "j" / "keys.jsonl").write_text((tmp_path / "keys.jsonl").read_text())
    out = verify_journal(tmp_path / "j", [root.public_pem()], journal.checkpoint())
    assert any(
        f.startswith(
            "keys_line_1:session_key_delegation_invalid:delegation_format_retired"
        )
        for f in out["failures"]
    )
