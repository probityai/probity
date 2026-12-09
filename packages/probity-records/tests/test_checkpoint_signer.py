"""The journal checkpoint's signer is held to every rule a line's signer is held to, at the checkpoint's own ``at``.

A matching checkpoint is the one statement that rules out truncation: without it a run is never ``PASS``. So a key the
same trust refuses as a line signer (revoked at or before the checkpoint's ``at``, a session key outside its certified
window, a session key whose certifying root is revoked) signs no checkpoint either, and a checkpoint whose ``at`` is
later than the pinned revocation chain's head keeps the run from ``PASS`` (``checkpoint:revocation_not_current``), as a
line's does. Each refusal is reported as ``checkpoint:<the code a line gets>``.

Most cases write three lines, keep two (the third is cut off), and supply a fresh checkpoint over the two, signed by a
key the trust refuses: before this rule the truncated journal was ``PASS`` with ``revocation: checked``. Both readers
are held to it: the TypeScript reader takes the cases of ``checkpoint_rows`` (a fixture this module writes and checks)
and its CLI the b1 bytes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import test_records_authority_probes as t
from probity_records import refusal_codes
from probity_records.authority import Trust, check_signed_record
from probity_records.authority_vectors import (
    AT,
    FRESH,
    GATE,
    GROOT,
    OUTSIDER,
    RLROOT,
    SESSION,
    certificate,
    chain_of,
    entry,
    line,
    predicate,
    revoking,
    shift,
    trust_doc,
    trust_from_doc,
)
from probity_records.journal import JOURNAL_FILE, KEYS_FILE, _line_hash, verify_journal
from probity_records.revocation import RevocationState

NODE_PACKAGE = Path(__file__).resolve().parents[3] / "node" / "probity-records-verify"
CLI = NODE_PACKAGE / "src" / "cli.ts"
FIXTURE = NODE_PACKAGE / "test" / "fixtures" / "checkpoint-signer.json"
LATER = shift(AT, 3600)  # 2026-06-01T01:00:00Z
CUT_PERMIT = "c" * 64  # a permit id is a digest: 64 lower-case hex
REPORT = ("verdict", "records", "verified", "failures", "checkpoint")


def _lines(n: int, signer: Any = GATE, at: str = AT) -> list[bytes]:
    # one distinct call per line (its own args, so its own permit), so no run-level retry rule fires
    preds = [(predicate("no_approval_required", None, args={"amount_cents": 1200 + k, "currency": "USD"}), at)
             for k in range(n)]
    return [x.encode() for x in t._journal_lines(preds, signer)]


def _cp(raw_lines: list[bytes], signer: Any, at: Any = AT, *, drop_at: bool = False, **extra: Any) -> dict:
    members = {"count": len(raw_lines), "head": _line_hash(raw_lines[-1]), **extra}
    if not drop_at:
        members["at"] = at
    return t._checkpoint(raw_lines, signer=signer, predicate=members)


def _write(raw_lines: list[bytes], keys: list[dict] | None = None) -> Path:
    d = t._workdir()
    (d / JOURNAL_FILE).write_bytes(b"".join(x + b"\n" for x in raw_lines))
    if keys is not None:
        (d / KEYS_FILE).write_bytes(b"".join(json.dumps(c, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                                             for c in keys))
    return d


def _chain(*entries: dict) -> RevocationState:
    return RevocationState.from_lists(revoking(*entries), [RLROOT.key_id], list_id="rl")


def _refused(out: dict, code: str) -> None:
    """The checkpoint is refused by ``code`` alone: the lines hold, nothing else fails, and the run is never PASS."""
    assert (out["verdict"], out["failures"], out["checkpoint"]) == ("FAIL", [f"checkpoint:{code}"], "invalid"), out
    assert all(refusal_codes.is_registered(f) for f in out["failures"]), out["failures"]


# -- b: a key the trust refuses as a line signer signs the checkpoint of a truncated journal ----------------------


def test_b0_the_untruncated_journal_with_an_honest_checkpoint_passes() -> None:
    trust = Trust(revocations=RevocationState.from_lists(FRESH, [RLROOT.key_id], list_id="rl"))
    three = _lines(3)
    out = verify_journal(_write(three), t.PEMS, _cp(three, GATE, AT), trust=trust)
    assert (out["verdict"], out["checkpoint"], out["notEstablished"]) == ("PASS", "matches", []), out


def test_b1_a_root_key_revoked_before_the_checkpoint_signs_no_checkpoint() -> None:
    trust = Trust(revocations=_chain(entry("key", GATE.key_id, shift(AT, 60))))
    control = verify_journal(_write(_lines(1, at=LATER)), t.PEMS, trust=trust)
    assert control["failures"] == ["line_1:signer_key_revoked"], control["failures"]
    three = _lines(3)
    _refused(verify_journal(_write(three[:2]), t.PEMS, _cp(three[:2], GATE, LATER), trust=trust), "signer_key_revoked")
    # revocation is as of the statement's own at: a key revoked after the checkpoint was signed signed it
    out = verify_journal(_write(three), t.PEMS, _cp(three, GATE, AT), trust=trust)
    assert (out["verdict"], out["failures"]) == ("PASS", []), out


def test_b1_ts_the_typescript_cli_refuses_the_same_revoked_checkpoint() -> None:
    three = _lines(3)
    doc = trust_doc(lists=revoking(entry("key", GATE.key_id, shift(AT, 60))))
    out = _ts_verify(three[:2], t.PEMS, _cp(three[:2], GATE, LATER), doc)
    assert (out["verdict"], out["failures"], out["checkpoint"]) == (
        "FAIL", ["checkpoint:signer_key_revoked"], "invalid"), out


def test_b2_a_session_key_whose_window_ended_signs_no_checkpoint() -> None:
    old = certificate(SESSION, GATE, "2026-05-01T00:00:00Z", "2026-05-01T00:10:00Z")
    trust = Trust(grant_root_key_ids=frozenset({GROOT.key_id}),
                  revocations=RevocationState.from_lists(FRESH, [RLROOT.key_id], list_id="rl"))
    control = check_signed_record(line(predicate("no_approval_required", None), AT, SESSION), t.PEMS, [old], trust)
    assert control["problems"] == ["session_key_used_outside_its_certified_window"], control
    three = _lines(3)
    out = verify_journal(_write(three[:2], [old]), t.PEMS, _cp(three[:2], SESSION, AT), trust=trust)
    _refused(out, "session_key_used_outside_its_certified_window")


def test_b3_a_revoked_session_key_signs_no_checkpoint() -> None:
    cert = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z")
    trust = Trust(grant_root_key_ids=frozenset({GROOT.key_id}),
                  revocations=_chain(entry("key", SESSION.key_id, "2026-05-31T23:56:00Z")))
    control = check_signed_record(line(predicate("no_approval_required", None), AT, SESSION), t.PEMS, [cert], trust)
    assert control["problems"] == ["signer_key_revoked"], control
    three = _lines(3)
    out = verify_journal(_write(three[:2], [cert]), t.PEMS, _cp(three[:2], SESSION, AT), trust=trust)
    _refused(out, "signer_key_revoked")


def test_b4_a_session_key_whose_root_is_revoked_signs_no_checkpoint() -> None:
    cert = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z")
    trust = Trust(grant_root_key_ids=frozenset({GROOT.key_id}),
                  revocations=_chain(entry("key", GATE.key_id, "2026-05-31T23:00:00Z")))
    pems = [GATE.public_pem(), OUTSIDER.public_pem()]
    control = check_signed_record(line(predicate("no_approval_required", None), AT, SESSION), pems, [cert], trust)
    assert control["problems"] == ["signer_root_key_revoked"], control
    three = _lines(3, signer=OUTSIDER)
    out = verify_journal(_write(three[:2], [cert]), pems, _cp(three[:2], SESSION, AT), trust=trust)
    _refused(out, "signer_root_key_revoked")


def test_a_checkpoint_naming_a_revoked_permit_is_refused_as_a_line_naming_it_is() -> None:
    pid = CUT_PERMIT
    trust = Trust(revocations=_chain(entry("permit", pid, shift(AT, -60))))
    two = _lines(2)
    _refused(verify_journal(_write(two), t.PEMS, _cp(two, GATE, AT, permitId=pid), trust=trust), "permit_revoked")


def test_the_custody_of_a_refused_checkpoint_is_never_judged() -> None:
    # A checkpoint whose signer is refused states nothing, its custody included: the refusal is the run's only failure.
    trust = Trust(revocations=_chain(entry("key", GATE.key_id, shift(AT, 60))), key_custody={GATE.key_id: "aws-kms"})
    three = _lines(3)
    cp = _cp(three[:2], GATE, LATER, keyProvenance={"backend": "local"})
    _refused(verify_journal(_write(three[:2]), t.PEMS, cp, trust=trust), "signer_key_revoked")


# -- the checkpoint's at against the pinned chain's head ----------------------------------------------------------


def test_a_checkpoint_later_than_the_chain_head_keeps_the_run_from_pass() -> None:
    head_between = RevocationState.from_lists(chain_of(("2026-01-01T00:00:00Z", []), (shift(AT, 1800), [])),
                                              [RLROOT.key_id], list_id="rl")
    two = _lines(2)
    trust = Trust(revocations=head_between)
    current = verify_journal(_write(two), t.PEMS, _cp(two, GATE, AT), trust=trust)
    assert (current["verdict"], current["notEstablished"]) == ("PASS", []), current
    out = verify_journal(_write(two), t.PEMS, _cp(two, GATE, LATER), trust=trust)
    assert (out["verdict"], out["failures"], out["checkpoint"], out["revocation"], out["notEstablished"]) == (
        "NOT_ESTABLISHED", [], "matches", "checked", ["checkpoint:revocation_not_current"]), out
    assert all(refusal_codes.is_registered(n) for n in out["notEstablished"])


def test_a_checkpoint_under_an_empty_chain_is_not_current() -> None:
    two = _lines(2)
    trust = Trust(revocations=RevocationState.from_lists([], [RLROOT.key_id], list_id="rl"))
    out = verify_journal(_write(two), t.PEMS, _cp(two, GATE, AT), trust=trust)
    assert out["verdict"] == "NOT_ESTABLISHED" and "checkpoint:revocation_not_current" in out["notEstablished"], out


# -- a checkpoint whose at is no instant: no signer rule can be judged at it -----------------------------------------

ODD_AT = [None, 7, True, [], {}, "", "2026-06-01T00:00:00", "2026-06-01T00:00:60Z", "2026-06-01t00:00:00Z",
          "2026-06-01T00:00:00+24:00", "２026-06-01T00:00:00Z", "2026-06-01T00:00:00.0000001Z"]
TRUSTS = {
    # the signer is in the pinned list, so a revocation check at a non-instant would raise without the grammar check
    "pinned-signer-listed": lambda: Trust(revocations=_chain(entry("key", GATE.key_id, shift(AT, 60)))),
    "pinned": lambda: Trust(revocations=RevocationState.from_lists(FRESH, [RLROOT.key_id], list_id="rl")),
    "waived": lambda: Trust(waive_revocation=True),
    "none": lambda: None,
}


@pytest.mark.parametrize("trust", sorted(TRUSTS))
@pytest.mark.parametrize("at", [*ODD_AT, "absent"], ids=[repr(x) for x in [*ODD_AT, "absent"]])
def test_a_checkpoint_whose_at_is_no_instant_is_refused_never_a_raise(at: Any, trust: str) -> None:
    two = _lines(2)
    cp = _cp(two, GATE, drop_at=True) if at == "absent" else _cp(two, GATE, at)
    _refused(verify_journal(_write(two), t.PEMS, cp, trust=TRUSTS[trust]()), "grant_use_time_invalid")


# -- the registry: a refusal located at the checkpoint names the code a line gets -----------------------------------


@pytest.mark.parametrize("code", ["signer_key_revoked", "signer_root_key_revoked", "permit_revoked",
                                  "session_key_used_outside_its_certified_window", "grant_use_time_invalid",
                                  "revocation_not_current"])
def test_a_refusal_located_at_the_checkpoint_is_its_registered_code(code: str) -> None:
    assert refusal_codes.code_of(f"checkpoint:{code}") == code and refusal_codes.is_registered(f"checkpoint:{code}")


# -- both readers: the fixture the TypeScript reader is held to ----------------------------------------------------


def _row(rid: str, description: str, raw_lines: list[bytes], cp: dict, doc: dict[str, Any]) -> dict[str, Any]:
    full = verify_journal(_write(raw_lines), t.PEMS, cp, trust=trust_from_doc(doc))
    return {"id": rid, "description": description, "journal": [x.decode() for x in raw_lines],
            "keys": [p.decode() for p in t.PEMS], "checkpoint": cp, "trust": doc,
            "expected": {k: full[k] for k in REPORT}}


def checkpoint_rows() -> list[dict[str, Any]]:
    """Journals both readers judge alike: each refused checkpoint, the stale-chain one, and their honest controls.
    Every key is a pinned root (the TypeScript reader reads no keys.jsonl)."""
    three = _lines(3)
    late = _lines(2, at=LATER)
    revoked_after_at = revoking(entry("key", GATE.key_id, shift(AT, 60)))
    head_between = chain_of(("2026-01-01T00:00:00Z", []), (shift(AT, 1800), []))
    return [
        _row("CS01", "an honest checkpoint under a current chain", three, _cp(three, GATE, AT),
             trust_doc(lists=FRESH)),
        _row("CS02", "a key revoked before the checkpoint's at signs the checkpoint of a truncated journal", three[:2],
             _cp(three[:2], GATE, LATER), trust_doc(lists=revoked_after_at)),
        _row("CS03", "the same key revoked after the checkpoint's at signed it", three, _cp(three, GATE, AT),
             trust_doc(lists=revoked_after_at)),
        _row("CS04", "a checkpoint later than the chain head", three[:2], _cp(three[:2], GATE, LATER),
             trust_doc(lists=head_between)),
        _row("CS05", "lines later than the chain head under a checkpoint before it", late, _cp(late, GATE, AT),
             trust_doc(lists=head_between)),
        _row("CS06", "a checkpoint at with no offset under a pinned chain listing its signer", three,
             _cp(three, GATE, "2026-06-01T00:00:00"), trust_doc(lists=revoked_after_at)),
        _row("CS07", "a checkpoint with no at under a waiver", three, _cp(three, GATE, drop_at=True),
             trust_doc(waive=True)),
        _row("CS08", "a checkpoint naming a permit revoked before its at", three,
             _cp(three, GATE, AT, permitId=CUT_PERMIT),
             trust_doc(lists=revoking(entry("permit", CUT_PERMIT, shift(AT, -60))))),
    ]


def test_the_typescript_fixture_is_this_readers_report() -> None:
    rows = checkpoint_rows()
    assert json.loads(FIXTURE.read_text()) == rows
    verdicts = {r["id"]: (r["expected"]["verdict"], r["expected"]["failures"]) for r in rows}
    assert verdicts == {
        "CS01": ("PASS", []), "CS02": ("FAIL", ["checkpoint:signer_key_revoked"]), "CS03": ("PASS", []),
        "CS04": ("NOT_ESTABLISHED", []), "CS05": ("NOT_ESTABLISHED", []),
        "CS06": ("FAIL", ["checkpoint:grant_use_time_invalid"]),
        "CS07": ("FAIL", ["checkpoint:grant_use_time_invalid"]),
        "CS08": ("FAIL", ["checkpoint:permit_revoked"]),
    }


def _ts_verify(raw_lines: list[bytes], pems: list[bytes], cp: dict | None, trust: dict | None) -> dict:
    d = t._workdir()
    (d / "journal.jsonl").write_bytes(b"".join(x + b"\n" for x in raw_lines))
    argv = ["node", str(CLI), str(d / "journal.jsonl")]
    for n, pem in enumerate(pems):
        (d / f"k{n}.pem").write_bytes(pem)
        argv += ["--key", str(d / f"k{n}.pem")]
    if cp is not None:
        (d / "cp.json").write_text(json.dumps(cp))
        argv += ["--checkpoint", str(d / "cp.json")]
    if trust is not None:
        (d / "trust.json").write_text(json.dumps(trust))
        argv += ["--trust", str(d / "trust.json")]
    r = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    assert r.returncode in (0, 1), (r.returncode, r.stdout[-2000:], r.stderr[-2000:])
    return json.loads(r.stdout)


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(checkpoint_rows(), sort_keys=True, separators=(",", ":")) + "\n")
    sys.exit(0)
