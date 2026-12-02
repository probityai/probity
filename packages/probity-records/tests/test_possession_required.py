"""An allow under a grant rests on a proof of possession of the key the grant's ``cnf`` names.

Every grant names a confirmation key, so a grant cannot be a bearer token (``grants`` module docstring). An allow
record whose grant evidence carries no possession record is that bearer token all the same: nothing in it shows the
presenter held the key. Both producers and the verifier refuse it, for each confirmation method, on every path that
reaches the grant's verdict (allow, and an approval a quorum supplied).
"""

from __future__ import annotations

import pytest
from probity_records import (
    GRANT_ALLOW,
    TOOL_CALL_RECORD,
    Journal,
    Signer,
    Trust,
    args_sha256,
    grant_evidence,
    issue_grant,
    permit_id,
    raw_public,
    tool_call_predicate,
    verify_grant_allow,
    verify_journal,
)
from probity_records.clock import SystemClock
from probity_records.possession import cnf_for_certificate, cnf_for_signer

AT = "2026-06-01T00:00:00Z"
TOOLS = {"refund": {"approval": "none", "args": {"amount_cents": {"type": "range", "min": 1, "max": 4000}}}}
CALL = {"amount_cents": 40}
CERT = b"probity-tests/client-certificate"


def _grant(issuer: Signer, holder: Signer, cnf: dict) -> list[dict]:
    return [issue_grant(issuer, grant_id="g-root", holder_key=raw_public(holder), cnf=cnf, tools=TOOLS,
                        not_before="2026-01-01T00:00:00Z", expires_at="2099-12-31T00:00:00Z")]


def _dpop(holder: Signer, jti: str = "proof-1") -> dict:
    return {"iat": SystemClock().now() // 10**9, "jkt": cnf_for_signer(holder)["jkt"], "jti": jti, "method": "dpop"}


def _mtls() -> dict:
    return {"method": "mtls", "x5t#S256": cnf_for_certificate(CERT)["x5t#S256"]}


def _verify(tmp_path, chain: list[dict], root: Signer, evidence: dict) -> dict:
    gate = Signer.generate()
    journal = Journal(tmp_path, gate, clock=SystemClock())
    verdict = verify_grant_allow(chain, "refund", CALL, AT, {root.key_id})
    journal.append(TOOL_CALL_RECORD, "tool-call:c1", args_sha256(CALL), tool_call_predicate(
        phase="authorize", decision="allow", reason=GRANT_ALLOW, authority=evidence,
        grant_digest=verdict["grantDigest"], run_id="run", tool_call_id="c1", tool="refund",
        args_sha256_hex=args_sha256(CALL), permit_id=permit_id("p", "c1", args_sha256(CALL))))
    return verify_journal(tmp_path, [gate.public_pem()], journal.checkpoint(),
                          trust=Trust(grant_root_key_ids=frozenset({root.key_id}), waive_revocation=True))


def _absent(chain: list[dict], record: dict) -> dict:
    """Grant evidence a producer outside this package wrote with the possession member left out."""
    evidence = grant_evidence(chain, CALL, possession=record)
    del evidence["possession"]
    return evidence


@pytest.mark.parametrize("method", ["dpop", "mtls"])
def test_an_allow_under_a_cnf_grant_with_no_possession_record_is_refused(tmp_path, method: str) -> None:
    root, holder = Signer.generate(), Signer.generate()
    cnf, record = (cnf_for_signer(holder), _dpop(holder)) if method == "dpop" else (cnf_for_certificate(CERT), _mtls())
    chain = _grant(root, holder, cnf)
    held = _verify(tmp_path / "held", chain, root, grant_evidence(chain, CALL, possession=record))
    assert (held["verdict"], held["failures"]) == ("PASS", [])
    missing = _verify(tmp_path / "missing", chain, root, _absent(chain, record))
    assert missing["verdict"] == "FAIL"
    assert missing["failures"] == ["line_1:possession_record_missing"]


def test_a_null_possession_member_is_malformed_not_missing(tmp_path) -> None:
    root, holder = Signer.generate(), Signer.generate()
    chain = _grant(root, holder, cnf_for_signer(holder))
    evidence = {**_absent(chain, _dpop(holder)), "possession": None}
    assert _verify(tmp_path, chain, root, evidence)["failures"] == ["line_1:possession_record_malformed"]


def test_a_grant_the_verifier_refuses_reports_the_grant_defect_alone(tmp_path) -> None:
    """With no verified leaf there is no ``cnf`` to hold the record to: the grant's own refusal is the finding."""
    root, holder = Signer.generate(), Signer.generate()
    chain = _grant(root, holder, cnf_for_signer(holder))
    other = Signer.generate()
    gate = Signer.generate()
    journal = Journal(tmp_path, gate, clock=SystemClock())
    journal.append(TOOL_CALL_RECORD, "tool-call:c1", args_sha256(CALL), tool_call_predicate(
        phase="authorize", decision="allow", reason=GRANT_ALLOW, authority=_absent(chain, _dpop(holder)),
        grant_digest="00" * 32, run_id="run", tool_call_id="c1", tool="refund",
        args_sha256_hex=args_sha256(CALL), permit_id=permit_id("p", "c1", args_sha256(CALL))))
    report = verify_journal(tmp_path, [gate.public_pem()], journal.checkpoint(),
                            trust=Trust(grant_root_key_ids=frozenset({other.key_id})))
    assert report["failures"] == ["line_1:grant_deny:grant_root_untrusted"]


def test_grant_evidence_cannot_be_built_without_a_possession_record() -> None:
    root, holder = Signer.generate(), Signer.generate()
    chain = _grant(root, holder, cnf_for_signer(holder))
    with pytest.raises(TypeError):
        grant_evidence(chain, CALL)  # type: ignore[call-arg]
    for record in (None, [], "dpop"):
        with pytest.raises(ValueError, match="possession_record_missing"):
            grant_evidence(chain, CALL, possession=record)  # type: ignore[arg-type]
