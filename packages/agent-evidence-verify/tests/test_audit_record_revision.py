"""The draft revision an agent audit record is judged under.

tests/data/audit-record-proposed copies, from corpora/vectors-agent-audit-record of
probityai/agent-evidence-vectors at 1ab5db764, the 24 members proposed for revision 05 and the three
members whose readings differ between the published revision 04 and the proposed text: FR2 (an age
equal to maxAge), PS1b (the same boundary for principal standing) and CS54 (a record dated exactly at
a held permit's deadline). At that commit FR2 and PS1b carry the proposed reading under published
labels, so their published readings below come from the -04 text itself: Section 5.4 says an age
equal to maxAge is fresh and FR2 is valid, and that both valid and malformed conform for PS1b.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from agent_evidence_verify import adjudicate
from agent_evidence_verify.adapters import _audit_record_reader as reader
from agent_evidence_verify.adapters import audit_principal, audit_record
from agent_evidence_verify.common import CaseError

DATA = Path(__file__).parent / "data" / "audit-record-proposed"
MANIFEST = json.loads((DATA / "MANIFEST.json").read_text(encoding="utf-8"))
MEMBERS = {entry["draftId"]: entry for entry in MANIFEST["vectors"]}
PUBLISHED, PROPOSED = reader.TEXT_PUBLISHED, reader.TEXT_PROPOSED_05


def _judge(entry: dict[str, Any], revision: str | None) -> dict:
    artifacts = {}
    for name, rel in (("record", entry["file"]), ("trust", "MANIFEST.json")):
        data = (DATA / rel).read_bytes()
        artifacts[name] = {"path": rel, "length": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()}
    assessment: dict[str, Any] = {"claim_type": audit_record.CLAIM_TYPE, "record": "record",
                                  "trust": "trust",
                                  "shape": "set" if "set" in entry["expected"] else "envelope"}
    if "predicateType" in entry:
        assessment["predicate_type"] = entry["predicateType"]
    if revision is not None:
        assessment["revision"] = revision
    case = {"schema_version": "probity-case/v1", "case_id": entry["id"], "artifacts": artifacts}
    policy = {"schema_version": "probity-policy/v1", "assessments": {entry["id"]: assessment}}
    return adjudicate(case, policy, DATA)


def _outcome(result: dict) -> tuple[str, list[str]]:
    check = result["checks"][0]
    if check["shape"] == "set":
        return check["set"]["verdict"], check["set"]["codes"]
    return check["verdict"], check["codes"]


def _declared(entry: dict[str, Any]) -> tuple[str, list[str]]:
    expected = entry["expected"]
    if "set" in expected:
        return expected["set"]["verdict"], expected["set"]["codes"]
    return expected["verdict"], expected["codes"]


PROPOSED_MEMBERS = [e for e in MANIFEST["vectors"] if "proposed" in e]


def test_the_copy_holds_every_proposed_member() -> None:
    assert len(PROPOSED_MEMBERS) == 24
    assert {e["proposed"]["revision"] for e in PROPOSED_MEMBERS} == {
        "draft-gilda-audit-agent-audit-record-05"}


@pytest.mark.parametrize("entry", PROPOSED_MEMBERS, ids=lambda e: e["draftId"])
def test_a_proposed_member_reaches_its_verdict_under_the_proposed_text(entry: dict) -> None:
    result = _judge(entry, PROPOSED)
    assert _outcome(result) == _declared(entry)
    check = result["checks"][0]
    if entry["expected"]["verdict"] == "valid":
        records = check.get("records") or [check]
        assert all(r["derivedTier"] == entry["expected"]["derivedTier"] for r in records)
    assert result["scope"]["revision"] == PROPOSED
    assert result["scope"]["proposed_texts"] == reader.PROPOSED_05_TEXTS


#: What the published text says of each proposed member that tests a rule -04 does not have:
#: a principal member -04 does not list is unknown, an evaluatedAt is not the reference time,
#: and a record at the deadline releases the hold.
PUBLISHED_READING = {
    "FR21": ("malformed", ["evaluation-inconsistent"]),
    "FR22": ("valid", []),
    "FR23": ("malformed", ["evaluation-inconsistent"]),
    "FR25": ("valid", []),
    "FR27": ("malformed", ["evaluation-inconsistent"]),
    "CS55": ("valid", []),
    **{f"PR{n}": ("malformed", ["principal-member-unknown"]) for n in range(17, 28)},
}


@pytest.mark.parametrize("entry", PROPOSED_MEMBERS, ids=lambda e: e["draftId"])
def test_the_published_text_is_the_default_and_unchanged(entry: dict) -> None:
    """Without a revision the verifier judges under -04, as 0.10.0 did, and says so."""
    expected = PUBLISHED_READING.get(entry["draftId"], _declared(entry))
    for revision in (None, PUBLISHED):
        result = _judge(entry, revision)
        assert _outcome(result) == expected
        assert result["scope"]["revision"] == PUBLISHED
        assert "proposed_texts" not in result["scope"]


@pytest.mark.parametrize(("draft_id", "published", "proposed"), [
    ("FR2", ("valid", []), ("malformed", ["evaluation-inconsistent"])),
    ("PS1b", ("malformed", ["evaluation-inconsistent"]), ("valid", [])),
    ("CS54", ("valid", []), ("malformed", ["consumption-set-release-unshown"])),
])
def test_one_record_two_texts(draft_id: str, published: tuple, proposed: tuple) -> None:
    """The boundary members reach different verdicts under the two texts: an input exactly
    maxAge old is fresh under -04 and stale under -05; a record at the deadline releases the
    hold under -04 and does not under -05."""
    entry = MEMBERS[draft_id]
    assert _outcome(_judge(entry, PUBLISHED)) == published
    assert _outcome(_judge(entry, PROPOSED)) == proposed


@pytest.mark.parametrize("revision", ["draft-gilda-audit-agent-audit-record-05",
                                      "draft-gilda-audit-agent-audit-record-03", "", 5, ["x"]])
def test_an_unknown_revision_is_refused(revision: Any) -> None:
    with pytest.raises(CaseError, match="assessment.revision"):
        _judge(MEMBERS["PR17"], revision)


def test_the_policy_refuses_an_unknown_text() -> None:
    with pytest.raises(ValueError, match="text"):
        reader.Policy("p", "00", "draft-gilda-audit-agent-audit-record-05")


def _principal(revision: str | None, entry: dict[str, Any], tmp_path: Path) -> dict:
    data = (DATA / entry["file"]).read_bytes()
    (tmp_path / "envelope.json").write_bytes(data)
    assessment: dict[str, Any] = {"claim_type": "audit_principal/v1", "envelope": "envelope.json",
                                  "observer_public_key": MANIFEST["keys"]["observer"]["publicKey"]}
    if revision is not None:
        assessment["revision"] = revision
    case = {"schema_version": "probity-case/v1", "case_id": "c", "artifacts": {"envelope.json": {
        "path": "envelope.json", "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}}}
    policy = {"schema_version": "probity-policy/v1", "assessments": {"c": assessment}}
    return adjudicate(case, policy, tmp_path)


@pytest.mark.parametrize("draft_id", [f"PR{n}" for n in range(12, 28)])
def test_both_principal_claims_reach_one_verdict(draft_id: str, tmp_path: Path) -> None:
    """audit_principal/v1 runs the full reader's principal rule, so on every principal member
    the two claims agree under each text."""
    entry = MEMBERS[draft_id]
    for revision in (PUBLISHED, PROPOSED):
        full = _outcome(_judge(entry, revision))
        alone = _principal(revision, entry, tmp_path)["checks"][0]
        assert (alone["verdict"], alone["codes"]) == full, revision


@pytest.mark.parametrize(("draft_id", "basis"), [("PR17", "derived"), ("PR19", "declared"),
                                                 ("PR20", "declared")])
def test_a_declared_provider_says_whether_the_issuer_names_it(draft_id: str, basis: str,
                                                              tmp_path: Path) -> None:
    check = _principal(PROPOSED, MEMBERS[draft_id], tmp_path)["checks"][0]
    assert check["verdict"] == "valid"
    assert check["provider"]["basis"] == basis


@pytest.mark.parametrize(("issuer", "provider"), [
    ("https://dev-1.okta.com", "okta"), ("https://a.oktapreview.com/oauth2/default", "okta"),
    ("https://login.microsoftonline.com/t/v2.0", "entra"), ("https://sts.windows.net/t/", "entra"),
    ("https://x.ciamlogin.com", "entra"), ("https://tenant.auth0.com/", "auth0"),
    ("https://kc.example/realms/main", "keycloak"), ("https://kc.example/auth/realms/main/", "keycloak"),
    ("https://kc.example/realms", "other"), ("https://kc.example/realms/a/b", "other"),
    ("https://self-issued.me", "self_issued"), ("https://self-issued.me/v2/", "self_issued"),
    ("https://okta.com.evil.example", "other"), ("https://evil.example/x.okta.com", "other"),
    ("https://LOGIN.MICROSOFTONLINE.COM", "entra"),
])
def test_the_provider_an_issuer_names(issuer: str, provider: str) -> None:
    assert reader.derived_identity_provider(issuer) == provider


@pytest.mark.parametrize("value", [["okta"], {"okta": 1}, 7, "", "Okta", "google"])
def test_an_identity_provider_outside_the_closed_set_is_malformed(value: Any) -> None:
    """Non-strings are refused as values, never raised as an unhashable lookup."""
    principal = {"identityProvider": value}
    with pytest.raises(reader.Malformed, match="principal-malformed"):
        reader._principal_shape({**_a_principal(), **principal}, PROPOSED)


def _a_principal() -> dict[str, Any]:
    entry = MEMBERS["PR17"]
    envelope = json.loads((DATA / entry["file"]).read_text(encoding="utf-8"))
    statement = json.loads(base64.b64decode(envelope["payload"]))
    return dict(statement["predicate"]["principal"])


@pytest.mark.parametrize("pin", ["", "a" * 42, "a" * 44, "+" * 43, 43])
def test_a_pinned_thumbprint_of_another_shape_is_malformed(pin: Any) -> None:
    with pytest.raises(reader.Malformed, match="principal-malformed"):
        reader._principal_shape({**_a_principal(), "pinnedThumbprint": pin}, PROPOSED)


def test_the_published_text_refuses_the_proposed_members_as_unknown() -> None:
    bare = {k: v for k, v in _a_principal().items()
            if k not in ("identityProvider", "pinnedThumbprint")}
    reader._principal_shape(bare, PUBLISHED)
    for name, value in (("identityProvider", "okta"), ("pinnedThumbprint", "a" * 43)):
        principal = {**bare, name: value}
        with pytest.raises(reader.Malformed, match="principal-member-unknown"):
            reader._principal_shape(principal, PUBLISHED)


def test_an_evaluated_at_is_read_only_under_the_proposed_text() -> None:
    pred = {"decision": {"reportedAt": "2026-11-01T10:00:00Z",
                         "evaluatedAt": "2026-11-01T10:05:01Z"}}
    assert reader.reference_time(pred, PUBLISHED).minute == 0
    with pytest.raises(reader.Malformed, match="evaluation-result-after-decision"):
        reader.reference_time(pred, PROPOSED)
    pred["decision"]["evaluatedAt"] = "2026-11-01T10:05:00Z"
    assert reader.reference_time(pred, PROPOSED).minute == 5
    pred["decision"]["evaluatedAt"] = "yesterday"
    with pytest.raises(reader.Malformed, match="timestamp-malformed"):
        reader.reference_time(pred, PROPOSED)


def test_the_principal_claim_names_its_revision(tmp_path: Path) -> None:
    result = _principal(None, MEMBERS["PR12"], tmp_path)
    assert result["scope"]["revision"] == PUBLISHED
    assert result["checks"][0]["revision"] == PUBLISHED
    assert audit_principal.CLAIM_TYPE == "audit_principal/v1"
