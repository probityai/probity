"""Corpus mode: one verdict line per corpus member, in the shared verdict-line format.

``agent-evidence-verify corpus DIR [DIR ...]`` reads each corpus directory's
``MANIFEST.json`` and prints one JSON object per member, in the format
agent-evidence-vectors publishes as ``vectors/verdict-line.schema.json``
(schema identifier below). Several verifiers' lines over the same corpora are
compared member by member by that package's checker.

Suites answered here by this package's own implementations, the keys of ``SUITES``:

* ``adversarial-execution-evidence-conformance``, by ``execution_evidence.verify``
  with no consumer key policy (validity, the result token, and the first code);
* ``uncertain-effect/v1``, by the uncertain-effect adapter's domain checks and
  ordered checks;
* ``approval-binding/v1``, by the approval-binding adapter's 22 ordered checks;
* ``decision-record/v1``, by the decision-record reader under the profile each member names;
* ``ocsf-decision/v1``, by the OCSF decision-record reader under the profile each member names;
* ``authority-at-dispatch/v1``, by the authority-at-dispatch reader's ordered checks;
* ``status-receipt-binding/v1``, by the status-receipt-binding adapter;
* ``agent-identity-statement/v1``, by the agent-identity-statement adapter's 25 ordered checks;
* ``actor-marker-survival/v1``, by the actor-marker reader under the corpus's ``TRUST.json``,
  read only when its SHA-256 is the manifest's ``trustSha256``.

Every member of any other suite is answered ``not-applicable``, member by member,
so the output always covers the whole manifest and never reads as a pass. The
reason is ``suite-not-implemented`` for a suite this package has no reader for,
and the suite's entry in ``UNREAD_CONTRACTS`` for a suite whose published
contract version the package's reader does not read. ``agent-payment-mandate/v1``
is one: the published corpus signs its mandates, receipts and agent proofs and
states key rotation and revocation, and the payment-mandate adapter reads the
earlier unsigned form, so its answers would be those of another contract.

A member whose answer raises is an ``error`` line naming the exception; it never
takes the other members' lines with it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from importlib import metadata
from pathlib import Path
from typing import Any

from . import actor_marker, authority_dispatch, decision_record, ocsf_decision
from . import execution_evidence as aee
from .adapters import (
    agent_identity_statement,
    approval_binding,
    status_receipt_binding,
    uncertain_effect,
)
from .identifiers import identifier
from .ijson import parse_ijson
from .json_input import parse_json

SCHEMA_ID = identifier("agent-evidence-vectors/schema/verdict-line/v1")

AEE_SUITE = "adversarial-execution-evidence-conformance"
UNCERTAIN_SUITE = "uncertain-effect/v1"
NAME = "agent-evidence-verify"


def version() -> str:
    """The installed distribution's version, or a marker for an uninstalled tree."""
    try:
        return metadata.version(NAME)
    except metadata.PackageNotFoundError:
        return "uninstalled"


def _uncertain(record_path: Path) -> tuple[str, str]:
    record = parse_json(record_path.read_bytes(), max_bytes=uncertain_effect.MAX_RECORD_BYTES,
                        max_depth=32, max_nodes=32768)
    if not isinstance(record, dict):
        raise TypeError("record: expected a JSON object")
    uncertain_effect.check_domains(record)
    failure = uncertain_effect.first_failure(record)
    return ("accept", uncertain_effect.ACCEPTED) if failure is None else ("reject", failure)


def _actor_trust(root: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """The corpus's trust bundle, refused unless its bytes are the ones the manifest pins."""
    raw = (root / "TRUST.json").read_bytes()
    pinned = manifest.get("trustSha256")
    if not isinstance(pinned, str) or hashlib.sha256(raw).hexdigest() != pinned:
        raise ValueError(f"{root}/TRUST.json does not have the manifest's trustSha256")
    return actor_marker.load_trust(raw)


Answer = tuple[str, str | None, str | None]
Handler = Callable[[Path, dict[str, Any], dict[str, Any] | None], Answer]


def _aee(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    report = aee.verify((root / entry["file"]).read_bytes())
    if report.verdict == aee.VALID:
        return "accept", None, report.result
    return "reject", report.primary_code, None


def _uncertain_member(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    verdict, reason = _uncertain(root / entry["path"] / "record.json")
    return verdict, reason, None


def _approval(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    decision, reason = approval_binding.judge(root / entry["path"] / "record.json")
    return ("accept" if decision == approval_binding.ALLOW else "reject"), reason, None


def _decision_record(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    _, verdict, reason = decision_record.read_member(parse_ijson((root / entry["path"]).read_bytes()))
    return verdict, reason, None


def _ocsf(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    _, verdict, reason = ocsf_decision.read_member(parse_ijson((root / entry["path"]).read_bytes()))
    return verdict, reason, None


def _dispatch(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    decision, reason = authority_dispatch.judge(root / entry["path"] / "record.json")
    return ("accept" if decision == authority_dispatch.ALLOW else "reject"), reason, None


def _status_receipt(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    decision, reason = status_receipt_binding.judge(root / entry["path"] / "case.json")
    return ("accept" if decision == status_receipt_binding.ACCEPT else "reject"), reason, None


def _identity(root: Path, entry: dict[str, Any], _trust: dict[str, Any] | None) -> Answer:
    decision, reason = agent_identity_statement.judge(root / entry["path"])
    return ("accept" if decision == agent_identity_statement.ACCEPT else "reject"), reason, None


def _actor(root: Path, entry: dict[str, Any], trust: dict[str, Any] | None) -> Answer:
    if trust is None:
        raise ValueError("actor-marker-survival/v1 needs the corpus's TRUST.json")
    verdict, reason = actor_marker.judge((root / entry["path"] / "record.json").read_bytes(), trust)
    return verdict, reason, None


# The one list of the suites corpus mode answers. Every other suite is answered not-applicable,
# and scripts/check-corpus-agreement.py holds every suite named here to its published corpus.
SUITES: dict[str, Handler] = {
    AEE_SUITE: _aee,
    UNCERTAIN_SUITE: _uncertain_member,
    approval_binding.SUITE: _approval,
    decision_record.SUITE: _decision_record,
    ocsf_decision.SUITE: _ocsf,
    authority_dispatch.SUITE: _dispatch,
    status_receipt_binding.SUITE: _status_receipt,
    agent_identity_statement.SUITE: _identity,
    actor_marker.SUITE: _actor,
}


# Suites this package has a reader for whose published contract version that reader does not
# read; each is answered not-applicable with the reason named here, not with
# suite-not-implemented, so a reader of the line is told why.
UNREAD_CONTRACTS: dict[str, str] = {
    "agent-payment-mandate/v1": "contract-version-not-read",
}


def _answer(suite: str, root: Path, entry: dict[str, Any],
            trust: dict[str, Any] | None) -> Answer:
    """(verdict, reason, result) for one member; ``trust`` is set for the actor-marker suite."""
    handler = SUITES.get(suite)
    if handler is None:
        return "not-applicable", UNREAD_CONTRACTS.get(suite, "suite-not-implemented"), None
    return handler(root, entry, trust)


def lines(root: Path) -> list[dict[str, Any]]:
    """The verdict line of every member of the corpus at ``root``."""
    manifest = parse_ijson((root / "MANIFEST.json").read_bytes())
    suite, digest, entries = manifest.get("suite"), manifest.get("corpusDigest"), manifest.get("vectors")
    if not isinstance(suite, str) or not isinstance(digest, str) or not isinstance(entries, list):
        raise TypeError(f"{root}/MANIFEST.json names no suite, corpusDigest or vectors list")
    verifier = {"name": NAME, "version": version()}
    trust = _actor_trust(root, manifest) if suite == actor_marker.SUITE else None
    out = []
    for entry in entries:
        vector = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(vector, str) or not vector:
            raise TypeError(f"{root}/MANIFEST.json lists a member with no id: {entry!r:.200}")
        try:
            verdict, reason, result = _answer(suite, root, entry, trust)
        except Exception as exc:  # noqa: BLE001 - one member's failure is that member's error line
            verdict, reason, result = "error", f"{type(exc).__name__}: {exc}"[:500], None
        line: dict[str, Any] = {"schema": SCHEMA_ID, "suite": suite, "corpusDigest": digest,
                                "vector": vector, "verdict": verdict, "reason": reason,
                                "verifier": verifier}
        if result is not None:
            line["result"] = result
        out.append(line)
    return out


def main(argv: list[str] | None = None) -> int:
    """Print verdict lines for every corpus named; 2 when one cannot be read."""
    parser = argparse.ArgumentParser(
        prog="agent-evidence-verify corpus",
        description="print one verdict line per member of each corpus directory")
    parser.add_argument("corpus", nargs="+", type=Path, metavar="DIR")
    args = parser.parse_args(argv)
    try:
        rendered = [json.dumps(line, sort_keys=True, separators=(",", ":"))
                    for root in args.corpus for line in lines(root)]
    except (OSError, ValueError, TypeError) as exc:
        print(f"agent-evidence-verify corpus: NOT RUN: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write("".join(text + "\n" for text in rendered))
    return 0
