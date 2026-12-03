"""Hold corpus mode to every published corpus of every suite it answers; fail on any disagreement.

    python scripts/check-corpus-agreement.py --verifier agent-evidence-verify [--corpora DIR]

The suites are the keys of ``agent_evidence_verify.corpus.SUITES``, imported from the environment
the script runs in, so a suite added to corpus mode is held to its corpus without editing a list
here. The corpora are the ones the installed agent-evidence-vectors release ships (``--corpora``
names another directory of corpora). The script runs the named verifier's ``corpus`` command once
over every corpus whose manifest names one of those suites, as any outside party would, and holds
its verdict lines to the manifests with agent-evidence-vectors' own checker
(``verdictlines.check``): every member answered exactly once, under the manifest's digest, with the
verdict, the result token and the normative reason the manifest declares. A ``not-applicable`` or
``error`` line from a suite corpus mode claims is a failure.

What counts as a disagreement is that checker's rule. The one thing this script adds is the reading
of expectations: the checker in agent-evidence-vectors 0.39.0 reads only ``valid``/``invalid`` and
``allow``/``deny`` and refuses the ``accept``, ``accepted``, ``reject`` and ``rejected`` tokens that
several of its own manifests use, and it does not read the single ``code`` the decision-record and
OCSF manifests carry. ``expectation`` below is the checker's rule with those tokens read and with
``code`` read as the reason (normative unless the manifest's ``comparisonSurface`` names a narrower
surface). Delete it and call ``verdictlines.load_corpus`` once the published checker reads them.

Exit 0 when every member agrees, 1 when one does not or an answered suite has no corpus, 2 when the
verifier or a corpus cannot be read.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from importlib.resources import files
from pathlib import Path
from typing import Any

from agent_evidence_vectors import verdictlines as vl
from agent_evidence_verify.corpus import SUITES

TOKENS: dict[str, str] = {**vl.TOKEN_TO_VERDICT, "accept": "accept", "accepted": "accept",
          "reject": "reject", "rejected": "reject"}


def default_corpora() -> Path:
    """The corpora directory of the installed agent-evidence-vectors release."""
    return Path(str(files("agent_evidence_vectors") / "corpora"))


def _token(path: str, entry: dict[str, Any], key: str, value: Any) -> str:
    verdict = TOKENS.get(value) if isinstance(value, str) else None
    if verdict is None:
        raise vl.CorpusError(f"{path}: {entry.get('id')}: {key} {value!r}")
    return verdict


def expectation(path: str, entry: dict[str, Any], normative: set[str]) -> vl.Expectation:
    """``verdictlines._expectation`` with the manifests' accept/reject tokens and ``code`` read."""
    expected = entry.get("expected") or {}
    excluded = expected.get("unmeasurableBecause")
    excluded = excluded if isinstance(excluded, str) and excluded else None
    if "decision" in expected:
        verdict = _token(path, entry, "decision", expected["decision"])
        reason = expected.get("reason")
        reason = reason if isinstance(reason, str) and reason else None
        reason_normative = not normative or "reason" in normative
        return vl.Expectation(frozenset({verdict}), None,
                              frozenset({reason}) if reason else frozenset(),
                              reason_normative and reason is not None, excluded)
    if "verdict" in expected:
        verdict = _token(path, entry, "verdict", expected["verdict"])
        verdicts = {verdict}
        readings = expected.get("readings") if entry.get("kind") == "indeterminate" else None
        reasons = {str(c) for c in expected.get("codes") or []}
        reason_normative = "codes" in normative
        code = expected.get("code")
        if isinstance(code, str) and code:
            reasons.add(code)
            reason_normative = reason_normative or not normative or "code" in normative
        if isinstance(readings, dict) and readings:
            predicted = {str(v) for v in readings.values()}
            reasons |= predicted
            verdicts = ({"accept"} if "valid" in predicted else set()) | (
                {"reject"} if predicted - {"valid"} else set())
        result = expected.get("result") if verdict == "accept" else None
        return vl.Expectation(
            frozenset(verdicts),
            result if isinstance(result, str) and result and "result" in (normative or {"result"})
            else None,
            frozenset(reasons), reason_normative, excluded)
    raise vl.CorpusError(f"{path}: {entry.get('id')}: the member states no expected verdict or "
                         "decision")


def load_corpus(path: Path) -> vl.Corpus:
    """``verdictlines.load_corpus`` with ``expectation`` in place of the checker's own."""
    manifest = json.loads((path / "MANIFEST.json").read_text(encoding="utf-8"))
    suite, digest, entries = (manifest.get("suite"), manifest.get("corpusDigest"),
                              manifest.get("vectors"))
    if not isinstance(suite, str) or not isinstance(digest, str) or not vl.HEX64.match(digest):
        raise vl.CorpusError(f"{path}: MANIFEST.json names no suite or no corpusDigest")
    if not isinstance(entries, list) or not entries:
        raise vl.CorpusError(f"{path}: MANIFEST.json lists no members")
    normative = set((manifest.get("comparisonSurface") or {}).get("normative") or [])
    members: dict[str, vl.Expectation] = {}
    for entry in entries:
        vid = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(vid, str) or not vid or vid in members:
            raise vl.CorpusError(f"{path}: member id {vid!r} is missing or repeated")
        members[vid] = expectation(str(path), entry, normative)
    return vl.Corpus(suite=suite, digest=digest, path=str(path), members=members)


def suite_corpora(root: Path, suites: set[str]) -> dict[str, list[Path]]:
    """Every corpus directory under ``root`` whose manifest names one of ``suites``."""
    found: dict[str, list[Path]] = {suite: [] for suite in sorted(suites)}
    for manifest in sorted(root.glob("*/MANIFEST.json")):
        try:
            suite = json.loads(manifest.read_text(encoding="utf-8")).get("suite")
        except (OSError, ValueError, AttributeError):
            continue
        if suite in found:
            found[suite].append(manifest.parent)
    return found


def agreeing_members(corpus: vl.Corpus, report: vl.Report) -> set[str]:
    """The members of ``corpus`` answered once with no failure the checker names against them.

    The checker reports failures as text, one or more per member (a wrong verdict and a wrong
    reason are two) and one for all unanswered members together, so the agreement count is taken
    over members, never over failure strings: a member agrees when it is answered and no failure
    starts with its ``"<suite> <vector>:"`` prefix.
    """
    return {vector for vector in corpus.members
            if (corpus.suite, vector) in report.verdicts
            and not any(failure.startswith(f"{corpus.suite} {vector}: ")
                        for failure in report.failures)}


def run(verifier: list[str], root: Path, suites: set[str]) -> tuple[int, dict[str, Any]]:
    """(exit code, summary) for the verifier's corpus mode over every corpus of ``suites``."""
    found = suite_corpora(root, suites)
    summary: dict[str, Any] = {"corpora": str(root), "verifier": verifier, "suites": {},
                               "failures": []}
    missing = sorted(suite for suite, dirs in found.items() if not dirs)
    summary["failures"] += [f"{suite}: no corpus under {root} names this suite"
                            for suite in missing]
    dirs = [d for suite in sorted(found) for d in found[suite]]
    if not dirs:
        return 1, summary
    try:
        corpora = [load_corpus(d) for d in dirs]
    except (OSError, ValueError, vl.CorpusError) as exc:
        summary["failures"].append(f"corpus not readable: {exc}")
        return 2, summary
    try:
        done = subprocess.run([*verifier, "corpus", *map(str, dirs)], capture_output=True,
                              text=True, timeout=900, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        summary["failures"].append(f"verifier did not run: {exc}")
        return 2, summary
    if done.returncode != 0:
        summary["failures"].append(
            f"verifier corpus mode exited {done.returncode}: {done.stderr.strip()[:500]}")
        return 2, summary
    report = vl.check(done.stdout, corpora)
    for corpus in corpora:
        total = len(corpus.members)
        summary["suites"][corpus.suite] = {
            "corpus": Path(corpus.path).name, "corpusDigest": corpus.digest, "members": total,
            "disagreements": total - len(agreeing_members(corpus, report))}
    summary["verifierLine"] = report.verifier
    summary["failures"] += report.failures
    return (0 if not summary["failures"] else 1), summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--verifier", required=True,
                        help="the verifier command, for example agent-evidence-verify")
    parser.add_argument("--corpora", type=Path, default=None,
                        help="a directory of corpora (default: the installed vectors release)")
    parser.add_argument("--report", type=Path, default=None, help="write the summary as JSON")
    args = parser.parse_args(argv)
    command = shlex.split(args.verifier)
    if not command:
        print("check-corpus-agreement: --verifier is empty", file=sys.stderr)
        return 2
    code, summary = run(command, args.corpora or default_corpora(), set(SUITES))
    for suite, row in sorted(summary["suites"].items()):
        agree = row["members"] - row["disagreements"]
        print(f"{suite} ({row['corpus']}): {agree} of {row['members']} agree")
    for failure in summary["failures"]:
        print(f"DISAGREE {failure}")
    print(f"corpus agreement: {len(summary['suites'])} suites, "
          f"{len(summary['failures'])} disagreements, exit {code}")
    if args.report is not None:
        args.report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
