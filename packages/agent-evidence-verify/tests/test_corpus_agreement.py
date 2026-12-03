"""scripts/check-corpus-agreement.py: corpus mode agrees with every published corpus it answers.

The first test is the gate itself, run over the corpora of the pinned agent-evidence-vectors
release with this checkout's verifier. The rest are its controls: a verifier that accepts what a
manifest denies, answers a claimed suite not-applicable, leaves a member out, answers one twice,
names another digest or cannot run must each fail the gate, and the manifest shapes the published
checker does not read are read here as stated.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from agent_evidence_verify import corpus

PACKAGE = Path(__file__).resolve().parents[1]
FAKE = '''
import json, sys
from pathlib import Path
from agent_evidence_verify import corpus
mode, dirs = sys.argv[1], [Path(d) for d in sys.argv[3:]]
assert sys.argv[2] == "corpus"
if mode == "exit":
    sys.exit(3)
out = [line for d in dirs for line in corpus.lines(d)]
if mode == "accept-all":
    for line in out:
        line.update(verdict="accept", reason="bound")
        line.pop("result", None)
elif mode == "not-applicable":
    for line in out:
        line.update(verdict="not-applicable", reason="suite-not-implemented")
        line.pop("result", None)
elif mode == "drop-one":
    out = out[1:]
elif mode == "twice":
    out = out + out[:1]
elif mode == "digest":
    out[0]["corpusDigest"] = "0" * 64
elif mode == "reason":
    first = next(line for line in out if line["verdict"] == "reject")
    first["reason"] = "some_other_check"
elif mode == "drop-three":
    approval = [line for line in out if line["suite"] == "approval-binding/v1"][:3]
    out = [line for line in out if line not in approval]
elif mode == "digest-and-reason":
    first = next(line for line in out
                 if line["suite"] == "approval-binding/v1" and line["verdict"] == "reject")
    first.update(corpusDigest="0" * 64, reason="some_other_check")
for line in out:
    print(json.dumps(line, sort_keys=True))
'''


def _gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_corpus_agreement", PACKAGE / "scripts" / "check-corpus-agreement.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GATE = _gate()
ROOT = GATE.default_corpora()
VERIFIER = [sys.executable, "-m", "agent_evidence_verify"]


def test_corpus_mode_agrees_with_every_published_corpus_it_answers() -> None:
    code, summary = GATE.run(VERIFIER, ROOT, set(corpus.SUITES))
    assert summary["failures"] == [] and code == 0
    assert set(summary["suites"]) == set(corpus.SUITES)
    assert all(row["disagreements"] == 0 for row in summary["suites"].values())


def test_the_command_line_prints_each_suite_and_writes_the_report(tmp_path: Path, capsys) -> None:
    report = tmp_path / "report.json"
    approval = {"approval-binding/v1"}
    # The command line holds every suite of corpus.SUITES; one corpus directory keeps this fast.
    only = tmp_path / "corpora"
    only.mkdir()
    (only / "vectors-approval-binding").symlink_to(ROOT / "vectors-approval-binding")
    code = GATE.main(["--verifier", " ".join(VERIFIER), "--corpora", str(only),
                      "--report", str(report)])
    printed = capsys.readouterr().out
    assert code == 1
    assert "approval-binding/v1 (vectors-approval-binding): 47 of 47 agree" in printed
    summary = json.loads(report.read_text(encoding="utf-8"))
    missing = set(corpus.SUITES) - approval
    assert {f.split(":")[0] for f in summary["failures"]} == missing


def test_an_empty_verifier_command_is_refused() -> None:
    assert GATE.main(["--verifier", "  "]) == 2


@pytest.fixture
def fake(tmp_path: Path):
    script = tmp_path / "fake_verifier.py"
    script.write_text(FAKE, encoding="utf-8")
    return lambda mode: [sys.executable, str(script), mode]


SMALL = {"approval-binding/v1", "authority-at-dispatch/v1"}


@pytest.mark.parametrize(("mode", "needle"), [
    ("accept-all", "accept, the manifest expects reject"),
    ("not-applicable", "not-applicable from a verifier held to the whole corpus"),
    ("drop-one", "member(s) unanswered"),
    ("twice", "answered twice"),
    ("digest", "corpusDigest is not the manifest's"),
    ("reason", "reason 'some_other_check'"),
])
def test_a_disagreeing_verifier_fails_the_gate(fake, mode: str, needle: str) -> None:
    code, summary = GATE.run(fake(mode), ROOT, SMALL)
    assert code == 1
    assert any(needle in failure for failure in summary["failures"]), summary["failures"]


def test_a_verifier_that_cannot_run_is_not_a_pass(fake, tmp_path: Path) -> None:
    code, summary = GATE.run(fake("exit"), ROOT, SMALL)
    assert code == 2 and "exited 3" in summary["failures"][0]
    code, summary = GATE.run([str(tmp_path / "no-such-verifier")], ROOT, SMALL)
    assert code == 2 and "did not run" in summary["failures"][0]


def test_a_claimed_suite_with_no_published_corpus_fails(fake) -> None:
    code, summary = GATE.run(fake("as-is"), ROOT, {*SMALL, "no-such-suite/v1"})
    assert code == 1
    assert summary["failures"] == [f"no-such-suite/v1: no corpus under {ROOT} names this suite"]
    code, summary = GATE.run(fake("as-is"), ROOT, {"no-such-suite/v1"})
    assert code == 1 and summary["suites"] == {}


def test_an_unreadable_corpus_is_not_a_pass(tmp_path: Path, fake) -> None:
    bad = tmp_path / "vectors-bad"
    bad.mkdir()
    (bad / "MANIFEST.json").write_text(json.dumps(
        {"suite": "approval-binding/v1", "corpusDigest": "a" * 64,
         "vectors": [{"id": "x", "expected": {"decision": "maybe"}}]}), encoding="utf-8")
    code, summary = GATE.run(fake("as-is"), tmp_path, {"approval-binding/v1"})
    assert code == 2 and "decision 'maybe'" in summary["failures"][0]


def _expect(expected: dict[str, Any], normative: set[str] | None = None, **entry: Any):
    return GATE.expectation("m", {"id": "x", "expected": expected, **entry}, normative or set())


def test_the_accept_and_reject_tokens_are_read() -> None:
    for token, verdict in (("accept", "accept"), ("accepted", "accept"), ("allow", "accept"),
                           ("reject", "reject"), ("rejected", "reject"), ("deny", "reject")):
        got = _expect({"decision": token, "reason": "r"})
        assert got.verdicts == {verdict} and got.reasons == {"r"} and got.reason_normative


def test_a_single_code_is_the_normative_reason_unless_the_surface_is_narrower() -> None:
    got = _expect({"verdict": "reject", "code": "c"})
    assert got.verdicts == {"reject"} and got.reasons == {"c"} and got.reason_normative
    assert not _expect({"verdict": "accept", "code": None}).reason_normative
    narrow = _expect({"verdict": "reject", "code": "c"}, {"verdict"})
    assert narrow.reasons == {"c"} and not narrow.reason_normative


def test_codes_are_measured_not_normative_when_the_surface_says_so() -> None:
    got = _expect({"verdict": "invalid", "codes": ["A", "B"]}, {"verdict", "result"})
    assert got.reasons == {"A", "B"} and not got.reason_normative
    accepted = _expect({"verdict": "valid", "result": "pass"}, {"verdict", "result"})
    assert accepted.result == "pass"
    assert _expect({"verdict": "valid", "result": "pass"}, {"verdict"}).result is None


def test_an_indeterminate_member_admits_every_reading() -> None:
    got = _expect({"verdict": "invalid", "readings": {"a": "valid", "b": "MALFORMED"}},
                  kind="indeterminate")
    assert got.verdicts == {"accept", "reject"} and {"valid", "MALFORMED"} <= got.reasons


def test_an_excluded_member_carries_its_reason() -> None:
    got = _expect({"decision": "deny", "reason": "r", "unmeasurableBecause": "no clock"})
    assert got.excluded == "no clock"


def test_a_member_with_no_stated_answer_is_refused() -> None:
    with pytest.raises(GATE.vl.CorpusError, match="no expected"):
        _expect({"note": "nothing"})


@pytest.mark.parametrize(("mode", "failing"), [("drop-three", 3), ("digest-and-reason", 1)])
def test_the_agree_count_counts_members_not_failure_lines(fake, mode: str, failing: int) -> None:
    # Three unanswered members are one failure line; one member with a wrong digest and a wrong
    # reason is two. The count of members that agree is taken over members either way.
    code, summary = GATE.run(fake(mode), ROOT, SMALL)
    assert code == 1
    row = summary["suites"]["approval-binding/v1"]
    assert row["disagreements"] == failing, summary["failures"]
    assert summary["suites"]["authority-at-dispatch/v1"]["disagreements"] == 0
