"""agent-evidence-verify is published only after its built wheel agrees with every corpus it answers."""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _job(workflow: str, name: str) -> str:
    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  \S|\Z)", workflow, re.MULTILINE | re.DOTALL)
    assert match, name
    return match.group(1)


def test_the_verify_publish_job_needs_the_corpus_agreement_job() -> None:
    release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    needs = re.search(r"^    needs: \[([^\]]*)\]", _job(release, "publish-agent-evidence-verify"), re.MULTILINE)
    assert needs and "corpus-agreement" in needs.group(1).split(", ")


def test_the_corpus_agreement_job_checks_the_built_wheel() -> None:
    job = _job((WORKFLOWS / "release.yml").read_text(encoding="utf-8"), "corpus-agreement")
    assert "needs.resolve.outputs.distribution == 'agent-evidence-verify'" in job
    assert "name: python-distributions-agent-evidence-verify" in job
    assert 'test "$(cat SOURCE-COMMIT)" = "$GITHUB_SHA"' in job
    assert "--no-install-workspace" in job and "--no-deps release-artifacts/dist/*.whl" in job
    assert "check-corpus-agreement.py" in job and "--verifier .venv/bin/agent-evidence-verify" in job
    assert "continue-on-error" not in job


def test_ci_runs_the_corpus_agreement_gate_on_every_verify_change() -> None:
    job = _job((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"), "agent-evidence-verify-conformance")
    assert "scripts/check-corpus-agreement.py --verifier 'agent-evidence-verify'" in job
