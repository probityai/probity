"""The identity vectors action: its shape, its shell steps run against stand-in interpreters, and its CI job."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "actions" / "records-identity" / "action.yml"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
VECTORS = "packages/probity-records/vectors/shared/identity.json"
EXPRESSION = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
SHA = re.compile(r"[0-9a-f]{40}")


def _action() -> dict:
    return yaml.safe_load(ACTION.read_text(encoding="utf-8"))


def _steps() -> list[dict]:
    return _action()["runs"]["steps"]


def test_the_action_is_a_composite_with_one_required_input() -> None:
    action = _action()
    assert action["runs"]["using"] == "composite"
    assert list(action["inputs"]) == ["vectors"]
    assert action["inputs"]["vectors"]["required"] is True
    assert "default" not in action["inputs"]["vectors"]
    assert list(action["outputs"]) == ["python"]


def test_no_expression_is_written_into_a_shell_script() -> None:
    """An input reaches the shell through a quoted environment variable, never through the script text."""
    for step in _steps():
        assert step["shell"] == "bash", step["name"]
        assert not EXPRESSION.search(step["run"]), f"{step['name']}: an expression sits in the script"


def test_every_step_that_uses_another_action_pins_a_commit() -> None:
    for step in _steps():
        if "uses" in step:
            assert SHA.fullmatch(step["uses"].split("@", 1)[1]), step["uses"]


def _stub(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class Runner:
    """Runs the action's two steps under bash with expressions filled in and `python` replaced by a stand-in."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.log = tmp / "calls.log"
        self.output = tmp / "github-output"
        self.output.write_text("", encoding="utf-8")
        self.bin = tmp / "bin"
        self.bin.mkdir()
        self.action_path = tmp / "work" / "actions" / "records-identity"
        self.temp = tmp / "runner-temp"
        self.temp.mkdir()
        self.exit_code = 0
        # What every interpreter does: log the argument vector, one argument per line, and exit as told.
        self.interpreter = (
            f'for a in "$@"; do printf "%s\\n" "$a" >> "{self.log}"; done; printf "%s\\n" "--" >> "{self.log}"\n'
        )
        _stub(self.bin / "python", self.interpreter + 'if [ "$1 $2" = "-m venv" ]; then mkdir -p "$3/bin"; '
              f'cp "{self.bin}/venv-python" "$3/bin/python"; fi\n')
        self.venv_python()

    def venv_python(self) -> None:
        """The interpreter of the environment: the one the install step copies in, and the one a lone check step finds."""
        _stub(self.bin / "venv-python", self.interpreter + f"exit {self.exit_code}\n")
        built = self.temp / "records-identity-venv" / "bin"
        built.mkdir(parents=True, exist_ok=True)
        _stub(built / "python", self.interpreter + f"exit {self.exit_code}\n")

    def context(self, vectors: str) -> dict[str, str]:
        return {
            "github.action_path": str(self.action_path),
            "runner.temp": str(self.temp),
            "inputs.vectors": vectors,
            "steps.install.outputs.python": f"{self.temp}/records-identity-venv/bin/python",
        }

    def run(self, step: dict, vectors: str) -> subprocess.CompletedProcess[str]:
        context = self.context(vectors)

        def fill(match: re.Match[str]) -> str:
            return context[match.group(1)]  # an expression this table lacks is a KeyError: the test is out of date

        env = {name: EXPRESSION.sub(fill, str(value)) for name, value in step.get("env", {}).items()}
        env |= {"PATH": f"{self.bin}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(self.output), "HOME": str(self.tmp)}
        return subprocess.run(["bash", "-c", step["run"]], env=env, cwd=self.tmp, capture_output=True, text=True,
                              check=False)

    def calls(self) -> list[list[str]]:
        text = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
        return [part.split("\n") for part in text.split("--\n") if part]


@pytest.fixture
def runner(tmp_path: Path) -> Runner:
    return Runner(tmp_path)


def test_the_install_step_builds_a_private_environment_from_the_shipped_source(runner: Runner) -> None:
    done = runner.run(_steps()[0], "ignored")
    assert done.returncode == 0, done.stderr
    venv = f"{runner.temp}/records-identity-venv"
    source = f"{runner.action_path}/../../packages/probity-records"
    assert runner.calls() == [["-m", "venv", venv, ""], ["-m", "pip", "install", "--quiet", source, ""]]
    assert runner.output.read_text(encoding="utf-8") == f"python={venv}/bin/python\n"


def test_the_install_step_fails_when_the_environment_cannot_be_built(runner: Runner) -> None:
    _stub(runner.bin / "python", 'exit 3\n')
    assert runner.run(_steps()[0], "ignored").returncode == 3


@pytest.mark.parametrize("code", [0, 1, 2])
def test_the_check_step_ends_with_the_status_of_the_check(runner: Runner, code: int) -> None:
    runner.exit_code = code
    runner.venv_python()
    assert runner.run(_steps()[1], VECTORS).returncode == code
    assert runner.calls() == [["-m", "probity_records", "identity-vectors", "--check", VECTORS, ""]]


def test_a_vectors_path_is_one_argument_whatever_it_holds(runner: Runner) -> None:
    hostile = 'a b"; touch pwned; echo "$(touch pwned2)'
    runner.run(_steps()[1], hostile)
    assert runner.calls() == [["-m", "probity_records", "identity-vectors", "--check", hostile, ""]]
    assert not (runner.tmp / "pwned").exists() and not (runner.tmp / "pwned2").exists()


def _job() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["records-identity"]


def test_the_ci_job_runs_the_action_on_the_committed_vectors() -> None:
    steps = _job()["steps"]
    [call] = [s for s in steps if s.get("uses") == "./actions/records-identity"]
    assert call["with"] == {"vectors": VECTORS}
    assert (ROOT / VECTORS).is_file()
    assert any(s.get("uses", "").startswith("actions/setup-python@") for s in steps[: steps.index(call)])


def test_the_ci_job_requires_a_tampered_copy_to_be_refused() -> None:
    steps = _job()["steps"]
    [control] = [s for s in steps if "tampered" in s.get("name", "")]
    call = next(s for s in steps if s.get("uses") == "./actions/records-identity")
    assert steps.index(control) > steps.index(call)
    assert "continue-on-error" not in control
    assert 'test "$status" -eq 1' in control["run"]
    assert control["env"]["PROBITY_PYTHON"] == "${{ steps.identity.outputs.python }}"


def test_the_ci_job_tampers_an_input_and_empties_the_file_too() -> None:
    """A check that read only ``expected`` passed a copy with a weakened input, and an empty file: the control
    alters an input member with ``expected`` kept, and checks ``[]``, and requires both to be refused."""
    [control] = [s for s in _job()["steps"] if "tampered" in s.get("name", "")]
    run = control["run"]
    assert 'v[0]["at"]' in run and "identity-input.json" in run
    assert "identity-empty.json" in run and "printf '[]'" in run
    assert run.count('test "$status" -eq 1') == 3
    assert '"$RUNNER_TEMP/identity-empty.out" "$PROBITY_VECTORS"' in run  # the empty file's output, not only its status
