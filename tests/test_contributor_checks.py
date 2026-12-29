"""Check the documented repository commands against the job that runs them."""

import itertools
import re
import shlex
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
GUIDES = ("README.md", "CONTRIBUTING.md", "AGENTS.md")


def _root_commands(guide: str) -> list[list[str]]:
    """Read standalone and inline uv commands without executing documentation."""
    text = (ROOT / guide).read_text(encoding="utf-8")
    commands = re.findall(r"(?m)(?:^|`)(uv (?:run|sync) [^`\n]+)", text)
    return [shlex.split(command) for command in commands]


@pytest.fixture(scope="module")
def ci_test_command() -> list[str]:
    """Find the pytest invocation in the root lint job."""
    path = ROOT / ".github/workflows/ci.yml"
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]["lint"]["steps"]
    commands = [shlex.split(step["run"]) for step in steps if "pytest" in step.get("run", "")]
    assert len(commands) == 1
    return commands[0]


class TestContributorChecks:
    class TestPassingCases:
        @pytest.mark.parametrize("guide", GUIDES)
        def test_repository_tests_match_the_ci_job(self, guide: str, ci_test_command: list[str]) -> None:
            assert ci_test_command in _root_commands(guide)

    class TestFailingCases:
        @pytest.mark.parametrize("guide", GUIDES)
        def test_no_unscoped_collection_or_conflicting_extras(self, guide: str) -> None:
            for command in _root_commands(guide):
                if "pytest" in command:
                    args = command[command.index("pytest") + 1 :]
                    assert any(arg == "tests" or arg.startswith("packages/") for arg in args)
                if "--all-extras" in command:
                    # Observer's current and historical Inspect pins cannot coexist.
                    excluded = {name for flag, name in itertools.pairwise(command) if flag == "--no-extra"}
                    assert excluded & {"inspect", "inspect-historical"}
