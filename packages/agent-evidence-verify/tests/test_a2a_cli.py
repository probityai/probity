"""Exercise both installed entry points with and without the optional A2A transport."""

from __future__ import annotations

import logging
import subprocess
import sys
from importlib.metadata import distribution
from unittest.mock import Mock, patch

import pytest
from hypothesis import given
from hypothesis import strategies as st

_COMMANDS = ("probity-a2a", "probity-a2a-client")
_SHIM = "agent_evidence_verify.a2a_cli"
# Keep this check independent of the optional packages installed by the CI matrix.
_NO_SDK = """
import sys
from importlib.metadata import distribution
class MissingExtras:
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {"a2a", "httpx"}:
            raise ModuleNotFoundError(f"No module named '{fullname}'", name=fullname)
        return None
sys.meta_path.insert(0, MissingExtras())
entry, = distribution("agent-evidence-verify").entry_points.select(
    group="console_scripts", name=sys.argv[1]
)
sys.argv = sys.argv[1:]
raise SystemExit(entry.load()())
"""


def _hint(command: str) -> str:
    """State the exact recovery command expected from an incomplete installation."""
    return f"{command}: install the optional A2A dependencies with python -m pip install 'agent-evidence-verify[a2a]'"


class TestA2aCli:
    """Check the console script contract without starting a listener or contacting a peer."""

    class TestPassingCases:
        """Preserve argument handling and exit codes when the transport is present."""

        @pytest.mark.parametrize("command", _COMMANDS)
        @given(
            argv=st.lists(st.text(max_size=40), max_size=6), status=st.integers(0, 255)
        )
        def test_dispatch(self, command: str, argv: list[str], status: int) -> None:
            """Dispatch to the registered implementation exactly once, including empty arguments."""
            from agent_evidence_verify import a2a_cli

            handler = Mock(return_value=status)
            (entry,) = distribution("agent-evidence-verify").entry_points.select(
                group="console_scripts", name=command
            )
            with patch.object(a2a_cli, "_load", return_value=handler) as load:
                assert entry.load()(argv) == status
            load.assert_called_once_with(command)
            handler.assert_called_once_with(argv)

    class TestFailingCases:
        """Missing extras have an installation hint. Defects in installed code must surface."""

        @pytest.mark.parametrize("command", _COMMANDS)
        def test_base_install(self, command: str) -> None:
            """A minimal install must avoid a traceback and keep stdout free of verdicts."""
            result = subprocess.run(
                [sys.executable, "-I", "-c", _NO_SDK, command, "--help"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert result.stderr == _hint(command) + "\n"
            assert result.stdout == ""
            assert result.returncode == 2

        @pytest.mark.parametrize("command", _COMMANDS)
        @pytest.mark.parametrize("dependency", ["a2a", "httpx", "starlette"])
        def test_known_missing_dependency(
            self,
            command: str,
            dependency: str,
            caplog: pytest.LogCaptureFixture,
            capsys: pytest.CaptureFixture[str],
        ) -> None:
            """Emit one stable explanation even when the optional environment is incomplete."""
            from agent_evidence_verify import a2a_cli

            (entry,) = distribution("agent-evidence-verify").entry_points.select(
                group="console_scripts", name=command
            )
            error = ModuleNotFoundError("implementation detail", name=dependency)
            caplog.set_level(logging.DEBUG, logger=_SHIM)
            with patch.object(a2a_cli, "_load", side_effect=error):
                assert entry.load()([]) == 2
            output = capsys.readouterr()
            assert output.out == ""
            assert output.err == _hint(command) + "\n"
            assert caplog.messages == []

        @pytest.mark.parametrize(
            "dependency", ["a2a.server.routes", "internal_dependency"]
        )
        @pytest.mark.parametrize("during_call", [False, True])
        def test_propagates_unrelated_failure(
            self,
            dependency: str,
            during_call: bool,
            caplog: pytest.LogCaptureFixture,
        ) -> None:
            """Avoid reporting an SDK version mismatch or an internal error as a missing extra."""
            from agent_evidence_verify import a2a_cli

            error = ModuleNotFoundError(f"missing {dependency}", name=dependency)
            loaded = Mock(side_effect=error)
            caplog.set_level(logging.DEBUG, logger=_SHIM)
            with (
                patch.object(
                    a2a_cli,
                    "_load",
                    return_value=loaded,
                    side_effect=None if during_call else error,
                ),
                pytest.raises(ModuleNotFoundError) as caught,
            ):
                a2a_cli.server([])
            assert caught.value is error
            assert str(caught.value) == f"missing {dependency}"
            assert caplog.messages == []
