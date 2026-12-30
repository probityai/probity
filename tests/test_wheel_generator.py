"""Exercise the release lock selection for both distribution checkers."""

from __future__ import annotations

import logging
import runpy
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given
from hypothesis import strategies as st

PACKAGES = Path(__file__).resolve().parents[1] / "packages"
LOCK = "requirements-release.lock"
Generator = Callable[[Path], str]


@pytest.fixture(scope="module", params=["agent-evidence-observer", "agent-evidence-verify"])
def reader(request: pytest.FixtureRequest) -> Generator:
    """Load each standalone checker without sharing a module search path."""
    script = PACKAGES / request.param / "scripts" / "distribution_checks.py"
    return runpy.run_path(str(script), run_name=request.param)["wheel_generator"]


def lock_row(version: str) -> str:
    """Represent one requirement in the hash-pinned release lock format."""
    return f"setuptools=={version} \\\n    --hash=sha256:{'a' * 64}\n"


class TestWheelGenerator:
    """Require the tool selected for the source snapshot under inspection."""

    class TestPassingCases:
        @pytest.mark.parametrize("version", ["84.0.0", "84.2.1"])
        def test_selected_snapshot(
            self, tmp_path: Path, reader: Generator, version: str
        ) -> None:
            """The input file and member-local lock can both disagree with the root."""
            member = tmp_path / "packages" / "member"
            member.mkdir(parents=True)
            (member / LOCK).write_text(lock_row("79.0.0"), encoding="utf-8")
            (tmp_path / "requirements-release.in").write_text("setuptools==99.0.0\n")
            (tmp_path / LOCK).write_text(
                "# via setuptools\nsetuptools-scm==8.0.0\n" + lock_row(version),
                encoding="utf-8",
            )
            assert reader(member) == f"setuptools ({version})"

        @given(st.tuples(st.integers(0, 999), st.integers(0, 999), st.integers(0, 999)))
        def test_standalone_snapshot(
            self, reader: Generator, parts: tuple[int, int, int]
        ) -> None:
            """A legacy standalone source tree carries its own release lock."""
            version = ".".join(map(str, parts))
            with TemporaryDirectory() as directory:
                root = Path(directory)
                (root / LOCK).write_text(lock_row(version), encoding="utf-8")
                assert reader(root) == f"setuptools ({version})"

    class TestFailingCases:
        @pytest.mark.parametrize(
            "contents",
            [
                None,
                "",
                "# setuptools==84.0.0\n",
                "setuptools-scm==84.2.1\n",
                lock_row("84.*"),
                lock_row("not-a-version"),
                lock_row("84.0.0") * 2,
                lock_row("84.0.0") + lock_row("84.2.1"),
                lock_row("84.2.1") + "setuptools>=83\n",
                lock_row("84.2.1; python_version > '3.10'"),
                lock_row("84.2.1").replace("==", ">="),
            ],
        )
        def test_no_unambiguous_pin(
            self,
            tmp_path: Path,
            reader: Generator,
            contents: str | None,
            caplog: pytest.LogCaptureFixture,
        ) -> None:
            """A missing or ambiguous workspace lock cannot use the local fallback."""
            member = tmp_path / "packages" / "member"
            member.mkdir(parents=True)
            (member / LOCK).write_text(lock_row("84.0.0"), encoding="utf-8")
            if contents is not None:
                (tmp_path / LOCK).write_text(contents, encoding="utf-8")
            message = "Expected one exact setuptools pin in requirements-release.lock"
            with caplog.at_level(logging.ERROR), pytest.raises(ValueError) as caught:
                reader(member)
            assert str(caught.value) == message
            assert caplog.messages == [message]
