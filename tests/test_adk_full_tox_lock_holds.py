"""The patched-ADK full tox job holds the dependencies the selected ADK commit leaves unbounded.

The selected commit ships no lock, so the job writes one with ``uv lock`` and the lock follows PyPI. Two releases
broke that job without any change here: daytona 2.1.0 (2026-11-20), httpx2 2.17.0 (2026-11-30) and google-auth
2.63.2 (2026-12-02). httpx2 2.17.0
makes ``Timeout`` raise ``TypeError`` for a value that is not a number, ``None``, a tuple or a ``Timeout``; the
selected commit's ``TestPortableTimeout`` builds exactly that input and expects it stored whole, so four of the five
matrix legs failed on it and dropped a pull request from the merge queue. google-auth 2.63.2 makes impersonated
credentials validate the source credentials' ``universe_domain`` at construction, and the selected commit's
``TestEventarcClient.test_get_credential_id`` passes a bare mock there, so all five legs failed on it and dropped a
pull request again. The job holds each package at the version
in the last green run's lock with ``uv lock --upgrade-package``, which tox's ``uv sync --locked`` accepts.
google-cloud-bigquery 3.47.2 (2026-12-18) dropped the ``str`` check in ``_helpers._validate_universe``, which its
``Client`` calls, so the selected commit's mocked-credentials BigQuery tests failed on every leg. Its last green
version, 3.47.1, needs Python 3.11, so an exact pin left the py310 split unresolvable; that hold is a ceiling,
``<3.47.2``, which each split resolves to its own newest version below the bad release.

These checks read the workflow with a YAML parser and the step's shell words with ``shlex``, so a hold survives a
reflow of the command and a comment that merely names a version does not count as one.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
JOB = "observer-adk-current-consumer-upstream-full-tox"
LOCK_STEP = "Generate the missing upstream dependency lock without changing tox"
TOX_STEP = "Run unchanged tox on the recorded patched ADK source and sample"
HOLDS = {
    "daytona": "==0.233.0",
    "httpx2": "==2.16.2",
    "google-auth": "==2.63.1",
    "google-cloud-bigquery": "<3.47.2",
}


def _steps() -> list[dict]:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    return workflow["jobs"][JOB]["steps"]


def _step(name: str) -> dict:
    return next(step for step in _steps() if step.get("name") == name)


def _lock_words() -> list[str]:
    """The words of the lock step's one ``uv lock`` command, without comments, redirections or the ``tee`` pipe."""
    lines = [line.strip() for line in _step(LOCK_STEP)["run"].splitlines()]
    commands = [line for line in lines if line and not line.startswith("#") and " lock " in line]
    assert len(commands) == 1, commands
    words = shlex.split(commands[0])
    stops = [i for i, word in enumerate(words) if word == "|" or re.match(r"^\d*[<>]", word)]
    return words[: stops[0]] if stops else words


def test_the_lock_step_holds_each_unbounded_dependency_at_its_last_green_version():
    words = _lock_words()
    held = [words[i + 1] for i, word in enumerate(words) if word == "--upgrade-package"]
    assert sorted(held) == sorted(f"{name}{spec}" for name, spec in HOLDS.items())


def test_a_hold_is_a_package_pin_and_never_a_global_date_ceiling():
    """A global --exclude-newer is a lock setting, and tox's `uv sync --locked` refused a lock written with one."""
    words = _lock_words()
    options = words[words.index("lock") + 1 :]
    assert options[0::2] == ["--upgrade-package"] * len(HOLDS), options
    assert not any(word.startswith("--exclude-newer") for word in words)


def test_the_lock_is_written_before_tox_reads_it():
    names = [step.get("name") for step in _steps()]
    assert names.index(LOCK_STEP) < names.index(TOX_STEP)


def test_tox_itself_is_run_unchanged():
    """The hold goes in the lock, not in tox: the recorded commit's tox.ini stays the thing that runs."""
    run = _step(TOX_STEP)["run"]
    commands = [line.strip() for line in run.splitlines() if line.strip() and not line.strip().startswith("#")]
    assert any(" -e " in command and "bin/tox" in command for command in commands)
    assert "--override" not in run and "-x " not in run and "--skip" not in run
