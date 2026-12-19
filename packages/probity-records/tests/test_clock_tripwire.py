"""The runtime tripwire: real clock reads are caught however the name was bound, and exemptions are exact."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from probity_records.clock import FixedClock
from probity_records.clock_tripwire import (
    Exemption,
    Read,
    Tripwire,
    WallClockUse,
    load_exemptions,
)

# The subprocess cases run in a fresh interpreter, so the tripwire under test is the only one installed.


def _run(
    code: str,
    tmp_path: Path,
    *,
    exempt: str | None = None,
    bind_early: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run ``code`` as a module under a fresh tripwire. ``bind_early`` imports it before installing, so the names
    it binds from ``time`` are the real builtins and only the monitor sees the calls."""
    module = tmp_path / "pipeline_under_test.py"
    module.write_text(textwrap.dedent(code))
    driver = tmp_path / "driver.py"
    driver.write_text(
        textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(tmp_path)!r})
        if {bind_early!r}:
            import pipeline_under_test
        from probity_records.clock_tripwire import Tripwire, WallClockUse, load_exemptions
        wire = Tripwire(load_exemptions({str(exempt)!r}) if {exempt is not None!r} else ())
        wire.install()
        raised = None
        try:
            import pipeline_under_test
            pipeline_under_test.run()
        except WallClockUse as exc:
            raised = exc.read
        wire.uninstall()
        for read in wire.take():
            print("READ", read.function, read.reader, read.origin)
        print("RAISED", raised.function if raised else None)
    """)
    )
    return subprocess.run(
        [sys.executable, str(driver)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _reads(out: str) -> list[tuple[str, ...]]:
    return [
        tuple(line.split()[1:]) for line in out.splitlines() if line.startswith("READ ")
    ]


def test_an_attribute_read_raises_at_the_call_site(tmp_path: Path) -> None:
    proc = _run(
        """
        import time
        def run():
            return time.time()
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert "RAISED time.time" in proc.stdout
    assert ("time.time", "pipeline_under_test", "pipeline_under_test") in _reads(
        proc.stdout
    )


def test_a_reference_saved_before_install_is_still_seen(tmp_path: Path) -> None:
    saved = tmp_path / "saved_early.py"
    saved.write_text("from time import monotonic_ns as EARLY\n")
    driver = tmp_path / "early_driver.py"
    driver.write_text(
        textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(tmp_path)!r})
        import saved_early  # binds the real builtin before the tripwire exists
        from probity_records.clock_tripwire import Tripwire
        wire = Tripwire()
        wire.install()
        def reader():
            return saved_early.EARLY()
        reader()
        wire.uninstall()
        print([(r.function, r.reader) for r in wire.take()])
    """)
    )
    proc = subprocess.run(
        [sys.executable, str(driver)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "('time.monotonic_ns', '__main__')" in proc.stdout


def test_datetime_now_is_caught_though_it_cannot_be_patched(tmp_path: Path) -> None:
    proc = _run(
        """
        from datetime import UTC, date, datetime
        def run():
            datetime.now(UTC)
            date.today()
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    functions = {r[0] for r in _reads(proc.stdout)}
    assert {"datetime.datetime.now", "datetime.date.today"} <= functions


def test_asyncio_sleep_raises(tmp_path: Path) -> None:
    exempt = tmp_path / "loop.toml"
    exempt.write_text(
        '[[exempt]]\nreader = "asyncio.*"\nreason = "the event loop reads its own time"\nrow = "R"\n'
    )
    proc = _run(
        """
        import asyncio
        def run():
            async def main():
                await asyncio.sleep(0)
            asyncio.run(main())
    """,
        tmp_path,
        exempt=str(exempt),
    )
    assert proc.returncode == 0, proc.stderr
    assert "RAISED asyncio.sleep" in proc.stdout


def test_a_fixed_clock_reads_nothing(tmp_path: Path) -> None:
    proc = _run(
        """
        from probity_records.clock import FixedClock, HighWater
        def run():
            clock = FixedClock(10**18)
            clock.advance(5)
            clock.timer(clock.monotonic() + 3, lambda: None)
            clock.sleep_until(clock.monotonic() + 10)
            return HighWater(clock).now()
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert _reads(proc.stdout) == [] and "RAISED None" in proc.stdout


def test_the_system_clock_is_not_exempt(tmp_path: Path) -> None:
    proc = _run(
        """
        from probity_records.clock import SystemClock
        def run():
            return SystemClock().now()
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert ("time.time_ns", "probity_records.clock", "pipeline_under_test") in _reads(
        proc.stdout
    )


def test_a_stdlib_read_is_attributed_to_the_code_that_called_the_stdlib(
    tmp_path: Path,
) -> None:
    proc = _run(
        """
        import queue
        def run():
            q = queue.Queue()
            q.put(1)
            return q.get(timeout=1)
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    # Queue.get with a timeout reads time.monotonic, bound in queue before the tripwire installs, so the monitor
    # records it: the reader is queue, the origin the code that called it. (The logging record stamp, the example
    # here until 0.16.3, is now recognised by its frame chain: tests/test_clock_tripwire_logrecord.py.)
    assert ("time.monotonic", "queue", "pipeline_under_test") in _reads(proc.stdout), proc.stdout


def test_an_exemption_by_reader_lets_only_that_read_through(tmp_path: Path) -> None:
    exempt = tmp_path / "CLOCK-EXEMPT.toml"
    exempt.write_text(
        textwrap.dedent("""
        [[exempt]]
        reader = "logging"
        functions = ["time.time_ns", "time.time"]
        reason = "log record timestamps; the pipeline never reads them back"
        tier = "none"
        row = "ID-TEST-ROW"
    """)
    )
    proc = _run(
        """
        import logging, time
        def run():
            logging.getLogger("x").warning("hi")
            time.time()
    """,
        tmp_path,
        exempt=str(exempt),
    )
    assert proc.returncode == 0, proc.stderr
    assert _reads(proc.stdout) == [
        ("time.time", "pipeline_under_test", "pipeline_under_test")
    ]


def test_exemption_file_refuses_unknown_fields_and_missing_rows(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text('[[exempt]]\nreader = "x"\nreason = "r"\nrow = "R"\nwhatever = 1\n')
    with pytest.raises(ValueError, match="unknown fields"):
        load_exemptions(bad)
    bad.write_text('[[exempt]]\nreader = "x"\nreason = "r"\n')
    with pytest.raises(ValueError, match="board row"):
        load_exemptions(bad)
    bad.write_text('[[exempt]]\nreason = "r"\nrow = "R"\n')
    with pytest.raises(ValueError, match="reader, an origin"):
        load_exemptions(bad)
    bad.write_text("extra = 1\n")
    with pytest.raises(ValueError, match="unknown keys"):
        load_exemptions(bad)
    empty = tmp_path / "empty.toml"
    empty.write_text("")
    assert load_exemptions(empty) == ()


def test_exemption_matching_is_by_reader_origin_and_function() -> None:
    read = Read("time.monotonic", "threading", "pkg.mod", "f.py:1")
    assert Exemption("r", reader="threading").matches(read)
    assert Exemption("r", origin="pkg.*").matches(read)
    assert not Exemption("r", reader="threading", origin="other").matches(read)
    assert not Exemption("r", reader="threading", functions=("time.time",)).matches(
        read
    )


def test_installing_twice_is_refused_and_uninstall_restores_the_module() -> None:
    import time

    real = time.time
    wire = Tripwire()
    wire.install()
    try:
        assert time.time is not real
        with pytest.raises(RuntimeError, match="already installed"):
            wire.install()
    finally:
        wire.uninstall()
    assert time.time is real


def test_the_pytest_plugin_fails_a_test_that_reads_the_clock(tmp_path: Path) -> None:
    (tmp_path / "test_reads.py").write_text(
        textwrap.dedent("""
        import time
        from probity_records.clock import FixedClock

        def test_clean():
            clock = FixedClock(0)
            clock.advance(1)

        def test_reads():
            time.monotonic()
    """)
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "probity_records.clock_tripwire",
            "-p",
            "no:cacheprovider",
            str(tmp_path / "test_reads.py"),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=tmp_path,
        check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "1 failed, 1 passed" in proc.stdout
    assert "WallClockUse" in proc.stdout and "time.monotonic" in proc.stdout


def test_wall_clock_use_names_the_caller() -> None:
    read = Read("time.time", "pkg.mod", "pkg.mod", "/x/pkg/mod.py:3")
    assert "pkg.mod" in str(WallClockUse(read)) and WallClockUse(read).read is read
    assert FixedClock(0).now() == 0


def test_install_skips_a_reader_this_python_does_not_have(tmp_path: Path) -> None:
    # uuid6 and uuid7 are readers only from Python 3.14; on an older Python the install must still succeed.
    driver = tmp_path / "absent_reader.py"
    driver.write_text(
        textwrap.dedent("""
        import time
        from probity_records import clock_tripwire
        clock_tripwire.FORBIDDEN["time"] = clock_tripwire.FORBIDDEN["time"] | {"no_such_reader"}
        wire = clock_tripwire.Tripwire()
        wire.install()
        try:
            time.time()
        except clock_tripwire.WallClockUse:
            print("caught")
        finally:
            wire.uninstall()
    """)
    )
    done = subprocess.run(
        [sys.executable, str(driver)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "caught"


def test_a_failed_install_rolls_back_every_wrapper(tmp_path: Path) -> None:
    driver = tmp_path / "failed_install.py"
    driver.write_text(
        textwrap.dedent("""
        import sys, time, uuid
        from probity_records import clock_tripwire
        real_time, real_monotonic = time.time, time.monotonic
        real_wrap = clock_tripwire.Tripwire._wrap
        calls = []

        def failing_wrap(self, module, attr, label):
            if len(calls) == 2:
                raise OSError("wrap failed")
            calls.append(label)
            real_wrap(self, module, attr, label)

        clock_tripwire.Tripwire._wrap = failing_wrap
        wire = clock_tripwire.Tripwire()
        try:
            wire.install()
        except OSError:
            pass
        else:
            raise SystemExit("install did not fail")
        assert len(calls) == 2, calls
        assert time.time is real_time and time.monotonic is real_monotonic
        assert not getattr(time.time, clock_tripwire._MARK, False)
        assert sys.monitoring.get_tool(clock_tripwire._TOOL_ID) is None
        assert wire._active is False and not wire._saved
        clock_tripwire.Tripwire._wrap = real_wrap
        wire.install()
        wire.uninstall()
        print("rolled back")
    """)
    )
    done = subprocess.run(
        [sys.executable, str(driver)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "rolled back"


# A function that formats or converts a time it is given reads no clock; the same function with the time left out
# (or passed as None) reads the current time. The tripwire judges by the arguments, on both of its paths.

_EPOCH_TUPLE = "(2001, 1, 1, 0, 0, 0, 0, 1, 0)"
_GIVEN = {
    "time.gmtime": "gmtime(0)",
    "time.localtime": "localtime(0)",
    "time.ctime": "ctime(0)",
    "time.asctime": f"asctime({_EPOCH_TUPLE})",
    "time.strftime": f"strftime('%a', {_EPOCH_TUPLE})",
}
_OMITTED = {
    "time.gmtime": ["gmtime()", "gmtime(None)"],
    "time.localtime": ["localtime()", "localtime(None)"],
    "time.ctime": ["ctime()", "ctime(None)"],
    "time.asctime": ["asctime()"],
    "time.strftime": ["strftime('%a')"],
}
_OMITTED_CASES = [(label, call) for label, calls in _OMITTED.items() for call in calls]


def test_the_cases_cover_every_function_judged_by_its_arguments() -> None:
    from probity_records.clock_lint import TIME_ARGUMENT

    assert set(_GIVEN) == set(_OMITTED) == {f"{m}.{n}" for m, n in TIME_ARGUMENT}


@pytest.mark.parametrize("label", sorted(_GIVEN))
def test_a_call_given_its_time_reads_no_clock(label: str, tmp_path: Path) -> None:
    proc = _run(
        f"""
        import time
        def run():
            return time.{_GIVEN[label]}
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert _reads(proc.stdout) == [] and "RAISED None" in proc.stdout, proc.stdout


@pytest.mark.parametrize("label", sorted(_GIVEN))
def test_a_reference_bound_early_and_given_its_time_reads_no_clock(
    label: str, tmp_path: Path
) -> None:
    name = label.split(".")[1]
    proc = _run(
        f"""
        from time import {name}
        def run():
            return {_GIVEN[label]}
    """,
        tmp_path,
        bind_early=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert _reads(proc.stdout) == [] and "RAISED None" in proc.stdout, proc.stdout


@pytest.mark.parametrize(("label", "call"), _OMITTED_CASES)
def test_a_call_that_leaves_out_its_time_still_raises(
    label: str, call: str, tmp_path: Path
) -> None:
    proc = _run(
        f"""
        import time
        def run():
            return time.{call}
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert f"RAISED {label}" in proc.stdout, proc.stdout
    assert (label, "pipeline_under_test", "pipeline_under_test") in _reads(proc.stdout)


@pytest.mark.parametrize(("label", "call"), _OMITTED_CASES)
def test_a_reference_bound_early_that_leaves_out_its_time_is_still_seen(
    label: str, call: str, tmp_path: Path
) -> None:
    proc = _run(
        f"""
        from time import {label.split(".")[1]}
        def run():
            return {call}
    """,
        tmp_path,
        bind_early=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert (label, "pipeline_under_test", "pipeline_under_test") in _reads(proc.stdout)


def test_a_spread_call_whose_count_cannot_be_read_is_judged_a_read(
    tmp_path: Path,
) -> None:
    # strftime's time is its second argument; through f(*args) the monitor cannot count them, so it fails closed.
    proc = _run(
        f"""
        from time import strftime
        def run():
            parts = ("%a", {_EPOCH_TUPLE})
            return strftime(*parts)
    """,
        tmp_path,
        bind_early=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert ("time.strftime", "pipeline_under_test", "pipeline_under_test") in _reads(
        proc.stdout
    )


def test_parsing_and_formatting_given_dates_at_import_reads_no_clock(
    tmp_path: Path,
) -> None:
    # datetime.strptime builds _strptime's LocaleTime on first use, which formats fixed dates through calendar and
    # time.strftime(fmt, tuple); date.strftime calls time.strftime from C the same way.
    proc = _run(
        """
        import sys
        assert "_strptime" not in sys.modules, "the first strptime must happen under the tripwire"
        import calendar
        from datetime import date, datetime, timezone
        PARSED = datetime.strptime("2026-01-02T03:04:05Z", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        NAMES = [calendar.day_abbr[i] for i in range(7)] + [calendar.month_name[i] for i in range(13)]
        STAMP = date(2001, 1, 1).strftime("%a %b %d")
        def run():
            return PARSED, NAMES, STAMP
    """,
        tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert _reads(proc.stdout) == [] and "RAISED None" in proc.stdout, proc.stdout


# The exemption file is found from the project's own pytest configuration (ini key clock_exempt), so a runner that is
# not CI (a batch job, a developer, a child pytest) runs the same suite. PROBITY_CLOCK_EXEMPT overrides the key.

_READS_AT_IMPORT = """
import time
STARTED = time.monotonic()  # a read at collection, the shape of temporalio.runtime's module-level time.time()

def test_reads_in_the_call():
    time.monotonic()
"""


def _exempt_file(path: Path, reader: str) -> Path:
    path.write_text(
        textwrap.dedent(f"""
        [[exempt]]
        reader = "{reader}"
        functions = ["time.monotonic"]
        reason = "the test module under the tripwire reads the clock on purpose"
        row = "TEST-ROW"
    """)
    )
    return path


def _ini_project(tmp_path: Path, ini_lines: str) -> Path:
    project = tmp_path / "project"
    (project / "tests" / "deep").mkdir(parents=True)
    (project / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\n" + textwrap.dedent(ini_lines)
    )
    (project / "tests" / "deep" / "test_reads_at_import.py").write_text(
        textwrap.dedent(_READS_AT_IMPORT)
    )
    return project


def _pytest_in(
    project: Path, cwd: Path, *, env_value: str | None = None, plugin_flag: bool = True
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "PROBITY_CLOCK_EXEMPT"}
    if env_value is not None:
        env["PROBITY_CLOCK_EXEMPT"] = env_value
    flags = ["-p", "probity_records.clock_tripwire"] if plugin_flag else []
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", *flags,
         str(project / "tests" / "deep" / "test_reads_at_import.py")],
        capture_output=True, text=True, timeout=120, cwd=cwd, env=env, check=False,
    )  # fmt: skip


def test_the_ini_key_names_the_exemption_file_relative_to_the_ini_file(
    tmp_path: Path,
) -> None:
    exempt = _exempt_file(tmp_path / "CLOCK-EXEMPT.toml", "test_reads_at_import")
    project = _ini_project(tmp_path, 'clock_exempt = "../CLOCK-EXEMPT.toml"\n')
    # run from an unrelated directory: the file is found from the ini file, never from the working directory
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    done = _pytest_in(project, elsewhere)
    out = done.stdout + done.stderr
    assert done.returncode == 0, out
    assert "1 passed" in out
    assert f"clock tripwire: 1 exemptions from {exempt.resolve()}" in out


def test_the_plugin_named_in_addopts_reads_the_key_before_collection(
    tmp_path: Path,
) -> None:
    exempt = _exempt_file(tmp_path / "CLOCK-EXEMPT.toml", "test_reads_at_import")
    project = _ini_project(
        tmp_path,
        'addopts = ["-p", "probity_records.clock_tripwire"]\nclock_exempt = "../CLOCK-EXEMPT.toml"\n',
    )
    done = _pytest_in(project, project, plugin_flag=False)
    out = done.stdout + done.stderr
    assert done.returncode == 0, out
    assert f"clock tripwire: 1 exemptions from {exempt.resolve()}" in out


def test_the_environment_variable_overrides_the_ini_key(tmp_path: Path) -> None:
    _exempt_file(tmp_path / "CLOCK-EXEMPT.toml", "some_other_module")
    chosen = _exempt_file(tmp_path / "OVERRIDE.toml", "test_reads_at_import")
    project = _ini_project(tmp_path, 'clock_exempt = "../CLOCK-EXEMPT.toml"\n')
    done = _pytest_in(project, project, env_value=str(chosen))
    out = done.stdout + done.stderr
    assert done.returncode == 0, out
    assert f"clock tripwire: 1 exemptions from {chosen.resolve()}" in out
    # the ini file alone exempts another module, so the read at collection fails the run
    plain = _pytest_in(project, project)
    assert plain.returncode != 0, plain.stdout + plain.stderr
    assert "WallClockUse" in plain.stdout + plain.stderr


@pytest.mark.parametrize("how", ["ini", "env"])
def test_a_named_file_that_does_not_exist_is_a_usage_error(
    how: str, tmp_path: Path
) -> None:
    project = _ini_project(
        tmp_path, 'clock_exempt = "../MISSING.toml"\n' if how == "ini" else ""
    )
    missing = (tmp_path / "MISSING.toml").resolve()
    done = _pytest_in(
        project, tmp_path, env_value=str(missing) if how == "env" else None
    )
    out = done.stdout + done.stderr
    assert done.returncode == 4, out  # pytest's usage-error exit
    assert str(missing) in out and "does not exist" in out


def test_with_no_key_and_no_variable_nothing_is_exempt_and_the_header_says_so(
    tmp_path: Path,
) -> None:
    project = _ini_project(tmp_path, "")
    done = _pytest_in(project, project)
    out = done.stdout + done.stderr
    assert done.returncode != 0, out
    assert "clock tripwire: no exemption file" in out
    assert "WallClockUse" in out and "time.monotonic" in out
