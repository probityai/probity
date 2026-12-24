"""The logging record stamp is recognised by the frame chain that makes it, by identity, and nothing else is.

``Logger._log`` calls ``Logger.makeRecord``, which builds a ``LogRecord`` whose ``__init__`` reads ``time.time_ns``
(``time.time`` on Python 3.12) to stamp the record. That read is log metadata no verdict reads, so the tripwire lets
it through, but only when the three frames run the standard library's own code objects with the ``logging`` module's
own globals, as captured when the tripwire installed. Every other way of reaching the clock through ``logging`` (a
user frame that builds a record, a record factory, a subclass, a reloaded or patched module, another clock function)
is judged as any other read is. Each scenario runs in a fresh interpreter so the tripwire under test is the only one.
"""

from __future__ import annotations

import inspect
import logging
import os
import subprocess
import sys
import textwrap
import threading
import time
import types
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from probity_records.clock_tripwire import Read, Tripwire, WallClockUse

_STAMP = "time.time_ns" if sys.version_info >= (3, 13) else "time.time"

# A scenario module: SETUP runs before the tripwire installs, each name in CASES is a function run under it. The
# driver prints one line per case: OK, or RAISED <function> <reader>, then one READ line per recorded read.
_DRIVER = """
import sys, traceback
sys.path.insert(0, {root!r})
import scenario
from probity_records.clock_tripwire import Tripwire, WallClockUse, load_exemptions
scenario.setup()
wire = Tripwire(load_exemptions({exempt!r}) if {exempt!r} else ())
wire.install()
scenario.WIRE = wire
for name in scenario.CASES:
    try:
        getattr(scenario, name)()
        outcome = "OK"
    except WallClockUse as exc:
        outcome = f"RAISED {{exc.read.function}} {{exc.read.reader}}"
    except Exception as exc:
        outcome = f"ERROR {{type(exc).__name__}}: {{exc}}"
    reads = wire.take()
    print("CASE", name, outcome, "|", ";".join(f"{{r.function}}@{{r.reader}}" for r in reads))
wire.uninstall()
print("DONE")
"""

_PRELUDE = """
import io, logging, sys, threading, time, types, warnings
WIRE = None
CASES = []

def case(fn):
    CASES.append(fn.__name__)
    return fn

def setup():
    pass

def _logger(name="scenario"):
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.StreamHandler(io.StringIO())
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger
"""


def _scenario(tmp_path: Path, body: str, *, exempt: str | None = None) -> dict[str, tuple[str, str]]:
    """Run the scenario cases; each case name maps to (outcome, reads)."""
    (tmp_path / "scenario.py").write_text(textwrap.dedent(_PRELUDE) + textwrap.dedent(body))
    exempt_path = ""
    if exempt is not None:
        exempt_path = str(tmp_path / "EXEMPT.toml")
        Path(exempt_path).write_text(textwrap.dedent(exempt))
    driver = tmp_path / "driver.py"
    driver.write_text(textwrap.dedent(_DRIVER.format(root=str(tmp_path), exempt=exempt_path)))
    env = {k: v for k, v in os.environ.items() if k != "PROBITY_CLOCK_EXEMPT"}
    proc = subprocess.run([sys.executable, str(driver)], capture_output=True, text=True, timeout=120, env=env,
                          check=False)
    assert proc.returncode == 0 and "DONE" in proc.stdout, proc.stdout + proc.stderr
    # A raw thread still writing its traceback when the interpreter finalizes aborts it, and a logging call that
    # fails inside a case is swallowed: neither may happen in any scenario.
    assert "Exception ignored" not in proc.stderr and "--- Logging error ---" not in proc.stderr, proc.stderr
    out: dict[str, tuple[str, str]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("CASE "):
            head, _, reads = line.partition(" | ")
            _, name, outcome = head.split(" ", 2)
            out[name] = (outcome, reads)
    return out


def _passed(result: tuple[str, str]) -> bool:
    return result == ("OK", "")


def _tripped(result: tuple[str, str], function: str = _STAMP) -> bool:
    """The read raised at its call site (the wrapper path) or was recorded (the monitor path), naming ``function``."""
    outcome, reads = result
    return outcome.startswith(f"RAISED {function} ") or f"{function}@" in reads


# ==== x-logrecord-stamp-exempt-by-frame: membership ===============================================================

_STDLIB_ENTRIES = """
@case
def logger_methods():
    log = _logger()
    log.debug("d"); log.info("i"); log.warning("w"); log.error("e"); log.critical("c"); log.log(25, "l")
    try:
        raise ValueError("x")
    except ValueError:
        log.exception("x")

@case
def logger_adapter():
    logging.LoggerAdapter(_logger(), {"k": 1}).log(logging.WARNING, "adapted")

@case
def root_module_functions():
    logging.basicConfig(stream=io.StringIO(), format="%(asctime)s %(message)s", force=True)
    logging.warning("w"); logging.error("e"); logging.critical("c"); logging.info("i"); logging.log(30, "l")

@case
def captured_warnings():
    logging.captureWarnings(True)
    try:
        warnings.warn("through logging", UserWarning, stacklevel=1)
    finally:
        logging.captureWarnings(False)

@case
def asyncio_exception_handler():
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        loop.call_exception_handler({"message": "unhandled", "exception": RuntimeError("x")})
    finally:
        loop.close()

@case
def a_handler_that_logs():
    inner = _logger("inner")
    class Relay(logging.Handler):
        def emit(self, record):
            inner.warning("relayed %s", record.getMessage())
    outer = logging.getLogger("outer")
    outer.propagate = False
    outer.addHandler(Relay())
    outer.warning("first")
"""


def test_every_stdlib_entry_into_logger_log_stamps_without_a_read(tmp_path: Path) -> None:
    results = _scenario(tmp_path, _STDLIB_ENTRIES)
    assert set(results) == {"logger_methods", "logger_adapter", "root_module_functions", "captured_warnings",
                            "asyncio_exception_handler", "a_handler_that_logs"}
    assert {name: r for name, r in results.items() if not _passed(r)} == {}


def test_an_unraisable_warning_logged_under_the_pytest_plugin_is_no_read(tmp_path: Path) -> None:
    """The red of the census run: at its cleanup pytest's unraisableexception plugin collects garbage and warns of what
    it found, outside any test's warning capture; with logging.captureWarnings(True) the warning becomes a log record
    and is stamped. The run has no exemption file, so only the frame rule can pass the stamp."""
    (tmp_path / "conftest.py").write_text(textwrap.dedent("""
        import logging
        logging.captureWarnings(True)

        class Broken:
            def __del__(self):
                raise RuntimeError("raised in __del__")

        def pytest_sessionfinish(session, exitstatus):
            cycle = Broken()
            cycle.me = cycle  # only a garbage collection frees it: the plugin's cleanup does
            del cycle
    """))
    (tmp_path / "test_nothing.py").write_text("def test_nothing():\n    pass\n")
    env = {k: v for k, v in os.environ.items() if k != "PROBITY_CLOCK_EXEMPT"}
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p",
                           "probity_records.clock_tripwire", str(tmp_path)],
                          capture_output=True, text=True, timeout=120, cwd=tmp_path, env=env, check=False)
    out = done.stdout + done.stderr
    assert "PytestUnraisableExceptionWarning" in out, out  # the warning went through logging's last-resort handler
    assert "WallClockUse" not in out and done.returncode == 0, out


# ==== x-user-frame-through-logging-trips ===========================================================================

# Each case first logs through the standard path (which must pass, so the case is not vacuous), then reaches the clock
# through logging from a frame that is not the standard chain.
_USER_SHAPES: dict[str, str] = {
    "direct_log_record": 'logging.LogRecord("n", 20, "p", 1, "m", (), None)',
    "direct_make_record": '_logger().makeRecord("n", 20, "p", 1, "m", (), None)',
    "make_log_record": 'logging.makeLogRecord({"msg": "m"})',
    "logging_time_from_user_code": "logging.time.time_ns() if hasattr(logging.time, 'time_ns') else logging.time.time()",
    "logger_subclass_make_record": """
        class Sub(logging.Logger):
            def makeRecord(self, *args, **kwargs):
                return logging.LogRecord(*args[:7])
        sub = Sub("sub"); sub.setLevel(10); sub.warning("x")""",
    "logger_subclass_log": """
        class Sub(logging.Logger):
            def _log(self, level, msg, args, exc_info=None, extra=None, stack_info=False, stacklevel=1):
                self.handle(self.makeRecord(self.name, level, "p", 1, msg, args, None))
        sub = Sub("sub"); sub.setLevel(10); sub.warning("x")""",
    "python_record_factory": """
        old = logging.getLogRecordFactory()
        def factory(*args, **kwargs):
            return old(*args, **kwargs)
        logging.setLogRecordFactory(factory)
        try:
            _logger().warning("x")
        finally:
            logging.setLogRecordFactory(old)""",
    "log_record_subclass": """
        class Rec(logging.LogRecord):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
        old = logging.getLogRecordFactory()
        logging.setLogRecordFactory(Rec)
        try:
            _logger().warning("x")
        finally:
            logging.setLogRecordFactory(old)""",
    "init_code_with_user_globals": """
        init = types.FunctionType(logging.LogRecord.__init__.__code__, {**globals(), "time": time,
                                  "_startTime": 0, "threading": threading, "os": __import__("os"),
                                  "logMultiprocessing": False, "logThreads": False, "logProcesses": False,
                                  "logAsyncioTasks": False, "sys": sys, "_srcfile": None, "normcase": None},
                                  "__init__", logging.LogRecord.__init__.__defaults__)
        class Shell:
            pass
        class Fake:
            def makeRecord(self):
                init(Shell(), "n", 20, "p", 1, "m", (), None)
            def _log(self):
                self.makeRecord()
        Fake()._log()""",
    "module_named_logging": """
        twin_log = TWIN.getLogger("twin"); twin_log.setLevel(10); twin_log.propagate = False
        twin_log.addHandler(TWIN.StreamHandler(io.StringIO()))
        twin_log.warning("x")""",
    # the real _log, the real makeRecord and LogRecord.__init__'s own code object: only the globals differ
    "init_code_with_a_copy_of_the_logging_globals": """
        init = types.FunctionType(logging.LogRecord.__init__.__code__, dict(vars(logging)), "__init__",
                                  logging.LogRecord.__init__.__defaults__)
        Rec = type("Rec", (logging.LogRecord,), {"__init__": init})
        old = logging.getLogRecordFactory()
        logging.setLogRecordFactory(Rec)
        try:
            _logger().warning("x")
        finally:
            logging.setLogRecordFactory(old)""",
}

# Built before the tripwire installs: a second module object loaded from logging's own file under the name logging
# (its import stamps _startTime, a read the case must not be about).
_TWIN_SETUP = """
TWIN = None

def setup():
    global TWIN
    import importlib.util
    spec = importlib.util.spec_from_file_location("logging", logging.__file__)
    TWIN = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(TWIN)
    assert TWIN is not logging and TWIN.__name__ == "logging"
"""


def _user_shape_case(name: str, code: str) -> str:
    body = textwrap.indent(textwrap.dedent(code).strip("\n"), "    ")
    return _TWIN_SETUP + f"""
@case
def standard_before_{name}():
    _logger().warning("standard")

@case
def {name}():
{body}
"""


@pytest.mark.parametrize("shape", sorted(_USER_SHAPES))
def test_a_user_frame_reading_the_clock_through_logging_trips(shape: str, tmp_path: Path) -> None:
    results = _scenario(tmp_path, _user_shape_case(shape, _USER_SHAPES[shape]))
    assert _passed(results[f"standard_before_{shape}"]), results
    tripped = results[shape]
    assert not tripped[0].startswith("ERROR"), results  # the case reached the clock, never failed on its way there
    assert _tripped(tripped, _STAMP) or _tripped(tripped, "time.time_ns") or _tripped(tripped, "time.time"), results


# ==== order-duplicates =============================================================================================

_ORDER = """
@case
def standard():
    _logger().warning("x")

@case
def make_record_repeated_through_a_subclass():
    class Sub(logging.Logger):
        def makeRecord(self, *args, **kwargs):
            return super().makeRecord(*args, **kwargs)
    sub = Sub("sub"); sub.setLevel(10); sub.warning("x")

@case
def user_frame_between_make_record_and_init():
    old = logging.getLogRecordFactory()
    def factory(*args, **kwargs):
        return logging.LogRecord(*args, **kwargs)
    logging.setLogRecordFactory(factory)
    try:
        _logger().warning("x")
    finally:
        logging.setLogRecordFactory(old)

@case
def log_straight_to_init_with_make_record_missing():
    class Sub(logging.Logger):
        def _log(self, level, msg, args, **kwargs):
            self.handle(logging.LogRecord(self.name, level, "p", 1, msg, args, None))
    sub = Sub("sub"); sub.setLevel(10); sub.warning("x")

@case
def two_records_in_one_call_both_standard():
    inner = _logger("inner2")
    class Relay(logging.Handler):
        def emit(self, record):
            inner.warning("again")
    outer = logging.getLogger("outer2"); outer.propagate = False; outer.addHandler(Relay())
    outer.warning("first")

@case
def a_super_delegating_log_override_is_the_standard_chain():
    class Sub(logging.Logger):
        def _log(self, *args, **kwargs):
            return super()._log(*args, **kwargs)
    sub = Sub("sub3"); sub.setLevel(10); sub.warning("x")
"""


def test_a_chain_out_of_order_or_with_a_repeated_frame_trips(tmp_path: Path) -> None:
    results = _scenario(tmp_path, _ORDER)
    assert _passed(results["standard"]), results
    for name in ("make_record_repeated_through_a_subclass", "user_frame_between_make_record_and_init",
                 "log_straight_to_init_with_make_record_missing"):
        assert _tripped(results[name]), (name, results[name])
    # two records in one log call are judged one by one; both are the standard chain
    assert _passed(results["two_records_in_one_call_both_standard"]), results
    # a subclass whose _log hands the call to Logger._log leaves the stdlib chain intact: makeRecord's caller is
    # Logger._log itself, and the stamp is the standard library's
    assert _passed(results["a_super_delegating_log_override_is_the_standard_chain"]), results


# ==== limits-integer-time ==========================================================================================

_LIMITS = """
import _thread, datetime

# _thread.start_new_thread calls its target from C, so the target's frame has no Python caller.

@case
def init_with_no_python_caller():
    raise_on_a_raw_thread(logging.LogRecord, ("n", 20, "p", 1, "m", (), None))

@case
def chain_cut_one_frame_short():
    raise_on_a_raw_thread(_logger().makeRecord, ("n", 20, "p", 1, "m", (), None))

def raise_on_a_raw_thread(target, args):
    # A raw thread cannot be joined, and an interpreter that finalizes while the thread prints its traceback aborts.
    # Take the exception from the unraisable hook, so nothing is printed, and wait for it there. time.sleep and every
    # timed wait read the clock, so spin.
    escaped, previous = [], sys.unraisablehook
    sys.unraisablehook = lambda unraisable: escaped.append(unraisable.exc_type.__name__)
    try:
        _thread.start_new_thread(target, args)
        for _ in range(50_000_000):
            if escaped:
                break
        assert escaped == ["WallClockUse"], escaped
    finally:
        sys.unraisablehook = previous

@case
def standard_at_the_recursion_limit():
    limit = sys.getrecursionlimit()
    log = _logger()
    def deep(n):
        if n <= 0:
            log.warning("deep")
            return
        deep(n - 1)
    here = len(__import__("inspect").stack(0))
    deep(limit - here - 120)

def _swap(**functions):
    logging.time = types.SimpleNamespace(strftime=time.strftime, **functions)  # the formatter needs strftime

def _restore():
    logging.time = time

@case
def monotonic_from_the_stamp_frame():
    _swap(time_ns=time.monotonic, time=time.monotonic)
    try:
        _logger().warning("x")
    finally:
        _restore()

@case
def perf_counter_ns_from_the_stamp_frame():
    _swap(time_ns=time.perf_counter_ns, time=time.perf_counter_ns)
    try:
        _logger().warning("x")
    finally:
        _restore()

@case
def datetime_now_from_the_stamp_frame():
    _swap(time_ns=datetime.datetime.now, time=datetime.datetime.now)
    try:
        _logger().warning("x")
    except TypeError:
        pass  # a datetime is no number of seconds; the read already happened
    finally:
        _restore()

@case
def the_real_stamp_functions_from_the_stamp_frame():
    _swap(time_ns=time.time_ns, time=time.time)
    try:
        _logger().warning("x")
    finally:
        _restore()
"""


def test_a_short_or_rootless_chain_and_any_other_clock_function_trip(tmp_path: Path) -> None:
    results = _scenario(tmp_path, _LIMITS)
    # a stamp frame with no caller, or one frame short of Logger._log, is no standard chain (recorded, from a thread)
    for name in ("init_with_no_python_caller", "chain_cut_one_frame_short"):
        assert results[name][0] == "OK" and _tripped(results[name]), results
    assert _passed(results["standard_at_the_recursion_limit"]), results
    assert _tripped(results["monotonic_from_the_stamp_frame"], "time.monotonic"), results
    assert _tripped(results["perf_counter_ns_from_the_stamp_frame"], "time.perf_counter_ns"), results
    assert _tripped(results["datetime_now_from_the_stamp_frame"], "datetime.datetime.now"), results
    # both functions of the rule pass from the stamp frame (3.12 calls time.time, 3.13 and later time.time_ns)
    assert _passed(results["the_real_stamp_functions_from_the_stamp_frame"]), results


# ==== concurrency-crash ============================================================================================

_THREADS = """
@case
def stamp_in_one_thread_and_a_read_in_another():
    sys.setswitchinterval(1e-6)
    log = _logger()
    stop = threading.Event()
    stamped, raised, passed = [0], [0], [0]
    def stamper():
        while not stop.is_set():
            log.warning("x")
            stamped[0] += 1
    def reader():
        for _ in range(2000):
            try:
                time.time_ns()
                passed[0] += 1
            except Exception:
                raised[0] += 1
    a = threading.Thread(target=stamper)
    a.start()
    b = threading.Thread(target=reader)
    b.start()
    b.join()
    stop.set()
    a.join()
    sys.setswitchinterval(0.005)
    print("THREADS", stamped[0], raised[0], passed[0])
    WIRE.take()  # the reader's reads, counted above
    assert stamped[0] > 0 and raised[0] == 2000 and passed[0] == 0, (stamped, raised, passed)
"""


def test_an_exempt_stamp_in_one_thread_never_passes_a_read_in_another(tmp_path: Path) -> None:
    results = _scenario(tmp_path, _THREADS)
    assert _passed(results["stamp_in_one_thread_and_a_read_in_another"]), results


def test_an_uninstall_in_another_thread_never_breaks_a_read_being_judged() -> None:
    """The captured chain may be released between two looks at it, so one judgement looks once."""
    class ReleasedAfterOneLook(Tripwire):
        looks = 0

        def __getattribute__(self, name: str) -> Any:
            value = super().__getattribute__(name)
            if name == "_stamp" and value is not None:
                type(self).looks += 1
                return value if type(self).looks == 1 else None
            return value

    wire = ReleasedAfterOneLook()
    wire.install()
    try:
        read = wire._attribute("time.time_ns", sys._getframe())
    finally:
        wire.uninstall()
    assert read is not None and read.reader == __name__


def test_a_failed_install_releases_the_captured_chain_and_a_new_install_captures_afresh(tmp_path: Path) -> None:
    driver = tmp_path / "failed_install.py"
    driver.write_text(textwrap.dedent("""
        import io, logging
        from probity_records import clock_tripwire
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
        assert wire._stamp is None and not wire._active
        clock_tripwire.Tripwire._wrap = real_wrap
        wire.install()
        assert wire._stamp is not None
        assert wire._stamp.record_init is logging.LogRecord.__init__.__code__
        log = logging.getLogger("x"); log.addHandler(logging.StreamHandler(io.StringIO())); log.warning("w")
        wire.uninstall()
        assert wire._stamp is None and wire.take() == []
        print("released")
    """))
    done = subprocess.run([sys.executable, str(driver)], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0 and done.stdout.strip() == "released", done.stdout + done.stderr


# ==== second-reader ================================================================================================

_SECOND = """
REAL = {}

def setup():
    REAL["time_ns"], REAL["time"] = time.time_ns, time.time  # the builtins, saved before the wrappers exist

def _with_builtins(fn):
    logging.time = types.SimpleNamespace(time_ns=REAL["time_ns"], time=REAL["time"], strftime=time.strftime)
    try:
        fn()
    finally:
        logging.time = time

@case
def wrapper_standard():
    _logger().warning("x")

@case
def monitor_standard():
    _with_builtins(lambda: _logger().warning("x"))

@case
def wrapper_user_record():
    logging.LogRecord("n", 20, "p", 1, "m", (), None)

@case
def monitor_user_record():
    _with_builtins(lambda: logging.LogRecord("n", 20, "p", 1, "m", (), None))

@case
def wrapper_strftime_given_its_time():
    time.strftime("%a", (2001, 1, 1, 0, 0, 0, 0, 1, 0))

@case
def wrapper_strftime_without_its_time():
    time.strftime("%a")
"""


def test_the_monitor_and_the_wrapper_judge_a_chain_alike(tmp_path: Path) -> None:
    results = _scenario(tmp_path, _SECOND)
    # the wrapper raises at the call site; the monitor sees the builtin itself and records the read
    assert _passed(results["wrapper_standard"]) and _passed(results["monitor_standard"]), results
    assert results["wrapper_user_record"][0].startswith(f"RAISED {_STAMP} logging"), results
    outcome, reads = results["monitor_user_record"]
    assert outcome == "OK" and reads == f"{_STAMP}@logging", results
    # the pure-calls rule of 0.16.2 is unchanged beside the stamp rule
    assert _passed(results["wrapper_strftime_given_its_time"]), results
    assert _tripped(results["wrapper_strftime_without_its_time"], "time.strftime"), results


# ==== dependency-failure ===========================================================================================

_DEPENDENCY = """
import importlib, importlib.util

def _stdlib_stamp():
    log = logging.getLogger("dep")
    log.handlers[:] = [logging.StreamHandler(io.StringIO())]
    log.propagate = False
    log.warning("x")

@case
def standard_before_any_change():
    _stdlib_stamp()

@case
def init_patched_after_install():
    real = logging.LogRecord.__init__
    def patched(self, *args, **kwargs):
        real(self, *args, **kwargs)
    logging.LogRecord.__init__ = patched
    try:
        _stdlib_stamp()
    finally:
        logging.LogRecord.__init__ = real

@case
def make_record_patched_after_install():
    real = logging.Logger.makeRecord
    def patched(self, *args, **kwargs):
        return real(self, *args, **kwargs)
    logging.Logger.makeRecord = patched
    try:
        _stdlib_stamp()
    finally:
        logging.Logger.makeRecord = real

@case
def log_replaced_after_install():
    # a replacement that makes its own record (a wrapper that hands the call to the real _log keeps the standard chain)
    real = logging.Logger._log
    def patched(self, level, msg, args, **kwargs):
        self.handle(self.makeRecord(self.name, level, "p", 1, msg, args, None))
    logging.Logger._log = patched
    try:
        _stdlib_stamp()
    finally:
        logging.Logger._log = real

OTHER = None

def setup():
    # a module object other than the one the tripwire captures, loaded before install (its import stamps _startTime)
    global OTHER
    spec = importlib.util.spec_from_file_location("logging", logging.__file__)
    OTHER = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(OTHER)

@case
def sys_modules_logging_replaced():
    saved = sys.modules["logging"]
    sys.modules["logging"] = OTHER
    try:
        log = OTHER.getLogger("dep-other"); log.setLevel(10); log.propagate = False
        log.addHandler(OTHER.StreamHandler(io.StringIO()))
        log.warning("x")
    finally:
        sys.modules["logging"] = saved

@case
def standard_after_the_changes_are_undone():
    _stdlib_stamp()
"""


def test_a_reloaded_patched_or_replaced_logging_module_is_never_exempt(tmp_path: Path) -> None:
    results = _scenario(tmp_path, _DEPENDENCY)
    assert _passed(results["standard_before_any_change"]), results
    for name in ("init_patched_after_install", "make_record_patched_after_install", "log_replaced_after_install",
                 "sys_modules_logging_replaced"):
        assert not results[name][0].startswith("ERROR"), (name, results[name])
        assert _tripped(results[name]), (name, results[name])
    assert _passed(results["standard_after_the_changes_are_undone"]), results


def test_a_reload_of_logging_after_install_makes_every_stamp_trip(tmp_path: Path) -> None:
    # The reload itself stamps logging's _startTime at module level; the file exempts that read by its origin (the
    # reloading module) so the case reaches the stamps after it. The stamps' origin is another module.
    (tmp_path / "reloader.py").write_text("import importlib, logging\ndef reload():\n    importlib.reload(logging)\n")
    results = _scenario(tmp_path, """
        @case
        def standard_before_reload():
            _logger().warning("x")

        @case
        def reload_logging():
            import reloader
            reloader.reload()

        @case
        def stamp_after_reload():
            log = logging.getLogger("after-reload")
            log.handlers[:] = [logging.StreamHandler(io.StringIO())]
            log.propagate = False
            log.warning("x")
    """, exempt="""
        [[exempt]]
        origin = "reloader"
        reason = "the test's own reload of logging"
        row = "TEST-ROW"
    """)
    assert _passed(results["standard_before_reload"]), results
    assert _passed(results["reload_logging"]), results
    assert _tripped(results["stamp_after_reload"]), results


def test_logging_absent_at_install_is_imported_and_captured(tmp_path: Path) -> None:
    driver = tmp_path / "absent.py"
    driver.write_text(textwrap.dedent("""
        import sys
        from probity_records.clock_tripwire import Tripwire
        for name in [n for n in sys.modules if n == "logging" or n.startswith("logging.")]:
            del sys.modules[name]
        wire = Tripwire()
        wire.install()
        import io, logging
        assert wire._stamp.module_globals is vars(logging)
        log = logging.getLogger("fresh"); log.addHandler(logging.StreamHandler(io.StringIO())); log.warning("x")
        wire.uninstall()
        assert wire.take() == []
        print("captured")
    """))
    done = subprocess.run([sys.executable, str(driver)], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0 and done.stdout.strip() == "captured", done.stdout + done.stderr


# ==== x-name-match-entry-is-redundant ==============================================================================

_NAME_MATCH = """
@case
def stdlib_stamp():
    _logger().warning("x")

@case
def user_record():
    logging.LogRecord("n", 20, "p", 1, "m", (), None)

@case
def monotonic_from_the_stamp_frame():
    logging.time = types.SimpleNamespace(time_ns=time.monotonic, time=time.monotonic)
    try:
        _logger().warning("x")
    finally:
        logging.time = time
"""

_LOGGING_ENTRY = """
    [[exempt]]
    reader = "logging"
    functions = ["time.time", "time.time_ns"]
    reason = "the name match the frame rule replaces"
    row = "TEST-ROW"
"""


def test_the_frame_rule_needs_no_logging_entry_and_never_widens_one(tmp_path: Path) -> None:
    without = _scenario(tmp_path / "without", _NAME_MATCH) if (tmp_path / "without").mkdir() is None else {}
    with_entry = _scenario(tmp_path / "with", _NAME_MATCH, exempt=_LOGGING_ENTRY) if (tmp_path / "with").mkdir() is None \
        else {}
    # no entry is needed for any standard stamp
    assert _passed(without["stdlib_stamp"]), without
    # without the entry a user-built record raises; the entry (a name match) lets it through, and the frame rule
    # never narrows what a file exempts
    assert _tripped(without["user_record"]), without
    assert _passed(with_entry["user_record"]), with_entry
    # the frame rule never widens a file exemption: the entry names time.time and time.time_ns only
    assert _tripped(without["monotonic_from_the_stamp_frame"], "time.monotonic"), without
    assert _tripped(with_entry["monotonic_from_the_stamp_frame"], "time.monotonic"), with_entry


# ==== x-frame-rule-matches-source-oracle: the differential ========================================================


def _source_oracle(function: str, frame: Any) -> bool:
    """Independent of code identity: the three frames lie, in order, inside the source lines inspect gives for
    LogRecord.__init__, Logger.makeRecord and Logger._log in the file of sys.modules['logging'], their globals are that
    module's __dict__ (found by the module's name), and the function is one the stamp reads."""
    if function not in ("time.time", "time.time_ns"):
        return False
    module = sys.modules.get("logging")
    if module is None:
        return False
    targets = (module.LogRecord.__init__, module.Logger.makeRecord, module.Logger._log)
    current = frame
    for target in targets:
        if current is None:
            return False
        lines, start = inspect.getsourcelines(target)
        code = current.f_code
        if (code.co_filename != module.__file__ or code.co_qualname != target.__qualname__
                or not start <= code.co_firstlineno < start + len(lines)):
            return False
        named = sys.modules.get(str(current.f_globals.get("__name__")))
        if named is not module or current.f_globals is not vars(module):
            return False
        current = current.f_back
    return True


@contextmanager
def _spied(wire: Tripwire) -> Iterator[list[tuple[str, bool, bool]]]:
    """Record, for every read the tripwire attributes, the frame rule's verdict and the oracle's."""
    seen: list[tuple[str, bool, bool]] = []
    real = wire._attribute
    own = "probity_records.clock_tripwire"

    def spy(function: str, frame: Any) -> Read | None:
        reader = frame
        while reader is not None and reader.f_globals.get("__name__") == own:
            reader = reader.f_back
        rule = bool(reader is not None and wire._stamp is not None and wire._stamp.holds(function, reader))
        seen.append((function, rule, reader is not None and _source_oracle(function, reader)))
        return real(function, frame)

    wire._attribute = spy  # type: ignore[method-assign]
    try:
        yield seen
    finally:
        del wire._attribute


def _entry(kind: str) -> Callable[[logging.Logger], None]:
    def standard(log: logging.Logger) -> None:
        getattr(log, kind)("x")

    return standard


class _SubMake(logging.Logger):
    def makeRecord(self, *args: Any, **kwargs: Any) -> logging.LogRecord:
        return super().makeRecord(*args, **kwargs)


class _SubLog(logging.Logger):
    def _log(self, *args: Any, **kwargs: Any) -> None:
        return super()._log(*args, **kwargs)


class _Rec(logging.LogRecord):
    pass


class _RecInit(logging.LogRecord):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)


_ENTRIES: dict[str, Callable[[logging.Logger], None]] = {
    "debug": _entry("debug"), "info": _entry("info"), "warning": _entry("warning"), "error": _entry("error"),
    "critical": _entry("critical"),
    "log": lambda log: log.log(logging.WARNING, "x"),
    "exception": lambda log: log.exception("x"),
    "adapter": lambda log: logging.LoggerAdapter(log, {}).warning("x"),
    "direct_record": lambda log: logging.LogRecord("n", 20, "p", 1, "m", (), None) and None,
    "direct_make_record": lambda log: log.makeRecord("n", 20, "p", 1, "m", (), None) and None,
    "make_log_record": lambda log: logging.makeLogRecord({"msg": "m"}) and None,
    "sub_make_record": lambda log: _SubMake("sm").warning("x"),
    "sub_log": lambda log: _SubLog("sl").warning("x"),
    "user_clock": lambda log: time.time_ns() and None,
}

_FACTORIES: dict[str, Any] = {
    "default": None,
    "c_partial": None,  # built at run time from the live LogRecord class, a C callable that leaves no frame
    "python_factory": "python",
    "record_subclass_no_init": _Rec,
    "record_subclass_init": _RecInit,
}

_CLOCKS = ("stamp", "monotonic", "perf_counter_ns", "time_alias")


@contextmanager
def _factory(name: str) -> Iterator[None]:
    import functools

    old = logging.getLogRecordFactory()
    if name == "default":
        new: Any = old
    elif name == "c_partial":
        new = functools.partial(logging.LogRecord)
    elif name == "python_factory":
        def new(*args: Any, **kwargs: Any) -> logging.LogRecord:
            return old(*args, **kwargs)
    else:
        new = _FACTORIES[name]
    logging.setLogRecordFactory(new)
    try:
        yield
    finally:
        logging.setLogRecordFactory(old)


@contextmanager
def _clock(name: str) -> Iterator[None]:
    saved = vars(logging)["time"]
    if name == "monotonic":
        vars(logging)["time"] = types.SimpleNamespace(time_ns=time.monotonic, time=time.monotonic)
    elif name == "perf_counter_ns":
        vars(logging)["time"] = types.SimpleNamespace(time_ns=time.perf_counter_ns, time=time.perf_counter_ns)
    elif name == "time_alias":
        vars(logging)["time"] = types.SimpleNamespace(time_ns=time.time, time=time.time)
    try:
        yield
    finally:
        vars(logging)["time"] = saved


def _wrap_user(depth: int, fn: Callable[[], None]) -> Callable[[], None]:
    for _ in range(depth):
        fn = _one_more_frame(fn)
    return fn


def _one_more_frame(inner: Callable[[], None]) -> Callable[[], None]:
    def user_wrapper() -> None:
        inner()

    return user_wrapper


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow,
                                                                   HealthCheck.function_scoped_fixture])
@given(entry=st.sampled_from(sorted(_ENTRIES)), factory=st.sampled_from(sorted(_FACTORIES)),
       clock=st.sampled_from(_CLOCKS), depth=st.integers(0, 3), threaded=st.booleans())
def test_frame_rule_agrees_with_the_source_position_oracle(entry: str, factory: str, clock: str, depth: int,
                                                           threaded: bool) -> None:
    log = logging.getLogger("differential")
    log.handlers[:] = [logging.NullHandler()]
    log.propagate = False
    log.setLevel(logging.DEBUG)
    wire = Tripwire()
    wire.install()
    try:
        with _spied(wire) as seen, _factory(factory), _clock(clock):
            run = _wrap_user(depth, lambda: _ENTRIES[entry](log))

            def guarded() -> None:
                try:
                    run()
                except (WallClockUse, TypeError):
                    pass

            if threaded:
                worker = threading.Thread(target=guarded)
                worker.start()
                worker.join()
            else:
                guarded()
    finally:
        wire.uninstall()
    disagreements = [(function, rule, oracle) for function, rule, oracle in seen if rule != oracle]
    assert not disagreements, (entry, factory, clock, depth, threaded, disagreements)
    assert seen, (entry, factory, clock, depth, threaded)
