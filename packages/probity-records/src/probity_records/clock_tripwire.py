"""Fail any run that reads the real clock: the check that "every site takes a Clock" is true while code runs.

The lint (``clock_lint``) reads source; this module watches execution. While installed:

* every call to a clock-reading builtin (``time.time``, ``time.monotonic``, ``time.sleep``, ``datetime.now``,
  ``date.today``, ``uuid.uuid1`` and the rest of ``clock_lint.FORBIDDEN``) is seen through ``sys.monitoring`` CALL
  events, so a name bound before installation (``from time import monotonic``) and the C methods of ``datetime``
  are caught as well as an attribute lookup;
* the module attributes themselves (``time.time`` and kin, ``asyncio.sleep``) are replaced by wrappers that raise
  ``WallClockUse`` at the call site, so most reads fail where they happen.

A call is a read only when its result depends on the current time. ``time.strftime(fmt, t)``, ``time.asctime(t)``,
``time.gmtime(secs)``, ``time.localtime(secs)`` and ``time.ctime(secs)`` format or convert the time they are given and
read nothing; with that argument left out or None they read the current time (``clock_lint.TIME_ARGUMENT`` names the
functions and the position of the argument). Both paths judge these calls by their arguments: the wrapper sees them
all, and the monitor counts them from the calling instruction, judging a call whose arguments it cannot count
(``f(*args)``) a read. So ``datetime.strptime``, ``calendar.day_abbr`` and ``date.strftime``, which format fixed
dates through ``time.strftime``, pass, while ``time.strftime(fmt)`` is still refused.

One read is not a read of the clock under test: the stamp ``logging`` puts on every record it makes. The standard
library's own path (``Logger._log`` calls ``Logger.makeRecord``, which builds a ``LogRecord`` whose ``__init__`` calls
``time.time_ns``, or ``time.time`` on Python 3.12) is recognised by the identity of those three code objects and of
the ``logging`` module's globals, captured when the tripwire installs, never by a module name or a file path. Any
other frame between the log call and the stamp (a record factory, a ``Logger`` or ``LogRecord`` subclass, a
``LogRecord`` built by user code), a reloaded or patched ``logging``, or any other clock function read from that
frame is judged as every other read is.

``SystemClock`` is not exempt: under the tripwire a component runs on a ``FixedClock`` or a simulated clock, and a
real read anywhere is a finding. Each read is attributed twice: the *reader* is the module whose code called the
clock function, and the *origin* is the first frame outside the standard library and the clock modules, which is
the code that chose to wait or read. An exemption names a reader, an origin, or both (``Exemption``); the
consuming project keeps them in a file (``CLOCK-EXEMPT.toml``) with a reason each. The test harness itself
(pytest, pluggy, hypothesis, coverage) is never under test and is ignored.

Reads made by native code (OpenSSL checking a certificate, a Rust core) do not pass through Python and are not
seen here; the simulated tier adds a native check for those.

As a pytest plugin (``pytest -p probity_records.clock_tripwire``), it installs when the plugin loads, before test
modules are imported, fails each test that read the clock with the reads listed, and fails the session for reads
made outside any test. The exemption file is found from the project's own pytest configuration: the ini key
``clock_exempt`` names it relative to the ini file, so every runner of the suite (CI, a developer, a batch job, a
child pytest) loads the same file. ``PROBITY_CLOCK_EXEMPT``, when set, overrides the key. A configured file that does
not exist is a usage error, never an empty set, and the report header names the file each run used.
"""

from __future__ import annotations

import asyncio
import datetime as _datetime_module
import dis
import fnmatch
import functools
import importlib
import inspect
import os
import sys
import sysconfig
import threading
import time
import tomllib
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import CodeType, FrameType
from typing import Any

from .clock_lint import FORBIDDEN, FORBIDDEN_METHODS, TIME_ARGUMENT

__all__ = ["Exemption", "Read", "Tripwire", "WallClockUse", "installed", "load_exemptions"]

#: Modules that drive tests and are never the code under test.
HARNESS = ("_pytest", "_pytest.*", "pytest", "pluggy", "pluggy.*", "hypothesis", "hypothesis.*", "coverage",
           "coverage.*", "_hypothesis_*", "xdist", "xdist.*", "execnet", "execnet.*")
_OWN = (__name__,)
_CLOCK = ("probity_records.clock",)
_TOOL_ID = 4
_STDLIB = tuple(str(Path(p).resolve()) for p in {sysconfig.get_paths()["stdlib"], sysconfig.get_paths()["platstdlib"]})


class WallClockUse(RuntimeError):
    """Raised where code read the real clock while the tripwire was installed."""

    def __init__(self, read: Read, detail: str = "") -> None:
        super().__init__(detail or str(read))
        self.read = read


@dataclass(frozen=True)
class Read:
    """One real clock read: what was called, by which module, from where."""

    function: str
    reader: str
    origin: str
    where: str

    def __str__(self) -> str:
        return f"{self.function} read by {self.reader} (origin {self.origin}) at {self.where}"


@dataclass(frozen=True)
class Exemption:
    """A read the project accepts, with the reason and the tier it forces the component into."""

    reason: str
    reader: str | None = None
    origin: str | None = None
    functions: tuple[str, ...] = ()
    tier: str = ""
    row: str = ""

    def __post_init__(self) -> None:
        if not self.reader and not self.origin:
            raise ValueError("an exemption names a reader, an origin, or both")
        if not self.reason.strip():
            raise ValueError("an exemption carries its reason")

    def matches(self, read: Read) -> bool:
        if self.reader and not fnmatch.fnmatchcase(read.reader, self.reader):
            return False
        if self.origin and not fnmatch.fnmatchcase(read.origin, self.origin):
            return False
        return not self.functions or read.function in self.functions


def load_exemptions(path: str | os.PathLike[str]) -> tuple[Exemption, ...]:
    """The ``[[exempt]]`` tables of a TOML file; any other top-level key, or a field it does not know, is refused."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    unknown = set(data) - {"exempt"}
    if unknown:
        raise ValueError(f"{path}: unknown keys {sorted(unknown)}")
    out = []
    for i, entry in enumerate(data.get("exempt", [])):
        extra = set(entry) - {"reason", "reader", "origin", "functions", "tier", "row"}
        if extra:
            raise ValueError(f"{path}: exempt[{i}] has unknown fields {sorted(extra)}")
        if not entry.get("row"):
            raise ValueError(f"{path}: exempt[{i}] names no board row")
        out.append(Exemption(reason=entry.get("reason", ""), reader=entry.get("reader"), origin=entry.get("origin"),
                             functions=tuple(entry.get("functions", ())), tier=entry.get("tier", ""),
                             row=entry["row"]))
    return tuple(out)


def _matches(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


@functools.lru_cache(maxsize=4096)
def _is_stdlib(filename: str) -> bool:
    if filename.startswith("<"):
        return True
    try:
        resolved = str(Path(filename).resolve())
    except OSError:
        return False
    return resolved.startswith(_STDLIB) and "site-packages" not in resolved


def _forbidden_name(target: Any) -> str | None:
    """The clock function a callable is, or None. Works for builtins however they were bound."""
    name = getattr(target, "__name__", None)
    if name is None or getattr(target, _MARK, False):
        return None
    owner = getattr(target, "__self__", None)
    if isinstance(owner, type):
        for (module, cls), methods in FORBIDDEN_METHODS.items():
            real = getattr(_REAL_MODULES[module], cls)
            if name in methods and issubclass(owner, real):
                return f"{module}.{cls}.{name}"
        return None
    defined_in = getattr(target, "__module__", None)
    if isinstance(defined_in, str) and name in FORBIDDEN.get(defined_in, ()):
        return f"{defined_in}.{name}"
    return None


#: The functions that read the clock only when their time is left out, by label, with the time's position.
_TIME_POSITION = {f"{module}.{name}": position for (module, name), position in TIME_ARGUMENT.items()}


def _given_time(label: str, args: tuple[Any, ...]) -> bool:
    """True when a call of ``label`` with these positional arguments supplies its own time, so it reads no clock."""
    position = _TIME_POSITION.get(label)
    return position is not None and len(args) >= position and args[position - 1] is not None


@functools.lru_cache(maxsize=4096)
def _call_counts(code: CodeType) -> dict[int, int]:
    """The argument count of each call instruction in ``code`` that states one, by offset. ``f(*args)`` states none."""
    return {i.offset: i.arg for i in dis.get_instructions(code)
            if i.opname in ("CALL", "CALL_KW") and i.arg is not None}


def _monitored_call_gives_time(label: str, code: CodeType, offset: int, arg0: object) -> bool:
    """The monitor's form of ``_given_time``: it sees the first argument and the instruction that made the call."""
    position = _TIME_POSITION.get(label)
    if position is None:
        return False
    count = _call_counts(code).get(offset)
    if count is None or count < position:
        return False  # the count is unknown or short of the time: judged a read
    if position == 1:
        return arg0 is not sys.monitoring.MISSING and arg0 is not None
    # The time is past the first argument, which is all the monitor sees. A None there makes CPython raise
    # TypeError for strftime and asctime before any clock is read, so a stated count reaching it is enough.
    return True


#: The clock functions the standard library's ``LogRecord.__init__`` reads for its stamp: ``time.time`` on Python
#: 3.12, ``time.time_ns`` from 3.13. Any other function read from that frame is judged as every other read is.
_STAMP_FUNCTIONS = frozenset({"time.time", "time.time_ns"})


@dataclass(frozen=True, eq=False)
class _StampChain:
    """The objects that make a read the ``logging`` record stamp: compared by identity only, captured at install."""

    record_init: CodeType
    make_record: CodeType
    log: CodeType
    module_globals: dict[str, Any]

    @classmethod
    def capture(cls) -> _StampChain:
        logging = importlib.import_module("logging")  # the module object sys.modules holds now, imported if absent
        return cls(logging.LogRecord.__init__.__code__, logging.Logger.makeRecord.__code__,
                   logging.Logger._log.__code__, vars(logging))

    def holds(self, function: str, frame: FrameType) -> bool:
        """True when ``frame`` is the stamp of a record ``Logger._log`` made through ``Logger.makeRecord``."""
        if function not in _STAMP_FUNCTIONS:
            return False
        make = frame.f_back
        log = make.f_back if make is not None else None
        if make is None or log is None:
            return False
        chain = ((frame, self.record_init), (make, self.make_record), (log, self.log))
        return all(f.f_code is code and f.f_globals is self.module_globals for f, code in chain)


_MARK = "__probity_clock_tripwire__"
_REAL_MODULES = {"datetime": _datetime_module, "time": time, "asyncio": asyncio, "threading": threading,
                 "uuid": uuid}


@dataclass
class Tripwire:
    """Watches the process for real clock reads. ``install`` it before the code under test is imported."""

    exemptions: tuple[Exemption, ...] = ()
    reads: list[Read] = field(default_factory=list)
    _saved: dict[tuple[Any, str], Any] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _active: bool = False
    _local: threading.local = field(default_factory=threading.local)
    _stamp: _StampChain | None = None

    # attribution -------------------------------------------------------------------------------------------------

    def _attribute(self, function: str, frame: FrameType | None) -> Read | None:
        """Who read the clock. None when the reader is the tripwire, the harness, or an exempt read."""
        reader_frame = frame
        while reader_frame is not None and reader_frame.f_globals.get("__name__") in _OWN:
            reader_frame = reader_frame.f_back
        if reader_frame is None:
            return None
        stamp = self._stamp  # one read: another thread may uninstall between the test and the call
        if stamp is not None and stamp.holds(function, reader_frame):
            return None  # the logging record stamp, recognised by code and globals identity
        reader = str(reader_frame.f_globals.get("__name__", "?"))
        origin_frame: FrameType | None = reader_frame
        while origin_frame is not None and (_is_stdlib(origin_frame.f_code.co_filename)
                                            or origin_frame.f_globals.get("__name__") in _OWN + _CLOCK):
            origin_frame = origin_frame.f_back
        origin = str(origin_frame.f_globals.get("__name__", "?")) if origin_frame is not None else reader
        if _matches(reader, HARNESS) or (_matches(origin, HARNESS) and origin == reader):
            return None
        where_frame = origin_frame if origin_frame is not None else reader_frame
        read = Read(function, reader, origin, f"{where_frame.f_code.co_filename}:{where_frame.f_lineno}")
        if any(e.matches(read) for e in self.exemptions):
            return None
        return read

    def _record(self, read: Read) -> None:
        with self._lock:
            self.reads.append(read)

    # sys.monitoring: every call, however the name was bound -----------------------------------------------------

    def _on_call(self, code: CodeType, offset: int, target: object, arg0: object) -> object:
        if getattr(self._local, "busy", False):
            return None
        if getattr(self._local, "passing", False):
            self._local.passing = False
            return None
        name = _forbidden_name(target)
        if name is None:
            return None
        self._local.busy = True
        try:
            if _monitored_call_gives_time(name, code, offset, arg0):
                return None
            read = self._attribute(name, sys._getframe(1))
            if read is not None:
                self._record(read)
        finally:
            self._local.busy = False
        return None

    # patched module attributes: raise where the read happens ----------------------------------------------------

    def _wrap(self, module: Any, attr: str, label: str) -> None:
        real = getattr(module, attr)
        self._saved[(module, attr)] = real
        tripwire = self

        if inspect.iscoroutinefunction(real):
            @functools.wraps(real)
            async def guarded_async(*args: Any, **kwargs: Any) -> Any:
                tripwire._raise_or_pass(label, sys._getframe(1), args)
                return await real(*args, **kwargs)
            setattr(guarded_async, _MARK, True)
            setattr(module, attr, guarded_async)
            return

        @functools.wraps(real)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            tripwire._raise_or_pass(label, sys._getframe(1), args)
            return real(*args, **kwargs)
        setattr(guarded, _MARK, True)
        setattr(module, attr, guarded)

    def _raise_or_pass(self, label: str, frame: FrameType, args: tuple[Any, ...]) -> None:
        if getattr(self._local, "busy", False):
            return
        if _given_time(label, args):
            self._local.passing = True  # a call given its time reads no clock; the monitor skips the real call too
            return
        self._local.busy = True
        try:
            read = self._attribute(label, frame)
        finally:
            self._local.busy = False
        if read is not None:
            self._record(read)
            raise WallClockUse(read)
        self._local.passing = True  # the real call below is the read just judged; the monitor skips it

    # install / uninstall -----------------------------------------------------------------------------------------

    def install(self) -> None:
        if self._active:
            raise RuntimeError("the tripwire is already installed")
        if sys.monitoring.get_tool(_TOOL_ID) is not None:
            raise RuntimeError(f"sys.monitoring tool id {_TOOL_ID} is held by {sys.monitoring.get_tool(_TOOL_ID)}")
        sys.monitoring.use_tool_id(_TOOL_ID, "probity-clock-tripwire")
        try:
            self._stamp = _StampChain.capture()  # before any clock is wrapped: importing logging stamps its start
            sys.monitoring.register_callback(_TOOL_ID, sys.monitoring.events.CALL, self._on_call)
            sys.monitoring.set_events(_TOOL_ID, sys.monitoring.events.CALL)
            for module_name, names in FORBIDDEN.items():
                module = _REAL_MODULES[module_name]
                for attr in sorted(names):
                    if hasattr(module, attr):  # uuid6 and uuid7 exist from Python 3.14; an absent reader reads nothing
                        self._wrap(module, attr, f"{module_name}.{attr}")
        except BaseException:
            self._release()  # a half-installed tripwire would leave the clock wrapped for every later test
            raise
        self._active = True

    def _release(self) -> None:
        """Put back every wrapped attribute and free the monitoring tool, whatever was installed so far."""
        for (module, attr), real in self._saved.items():
            setattr(module, attr, real)
        self._saved.clear()
        self._stamp = None
        sys.monitoring.set_events(_TOOL_ID, sys.monitoring.events.NO_EVENTS)
        sys.monitoring.register_callback(_TOOL_ID, sys.monitoring.events.CALL, None)
        sys.monitoring.free_tool_id(_TOOL_ID)

    def uninstall(self) -> None:
        if not self._active:
            return
        self._release()
        self._active = False

    def take(self) -> list[Read]:
        """The reads recorded since the last ``take``, removed from the record."""
        with self._lock:
            out, self.reads = self.reads, []
        return out


@contextmanager
def installed(exemptions: Iterable[Exemption] = ()) -> Iterator[Tripwire]:
    """Install a tripwire for the duration of a block."""
    wire = Tripwire(tuple(exemptions))
    wire.install()
    try:
        yield wire
    finally:
        wire.uninstall()


def _report(reads: list[Read]) -> str:
    unique = sorted({str(r) for r in reads})
    return f"{len(reads)} real clock reads ({len(unique)} distinct):\n  " + "\n  ".join(unique)


# pytest plugin ---------------------------------------------------------------------------------------------------

_PLUGIN: Tripwire | None = None
_SOURCE: Path | None = None
_BETWEEN: list[Read] = []

#: The ini key naming the exemption file, and the environment variable that overrides it.
INI_KEY = "clock_exempt"
ENV_KEY = "PROBITY_CLOCK_EXEMPT"


def exemption_path(config: Any) -> Path | None:
    """The exemption file a pytest run uses: ``PROBITY_CLOCK_EXEMPT`` when set (relative to the working directory),
    else the ini key ``clock_exempt`` resolved against the ini file's directory (the rootdir when there is no ini
    file), else None. A path named either way that is not a file is a usage error, so a run never silently loads no
    exemptions because a runner dropped or misspelled the file."""
    named = os.environ.get(ENV_KEY)
    if named:
        path, how = Path(named), f"{ENV_KEY}={named}"
    else:
        value = str(config.getini(INI_KEY) or "").strip()
        if not value:
            return None
        base = Path(config.inipath).parent if config.inipath is not None else Path(config.rootpath)
        path, how = base / value, f"ini {INI_KEY} = {value!r} in {config.inipath or config.rootpath}"
    resolved = path.resolve()
    if not resolved.is_file():
        raise _usage_error(f"clock tripwire: the exemption file {resolved} named by {how} does not exist")
    return resolved


def _usage_error(message: str) -> Exception:
    try:
        import pytest
    except ImportError:  # pragma: no cover - the plugin hooks run only under pytest
        return FileNotFoundError(message)
    return pytest.UsageError(message)


def _plugin_install(config: Any) -> Tripwire:
    global _PLUGIN, _SOURCE
    if _PLUGIN is None:
        path = exemption_path(config)
        wire = Tripwire(load_exemptions(path) if path is not None else ())
        wire.install()
        _PLUGIN, _SOURCE = wire, path
    return _PLUGIN


def pytest_addoption(parser: Any) -> None:
    parser.addini(INI_KEY, "path of the clock exemption file, relative to the ini file", type="string", default="")


def pytest_load_initial_conftests(early_config: Any, parser: Any, args: list[str]) -> None:
    _plugin_install(early_config)


def pytest_configure(config: Any) -> None:
    _plugin_install(config)


def pytest_report_header(config: Any) -> str:
    wire = _plugin_install(config)
    if _SOURCE is None:
        return "clock tripwire: no exemption file"
    return f"clock tripwire: {len(wire.exemptions)} exemptions from {_SOURCE}"


_HOOKWRAPPER: Callable[..., Any] = lambda f: f  # replaced below when pytest is importable
try:
    import pytest as _pytest_api

    _HOOKWRAPPER = _pytest_api.hookimpl(wrapper=True)
except ImportError:  # the module is usable without pytest; the hooks below are then never called
    pass


def _phase(config: Any) -> Any:
    wire = _plugin_install(config)
    result = yield
    reads = wire.take()
    if reads:
        raise WallClockUse(reads[0], _report(reads))
    return result


@_HOOKWRAPPER
def pytest_runtest_setup(item: Any) -> Any:
    wire = _plugin_install(item.config)
    _BETWEEN.extend(wire.take())  # reads between tests belong to the session, reported at its end
    return (yield from _phase(item.config))


@_HOOKWRAPPER
def pytest_runtest_call(item: Any) -> Any:
    return (yield from _phase(item.config))


@_HOOKWRAPPER
def pytest_runtest_teardown(item: Any, nextitem: Any) -> Any:
    return (yield from _phase(item.config))


def pytest_sessionfinish(session: Any, exitstatus: int) -> None:
    if _PLUGIN is None:
        return
    reads = _BETWEEN + _PLUGIN.take()
    if reads:
        sys.stderr.write("clock tripwire: reads outside any test call\n" + _report(reads) + "\n")
        session.exitstatus = 1
