"""Every exception the package raises crosses copy and pickle as itself.

An exception with its own constructor is rebuilt by copy and pickle as ``cls(*args)``, and ``args`` holds the finished
message: without a ``__reduce__`` the copy repeats its prefix or cannot be built, so a refusal raised in a process pool
reaches the caller changed. The classes are found by walking the package, those nested in a class included.
"""

from __future__ import annotations

import copy
import importlib
import inspect
import pickle
import pkgutil
from typing import Any

import probity_records
import pytest
from probity_records import SealedValueRefused
from probity_records.journal import JournalHead
from probity_records.signing import SshAgentRefused

#: Constructor arguments for each class that defines its own constructor.
ARGUMENTS: dict[str, tuple[Any, ...]] = {
    "ErasureRefused": ("handles_malformed", "a detail"),
    "JournalAppendInadmissible": ("not_json:bytes",),
    "JournalHeadMismatch": (3, JournalHead(4, "0" * 64)),
    "JournalLineUnreadable": (10, 2, "seq", 5, "0" * 64),
    "JsonRefused": ("TooDeep",),
    "SealedValueRefused": ("handle_malformed", "user"),
    "SshAgentRefused": ("key_absent", "a detail"),
    "WitnessRefused": (409, "checkpoint_stale:4", "4\n"),
}


def _exceptions() -> list[type[BaseException]]:
    found: dict[str, type[BaseException]] = {}
    seen: set[str] = set()
    for info in pkgutil.walk_packages(probity_records.__path__, "probity_records."):
        if info.name.endswith("__main__"):
            continue
        namespaces: list[Any] = [importlib.import_module(info.name)]
        while namespaces:
            for value in vars(namespaces.pop()).values():
                if not inspect.isclass(value) or value.__module__ != info.name:
                    continue
                name = f"{info.name}.{value.__qualname__}"
                if name not in seen:
                    seen.add(name)
                    namespaces.append(value)
                    if issubclass(value, BaseException):
                        found[name] = value
    return [found[name] for name in sorted(found)]


def _build(cls: type[BaseException]) -> BaseException:
    if cls.__name__ in ARGUMENTS:
        return cls(*ARGUMENTS[cls.__name__])
    owner = next(c for c in cls.__mro__ if "__init__" in vars(c))
    if not owner.__module__.startswith("probity_records"):
        return cls("a message")
    return cls(*(f"value_{n}" for n, _ in enumerate(inspect.signature(cls).parameters)))  # the optional ones too


def _copies(sent: BaseException) -> list[BaseException]:
    return [copy.copy(sent), copy.deepcopy(sent),
            *(pickle.loads(pickle.dumps(sent, protocol=p)) for p in range(pickle.HIGHEST_PROTOCOL + 1))]  # fmt: skip


@pytest.mark.parametrize("cls", _exceptions(), ids=lambda c: c.__name__)
def test_a_refusal_crosses_copy_and_pickle_as_itself(cls: type[BaseException]) -> None:
    bare, marked = _build(cls), _build(cls)
    marked.add_note("a caller's note")
    marked.request_id = "a caller's attribute"  # type: ignore[attr-defined]
    for sent in (bare, marked):
        for got in _copies(sent):
            assert type(got) is cls and str(got) == str(sent) and got.args == sent.args
            assert vars(got) == vars(sent)


class _CallersOwn(SealedValueRefused):
    def __init__(self, message: str) -> None:
        super().__init__("handle_malformed", message)


def test_a_subclass_with_another_constructor_crosses_as_itself() -> None:
    sent = _CallersOwn("user")
    for got in _copies(sent):
        assert type(got) is _CallersOwn and str(got) == str(sent) and vars(got) == vars(sent)


def test_an_ssh_agent_refusal_names_its_detail() -> None:
    sent = SshAgentRefused("key_absent", "a detail")
    assert (sent.reason, sent.detail, str(sent)) == ("key_absent", "a detail", "ssh_agent_refused: key_absent: a detail")


def test_every_class_named_above_is_one_the_package_defines() -> None:
    assert set(ARGUMENTS) <= {cls.__name__ for cls in _exceptions()}
