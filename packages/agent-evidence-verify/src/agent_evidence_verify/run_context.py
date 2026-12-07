"""Who ran the verifier and which channel brought it the policy: the ``run_context`` of a decision.

Every decision names the policy it ran under (``policy_sha256``). That digest does not say who chose
the policy. The package has three channels for it, and they differ in whose pins a ``supported``
rests on:

- the command line and bundle replay read a policy file the consumer holds (``consumer_file``);
- a service that follows the verifier service contract reads the policy from the body of the request
  it answers (``request``);
- the A2A server reads one policy file its operator configured when it started (``operator_file``).

``deployment_mode`` says who ran the process: ``offline`` when the relying party ran it on bytes it
holds, ``self-host`` when a process the relying party's own organisation operates served it, and
``hosted`` when a third party operates the service. Both members are declarations by the code that
called the kernel, bound into the verdict. The package cannot prove who operates it, and the members
say nothing about network state.

Only the calling code names a context. Nothing in a case, a record, a policy, an artifact or a request
body is read for either member, and an adapter that returns its own ``run_context`` is refused.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .common import CaseError

DEPLOYMENT_MODES = ("offline", "self-host", "hosted")
TRUST_ROOT_SOURCES = ("consumer_file", "request", "operator_file")

#: The whole table of (deployment_mode, trust_root_source) pairs a decision may name. An offline run
#: reads a file its own relying party holds; a service reads either the request's policy or the one its
#: operator configured. Any other pair is a contradiction in the caller's own declaration.
ALLOWED_PAIRS = frozenset({
    ("offline", "consumer_file"),
    ("self-host", "operator_file"),
    ("self-host", "request"),
    ("hosted", "request"),
    ("hosted", "operator_file"),
})


def _member(value: Any, allowed: tuple[str, ...], name: str) -> str:
    # ``type(...) is str``: a str subclass can override comparison and hashing, so it is refused
    # before it reaches the membership test.
    if type(value) is not str or value not in allowed:
        raise CaseError(f"run_context.{name} must be one of {', '.join(allowed)}: got {value!r}")
    return value


@dataclass(frozen=True)
class RunContext:
    """One declared (deployment_mode, trust_root_source) pair from the table :data:`ALLOWED_PAIRS`."""

    deployment_mode: str
    trust_root_source: str

    def __post_init__(self) -> None:
        mode = _member(self.deployment_mode, DEPLOYMENT_MODES, "deployment_mode")
        source = _member(self.trust_root_source, TRUST_ROOT_SOURCES, "trust_root_source")
        if (mode, source) not in ALLOWED_PAIRS:
            raise CaseError(f"run_context pair ({mode}, {source}) is not an allowed pair")

    def member(self) -> dict[str, str]:
        """The ``run_context`` member of a decision: exactly these two members."""
        return {"deployment_mode": self.deployment_mode,
                "trust_root_source": self.trust_root_source}


#: The relying party's own process on a policy file it holds: the command line and bundle replay.
OFFLINE = RunContext("offline", "consumer_file")


def checked(run_context: Any) -> RunContext:
    """Return a freshly validated copy, so a context altered after construction is still refused.

    ``None`` means :data:`OFFLINE`. That default is open to a direct library call only: the kernel
    reads only bytes its caller supplies and fetches nothing, so a direct call is the relying party's
    own process. Every transport in this package names its context (a test walks ``src`` for it).
    """
    if run_context is None:
        return OFFLINE
    if type(run_context) is not RunContext:
        raise CaseError("run_context must be a RunContext")
    return RunContext(run_context.deployment_mode, run_context.trust_root_source)
