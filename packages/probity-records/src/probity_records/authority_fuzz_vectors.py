"""Seeded generated vectors for the per-record authority check: ``vectors/shared/authority_fuzz.json``.

Each case starts from a valid signed record of one family (a grant, a three-grant chain, a grant whose argument is a
URL under ``url_safe``, a quorum, an exception, a grant that carries its own quorum policy), changes one member of its
predicate at any depth to another JSON value (or, for the URL family, the URL to an address literal or a name), signs
it again with the pinned record signer and records what ``authority.check_signed_record`` returns. The case format is
``authority_vectors``' (``{"id", "description", "family", "record", "delegations", "trust", "expected"}``), so a second
reader runs it exactly as it runs ``authority.json`` and must return the same decision, reason and problems.

The generator is seeded and every key is derived from a fixed seed, so the file is byte-identical on every run;
``scripts/gen_shared_vectors.py`` writes it and a test holds the committed file to the generator's output.
"""

from __future__ import annotations

import copy
import random
from collections.abc import Callable
from typing import Any

from . import authority
from .authority_vectors import (
    ARG_RULES,
    ARGS,
    AT,
    EXC_POLICY,
    FRESH,
    PAY,
    TOOL,
    case,
    deep_chain,
    exception_parts,
    grant_predicate,
    line,
    one_grant,
    policy,
    predicate,
    quorum_evidence,
    trust_doc,
)

SEED = 20261201
COUNT = 600
#: Values a mutation writes: every JSON type, the integer edges, a timestamp, texts that look like codes and keys.
VALUES: tuple[Any, ...] = (None, True, False, 0, -1, 1, 2**53 - 1, 1.5, "", "x", "grant", "quorum", "exception",
                           "dpop", "2026-06-01T00:00:00Z", "2099-12-31T00:00:00Z", "00" * 32, [], [1], ["x"], {},
                           {"a": 1}, {"type": "wildcard"})
#: Hosts for the URL family: address literals in every spelling the shared grammar reads, and names.
URLS: tuple[str, ...] = ("https://8.8.8.8/hook", "https://10.0.0.1/hook", "https://127.0.0.1/hook",
                         "https://[2001:4860:4860::8888]/hook", "https://[::1]/hook", "https://[::ffff:8.8.8.8]/hook",
                         "https://192.0.0.9/hook", "https://[5f00::1]/hook", "https://100.64.0.1/hook",
                         "https://169.254.1.1/hook", "https://example.com/hook", "https://localhost/hook",
                         "http://example.com/hook", "https://hooks.example.org/a")
URL_RULES: dict[str, Any] = {**ARG_RULES, "callback": {"type": "url_safe", "schemes": ["https"]}}


def _url_base(url: str) -> dict[str, Any]:
    tools = {TOOL: {"approval": "none", "args": URL_RULES}}
    return grant_predicate(one_grant(tools=tools), AT, args={**ARGS, "callback": url})


def _carried_base() -> dict[str, Any]:
    carried = policy("pay", ("alice", "bob", "carol"), 2, proposerBound=True)
    pred = grant_predicate(one_grant(tools={TOOL: {"approval": "required", "args": ARG_RULES, "quorum": carried}}), AT)
    pred["authority"]["quorum"] = quorum_evidence(carried, ("alice", "bob"), proposer="agent-refunds")
    return pred


BASES: dict[str, Callable[[], dict[str, Any]]] = {
    "grant": lambda: grant_predicate(one_grant(), AT),
    "deep": lambda: grant_predicate(deep_chain(), AT),
    "url": lambda: _url_base("https://example.com/hook"),
    "quorum": lambda: predicate(authority.QUORUM_ALLOW, quorum_evidence(PAY, ("alice", "bob"))),
    "exception": lambda: exception_parts()[0],
    "carried": _carried_base,
}


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Every member path inside ``value`` (object members and list items), parents before children."""
    out: list[tuple[Any, ...]] = []
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for k, v in items:
        out.append((*prefix, k))
        out.extend(_paths(v, (*prefix, k)))
    return out


def _set(root: Any, path: tuple[Any, ...], value: Any) -> None:
    for k in path[:-1]:
        root = root[k]
    root[path[-1]] = value


def fuzz_vectors(seed: int = SEED, count: int = COUNT) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    doc = trust_doc(lists=FRESH, policies={"pay": PAY, "exceptions": EXC_POLICY})
    bases = {name: build() for name, build in BASES.items()}
    out = []
    for n in range(count):
        family = sorted(bases)[n % len(bases)]
        if family == "url" and rng.random() < 0.5:
            url = rng.choice(URLS)
            pred, description = _url_base(url), f"url: the callback is {url}"
        else:
            pred = copy.deepcopy(bases[family])
            paths = [p for p in _paths(pred) if p[0] in ("authority", "tool", "argsSha256", "permitId", "grantDigest",
                                                        "exceptionDigest")]
            path = rng.choice(paths)
            value = rng.choice(VALUES)
            _set(pred, path, copy.deepcopy(value))
            description = f"{family}: {'.'.join(map(str, path))} set to {value!r}"
        out.append(case(f"AF{n:04d}", f"fuzz-{family}", description, line(pred, AT), doc))
    return out
