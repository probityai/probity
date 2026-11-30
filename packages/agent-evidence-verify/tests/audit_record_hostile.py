"""Hostile variants of audit records, signed so that every rule behind the signature runs.

A variant replaces one node of a conforming record (any member, element or the whole value) with
each value of ``HOSTILE``, or removes it. The observer key is generated here and named by the
trust document, so the full reader reaches its principal, time, consumption and set rules.
"""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Iterator
from typing import Any

from agent_evidence_verify.adapters import _audit_record_reader as reader
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUBLIC = KEY.public_key().public_bytes_raw().hex()

#: Issuers urllib refuses, rewrites or reads a host out of that another parser would not.
HOSTILE_URLS = [
    "https://[abc", "https://x]y", "https://[", "https://]", "https://[]", "https://[::1",
    "https://[v1.x]", "https://[::1%25eth0]", "https://[1.2.3.4]", "https://[:::::]",
    "https://a.example:99999", "https://a.example:abc", "https://a.example:", "https://:443",
    "https:///realms/main", "https://\uff03.okta.com", "https://a\uff0fb.okta.com",
    "https://dev-1.okta.co\nm", "https://dev-1.ok\tta.com", "https://\u212a.example",
    "https://user@evil@a.okta.com", "https://evil.example\\@dev-1.okta.com",
    "https://%zz", "https://dev-1.okta%2ecom", "https://.okta.com", "https://dev-1.okta.com.",
    "https://a..okta.com",
]

#: Issuers long enough to expose a parser that backtracks. Some of them parse.
LONG_URLS = [
    "https://" + "a." * 20000 + "okta.com",
    "https://" + "a" * 100000,
    "https://a.example/" + "%41" * 20000 + " ",
    "https://" + "a." * 20000,
]

#: Times at and past every edge of the calendar, and spellings RFC 3339 does not admit.
HOSTILE_TIMES = [
    "2026-11-01T10:00:00Z", "0000-01-01T00:00:00Z", "0001-01-01T00:00:00Z",
    "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59", "9999-12-31T23:59:59.999999Z",
    "9999-12-31T23:59:60Z", "0001-01-01T23:59:60+23:59", "2026-12-31T23:59:60Z",
    "2026-13-45T99:99:99Z", "2026-02-29T00:00:00Z", "2026-11-01T10:00:00+99:99",
    "2026-11-01T10:00:00." + "9" * 5000 + "Z", "2026-W01-1", "20261101T100000Z",
    "2026-11-01 10:00:00Z", "2026-11-01T10:00:00,5Z", "\u0662026-11-01T10:00:00Z",
]


def _nested(levels: int) -> Any:
    value: Any = 1
    for _ in range(levels):
        value = [value]
    return value


HOSTILE: list[Any] = [
    None, True, False, 0, -1, 1, 2**53 - 1, 2**53, 10**30, 1.5, "", " ", "x", "none", "\x00",
    "\ud800", [], [1], ["a"], ["a", "a"], [[]], [{}], [None], {}, {"a": 1}, {"kty": []},
    _nested(120), _nested(200), *HOSTILE_URLS, *LONG_URLS, *HOSTILE_TIMES,
]


def _paths(node: Any, prefix: tuple = ()) -> Iterator[tuple]:
    yield prefix
    if isinstance(node, dict):
        for name, child in node.items():
            yield from _paths(child, (*prefix, name))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            yield from _paths(child, (*prefix, index))


def variants(value: Any, hostile: list[Any] = HOSTILE) -> Iterator[tuple[tuple, Any]]:
    """Each (path, copy of ``value`` with the node at path replaced or removed)."""
    for path in _paths(value):
        if not path:
            yield from ((path, replacement) for replacement in hostile)
            continue
        for replacement in [*hostile, KeyError]:
            out = copy.deepcopy(value)
            parent = out
            for step in path[:-1]:
                parent = parent[step]
            if replacement is KeyError:
                del parent[path[-1]]
            else:
                parent[path[-1]] = replacement
            yield path, out


def statement_of(envelope: dict[str, Any]) -> Any:
    return json.loads(base64.b64decode(envelope["payload"]))


def signed(statement: Any) -> dict[str, Any]:
    """The statement in a DSSE envelope under KEY, over its RFC 8785 bytes where it has them
    (the full reader signs those) and over its JSON bytes where it has none."""
    try:
        payload = reader.canonical_bytes(statement)
    except (reader.Malformed, RecursionError):
        payload = json.dumps(statement).encode()
    signature = KEY.sign(reader.pae(reader.PAYLOAD_TYPE, payload))
    return {"payloadType": reader.PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"sig": base64.b64encode(signature).decode()}]}


def envelope_bytes(statement: Any) -> bytes:
    return json.dumps(signed(statement)).encode()


#: Bytes that are not a record at all.
HOSTILE_BYTES = [
    b"", b"{", b"\xff\xfe", b"\xef\xbb\xbf{}", b"null", b"[]", b"5", b'"x"', b"{}", b"NaN",
    b"1e999999", b"9" * 5000, b'{"payload":' + b"9" * 5000 + b"}", b"[" * 100000,
    b'{"a":' * 100000, b'{"payload":5}', b'{"payload":"!"}', b'{"payload":"e30=","payload":"e30="}',
    b'{"payload":"e30=","payloadType":"application/vnd.in-toto+json"}',
    b'{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":5}',
    b'{"records":5}', b'{"records":[5]}', b'{"records":[{}]}', b'{"envelope":5,"retention":5}',
    b'{"envelope":{},"retention":{}}',
]
