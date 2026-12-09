"""Token Status List (draft-ietf-oauth-status-list), JWT form: the status of one referenced token at one instant.

A referenced token names its slot as ``status.status_list`` = ``{"idx": <non-negative integer>, "uri": <string>}``.
The list is a JWT of ``typ`` ``statuslist+jwt`` whose ``sub`` equals that ``uri``, signed by a key the reader pinned,
carrying ``status_list`` = ``{"bits": 1 | 2 | 4 | 8, "lst": <base64url of a ZLIB stream>}``. Each index names a block
of ``bits`` bits, packed from the least significant bit of each byte.

The list is judged at the evidence time ``at`` the relying party gives (never a time the holder wrote): it speaks for
``iat <= at < iat + ttl``, when ``exp`` is present ``at < exp``, and when ``nbf`` is present ``nbf <= at``. The caller
names the pinned ``issuer``: a list whose ``iss``, when present, names anyone else is not that issuer's list. Three
outcomes, never more:

* ``valid``: the slot holds 0 (VALID). Nothing else reads valid.
* ``refused``: the slot holds 1 (INVALID) or 2 (SUSPENDED); or the signed list is malformed (bits outside 1, 2, 4,
  8, a non-canonical ``lst``, a ZLIB stream that is broken, truncated or followed by other bytes, a decompressed
  size over ``max_bytes`` (read in bounded steps, so a compression bomb never expands past the bound), an ``iat``,
  ``exp``, ``ttl`` or ``nbf`` that is not a whole number of seconds, a present JSON null included, or a ``ttl`` of 0);
  or the index is out of range.
* ``cannot_tell``: no list was given; the bytes are not a list JWT signed by a pinned key for this ``uri`` (another
  key, a ``typ`` other than exactly ``statuslist+jwt``, another ``sub``, an ``iss`` naming another issuer), whatever
  they hold; the list names neither ``ttl`` nor ``exp``; ``at`` is outside its window; or the slot holds a value other
  than 0, 1 and 2.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from . import jose
from .sd_jwt import ALGORITHMS, Jws, SdJwtError, parse_jws, verify_jws, whole_seconds

VALID, CANNOT_TELL, REFUSED = "valid", "cannot_tell", "refused"
BITS = (1, 2, 4, 8)
#: The decompressed list is at most this many bytes: the package's artifact bound.
MAX_LIST_BYTES = 1 << 24
#: The list token is at most this many characters, and each of its JSON parts is parsed whole up to it: the package's
#: artifact bound, so every list a relying party may pin as an artifact is read whole.
MAX_TOKEN_BYTES = 1 << 24
_STATUS_REFUSED = {1: "status_invalid", 2: "status_suspended"}


@dataclass(frozen=True)
class Reference:
    """The slot a referenced token names."""

    idx: int
    uri: str


@dataclass(frozen=True)
class Outcome:
    """``state`` is valid, refused or cannot_tell; ``reason`` names the rule; ``value`` is the slot, when read."""

    state: str
    reason: str
    value: int | None = None


def reference(status: Any) -> Reference:
    """``status.status_list`` of a referenced token, or a TypeError or ValueError: idx a non-negative integer, uri a string."""
    if not isinstance(status, dict) or not isinstance(status.get("status_list"), dict):
        raise TypeError("status names no status_list")
    slot = status["status_list"]
    idx, uri = slot.get("idx"), slot.get("uri")
    if type(idx) is not int or idx < 0 or not isinstance(uri, str) or not uri:
        raise ValueError("status_list.idx is a non-negative integer and uri a non-empty string")
    return Reference(idx, uri)


def decompress(lst: Any, max_bytes: int = MAX_LIST_BYTES) -> bytes:
    """The list bytes of a canonical base64url ZLIB stream, never more than ``max_bytes``; a ValueError otherwise."""
    compressed = jose.b64url_decode(lst)
    inflater = zlib.decompressobj(wbits=zlib.MAX_WBITS)
    try:
        out = inflater.decompress(compressed, max_bytes + 1)
    except zlib.error as exc:
        raise ValueError("not a ZLIB stream") from exc
    if len(out) > max_bytes or inflater.unconsumed_tail:
        raise OverflowError("the decompressed list is over the bound")
    if not inflater.eof or inflater.unused_data:
        raise ValueError("a truncated ZLIB stream or bytes after it")
    return out


def slot_value(data: bytes, bits: int, idx: int) -> int | None:
    """The status at ``idx``, or None when the index is past the list."""
    if (idx + 1) * bits > len(data) * 8:
        return None
    per_byte = 8 // bits
    return (data[idx // per_byte] >> ((idx % per_byte) * bits)) & ((1 << bits) - 1)


def _optional_time(claims: dict[str, Any], name: str) -> tuple[bool, int | None]:
    """(present, value): a present member that is not whole seconds, a JSON null included, has the value None."""
    return name in claims, whole_seconds(claims[name]) if name in claims else None


def _window(claims: dict[str, Any], at: int) -> Outcome | None:
    iat = whole_seconds(claims.get("iat"))
    has_exp, exp = _optional_time(claims, "exp")
    has_ttl, ttl = _optional_time(claims, "ttl")
    has_nbf, nbf = _optional_time(claims, "nbf")
    if iat is None or (has_exp and exp is None) or (has_nbf and nbf is None):
        return Outcome(REFUSED, "status_list_malformed")
    if has_ttl and (ttl is None or ttl == 0):
        return Outcome(REFUSED, "status_list_malformed")
    if exp is None and ttl is None:
        return Outcome(CANNOT_TELL, "status_list_window_absent")
    if at < iat or (nbf is not None and at < nbf):
        return Outcome(CANNOT_TELL, "status_list_stale")
    if (ttl is not None and at >= iat + ttl) or (exp is not None and at >= exp):
        return Outcome(CANNOT_TELL, "status_list_stale")
    return None


def judge(token: str | None, keys: Iterable[tuple[str, Any]], ref: Reference, at: int, *, issuer: str,
          max_bytes: int = MAX_LIST_BYTES) -> Outcome:
    """The status of ``ref`` at ``at`` from the list ``token``, verified under ``keys`` (each bound to its algorithm).

    ``issuer`` is the pinned issuer whose keys ``keys`` are: a list naming another ``iss`` is not its list.
    """
    if token is None:
        return Outcome(CANNOT_TELL, "status_list_unavailable")
    if whole_seconds(at) is None:
        return Outcome(CANNOT_TELL, "evidence_time_unavailable")
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES or not token.isascii():
        return Outcome(CANNOT_TELL, "status_list_unreadable")
    try:
        jws: Jws = parse_jws(token, "status_list_unreadable", max_bytes=MAX_TOKEN_BYTES)
    except SdJwtError:
        return Outcome(CANNOT_TELL, "status_list_unreadable")
    if jws.header.get("typ") != "statuslist+jwt":
        return Outcome(CANNOT_TELL, "status_list_typ")
    if not verify_jws(jws, keys, ALGORITHMS):
        return Outcome(CANNOT_TELL, "status_list_signature")
    claims = jws.payload
    if claims.get("sub") != ref.uri:
        return Outcome(CANNOT_TELL, "status_list_subject")
    if "iss" in claims and claims["iss"] != issuer:
        return Outcome(CANNOT_TELL, "status_list_issuer")
    stale = _window(claims, at)
    if stale is not None:
        return stale
    body = claims.get("status_list")
    if not isinstance(body, dict) or type(body.get("bits")) is not int or body["bits"] not in BITS:
        return Outcome(REFUSED, "status_list_malformed")
    try:
        data = decompress(body.get("lst"), max_bytes)
    except OverflowError:
        return Outcome(REFUSED, "status_list_too_large")
    except ValueError:
        return Outcome(REFUSED, "status_list_malformed")
    value = slot_value(data, body["bits"], ref.idx)
    if value is None:
        return Outcome(REFUSED, "status_index_out_of_range")
    if value == 0:
        return Outcome(VALID, "status_valid", 0)
    if value in _STATUS_REFUSED:
        return Outcome(REFUSED, _STATUS_REFUSED[value], value)
    return Outcome(CANNOT_TELL, "status_unknown_value", value)
