"""A server nonce bound to the server and the replica that issued it (RFC 9449 section 8), checked with no shared state.

A resource server or token endpoint that wants proofs it can prove fresh answers a proof without a nonce, or with one it
did not issue in the last ``life_s`` seconds, with a new nonce (RFC 9449 section 8.1, ``use_dpop_nonce``). The nonce is

    <server>.<replica>.<issued>.<tag>

the issuing server's name, the issuing replica's name, the second it was issued, and a 128-bit HMAC-SHA-256 tag over a
domain tag and all three under a key only this deployment holds. Checking it needs no memory of earlier nonces:

- RFC 9449 section 9 says a nonce is accepted only by the server that issued it. The server's name is under the tag, so
  a nonce issued by one server (a token endpoint) is ``possession_nonce_other_server`` at another (a resource server)
  even when the two share a key.
- A nonce issued by another replica names that replica, so a proof made for replica A is
  ``possession_nonce_other_replica`` at replica B: replay across replicas is closed without a store shared between them.
- A nonce older than ``life_s`` is ``possession_nonce_stale``, so a proof is good for the nonce's life, not for the
  clock allowance: a party with a moment of signing access cannot make proofs for later (RFC 9449 section 11.2).
- A tag that verifies under none of the keys is ``possession_nonce_forged``; a nonce dated after ``now`` is
  ``possession_nonce_future``, which only a forged or mis-clocked issuer can produce.
- Each nonce has one spelling. ``issued`` is decimal ASCII digits with no leading zero and the tag is the canonical
  unpadded base64url of 16 bytes, so the value the server issued is the only value it accepts (RFC 9449 section 8: the
  ``nonce`` claim matches the issued nonce exactly). Every character is in the section 8.1 ``NQCHAR`` set.

Replay at one replica inside the nonce life is still caught by the single-use spend of the proof (``proof_key``), and
``check_dpop`` ends that spend at the nonce life.

A crash loses an in-memory single-use store. So the ``replica`` name a deployment passes changes on every process start
unless that replica's store survives a restart (for example ``gw-a-<boot counter>``): a nonce issued before the crash is
then ``possession_nonce_other_replica`` after it, and a proof whose spend lived only in the lost store cannot be replayed
in the seconds left of its nonce life.

Two keys allow rotation: ``issue`` uses ``keys[0]``, and ``problem`` accepts a tag under either key, so nonces issued
under the old key keep working until their life ends.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Final

from .core import decimal
from .identity import b64url, unb64url

#: The domain tag of a nonce's MAC. Version 2: the MAC input names the server as well as the replica.
NONCE_DOMAIN: Final = b"probity-dpop-nonce-v2\x00"
#: The longest a nonce is honoured, in seconds; RFC 9449 leaves it to the server.
MAX_NONCE_LIFE_S: Final = 15
MIN_KEY_BYTES: Final = 32
MAX_KEYS: Final = 2
#: A server or replica name: 1 to 16 of a-z, 0-9 and ``-``.
NAME: Final = re.compile(r"[a-z0-9-]{1,16}")
#: ``issued``: 1 to 12 ASCII digits, no leading zero (``0`` alone allowed). ``[0-9]``, never ``\d``, which also takes
#: digits of other scripts.
ISSUED: Final = re.compile(r"0|[1-9][0-9]{0,11}")
MAX_ISSUED: Final = 10**12 - 1
TAG_BYTES: Final = 16
_TAG_TEXT: Final = re.compile(r"[A-Za-z0-9_-]{22}")
#: The longest nonce: two names of 16, twelve digits, a 22-character tag and three dots.
MAX_NONCE_BYTES: Final = 16 + 16 + 12 + 22 + 3

NONCE_CODES: Final = (
    "possession_nonce_missing",
    "possession_nonce_malformed",
    "possession_nonce_forged",
    "possession_nonce_other_server",
    "possession_nonce_other_replica",
    "possession_nonce_future",
    "possession_nonce_stale",
)


def _tag(key: bytes, server: str, replica: str, issued: str) -> bytes:
    message = NONCE_DOMAIN + server.encode("ascii") + b"\x00" + replica.encode("ascii") + b"\x00" + issued.encode("ascii")
    return hmac.new(key, message, hashlib.sha256).digest()[:TAG_BYTES]


def _canonical_tag(text: str) -> bytes | None:
    """The 16 tag bytes when ``text`` is their one unpadded base64url spelling, else None."""
    if not _TAG_TEXT.fullmatch(text):
        return None
    try:
        raw = unb64url(text)
    except ValueError:  # binascii.Error is a ValueError
        return None
    return raw if len(raw) == TAG_BYTES and b64url(raw) == text else None


@dataclass(frozen=True)
class ReplicaNonce:
    """The nonce issuer and checker of one replica of one server.

    ``keys`` holds one or two keys of at least 32 bytes each, the same at every replica and every server of the
    deployment, so each can name another's nonce as foreign rather than forged; ``keys[0]`` issues. ``server`` and
    ``replica`` are 1 to 16 of a-z, 0-9 and ``-``; ``life_s`` is 1 to 15 seconds. ValueError otherwise."""

    keys: tuple[bytes, ...]
    server: str
    replica: str
    life_s: int = MAX_NONCE_LIFE_S

    def __post_init__(self) -> None:
        if not isinstance(self.keys, tuple) or not 1 <= len(self.keys) <= MAX_KEYS:
            raise ValueError(f"keys is a tuple of 1 to {MAX_KEYS} keys")
        if any(not isinstance(k, bytes) or len(k) < MIN_KEY_BYTES for k in self.keys):
            raise ValueError(f"a nonce key is bytes, at least {MIN_KEY_BYTES} of them")
        for name in (self.server, self.replica):
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise ValueError("a server or replica name is 1 to 16 of a-z, 0-9 and -")
        if isinstance(self.life_s, bool) or not isinstance(self.life_s, int) or not 0 < self.life_s <= MAX_NONCE_LIFE_S:
            raise ValueError(f"a nonce lives 1 to {MAX_NONCE_LIFE_S} s")

    def issue(self, now: int) -> str:
        """A fresh nonce issued at ``now`` (whole seconds since the epoch) under ``keys[0]``."""
        if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= MAX_ISSUED:
            raise ValueError(f"now is a whole number of seconds from 0 to {MAX_ISSUED}")
        issued = f"{now:d}"  # an int checked above; ``:d`` writes decimal digits and refuses any other type
        return f"{self.server}.{self.replica}.{issued}.{b64url(_tag(self.keys[0], self.server, self.replica, issued))}"

    def problem(self, nonce: object, now: int) -> str | None:
        """None when ``nonce`` is one this replica of this server issued within the last ``life_s`` seconds before
        ``now`` (whole seconds); otherwise the refusal code, the first of ``NONCE_CODES`` that applies."""
        if nonce is None:
            return "possession_nonce_missing"
        if not isinstance(nonce, str):
            return "possession_nonce_malformed"
        parts = nonce.split(".")
        if len(parts) != 4:
            return "possession_nonce_malformed"
        server, replica, issued, tag_text = parts
        tag = _canonical_tag(tag_text)
        if not NAME.fullmatch(server) or not NAME.fullmatch(replica) or not ISSUED.fullmatch(issued) or tag is None:
            return "possession_nonce_malformed"
        verified = False
        for key in self.keys:  # every key is tried, so the time taken does not say which one matched
            verified |= hmac.compare_digest(tag, _tag(key, server, replica, issued))
        if not verified:
            return "possession_nonce_forged"
        if server != self.server:
            return "possession_nonce_other_server"
        if replica != self.replica:
            return "possession_nonce_other_replica"
        when = decimal(issued)  # at most twelve ASCII digits, checked above
        if when > now:
            return "possession_nonce_future"
        if now - when >= self.life_s:
            return "possession_nonce_stale"
        return None

    def issued_at(self, nonce: str) -> int:
        """The ``issued`` second of a nonce ``problem`` accepted."""
        return decimal(nonce.split(".")[2])


__all__ = ["MAX_NONCE_BYTES", "MAX_NONCE_LIFE_S", "NONCE_CODES", "NONCE_DOMAIN", "ReplicaNonce"]
