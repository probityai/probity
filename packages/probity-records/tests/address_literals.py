"""Address literals a URL host may carry, in every spelling ``grammar/ip-address.json`` accepts.

``url_safe`` with ``denyPrivate`` refuses every address literal, whatever its class, so the tests that hold both
readers to that draw their hosts from here: each IPv4 /8 (first, second and last address, and one inside), each IPv6
/8 (first and last), every network the readers once judged by a table of their own or by the interpreter's (the
post-merge differential's split and by-release hosts, the IANA special-purpose rows), and a fixed random set written
compressed, expanded, with leading zeros, in upper case and with a dotted-quad tail. The set is fixed by its seed.
"""

from __future__ import annotations

import random

SEED = 20261129
RANDOM_V4 = 400
RANDOM_V6 = 600

#: Hosts once decided by a reachability table: the IANA special-purpose rows' first addresses, the post-merge split and
#: by-release hosts, and the names of well-known public resolvers.
NAMED = (
    "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.0.0.1", "192.0.0.8",
    "192.0.0.9", "192.0.0.10", "192.0.0.23", "192.0.0.170", "192.0.0.255", "192.0.2.1", "192.31.196.1",
    "192.52.193.1", "192.88.99.1", "192.168.0.1", "192.175.48.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
    "224.0.0.1", "240.0.0.1", "255.255.255.255", "1.1.1.1", "8.8.8.8",
    "::", "::1", "::ffff:8.8.8.8", "::ffff:10.0.0.1", "::ffff:192.0.0.22", "::1.2.3.4", "64:ff9b::808:808",
    "64:ff9b::a00:1", "64:ff9b:1::1", "100::1", "100:0:0:1::1", "2001::1", "2001:1::1", "2001:1::3", "2001:2::1",
    "2001:3::1", "2001:4:112::1", "2001:10::1", "2001:20::1", "2001:30::1", "2001:db8::1", "2002::1", "2002:a00:1::",
    "2620:4f:8000::1", "3fff::1", "5f00::", "5f00::1", "5f00:ffff::1", "fc00::1", "fe80::1", "fec0::1", "ff02::1",
    "2001:4860:4860::8888", "4000::1",
)  # fmt: skip


def _v6_spellings(value: int, rng: random.Random) -> list[str]:
    groups = [(value >> (112 - 16 * i)) & 0xFFFF for i in range(8)]
    full = ":".join(f"{g:x}" for g in groups)
    padded = ":".join(f"{g:04x}" for g in groups)
    # the longest run of zero groups, two or more, written as ::
    best, start = (0, -1), None
    for i, g in enumerate([*groups, 1]):
        if g == 0 and start is None:
            start = i
        elif g != 0 and start is not None:
            best, start = max(best, (i - start, start)), None
    if best[0] >= 2:
        n, at = best
        head, tail = groups[:at], groups[at + n :]
        compressed = ":".join(f"{g:x}" for g in head) + "::" + ":".join(f"{g:x}" for g in tail)
    else:
        compressed = full
    v4 = value & 0xFFFFFFFF
    dotted = ":".join(f"{g:x}" for g in groups[:6]) + ":" + ".".join(str((v4 >> s) & 255) for s in (24, 16, 8, 0))
    out = [compressed, full, padded, compressed.upper(), dotted]
    return [rng.choice(out)] if rng.random() < 0.5 else out


def literals() -> list[str]:
    """Every literal, each once, in a fixed order."""
    rng = random.Random(SEED)
    out: list[str] = list(NAMED)
    for a in range(256):
        out += [f"{a}.0.0.0", f"{a}.0.0.1", f"{a}.255.255.255", f"{a}.{rng.randrange(256)}.{rng.randrange(256)}.1"]
    for _ in range(RANDOM_V4):
        out.append(".".join(str(rng.randrange(256)) for _ in range(4)))
    for top in range(256):
        out += _v6_spellings(top << 120, rng) + _v6_spellings((top << 120) | ((1 << 120) - 1), rng)
    for _ in range(RANDOM_V6):
        value = rng.getrandbits(128)
        if rng.random() < 0.3:  # a run of zero groups, so the compressed spelling is exercised
            at = rng.randrange(7)
            value &= ~(((1 << 32) - 1) << (16 * at))
        out += _v6_spellings(value, rng)
    return list(dict.fromkeys(out))


def host(text: str) -> str:
    """The URL host spelling of an address literal: an IPv6 literal goes in brackets."""
    return f"[{text}]" if ":" in text else text
