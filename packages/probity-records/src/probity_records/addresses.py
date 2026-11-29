"""IP address and network texts, read by ``grammar/ip-address.json``, and whether an address is globally reachable, by
``grammar/special-addresses.json``.

Python's ``ipaddress`` is never asked. Its parser accepts a zone index and netmask notation the twin does not, and its
``is_global`` table changes between releases (CPython 3.12.2 and 3.12.4 disagree on six networks) and lags the IANA
registries (no release calls 5f00::/16 what IANA does). The twin ``src/addresses.ts`` reads the same grammar and the
same generated partition, so one text gets one answer in both readers on every interpreter.
"""

from __future__ import annotations

import re

from . import special_addresses
from .core import decimal

#: ``grammar/ip-address.json`` productions, each read with ``fullmatch`` (the twin anchors the same text).
IPV4 = re.compile(r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}")
IPV6 = re.compile(
    r"(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    r"|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}"
    r"|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::"
)  # fmt: skip
PREFIX = re.compile(r"0|[1-9][0-9]{0,2}")
IPV6_MAX_LENGTH = 45
_HEX = {c: i for i, c in enumerate("0123456789abcdef")} | {c: 10 + i for i, c in enumerate("ABCDEF")}


def _ipv4_value(text: str) -> int:
    n = 0
    for octet in text.split("."):
        n = n << 8 | decimal(octet)
    return n


def _ipv6_value(text: str) -> int:
    def words(part: str) -> list[int]:
        out: list[int] = []
        for group in part.split(":") if part else []:
            if "." in group:
                v4 = _ipv4_value(group)
                out += [v4 >> 16, v4 & 0xFFFF]
            else:
                value = 0
                for ch in group:
                    value = value << 4 | _HEX[ch]
                out.append(value)
        return out

    head, gap, tail = text.partition("::")
    first, last = words(head), words(tail)
    groups = first + [0] * (8 - len(first) - len(last)) + last if gap else first
    n = 0
    for word in groups:
        n = n << 16 | word
    return n


def parse_address(text: object) -> tuple[int, int] | None:
    """``(bits, value)`` of an address the grammar accepts: bits 32 or 128. None for anything else, a non-string too."""
    if not isinstance(text, str):
        return None
    if IPV4.fullmatch(text):
        return 32, _ipv4_value(text)
    if len(text) <= IPV6_MAX_LENGTH and IPV6.fullmatch(text):
        return 128, _ipv6_value(text)
    return None


def parse_network(text: object) -> tuple[int, int, int] | None:
    """``(bits, address, prefix length)`` of a network the grammar accepts, else None. A network with a bit set past its
    prefix is refused, as is any notation but a decimal prefix length."""
    if not isinstance(text, str) or text.count("/") > 1:
        return None
    address_text, slash, prefix_text = text.partition("/")
    address = parse_address(address_text)
    if address is None:
        return None
    bits, value = address
    if not slash:
        return bits, value, bits
    if not PREFIX.fullmatch(prefix_text) or decimal(prefix_text) > bits:
        return None
    length = decimal(prefix_text)
    if value & ((1 << (bits - length)) - 1):
        return None
    return bits, value, length


def in_network(address: tuple[int, int], network: tuple[int, int, int]) -> bool:
    """Whether the address is inside the network: the same family, and the same bits up to the prefix."""
    bits, value = address
    net_bits, net_value, length = network
    return bits == net_bits and value >> (bits - length) == net_value >> (bits - length)


def network_within(child: tuple[int, int, int], parent: tuple[int, int, int]) -> bool:
    """Whether every address of ``child`` is an address of ``parent``."""
    return child[2] >= parent[2] and in_network((child[0], child[1]), parent)


def _lookup(partition: tuple[tuple[int, str], ...], value: int) -> str:
    verdict = partition[0][1]
    for first, reach in partition:
        if first > value:
            break
        verdict = reach
    return verdict


def globally_reachable(address: tuple[int, int]) -> bool:
    """Whether the special-address partition calls the address global; an RFC 6052 address is judged by the IPv4
    address in its low 32 bits."""
    bits, value = address
    reach = _lookup(special_addresses.IPV4 if bits == 32 else special_addresses.IPV6, value)
    if reach == special_addresses.EMBEDDED_IPV4:
        reach = _lookup(special_addresses.IPV4, value & 0xFFFFFFFF)
    return reach == special_addresses.GLOBAL
