"""IP address and network texts, read by ``grammar/ip-address.json``.

Python's ``ipaddress`` is never asked. Its parser accepts a zone index and netmask notation the twin does not, and
which addresses it calls global changes between releases, so a reader built on it gives one text two answers. The twin
``src/addresses.ts`` reads the same grammar, so one text gets one answer in both readers on every interpreter. No
reader here decides whether an address is globally reachable: that is a registry that moves, and ``url_safe`` refuses
every address literal instead (``constraints._private_host``).
"""

from __future__ import annotations

import re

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


#: The /96 prefixes whose last 32 bits are an IPv4 address a consumer reaches: IPv4-mapped (``::ffff:0:0/96``, RFC
#: 4291 2.5.5.2), IPv4-compatible (``::/96``, RFC 4291 2.5.5.1; ``::`` and ``::1`` excepted) and the NAT64 well-known
#: prefix (``64:ff9b::/96``, RFC 6052). Each value is the prefix's top 96 bits. Any other form is judged as plain
#: IPv6: ``64:ff9b:1::/48`` and other operator NAT64 prefixes, 6to4 (``2002::/16``), Teredo (``2001::/32``) and
#: ``::ffff:0:0:0/96``. A grant on a network that translates under its own prefix must refuse that prefix by name
#: (``not cidr <prefix>``).
EMBEDDING = (0xFFFF, 0, 0x64FF9B << 64)
_V4 = 0xFFFFFFFF


def _v4_network(network: tuple[int, int, int]) -> tuple[int, int, int] | None:
    """The IPv4 network of the hosts every address of ``network`` names, or None when it holds an IPv6-only address:
    an IPv4 network itself, or an IPv6 network of /96 or longer inside one embedding prefix (inside ``::/96`` only
    when it holds neither ``::`` nor ``::1``)."""
    bits, value, length = network
    if bits == 32:
        return network
    if length < 96 or value >> 32 not in EMBEDDING or (value >> 32 == 0 and value & _V4 < 2):
        return None
    return 32, value & _V4, length - 96


def _aliases(address: tuple[int, int]) -> list[tuple[int, int]]:
    """Every spelling of the host ``address`` names: an IPv4 address and each IPv6 address that embeds it, or an
    IPv6-only address alone."""
    bits, value = address
    if bits == 128:
        if value >> 32 not in EMBEDDING or (value >> 32 == 0 and value < 2):
            return [address]
        value &= _V4
    return [(32, value)] + [(128, top << 32 | value) for top in EMBEDDING if top or value >= 2]


def _inside(address: tuple[int, int], network: tuple[int, int, int]) -> bool:
    bits, value = address
    net_bits, net_value, length = network
    return bits == net_bits and 0 <= length <= bits and value >> (bits - length) == net_value >> (bits - length)


def in_network(address: tuple[int, int], network: tuple[int, int, int]) -> bool:
    """Whether the host the address names is inside the network: the address, or another spelling of its host (an
    IPv4 address and the IPv6 addresses of ``EMBEDDING`` that carry it), has the network's bits up to its prefix. So
    ``::ffff:10.1.2.3`` is inside ``10.0.0.0/8`` and ``10.1.2.3`` is inside ``::ffff:a00:0/104``, for ``cidr`` and
    ``not cidr`` alike. A prefix length outside the family's width is no network, so nothing is inside it."""
    return any(_inside(alias, network) for alias in _aliases(address))


def network_within(child: tuple[int, int, int], parent: tuple[int, int, int]) -> bool:
    """Whether every address ``in_network`` puts inside ``child`` it also puts inside ``parent``. Two networks of
    IPv4 hosts compare as IPv4 networks; a child of IPv4 hosts is within an IPv6 parent that holds one embedding of
    all of them; a child that holds an IPv6-only address is within only an IPv6 parent that holds it whole."""
    child4, parent4 = _v4_network(child), _v4_network(parent)
    if child4 is not None and parent4 is not None:
        return child4[2] >= parent4[2] and _inside((32, child4[1]), parent4)
    if child4 is None:
        return parent4 is None and child[2] >= parent[2] and _inside((child[0], child[1]), parent)
    _, value, length = child4
    return any(length + 96 >= parent[2] and _inside((128, top << 32 | value), parent)
               for top in EMBEDDING if top or value >= 2)  # fmt: skip
