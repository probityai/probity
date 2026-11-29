"""Generate the special-address table both readers judge a url_safe host by, from the IANA registries.

Inputs are the four IANA CSV files under ``grammar/iana/``, committed as retrieved. Outputs, written together:

- ``grammar/special-addresses.json``: the rule, the sources with their SHA-256, the partition of each address space,
  and the cases (every row's first and last address and the address on each side, with the verdict);
- ``src/probity_records/special_addresses.py`` and ``node/probity-records-verify/src/special-addresses.ts``: the same
  partition as code, so neither reader interprets the registries itself.

The policy is decided here, once. A reader looks an address up in the partition and does nothing else. The generator
refuses any registry value it does not know (a new status, a new "Globally Reachable" value, a block that overlaps
another of the same length), so a registry update is read by a person before it changes a verdict.

Run ``python scripts/gen_special_addresses.py`` to write, ``--check`` to compare (exit 1 on a difference). The
registries are read with Python's ``ipaddress`` here, a build step over committed files; the readers never call it.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import itertools
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
IANA = PACKAGE / "grammar" / "iana"
JSON_OUT = PACKAGE / "grammar" / "special-addresses.json"
PY_OUT = PACKAGE / "src" / "probity_records" / "special_addresses.py"
TS_OUT = PACKAGE.parents[1] / "node" / "probity-records-verify" / "src" / "special-addresses.ts"

#: Each source file, its registry URL and the time it was retrieved (UTC, as the capture recorded it).
SOURCES = (
    ("ipv4-address-space.csv", "https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv",
     "2026-11-29T07:32:25Z"),
    ("ipv6-address-space-1.csv", "https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space-1.csv",
     "2026-11-29T07:32:26Z"),
    ("iana-ipv4-special-registry-1.csv",
     "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
     "2026-11-29T02:36:46Z"),
    ("iana-ipv6-special-registry-1.csv",
     "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
     "2026-11-29T02:36:46Z"),
)  # fmt: skip

GLOBAL, NOT_GLOBAL, EMBEDDED = "global", "not-global", "embedded-ipv4"
#: IPv4 address space "Status" values. ALLOCATED and LEGACY blocks are routed on the Internet; RESERVED blocks are
#: 0/8, 10/8, 127/8, the multicast 224/4 and the future-use 240/4.
V4_STATUS = {"ALLOCATED": GLOBAL, "LEGACY": GLOBAL, "RESERVED": NOT_GLOBAL}
#: IPv6 address space "Allocation" values. Only the Global Unicast block is assigned for global unicast (RFC 4291);
#: multicast, unique-local, link-scoped and the space reserved by the IETF are not globally reachable unicast.
V6_ALLOCATION = {"Global Unicast": GLOBAL, "Reserved by IETF": NOT_GLOBAL, "Unique Local Unicast": NOT_GLOBAL,
                 "Link-Scoped Unicast": NOT_GLOBAL, "Multicast": NOT_GLOBAL}  # fmt: skip
#: Special-purpose "Globally Reachable" values, after their footnote mark. N/A (6to4, Teredo) depends on an embedded
#: address a reader would have to trust; it is not global.
REACHABLE = {"True": GLOBAL, "False": NOT_GLOBAL, "N/A": NOT_GLOBAL}
FOOTNOTE = re.compile(r"(.*?)(?: \[[0-9]+\])*")
#: Our one rule beyond the registries, with the registry value it must meet: the RFC 6052 well-known prefix carries an
#: IPv4 address in its low 32 bits, and a translator reaches that address. It is global only when the embedded address
#: is. If IANA ever changes the row, the generator stops here.
EMBEDDING = {"64:ff9b::/96": GLOBAL}

RULE = [
    "An IPv4 /8 the IPv4 address space registry marks ALLOCATED or LEGACY is global; RESERVED is not.",
    ("An IPv6 prefix the IPv6 address space registry designates Global Unicast (2000::/3) is global; every other "
     "prefix is not."),
    ("Each special-purpose row with no termination date overrides that, the longest prefix deciding: Globally "
     "Reachable True is global, False or N/A is not. A terminated row carries no verdict."),
    "64:ff9b::/96 (RFC 6052) is global only when the IPv4 address in its low 32 bits is global.",
    ("A reader finds the last partition entry whose first address is at or below the address; its verdict decides, "
     "and embedded-ipv4 looks the low 32 bits up in the IPv4 partition."),
]  # fmt: skip
SPEC = ("Which addresses a url_safe constraint calls globally reachable, decided once from the IANA IPv4 and IPv6 "
        "address space and special-purpose registries by scripts/gen_special_addresses.py. Each address space is a "
        "partition: a sorted list of first addresses, each with the verdict of every address up to the next one. Both "
        "readers carry the partition as generated code and evaluate it the same way; neither asks the platform which "
        "addresses are private.")  # fmt: skip


@dataclass(frozen=True)
class Row:
    """One registry block with the verdict it gives, or None for a terminated row."""

    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    verdict: str | None
    source: str
    special: bool


def _value(cell: str, table: dict[str, str], what: str) -> str:
    match = FOOTNOTE.fullmatch(cell.strip())
    if match is None or match[1] not in table:
        raise SystemExit(f"gen_special_addresses: unknown {what} {cell!r}; read the registry change, then extend the table")
    return table[match[1]]


def _read(name: str) -> list[dict[str, str]]:
    with (IANA / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _base_v4() -> list[Row]:
    rows = []
    for r in _read("ipv4-address-space.csv"):
        first, length = r["Prefix"].split("/")
        if length != "8" or not re.fullmatch(r"[0-9]{3}", first):
            raise SystemExit(f"gen_special_addresses: unknown IPv4 prefix {r['Prefix']!r}")
        net = ipaddress.IPv4Network((int(first, 10) << 24, 8))
        rows.append(Row(net, _value(r["Status [1]"], V4_STATUS, "IPv4 status"), "ipv4-address-space", False))
    if sorted(int(r.network.network_address) >> 24 for r in rows) != list(range(256)):
        raise SystemExit("gen_special_addresses: the IPv4 address space registry does not list each /8 once")
    return rows


def _base_v6() -> list[Row]:
    rows = [Row(ipaddress.IPv6Network(r["IPv6 Prefix"]), _value(r["Allocation"], V6_ALLOCATION, "IPv6 allocation"),
                "ipv6-address-space", False) for r in _read("ipv6-address-space-1.csv")]  # fmt: skip
    if sum(r.network.num_addresses for r in rows) != 2**128 or _overlaps(rows):
        raise SystemExit("gen_special_addresses: the IPv6 address space registry does not cover the space once")
    return rows


def _overlaps(rows: list[Row]) -> bool:
    nets = sorted((r.network for r in rows), key=lambda n: int(n.network_address))
    return any(int(a.broadcast_address) >= int(b.network_address) for a, b in itertools.pairwise(nets))


def _special(name: str, version: int) -> list[Row]:
    rows = []
    for r in _read(name):
        terminated = r["Termination Date"].strip() != "N/A"
        for block in r["Address Block"].split(","):
            text = FOOTNOTE.fullmatch(block.strip())[1]  # type: ignore[index]
            net = ipaddress.ip_network(text)
            if net.version != version:
                raise SystemExit(f"gen_special_addresses: {text} in the IPv{version} registry")
            if terminated:
                if r["Globally Reachable"].strip():
                    raise SystemExit(f"gen_special_addresses: terminated row {text} still states a reachability")
                rows.append(Row(net, None, "special-purpose (terminated)", True))
                continue
            verdict = _value(r["Globally Reachable"], REACHABLE, f"Globally Reachable value for {text}")
            if text in EMBEDDING:
                if verdict != EMBEDDING[text]:
                    raise SystemExit(f"gen_special_addresses: IANA changed {text}; review the embedding rule")
                verdict = EMBEDDED
            rows.append(Row(net, verdict, "special-purpose", True))
    seen = [r.network for r in rows]
    if len(seen) != len(set(seen)):
        raise SystemExit(f"gen_special_addresses: a block is listed twice in {name}")
    return rows


def _deciding(rows: list[Row], address: int) -> Row:
    """The row that decides one address: the longest prefix holding it among rows with a verdict, a special-purpose
    row before a base row of the same length. Written apart from ``_partition`` so the cases check the partition."""
    holding = [r for r in rows if r.verdict is not None
               and int(r.network.network_address) <= address <= int(r.network.broadcast_address)]  # fmt: skip
    return max(holding, key=lambda r: (r.network.prefixlen, r.special))


def _partition(rows: list[Row], bits: int) -> list[tuple[int, str]]:
    cuts = sorted({0} | {int(r.network.network_address) for r in rows}
                  | {int(r.network.broadcast_address) + 1 for r in rows if int(r.network.broadcast_address) + 1 < 2**bits})
    out: list[tuple[int, str]] = []
    for cut in cuts:
        verdict = _deciding(rows, cut).verdict
        assert verdict is not None
        if not out or out[-1][1] != verdict:
            out.append((cut, verdict))
    return out


def _lookup(partition: list[tuple[int, str]], address: int) -> str:
    return [v for first, v in partition if first <= address][-1]


def _final(address: int, bits: int, v4: list[tuple[int, str]], v6: list[tuple[int, str]]) -> bool:
    verdict = _lookup(v4 if bits == 32 else v6, address)
    if verdict == EMBEDDED:
        verdict = _lookup(v4, address & 0xFFFFFFFF)
    return verdict == GLOBAL


def _text(address: int, bits: int) -> str:
    """The RFC 5952 text of an address, written here: ``str(ipaddress.IPv6Address)`` prints an IPv4-mapped address in
    hex on CPython 3.12 and as a dotted quad from 3.13, so the generated files would depend on the interpreter."""
    if bits == 32:
        return ".".join(str(address >> shift & 0xFF) for shift in (24, 16, 8, 0))
    if address >> 32 == 0xFFFF:  # RFC 5952 section 5: an IPv4-mapped address keeps its dotted quad
        return "::ffff:" + _text(address & 0xFFFFFFFF, 32)
    words = [address >> (112 - 16 * i) & 0xFFFF for i in range(8)]
    best, start = (0, 0), None  # (length, first index) of the longest run of two or more zero words, leftmost on a tie
    for i, word in enumerate([*words, 1]):
        if word == 0 and start is None:
            start = i
        elif word != 0 and start is not None:
            if i - start > best[0] and i - start >= 2:
                best = (i - start, start)
            start = None
    hexes = [f"{w:x}" for w in words]
    if not best[0]:
        return ":".join(hexes)
    length, first = best
    return ":".join(hexes[:first]) + "::" + ":".join(hexes[first + length:])


def build() -> dict[str, str]:
    """The three output files, by path, as text."""
    v4_rows = _base_v4() + _special("iana-ipv4-special-registry-1.csv", 4)
    v6_rows = _base_v6() + _special("iana-ipv6-special-registry-1.csv", 6)
    v4, v6 = _partition(v4_rows, 32), _partition(v6_rows, 128)
    points: dict[tuple[int, int], None] = {}
    for rows, bits, partition in ((v4_rows, 32, v4), (v6_rows, 128, v6)):
        edges = [int(r.network.network_address) for r in rows] + [int(r.network.broadcast_address) for r in rows]
        edges += [first for first, _ in partition]
        for edge in edges:
            for address in (edge - 1, edge, edge + 1):
                if 0 <= address < 2**bits:
                    points[(bits, address)] = None
    embedded_v4 = sorted({a for bits, a in points if bits == 32})
    for address in embedded_v4:  # each IPv4 case again, carried in the RFC 6052 prefix
        points[(128, 0x0064FF9B << 96 | address)] = None
    cases = []
    for bits, address in sorted(points):
        cases.append([_text(address, bits), _final(address, bits, v4, v6)])
        # one check of the two independent computations against each other
        expected = _deciding(v4_rows if bits == 32 else v6_rows, address).verdict
        assert expected == _lookup(v4 if bits == 32 else v6, address), (bits, address)
    doc = {
        "text": "special-addresses",
        "spec": SPEC,
        "readers": {"python": ["addresses.globally_reachable", "constraints._private_host"],
                    "typescript": ["addresses.ts globallyReachable", "verify.ts privateHost"]},
        "rule": RULE,
        "sources": [{"file": f"iana/{name}", "url": url, "retrieved": at,
                     "sha256": hashlib.sha256((IANA / name).read_bytes()).hexdigest()} for name, url, at in SOURCES],
        "ipv4": [[_text(first, 32), f"0x{first:08x}", v] for first, v in v4],
        "ipv6": [[_text(first, 128), f"0x{first:032x}", v] for first, v in v6],
        "cases": cases,
    }  # fmt: skip
    return {
        str(JSON_OUT): json.dumps(doc, indent=1, ensure_ascii=True) + "\n",
        str(PY_OUT): _python(v4, v6),
        str(TS_OUT): _typescript(v4, v6),
    }


HEADER = ("Generated by packages/probity-records/scripts/gen_special_addresses.py from the IANA registries named in "
          "grammar/special-addresses.json. Do not edit; run the generator.")  # fmt: skip


def _python(v4: list[tuple[int, str]], v6: list[tuple[int, str]]) -> str:
    def rows(partition: list[tuple[int, str]], width: int) -> str:
        return "".join(f"    (0x{first:0{width}x}, {v.upper().replace('-', '_')}),\n" for first, v in partition)

    return (f'"""The special-address partition (grammar/special-addresses.json). {HEADER}"""\n\n'
            "from __future__ import annotations\n\n"
            f'GLOBAL, NOT_GLOBAL, EMBEDDED_IPV4 = "{GLOBAL}", "{NOT_GLOBAL}", "{EMBEDDED}"\n\n'
            "#: (first address, verdict) in ascending order, covering every IPv4 address.\n"
            f"IPV4: tuple[tuple[int, str], ...] = (\n{rows(v4, 8)})\n"
            "#: (first address, verdict) in ascending order, covering every IPv6 address.\n"
            f"IPV6: tuple[tuple[int, str], ...] = (\n{rows(v6, 32)})\n")  # fmt: skip


def _typescript(v4: list[tuple[int, str]], v6: list[tuple[int, str]]) -> str:
    def rows(partition: list[tuple[int, str]], width: int) -> str:
        return "".join(f'  [0x{first:0{width}x}n, "{v}"],\n' for first, v in partition)

    return (f"// The special-address partition (grammar/special-addresses.json). {HEADER}\n\n"
            f'export type Reach = "{GLOBAL}" | "{NOT_GLOBAL}" | "{EMBEDDED}";\n'
            "/** [first address, verdict] in ascending order, covering every IPv4 address. */\n"
            f"export const IPV4: readonly (readonly [bigint, Reach])[] = [\n{rows(v4, 8)}];\n"
            "/** [first address, verdict] in ascending order, covering every IPv6 address. */\n"
            f"export const IPV6: readonly (readonly [bigint, Reach])[] = [\n{rows(v6, 32)}];\n")  # fmt: skip


def main(argv: list[str]) -> int:
    outputs = build()
    if argv[1:] == ["--check"]:
        stale = [path for path, text in outputs.items() if not Path(path).is_file() or Path(path).read_text() != text]
        for path in stale:
            print(f"gen_special_addresses: {path} differs from the generator's output", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs.items():
        Path(path).write_text(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
