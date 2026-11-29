"""Addresses have one reading and one class in both readers, decided by the grammar files and the IANA registries.

``grammar/ip-address.json`` is the address and network text both readers accept; ``grammar/special-addresses.json``
is the partition, generated from the committed IANA registries, that says which addresses are globally reachable.
These tests hold the Python reader to both files (its patterns are their text, its generated table is their
partition, and each case gets the verdict the file states, not only the twin's), hold the generator to its inputs,
and run the cidr constraint (check, problem and narrows) in both readers on every pair the files give.
"""

from __future__ import annotations

import csv
import importlib.util
import itertools
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from probity_records import addresses, constraints, special_addresses

PACKAGE = Path(__file__).resolve().parents[1]
GRAMMAR = PACKAGE / "grammar"
TWIN = PACKAGE.parents[1] / "node" / "probity-records-verify" / "src" / "verify.ts"
IP = json.loads((GRAMMAR / "ip-address.json").read_text())
TABLE = json.loads((GRAMMAR / "special-addresses.json").read_text())


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("gen_special_addresses", PACKAGE / "scripts" / "gen_special_addresses.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # a dataclass resolves its module through sys.modules while the class is built
    spec.loader.exec_module(module)
    return module


def _host(text: str) -> str:
    return f"[{text}]" if ":" in text else text


def test_the_address_reader_is_the_grammar() -> None:
    rules = IP["productions"]
    assert addresses.IPV4.pattern == rules["ipv4"]["pattern"]
    assert addresses.IPV6.pattern == rules["ipv6"]["pattern"]
    assert addresses.PREFIX.pattern == rules["prefix"]["pattern"]
    assert addresses.IPV6_MAX_LENGTH == rules["ipv6"]["bounds"]["maxLength"]
    # the URL grammar's dotted quad is this one, so a URL host and a cidr value are one text
    url = json.loads((GRAMMAR / "constraint-url.json").read_text())["productions"]
    assert url["ipv4"]["pattern"] == rules["ipv4"]["pattern"] and constraints.IPV4 is addresses.IPV4
    for text, bits, value in IP["cases"]["address"]["accept"]:
        assert addresses.parse_address(text) == (bits, int(value, 16)), text
    for text in IP["cases"]["address"]["refuse"]:
        assert addresses.parse_address(text) is None, repr(text)
    for text, bits, value, length in IP["cases"]["network"]["accept"]:
        assert addresses.parse_network(text) == (bits, int(value, 16), length), text
    for text in IP["cases"]["network"]["refuse"]:
        assert addresses.parse_network(text) is None, repr(text)


@pytest.mark.parametrize("value", [None, True, 1, 1.5, [], {}, b"10.0.0.1", "x" * 10_000, ":" * 46, "1" * 46])
def test_an_address_that_is_no_text_or_too_long_is_refused_not_raised(value: Any) -> None:
    assert addresses.parse_address(value) is None and addresses.parse_network(value) is None


def test_the_generated_table_is_the_partition_of_the_grammar_file() -> None:
    for name, partition in (("ipv4", special_addresses.IPV4), ("ipv6", special_addresses.IPV6)):
        assert [(int(first, 16), reach) for _, first, reach in TABLE[name]] == list(partition), name
        assert partition[0][0] == 0, name
        assert [first for first, _ in partition] == sorted({first for first, _ in partition}), name
        assert all(a[1] != b[1] for a, b in itertools.pairwise(partition)), name  # merged: no two neighbours agree
        for text, first, _ in TABLE[name]:
            assert addresses.parse_address(text) == (32 if name == "ipv4" else 128, int(first, 16)), text


def test_every_case_gets_the_verdict_the_table_states_through_the_lookup_and_through_url_safe() -> None:
    assert len(TABLE["cases"]) > 2000
    wrong = []
    for text, reachable in TABLE["cases"]:
        address = addresses.parse_address(text)
        url = f"https://{_host(text)}/"
        if address is None or addresses.globally_reachable(address) is not reachable:
            wrong.append((text, "lookup"))
        if constraints.check({"type": "url_safe"}, url) is not reachable:
            wrong.append((text, "url_safe"))
        if constraints.check({"type": "url_safe", "denyPrivate": False}, url) is not True:
            wrong.append((text, "url_safe denyPrivate false"))
    assert not wrong, wrong[:20]


@pytest.mark.parametrize(
    ("host", "reachable"),
    [
        # each split the post-merge differential found, with the registry row that decides it
        ("192.0.0.8", False), ("192.0.0.23", False), ("192.0.0.255", False),  # 192.0.0.0/24 False
        ("192.0.0.9", True), ("192.0.0.10", True),  # PCP and TURN anycast, True inside it
        ("5f00::", False), ("5f00:ffff::1", False),  # 5f00::/16 (RFC 9602) False
        ("3fff::1", False), ("2002::1", False), ("2002:a00:1::", False),  # documentation; 6to4 N/A
        ("64:ff9b:1::1", False), ("2001:20::1", True), ("2001:4:112::1", True),  # local NAT64; ORCHIDv2; AS112
        ("2001:1::3", True), ("2001:1::4", False),  # DNS-SD anycast (2024) True, its neighbour in 2001::/23
        ("100:0:0:1::1", False), ("100::1", False),  # dummy prefix (RFC 9780), discard-only
        ("224.0.0.1", False), ("239.255.255.255", False), ("240.0.0.1", False),  # multicast, future use (RESERVED)
        ("ff02::1", False), ("fec0::1", False), ("4000::1", False), ("::1.2.3.4", False),  # outside 2000::/3
        ("::ffff:8.8.8.8", False), ("::ffff:10.0.0.1", False),  # IPv4-mapped: IANA False, never read through
        ("64:ff9b::808:808", True), ("64:ff9b::a00:1", False), ("64:ff9b::7f00:1", False),  # RFC 6052 embeds
        ("192.88.99.1", True), ("192.88.99.2", False),  # terminated 6to4 relay row; 6a44 relay False
        ("8.8.8.8", True), ("2001:4860:4860::8888", True), ("2620:4f:8000::1", True),
    ],
)  # fmt: skip
def test_named_hosts_get_the_registry_verdict(host: str, reachable: bool) -> None:
    address = addresses.parse_address(host)
    assert address is not None and addresses.globally_reachable(address) is reachable
    assert constraints.check({"type": "url_safe"}, f"https://{_host(host)}/") is reachable


def test_localhost_names_stay_private() -> None:
    for host in ("localhost", "LOCALHOST", "localhost.localdomain", "a.localhost", "a.b.LocalHost"):
        assert constraints.check({"type": "url_safe"}, f"https://{host}/") is False, host
    assert constraints.check({"type": "url_safe"}, "https://localhost.example/") is True


def test_the_generator_reproduces_every_output_from_the_committed_registries() -> None:
    gen = _generator()
    for path, text in gen.build().items():
        assert Path(path).read_text() == text, f"{path}: run python scripts/gen_special_addresses.py"
    for source in TABLE["sources"]:
        assert _sha256(GRAMMAR / source["file"]) == source["sha256"], source["file"]


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("table", "cell"),
    [("V4_STATUS", "UNALLOCATED"), ("V6_ALLOCATION", "Global Anycast"), ("REACHABLE", "Maybe"),
     ("REACHABLE", "True*"), ("REACHABLE", "")],
)  # fmt: skip
def test_the_generator_refuses_a_registry_value_it_does_not_know(table: str, cell: str) -> None:
    gen = _generator()
    with pytest.raises(SystemExit, match="unknown"):
        gen._value(cell, getattr(gen, table), "value")
    assert gen._value("False [4]", gen.REACHABLE, "value") == gen.NOT_GLOBAL  # a footnote mark is not the value


def test_the_generator_stops_when_iana_changes_the_embedding_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gen = _generator()
    for name in (GRAMMAR / "iana").iterdir():
        (tmp_path / name.name).write_bytes(name.read_bytes())
    path = tmp_path / "iana-ipv6-special-registry-1.csv"
    with path.open(newline="") as f:
        rows = list(csv.reader(f))
    for row in rows:
        if row[0] == "64:ff9b::/96":
            row[8] = "False"
    with path.open("w", newline="") as f:
        csv.writer(f).writerows(rows)
    monkeypatch.setattr(gen, "IANA", tmp_path)
    with pytest.raises(SystemExit, match="embedding rule"):
        gen.build()


#: Networks from both grammar files: the grammar's own, every partition entry as a /prefix that holds it, and texts
#: the grammar refuses. Values: every accepted and refused address case and every table case.
def _networks() -> list[Any]:
    out: list[Any] = [n[0] for n in IP["cases"]["network"]["accept"]] + list(IP["cases"]["network"]["refuse"])
    for name, bits in (("ipv4", 32), ("ipv6", 128)):
        for text, first, _ in TABLE[name]:
            value = int(first, 16)
            # the shortest prefix with no host bit set: its trailing zero bits are the host part
            out.append(f"{text}/{bits - ((value & -value).bit_length() - 1) if value else 0}")
    return list(dict.fromkeys(out))


def _values() -> list[Any]:
    out: list[Any] = [a[0] for a in IP["cases"]["address"]["accept"]] + list(IP["cases"]["address"]["refuse"])
    out += [text for text, _ in TABLE["cases"][::7]]
    return [*dict.fromkeys(out), None, 5, ["10.0.0.1"]]


_JUDGE = """
import(process.argv[1]).then((m) => {
  const { constraints, values, pairs } = JSON.parse(require("node:fs").readFileSync(process.argv[2], "utf8"));
  const run = (f) => { try { return f(); } catch (e) { return "RAISED:" + e.constructor.name; } };
  const valid = constraints.map((c) => m.constraintProblem(c));
  const checks = constraints.map((c, i) => valid[i] ? null : values.map((v) => run(() => m.check(c, v))));
  const narrows = pairs.map(([a, b]) => run(() => m.narrows(constraints[a], constraints[b])));
  require("node:fs").writeFileSync(process.argv[3], JSON.stringify({ valid, checks, narrows }));
});
"""


def test_both_readers_judge_every_cidr_constraint_alike(tmp_path: Path) -> None:
    cs = [{"type": "cidr", "network": n} for n in _networks()]
    values = _values()
    ok = [i for i, c in enumerate(cs) if constraints.problem(c) is None]
    pairs = [(a, b) for a in ok for b in ok if a != b][:60_000]
    (tmp_path / "in.json").write_text(json.dumps({"constraints": cs, "values": values, "pairs": pairs}))
    done = subprocess.run(["node", "-e", _JUDGE, str(TWIN), str(tmp_path / "in.json"), str(tmp_path / "out.json")],
                          capture_output=True, text=True, check=False)  # fmt: skip
    assert done.returncode == 0, f"the TypeScript twin did not run: {done.stderr[-800:]}"
    twin = json.loads((tmp_path / "out.json").read_text())
    assert [constraints.problem(c) for c in cs] == twin["valid"]
    for i, c in enumerate(cs):
        if i in ok:
            assert [constraints.check(c, v) for v in values] == twin["checks"][i], c
    assert [constraints.narrows(cs[a], cs[b]) for a, b in pairs] == twin["narrows"]
    assert any(twin["narrows"]) and not all(twin["narrows"])


@pytest.mark.parametrize(
    ("child", "parent", "narrows"),
    [
        ("10.1.0.0/16", "10.0.0.0/8", True), ("10.0.0.0/8", "10.1.0.0/16", False), ("10.0.0.0/8", "10.0.0.0/8", True),
        ("2001:db8::7", "2001:db8::/32", True),  # an IPv6 host with no prefix is a /128, never a /32
        ("2001:db8::/48", "2001:db8::7", False), ("::ffff:a00:0/104", "10.0.0.0/8", False),  # never across families
        ("11.0.0.0/8", "10.0.0.0/7", True), ("12.0.0.0/8", "10.0.0.0/7", False), ("0.0.0.0/0", "0.0.0.0/0", True),
    ],
)  # fmt: skip
def test_cidr_narrowing_is_containment(child: str, parent: str, narrows: bool) -> None:
    assert constraints.narrows({"type": "cidr", "network": child}, {"type": "cidr", "network": parent}) is narrows


@pytest.mark.parametrize("network", ["10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "fe80::%1/64", "10.0.0.0/08",
                                     "10.0.0.1/8", "2001:db8::/032", "10.0.0.0/33"])  # fmt: skip
def test_a_network_outside_the_grammar_is_an_invalid_constraint(network: str) -> None:
    assert constraints.problem({"type": "cidr", "network": network}) == "constraint_cidr_invalid"


def test_a_zone_index_or_other_spelling_is_outside_every_network() -> None:
    c = {"type": "cidr", "network": "fe80::/10"}
    assert constraints.check(c, "fe80::1") and not constraints.check(c, "fe80::1%eth0")
    assert not constraints.check({"type": "cidr", "network": "10.0.0.0/8"}, "010.1.2.3")
    assert not constraints.check({"type": "cidr", "network": "10.0.0.0/8"}, "::ffff:10.1.2.3")
