"""Addresses have one reading in both readers, decided by the grammar file, and ``url_safe`` refuses every one.

``grammar/ip-address.json`` is the address and network text both readers accept. No reader holds a table of which
addresses are globally reachable: that registry moves (IANA adds rows, CPython releases disagree), and a reader that
asked it gave one URL two verdicts. So ``denyPrivate`` refuses every address literal, and these tests hold that for the
whole class (every spelling of every literal ``tests/address_literals.py`` draws), hold the Python reader to the
grammar file, and run the cidr constraint (check, problem and narrows) in both readers on every pair the files give.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from address_literals import host as _host
from address_literals import literals
from probity_records import addresses, constraints, verify_journal
from probity_records.authority import Trust

PACKAGE = Path(__file__).resolve().parents[1]
GRAMMAR = PACKAGE / "grammar"
TWIN = PACKAGE.parents[1] / "node" / "probity-records-verify" / "src" / "verify.ts"
IP = json.loads((GRAMMAR / "ip-address.json").read_text())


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


def test_every_address_literal_is_refused_by_url_safe_and_only_by_denyprivate() -> None:
    """The class: a URL whose host is an address literal, in any spelling the grammar accepts, is refused under
    ``denyPrivate`` (the default) whatever the address, and admitted once ``denyPrivate`` is false."""
    cases = literals()
    assert len(cases) > 3000
    wrong = []
    for text in cases:
        url = f"https://{_host(text)}/"
        if addresses.parse_address(text) is None or constraints.url_parts(url) is None:
            wrong.append((text, "not read as an address literal"))
        for c in ({"type": "url_safe"}, {"type": "url_safe", "schemes": ["http", "https"]},
                  {"type": "url_safe", "hosts": [_host(text).strip("[]").lower(), "*"]}):  # fmt: skip
            if constraints.check(c, url) is not False:
                wrong.append((text, f"admitted by {c}"))
        if constraints.check({"type": "url_safe", "denyPrivate": False}, url) is not True:
            wrong.append((text, "refused with denyPrivate false"))
    assert not wrong, wrong[:20]


@pytest.mark.parametrize("host", ["api.example.com", "8.8.8.8.example.com", "1e100.net", "a-1.b2", "xn--bcher-kva.example"])
def test_a_dns_name_is_not_an_address_literal(host: str) -> None:
    assert addresses.parse_address(host) is None
    assert constraints.check({"type": "url_safe"}, f"https://{host}/") is True


def test_localhost_names_stay_refused() -> None:
    for host in ("localhost", "LOCALHOST", "localhost.localdomain", "a.localhost", "a.b.LocalHost"):
        assert constraints.check({"type": "url_safe"}, f"https://{host}/") is False, host
    assert constraints.check({"type": "url_safe"}, "https://localhost.example/") is True


def test_a_prefix_length_outside_the_family_is_no_network() -> None:
    assert not addresses.in_network((32, 0), (32, 0, 33)) and not addresses.in_network((32, 0), (32, 0, -1))
    assert not addresses.in_network((32, 0), (128, 1 << 127, 1)) and addresses.in_network((32, 5), (32, 0, 0))


#: Networks: the grammar file's own, every literal of ``address_literals`` as the shortest /prefix that holds it, and
#: texts the grammar refuses. Values: every accepted and refused address case and a seventh of the literals.
def _networks() -> list[Any]:
    out: list[Any] = [n[0] for n in IP["cases"]["network"]["accept"]] + list(IP["cases"]["network"]["refuse"])
    for text in literals()[::5]:
        parsed = addresses.parse_address(text)
        assert parsed is not None, text
        bits, value = parsed
        # the shortest prefix with no host bit set: its trailing zero bits are the host part
        out.append(f"{text}/{bits - ((value & -value).bit_length() - 1) if value else 0}")
    return list(dict.fromkeys(out))


def _values() -> list[Any]:
    out: list[Any] = [a[0] for a in IP["cases"]["address"]["accept"]] + list(IP["cases"]["address"]["refuse"])
    out += literals()[::7]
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
        ("2001:db8::/48", "2001:db8::7", False),
        ("11.0.0.0/8", "10.0.0.0/7", True), ("12.0.0.0/8", "10.0.0.0/7", False), ("0.0.0.0/0", "0.0.0.0/0", True),
        # an IPv6 network of IPv4 hosts narrows to and from the IPv4 network of the same hosts
        ("::ffff:a00:0/104", "10.0.0.0/8", True), ("10.1.0.0/16", "::ffff:a00:0/104", True),
        ("64:ff9b::a01:0/112", "::ffff:a00:0/104", True), ("::a01:0/112", "10.0.0.0/8", True),
        ("10.0.0.0/8", "::ffff:0:0/96", True), ("10.0.0.0/8", "::/0", True), ("::ffff:a00:0/104", "11.0.0.0/8", False),
        # a network that holds an IPv6-only host never narrows to an IPv4 network
        ("::fffe:0:0/95", "0.0.0.0/0", False), ("::/96", "0.0.0.0/0", False), ("::/127", "0.0.0.0/0", False),
        ("::fffe:a00:0/104", "10.0.0.0/8", False),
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


#: IPv6 addresses that carry 10.1.2.3: mapped (::ffff:0:0/96), compatible (::/96) and the NAT64 well-known prefix
#: (64:ff9b::/96), in each spelling. A dual-stack or translating consumer connects to each as 10.1.2.3.
EMBEDDED = ["::ffff:10.1.2.3", "::ffff:a01:203", "0:0:0:0:0:ffff:0a01:0203", "::FFFF:A01:203", "::10.1.2.3",
            "::a01:203", "64:ff9b::10.1.2.3", "64:ff9b::a01:203"]  # fmt: skip


@pytest.mark.parametrize("value", EMBEDDED)
def test_an_ipv6_address_that_embeds_an_ipv4_address_is_judged_as_that_address(value: str) -> None:
    for network in ("10.0.0.0/8", "10.1.2.3", "::ffff:a00:0/104", "64:ff9b::a01:200/120"):
        inside = {"type": "cidr", "network": network}
        outside = {"type": "not", "of": inside}
        assert constraints.check(inside, value) is True, (network, value)
        assert constraints.check(outside, value) is False, (network, value)
    assert constraints.check({"type": "not", "of": {"type": "cidr", "network": "11.0.0.0/8"}}, value) is True


def test_an_ipv4_address_is_inside_the_ipv6_network_of_its_embedded_forms() -> None:
    for network in ("::ffff:a00:0/104", "64:ff9b::/96", "::a00:0/104", "::/0"):
        assert constraints.check({"type": "cidr", "network": network}, "10.1.2.3") is True, network
        assert constraints.check({"type": "not", "of": {"type": "cidr", "network": network}}, "10.1.2.3") is False


def test_only_an_embedding_prefix_carries_an_ipv4_address() -> None:
    """``::`` and ``::1`` are IPv6's own unspecified and loopback addresses, never 0.0.0.0 and 0.0.0.1, and an address
    outside the three /96 prefixes carries no IPv4 address."""
    for value in ("::", "::1", "::fffe:a01:203", "64:ff9b:1::a01:203", "2002:a01:203::1"):
        assert constraints.check({"type": "cidr", "network": "0.0.0.0/0"}, value) is False, value
    assert constraints.check({"type": "cidr", "network": "0.0.0.0/8"}, "::2") is True
    assert constraints.check({"type": "cidr", "network": "::1"}, "0.0.0.1") is False


def test_cidr_narrowing_never_admits_a_value_its_parent_refuses() -> None:
    """Narrowing is containment of what each network admits: every value a narrowing child admits, its parent admits,
    across both families and every embedding."""
    v4 = ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3", "0.0.0.0/31", "0.0.0.2/31", "11.0.0.0/8"]
    v6 = ["::/0", "::/96", "::/127", "::a00:0/104", "::fffe:0:0/95", "::ffff:0:0/96", "::ffff:a00:0/104",
          "::ffff:a01:203", "64:ff9b::/96", "64:ff9b::a01:0/112", "::fffe:a00:0/104", "2001:db8::/32", "::1", "::2"]
    values = [*EMBEDDED, "10.1.2.3", "11.0.0.1", "0.0.0.0", "0.0.0.1", "0.0.0.2", "0.0.0.3", "::", "::1", "::2",
              "::3", "::ffff:0:0", "::ffff:0:1", "::fffe:a01:203", "2001:db8::1", "64:ff9b::b00:1", "::ffff:11.0.0.1"]
    wrong = []
    for child in v4 + v6:
        for parent in v4 + v6:
            c, p = {"type": "cidr", "network": child}, {"type": "cidr", "network": parent}
            if constraints.narrows(c, p):
                wrong += [(child, parent, v) for v in values if constraints.check(c, v) and not constraints.check(p, v)]
    assert not wrong, wrong[:20]


#: Values a constraint cannot decide: a URL its grammar does not read, an address literal under denyPrivate, and an
#: address text the address grammar does not read. A consumer may still read each as an address.
UNDECIDED_URLS = ["https://8.8.8.8/", "https://[::1]/", "https://127.1/", "https://0x7f.1/", "https://2130706433/",
                  "https://127.0.0.1./", "https:\\\\127.0.0.1\\", "not a url", 5, None]  # fmt: skip
UNDECIDED_ADDRESSES = ["fe80::1%eth0", "010.1.2.3", "10.1.2", "167772161", 167772161, "::ffff:10.1.2.3x", None]


@pytest.mark.parametrize("value", UNDECIDED_URLS)
def test_a_value_url_safe_cannot_decide_is_refused_under_every_negation(value: Any) -> None:
    """A stricter primitive never makes its negation admit more: an undecided value is refused by the constraint, by
    ``not`` of it, and by every ``all`` and ``any`` that does not decide without it."""
    inners: list[dict[str, Any]] = [{"type": "url_safe"}]
    if constraints.url_parts(value) is None:  # url_pattern decides a literal it reads; only an unread URL is undecided
        inners.append({"type": "url_pattern", "schemes": ["https"], "hosts": ["*"]})
    for inner in inners:
        assert constraints.check(inner, value) is False
        assert constraints.check({"type": "not", "of": inner}, value) is False, (inner, value)
        assert constraints.check({"type": "not", "of": {"type": "not", "of": inner}}, value) is False
        assert constraints.check({"type": "any", "of": [{"type": "not", "of": inner}, {"type": "exact", "value": 0}]},
                                 value) is False  # fmt: skip
        assert constraints.check({"type": "all", "of": [{"type": "not", "of": inner}, {"type": "wildcard"}]},
                                 value) is False  # fmt: skip
        # a sibling that decides alone still decides
        assert constraints.check({"type": "any", "of": [inner, {"type": "wildcard"}]}, value) is True
        assert constraints.check({"type": "all", "of": [inner, {"type": "exact", "value": "x"}]}, value) is False


@pytest.mark.parametrize("value", UNDECIDED_ADDRESSES)
def test_a_value_cidr_cannot_decide_is_refused_under_every_negation(value: Any) -> None:
    for network in ("fe80::/10", "10.0.0.0/8", "::ffff:0:0/96"):
        inner = {"type": "cidr", "network": network}
        assert constraints.check(inner, value) is False
        assert constraints.check({"type": "not", "of": inner}, value) is False, (network, value)


def test_a_decided_value_keeps_its_negation() -> None:
    assert constraints.check({"type": "not", "of": {"type": "url_safe"}}, "https://localhost/") is True
    assert constraints.check({"type": "not", "of": {"type": "url_safe"}}, "http://example.com/") is True  # scheme
    assert constraints.check({"type": "not", "of": {"type": "url_safe"}}, "https://example.com/") is False
    assert constraints.check({"type": "not", "of": {"type": "url_safe", "denyPrivate": False}}, "https://8.8.8.8/") is False
    assert constraints.check({"type": "not", "of": {"type": "cidr", "network": "10.0.0.0/8"}}, "11.0.0.1") is True
    assert constraints.check({"type": "not", "of": {"type": "cidr", "network": "10.0.0.0/8"}}, "10.0.0.1") is False


def test_every_address_literal_is_refused_by_not_url_safe_too() -> None:
    wrong = [t for t in literals() if constraints.check({"type": "not", "of": {"type": "url_safe"}}, f"https://{_host(t)}/")]
    assert not wrong, wrong[:20]


@pytest.mark.parametrize(
    "c",
    [{"type": "not", "of": {"type": "range", "min": "a"}}, {"type": "not", "of": {"type": "cidr", "network": "10.0.0.0/255.0.0.0"}},
     {"type": "any", "of": [{"type": "wildcard"}, {"type": "cidr", "network": "fe80::%1/64"}]}],
)  # fmt: skip
def test_a_nested_constraint_is_validated_before_it_is_judged(c: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        constraints.check(c, "10.0.0.1")


CV_ROWS = json.loads((PACKAGE / "vectors" / "shared" / "constraints.json").read_text())


@pytest.mark.parametrize("row", CV_ROWS, ids=[r["id"] for r in CV_ROWS])
def test_shared_constraint_vector_is_this_packages_verdict(row: dict, tmp_path: Path) -> None:
    (tmp_path / "journal.jsonl").write_text("".join(line + "\n" for line in row["journal"]))
    trust = Trust(grant_root_key_ids=frozenset(row["trust"]["grantRootKeyIds"]),
                  quorum_policies=row["trust"]["quorumPolicies"],
                  waive_revocation=row["trust"]["waiveRevocation"])
    report = verify_journal(tmp_path, [k.encode() for k in row["keys"]], row["checkpoint"], trust=trust)
    assert {k: report[k] for k in row["expected"]} == row["expected"]
