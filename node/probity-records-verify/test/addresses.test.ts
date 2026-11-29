// The address reader is grammar/ip-address.json and the reachability table is grammar/special-addresses.json: the
// patterns are the file's text, the generated partition is the file's, and every case gets the verdict the file
// states. The Python package has the same test (tests/test_addresses.py), which also runs the two readers against
// each other on cidr check, problem and narrows.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { IP_GRAMMAR, IPV6_MAX_LENGTH, globallyReachable, parseAddress, parseNetwork } from "../src/addresses.ts";
import { IPV4, IPV6 } from "../src/special-addresses.ts";
import { URL_GRAMMAR, check, constraintProblem, narrows } from "../src/verify.ts";

type J = any;  // eslint-disable-line @typescript-eslint/no-explicit-any
const grammar = (name: string): J => JSON.parse(readFileSync(new URL(`../../../packages/probity-records/grammar/${name}.json`, import.meta.url), "utf8"));
const IP = grammar("ip-address"), TABLE = grammar("special-addresses");
const host = (text: string): string => (text.includes(":") ? `[${text}]` : text);

test("the address reader is the grammar", () => {
  const rules = IP.productions;
  assert.deepEqual({ ...IP_GRAMMAR }, { ipv4: rules.ipv4.pattern, ipv6: rules.ipv6.pattern, prefix: rules.prefix.pattern });
  assert.equal(IPV6_MAX_LENGTH, rules.ipv6.bounds.maxLength);
  assert.equal(URL_GRAMMAR.ipv4, rules.ipv4.pattern);
  for (const [text, bits, value] of IP.cases.address.accept) assert.deepEqual(parseAddress(text), { bits, n: BigInt(value) }, text);
  for (const text of IP.cases.address.refuse) assert.equal(parseAddress(text), null, JSON.stringify(text));
  for (const [text, bits, value, len] of IP.cases.network.accept) assert.deepEqual(parseNetwork(text), { bits, n: BigInt(value), len }, text);
  for (const text of IP.cases.network.refuse) assert.equal(parseNetwork(text), null, JSON.stringify(text));
  for (const value of [null, true, 1, 1.5, [], {}, "x".repeat(10_000), ":".repeat(46), "1".repeat(46)]) {
    assert.equal(parseAddress(value), null);
    assert.equal(parseNetwork(value), null);
  }
});

test("the generated table is the partition of the grammar file", () => {
  for (const [name, partition] of [["ipv4", IPV4], ["ipv6", IPV6]] as const) {
    assert.deepEqual(partition.map(([first, reach]) => [first, reach]), TABLE[name].map(([, first, reach]: J) => [BigInt(first), reach]), name);
    for (const [text, first] of TABLE[name]) assert.equal(parseAddress(text)?.n, BigInt(first), text);
  }
});

test("every case gets the verdict the table states, through the lookup and through url_safe", () => {
  assert.ok(TABLE.cases.length > 2000);
  const wrong: string[] = [];
  for (const [text, reachable] of TABLE.cases) {
    const address = parseAddress(text), url = `https://${host(text)}/`;
    if (address === null || globallyReachable(address) !== reachable) wrong.push(`${text} lookup`);
    if (check({ type: "url_safe" }, url) !== reachable) wrong.push(`${text} url_safe`);
    if (check({ type: "url_safe", denyPrivate: false }, url) !== true) wrong.push(`${text} url_safe denyPrivate false`);
  }
  assert.deepEqual(wrong, []);
});

test("cidr: the grammar decides validity, membership and narrowing", () => {
  for (const network of ["10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "fe80::%1/64", "10.0.0.0/08", "10.0.0.1/8", "2001:db8::/032", "10.0.0.0/33"])
    assert.equal(constraintProblem({ type: "cidr", network }), "constraint_cidr_invalid", network);
  const cidr = (network: string): J => ({ type: "cidr", network });
  assert.equal(check(cidr("fe80::/10"), "fe80::1"), true);
  assert.equal(check(cidr("fe80::/10"), "fe80::1%eth0"), false);
  assert.equal(check(cidr("10.0.0.0/8"), "::ffff:10.1.2.3"), false);
  const cases: [string, string, boolean][] = [
    ["10.1.0.0/16", "10.0.0.0/8", true], ["10.0.0.0/8", "10.1.0.0/16", false], ["2001:db8::7", "2001:db8::/32", true],
    ["2001:db8::/48", "2001:db8::7", false], ["::ffff:a00:0/104", "10.0.0.0/8", false], ["11.0.0.0/8", "10.0.0.0/7", true],
    ["12.0.0.0/8", "10.0.0.0/7", false], ["0.0.0.0/0", "0.0.0.0/0", true],
  ];
  for (const [child, parent, want] of cases) assert.equal(narrows(cidr(child), cidr(parent)), want, `${child} under ${parent}`);
});
