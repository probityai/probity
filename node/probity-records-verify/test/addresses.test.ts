// The address reader is grammar/ip-address.json: the patterns are the file's text and every case gets the reading the
// file states. No reader holds a table of which addresses are globally reachable, so url_safe refuses every address
// literal under denyPrivate. The Python package has the same tests (tests/test_addresses.py), which also run the two
// readers against each other on cidr check, problem and narrows and on url_safe over every literal it draws.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { IP_GRAMMAR, IPV6_MAX_LENGTH, parseAddress, parseNetwork } from "../src/addresses.ts";
import { URL_GRAMMAR, check, constraintProblem, narrows } from "../src/verify.ts";

type J = any;  // eslint-disable-line @typescript-eslint/no-explicit-any
const grammar = (name: string): J => JSON.parse(readFileSync(new URL(`../../../packages/probity-records/grammar/${name}.json`, import.meta.url), "utf8"));
const IP = grammar("ip-address");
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

test("url_safe refuses every address literal under denyPrivate, and only under it", () => {
  // every accepted address case of the grammar, and a fixed pseudo-random set of IPv4 and IPv6 values
  let seed = 20261129;
  const next = (): number => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed >>> 8; };
  const texts: string[] = IP.cases.address.accept.map(([text]: J) => text);
  for (let i = 0; i < 500; i++) texts.push([0, 0, 0, 0].map(() => String(next() % 256)).join("."));
  for (let i = 0; i < 500; i++) texts.push(Array.from({ length: 8 }, () => (next() % 65536).toString(16)).join(":"));
  texts.push("8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "192.0.0.23", "5f00::1", "2001:1::3", "::ffff:8.8.8.8");
  const wrong: string[] = [];
  for (const text of texts) {
    const url = `https://${host(text)}/`;
    if (parseAddress(text) === null) wrong.push(`${text} not an address`);
    for (const c of [{ type: "url_safe" }, { type: "url_safe", schemes: ["http", "https"] }, { type: "url_safe", hosts: ["*"] }])
      if (check(c, url) !== false) wrong.push(`${text} admitted by ${JSON.stringify(c)}`);
    if (check({ type: "url_safe", denyPrivate: false }, url) !== true) wrong.push(`${text} refused with denyPrivate false`);
  }
  assert.deepEqual(wrong, []);
  assert.equal(check({ type: "url_safe" }, "https://api.example.com/"), true);
  assert.equal(check({ type: "url_safe" }, "https://a.localhost/"), false);
});

test("cidr: the grammar decides validity, membership and narrowing", () => {
  for (const network of ["10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "fe80::%1/64", "10.0.0.0/08", "10.0.0.1/8", "2001:db8::/032", "10.0.0.0/33"])
    assert.equal(constraintProblem({ type: "cidr", network }), "constraint_cidr_invalid", network);
  const cidr = (network: string): J => ({ type: "cidr", network });
  assert.equal(check(cidr("fe80::/10"), "fe80::1"), true);
  assert.equal(check(cidr("fe80::/10"), "fe80::1%eth0"), false);
  for (const v of ["::ffff:10.1.2.3", "::ffff:a01:203", "::10.1.2.3", "64:ff9b::a01:203"]) {
    assert.equal(check(cidr("10.0.0.0/8"), v), true, v);
    assert.equal(check({ type: "not", of: cidr("10.0.0.0/8") }, v), false, v);
  }
  assert.equal(check(cidr("::ffff:a00:0/104"), "10.1.2.3"), true);
  for (const v of ["::", "::1", "::fffe:a01:203"]) assert.equal(check(cidr("0.0.0.0/0"), v), false, v);
  const cases: [string, string, boolean][] = [
    ["10.1.0.0/16", "10.0.0.0/8", true], ["10.0.0.0/8", "10.1.0.0/16", false], ["2001:db8::7", "2001:db8::/32", true],
    ["2001:db8::/48", "2001:db8::7", false], ["::ffff:a00:0/104", "10.0.0.0/8", true], ["11.0.0.0/8", "10.0.0.0/7", true],
    ["10.1.0.0/16", "::ffff:a00:0/104", true], ["10.0.0.0/8", "::/0", true], ["::/96", "0.0.0.0/0", false],
    ["::fffe:0:0/95", "0.0.0.0/0", false],
    ["12.0.0.0/8", "10.0.0.0/7", false], ["0.0.0.0/0", "0.0.0.0/0", true],
  ];
  for (const [child, parent, want] of cases) assert.equal(narrows(cidr(child), cidr(parent)), want, `${child} under ${parent}`);
});

test("a value a constraint cannot decide is refused under every negation", () => {
  const not = (of: J): J => ({ type: "not", of });
  for (const v of ["https://8.8.8.8/", "https://[::1]/", "https://127.1/", "https://0x7f.1/", "https://127.0.0.1./", "not a url", 5, null]) {
    assert.equal(check({ type: "url_safe" }, v), false, String(v));
    assert.equal(check(not({ type: "url_safe" }), v), false, String(v));
    assert.equal(check(not(not({ type: "url_safe" })), v), false, String(v));
    assert.equal(check({ type: "any", of: [not({ type: "url_safe" }), { type: "exact", value: 0 }] }, v), false, String(v));
    assert.equal(check({ type: "any", of: [{ type: "url_safe" }, { type: "wildcard" }] }, v), true, String(v));
  }
  for (const v of ["fe80::1%eth0", "010.1.2.3", "10.1.2", "167772161", 167772161, null])
    for (const network of ["fe80::/10", "10.0.0.0/8"]) assert.equal(check(not({ type: "cidr", network }), v), false, `${network} ${v}`);
  assert.equal(check(not({ type: "url_safe" }), "https://localhost/"), true);
  assert.equal(check(not({ type: "url_safe" }), "https://example.com/"), false);
  assert.equal(check(not({ type: "cidr", network: "10.0.0.0/8" }), "11.0.0.1"), true);
});

test("a nested constraint is validated before it is judged", () => {
  for (const c of [{ type: "not", of: { type: "range", min: "a" } }, { type: "not", of: { type: "cidr", network: "10.0.0.0/255.0.0.0" } },
    { type: "any", of: [{ type: "wildcard" }, { type: "cidr", network: "fe80::%1/64" }] }])
    assert.throws(() => check(c, "10.0.0.1"), JSON.stringify(c));
});
