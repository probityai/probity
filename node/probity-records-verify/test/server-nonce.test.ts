// The server nonce bound to the issuing server and replica (RFC 9449 section 8): the TypeScript twin of
// probity_records.server_nonce, held to the Python answers by tests/test_server_nonce.py and the shared vectors VN1 to VN15.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { issueNonce, judgeVerified, replicaNonce, replicaNonceProblem } from "../src/verified.ts";

import { parsePy } from "../src/verify.ts";
const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const rows: any[] = parsePy(readFileSync(new URL("verified_identities.json", dir), "utf8"));

const KEY = Buffer.alloc(32, 0x4e), OLD = Buffer.alloc(32, 0x4f), ROGUE = Buffer.alloc(32, 0x52);
const NOW = 1795000000;
const gw = (replica = "gw-a-2", keys = [KEY], server = "gw", life = 15) => replicaNonce(keys, server, replica, life);
const respell = (nonce: string, part: number, text: string): string => { const p = nonce.split("."); p[part] = text; return p.join("."); };
const problem = (n: ReturnType<typeof gw>, nonce: unknown, now = NOW) => replicaNonceProblem(n, nonce, BigInt(now));

test("every nonce row of the shared vectors gives the Python verdict", () => {
  const nonceRows = rows.filter((r) => r.id.startsWith("VN"));
  assert.equal(nonceRows.length, 15);
  for (const r of nonceRows) assert.deepEqual(judgeVerified(r), r.expected, r.id);
});

test("a nonce issued in TypeScript is the nonce Python issues", () => {
  const row = rows.find((r) => r.id === "VN1");
  const claims = JSON.parse(Buffer.from(row.request.dpop.split(".")[1], "base64url").toString("utf8"));
  const issued = Number(claims.nonce.split(".")[2]);
  assert.equal(issueNonce(gw(), issued), claims.nonce);
});

test("a proof made for replica a is refused at replica b with no shared state", () => {
  const nonce = issueNonce(gw("gw-a-2"), NOW - 2);
  assert.equal(problem(gw("gw-a-2"), nonce), null);
  assert.equal(problem(gw("gw-b-1"), nonce), "possession_nonce_other_replica");
});

test("an sts nonce is refused at the gateway, as another server's or as forged", () => {
  assert.equal(problem(gw(), issueNonce(replicaNonce([KEY], "sts", "gw-a-2"), NOW - 1)), "possession_nonce_other_server");
  assert.equal(problem(gw(), issueNonce(replicaNonce([OLD], "sts", "gw-a-2"), NOW - 1)), "possession_nonce_forged");
});

test("one nonce has one spelling", () => {
  const nonce = issueNonce(gw(), NOW - 7), issued = nonce.split(".")[2], tag = nonce.split(".")[3];
  for (const text of ["0" + issued, "+" + issued, issued + " ", issued.slice(0, -1) + "٢", "１" + issued.slice(1)]) {
    assert.equal(problem(gw(), respell(nonce, 2, text)), "possession_nonce_malformed", text);
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const stray = tag.slice(0, -1) + alphabet[alphabet.indexOf(tag[tag.length - 1]) | 1];
  for (const bad of [tag + "==", stray, tag.slice(0, -1), "٢".repeat(22)]) {
    assert.equal(problem(gw(), respell(nonce, 3, bad)), "possession_nonce_malformed", bad);
  }
  for (const bad of [nonce + ".", "." + nonce, nonce.split(".").slice(1).join("."), "", "..."]) assert.equal(problem(gw(), bad), "possession_nonce_malformed", bad);
  assert.equal(problem(gw(), null), "possession_nonce_missing");
  assert.equal(problem(gw(), undefined), "possession_nonce_missing");
  for (const bad of [7, true, ["a"], { n: 1 }]) assert.equal(problem(gw(), bad), "possession_nonce_malformed");
});

test("time and life bounds: the boundary second is stale, a nonce from the future is refused", () => {
  assert.equal(problem(gw(), issueNonce(gw(), NOW - 14)), null);
  assert.equal(problem(gw(), issueNonce(gw(), NOW - 15)), "possession_nonce_stale");
  assert.equal(problem(gw(), issueNonce(gw(), NOW + 1)), "possession_nonce_future");
  const top = issueNonce(gw(), 999999999999);
  assert.equal(problem(gw(), top, 999999999999), null);
  assert.equal(problem(gw(), respell(top, 2, "1000000000000"), 1000000000000), "possession_nonce_malformed");
  assert.equal(issueNonce(replicaNonce([KEY], "s".repeat(16), "r".repeat(16)), 999999999999).length, 69);
  for (const bad of [
    () => gw("gw-a-2", [KEY], "gw", 16), () => gw("gw-a-2", [KEY], "gw", 0), () => gw("gw-a-2", [KEY.subarray(0, 31)]),
    () => gw("gw-a-2", [KEY, OLD, ROGUE]), () => gw("gw-a-2", []), () => gw("r".repeat(17)), () => gw("gw-a-2", [KEY], "GW"),
  ]) assert.throws(bad);
});

test("a restarted replica refuses its previous incarnation's nonce", () => {
  assert.equal(problem(gw("gw-a-2"), issueNonce(gw("gw-a-1"), NOW - 3)), "possession_nonce_other_replica");
});

test("rotation accepts the old key and issues under the new", () => {
  const rotating = gw("gw-a-2", [KEY, OLD]);
  const old = issueNonce(gw("gw-a-2", [OLD]), NOW - 2);
  assert.equal(problem(rotating, old), null);
  assert.equal(issueNonce(rotating, NOW), issueNonce(gw(), NOW));
  assert.equal(problem(gw(), old), "possession_nonce_forged");
});

test("with a nonce the store forgets at the nonce life", () => {
  const row = rows.find((r) => r.id === "VN1");
  const claims = JSON.parse(Buffer.from(row.request.dpop.split(".")[1], "base64url").toString("utf8"));
  const issued = Number(claims.nonce.split(".")[2]);
  assert.equal(judgeVerified(row).proof.expires, issued + 15 + 5);
  assert.equal(judgeVerified(rows.find((r) => r.id === "VN2")).proof.expires, claims.iat + 120 + 5);
});
