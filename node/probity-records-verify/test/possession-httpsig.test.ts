// The RFC 9421 possession signature (label pop): the TypeScript twin of possession.check_message_signature and of the
// offline readers of its record, held to the Python answers by tests/test_possession_httpsig.py and the shared vectors
// VH1 to VH22 (proof level) and GV31 to GV36 and GV43 to GV49 (record level).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { carriesMessageSignature, checkMessageSignature, judgeVerified } from "../src/verified.ts";
import { duplicateProofs, iatProblem, popRecordWindow, possessionRecordProblem, verifyJournal } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const rows: any[] = JSON.parse(readFileSync(new URL("verified_identities.json", dir), "utf8"));
const NOW = Math.floor(Date.parse("2026-11-23T12:00:00Z") / 1000);
const AT = "2026-11-23T12:00:00+00:00";
const iso = (s: number): string => new Date(s * 1000).toISOString();

test("every pop signature row of the shared vectors gives the Python verdict", () => {
  const popRows = rows.filter((r) => r.id.startsWith("VH"));
  assert.equal(popRows.length, 22);
  for (const r of popRows) assert.deepEqual(judgeVerified(r), r.expected, r.id);
});

const vh1 = rows.find((r) => r.id === "VH1");
const headers = (): [string, string][] => vh1.request.headers.map(([n, v]: [string, string]) => [n, v]);
const body = Buffer.from(vh1.request.contentB64, "base64");
const jwk = vh1.verifier.holderJwk, jkt = vh1.expected.proof.jkt;
const token = vh1.tokens.agent;
const check = (h: [string, string][], over: { body?: Buffer; url?: string; method?: string; jwk?: any; token?: string | null } = {}): string =>
  checkMessageSignature(h, over.method ?? "POST", over.url ?? vh1.request.url, over.body ?? body, { jkt }, over.jwk === undefined ? jwk : over.jwk, AT, null, over.token === undefined ? token : over.token)[1];

test("the accepted row verifies directly, and a body swapped by an intermediary is refused", () => {
  assert.equal(check(headers()), "ok");
  assert.equal(check(headers(), { body: Buffer.from('{"id":2}') }), "httpsig_content_mismatch");
  assert.equal(check(headers(), { url: "https://billing.example.com/mcp/payout" }), "httpsig_signature_unverified");
  assert.equal(check(headers(), { method: "PUT" }), "httpsig_signature_unverified");
  assert.equal(check(headers(), { url: `${vh1.request.url}#x` }), "httpsig_signature_unverified");
});

test("field names fold ASCII only, and fields are one line each", () => {
  assert.equal(check(headers().map(([n, v]) => [n.toUpperCase(), v] as [string, string])), "ok");
  const both = headers().map(([n, v]) => [n.toLowerCase().startsWith("signature") ? n.replace("i", "ı") : n, v] as [string, string]);
  assert.equal(check(both), "httpsig_missing");
  assert.equal(check([...headers(), ["Authorization", "Bearer x"]]), "httpsig_repeated");
  assert.equal(carriesMessageSignature([["Signature-Input", 'sig1=("@method");created=1']]), false);
  assert.equal(carriesMessageSignature([["Signature-Input", 'pop=("@method"']]), true);
});

test("only space and tab are trimmed from a covered field, and the token is the checked one", () => {
  const auth = headers().find(([n]) => n === "Authorization")![1];
  const set = (v: string): [string, string][] => headers().map(([n, x]) => [n, n === "Authorization" ? v : x] as [string, string]);
  assert.equal(check(set(` \t${auth}\t `)), "ok");
  assert.equal(check(set(` ${auth}`)), "httpsig_malformed");
  assert.equal(check(set(`\x1f${auth}`)), "httpsig_malformed");
  assert.equal(check(headers(), { token: "another" }), "httpsig_token_mismatch");
  assert.equal(check(headers(), { token: null }), "ok");
  assert.equal(check(headers(), { jwk: null }), "httpsig_key_not_confirmed");
  assert.equal(check(headers(), { jwk: { ...jwk, d: "AA" } }), "httpsig_key_not_confirmed");
});

test("an httpsig record is read like a DPoP record, and replay is found offline across both methods", () => {
  const rec = { binding: "httpsig-content-digest", freshness: "clock", iat: NOW, jkt, jti: "pop-client-0001", method: "httpsig" };
  assert.equal(possessionRecordProblem(rec, { jkt }), null);
  const unprofiled = { iat: NOW, jkt, jti: "pop-client-0001", method: "httpsig" };
  assert.equal(possessionRecordProblem(unprofiled, { jkt }), "possession_record_malformed");
  assert.equal(possessionRecordProblem({ ...rec, jti: "j".repeat(129) }, { jkt }), "possession_record_malformed");
  assert.equal(possessionRecordProblem({ ...rec, jkt: "A".repeat(43) }, { jkt }), "possession_not_the_grant_key");
  const use = (n: number, r: any, at: unknown, permit: string): [number, any] => [n, { predicate: { phase: "authorize", at, permitId: permit, authority: { possession: r } } }];
  assert.deepEqual(duplicateProofs([use(1, rec, AT, "p1"), use(2, rec, iso(NOW + 20), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
  assert.deepEqual(duplicateProofs([use(1, rec, AT, "p1"), use(2, rec, iso(NOW + 21), "p2")]), []);
  assert.deepEqual(duplicateProofs([use(1, rec, 7, "p1")]), ["line_1:httpsig_proof_use_time_invalid"]);
  assert.deepEqual(duplicateProofs([use(1, { ...rec, method: "dpop", binding: "dpop-content-digest" }, AT, "p1"), use(2, rec, iso(NOW + 20), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
});

// The time of second `s` plus `us` microseconds after NOW, as the journal writes it.
const after = (s: number, us = 0): string => `${new Date((NOW + s) * 1000).toISOString().slice(0, 19)}.${String(us).padStart(6, "0")}Z`;

test("a signature record is held to the window its online check admits, whatever the auditor's skew", () => {
  const rec = { binding: "httpsig-content-digest", freshness: "clock", iat: NOW, jkt, jti: "client-nonce-0001", method: "httpsig" };
  assert.deepEqual(popRecordWindow(NOW), [BigInt(NOW - 5) * 1000000n, BigInt(NOW + 20) * 1000000n]);
  for (const skew of [0, 120, 3600]) {
    for (const [at, expect] of [[after(60), "possession_iat_outside_skew"], [after(120), "possession_iat_outside_skew"],
      [after(-60), "possession_iat_outside_skew"], [after(-6, 999999), "possession_iat_outside_skew"], [after(-5), null], [AT, null],
      [after(14, 999999), null], [after(20), null], [after(20, 1), "possession_iat_outside_skew"]] as [string, string | null][]) {
      assert.equal(iatProblem(rec, at, skew), expect, `${at} skew ${skew}`);
    }
  }
  const dpop = { ...rec, method: "dpop", binding: "dpop-content-digest" };
  assert.equal(iatProblem(dpop, after(60), 120), null);
  assert.equal(iatProblem(dpop, after(121), 120), "possession_iat_outside_skew");
});

test("a signature two permits spend is refused at the call site or found by the replay memory, never neither", () => {
  const rec = { binding: "httpsig-content-digest", freshness: "clock", iat: NOW, jkt, jti: "client-nonce-0001", method: "httpsig" };
  const use = (n: number, at: string, permit: string): [number, any] => [n, { predicate: { phase: "authorize", at, permitId: permit, authority: { possession: rec } } }];
  const first = use(1, after(1), "p1");
  assert.deepEqual(duplicateProofs([first, use(2, after(10), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
  assert.deepEqual(duplicateProofs([first, use(2, after(20), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
  assert.deepEqual(duplicateProofs([first, use(2, after(20, 1), "p2")]), []);
  assert.equal(iatProblem(rec, after(20, 1), 120), "possession_iat_outside_skew");
  assert.deepEqual(duplicateProofs([first, use(2, after(60), "p2")]), []);  // the memory has ended (C11)
  assert.equal(iatProblem(rec, after(60), 120), "possession_iat_outside_skew");  // and the call site refuses it
  const times = [after(-6, 999999), after(-5), after(20), after(20, 1)];
  for (let s = -20; s <= 60; s++) times.push(after(Math.floor(s / 2), 500000 * (((s % 2) + 2) % 2)));
  for (const at of times) {
    for (const skew of [0, 120, 3600]) {
      const found = duplicateProofs([first, use(2, at, "p2")], skew), refused = iatProblem(rec, at, skew);
      if (refused === null) assert.deepEqual(found, ["line_2:httpsig_proof_replayed:1"], `${at} skew ${skew}`);
      else assert.equal(refused, "possession_iat_outside_skew");
    }
  }
});

test("the record-level replay rows of the shared vectors give the Python report", () => {
  const grants: any[] = JSON.parse(readFileSync(new URL("grants.json", dir), "utf8"));
  const rows = grants.filter((r) => ["GV43", "GV44", "GV45", "GV46", "GV47", "GV48", "GV49"].includes(r.id));
  assert.equal(rows.length, 7);
  for (const r of rows) assert.deepEqual(verifyJournal(r.journal, r.keys, r.checkpoint, r.trust), r.expected, r.id);
  assert.ok(rows.find((r) => r.id === "GV43").expected.failures.includes("line_3:possession_iat_outside_skew"));
});
