// The RFC 9421 possession signature (label pop): the TypeScript twin of possession.check_message_signature and of the
// offline readers of its record, held to the Python answers by tests/test_possession_httpsig.py and the shared vectors
// VH1 to VH22 (proof level) and GV31 to GV36 and GV44 to GV49 (record level).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { carriesMessageSignature, checkMessageSignature, judgeVerified } from "../src/verified.ts";
import { duplicateProofs, parsePy, possessionRecordProblem, verifyJournal } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const rows: any[] = parsePy(readFileSync(new URL("verified_identities.json", dir), "utf8"));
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
  const rec = { binding: "httpsig-content-digest", checked: NOW, freshness: "clock", iat: NOW, jkt, jti: "pop-client-0001", method: "httpsig" };
  assert.equal(possessionRecordProblem(rec, { jkt }), null);
  const unprofiled = { iat: NOW, jkt, jti: "pop-client-0001", method: "httpsig" };
  assert.equal(possessionRecordProblem(unprofiled, { jkt }), "possession_record_malformed");
  assert.equal(possessionRecordProblem({ ...rec, jti: "j".repeat(129) }, { jkt }), "possession_record_malformed");
  assert.equal(possessionRecordProblem({ ...rec, jkt: "A".repeat(43) }, { jkt }), "possession_not_the_grant_key");
  const use = (n: number, r: any, at: unknown, permit: string): [number, any] => [n, { predicate: { phase: "authorize", at, permitId: permit, authority: { possession: r } } }];
  assert.deepEqual(duplicateProofs([use(1, rec, AT, "p1"), use(2, rec, iso(NOW + 20), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
  assert.deepEqual(duplicateProofs([use(1, rec, AT, "p1"), use(2, rec, iso(NOW + 21), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
  assert.deepEqual(duplicateProofs([use(1, { ...rec, method: "dpop", binding: "dpop-content-digest" }, AT, "p1"), use(2, rec, iso(NOW + 20), "p2")]), ["line_2:httpsig_proof_replayed:1"]);
});

test("the record-level replay rows of the shared vectors give the Python report", () => {
  const grants: any[] = JSON.parse(readFileSync(new URL("grants.json", dir), "utf8"));
  const rows = grants.filter((r) => ["GV44", "GV45", "GV46", "GV47", "GV48", "GV49"].includes(r.id));
  assert.equal(rows.length, 6);
  for (const r of rows) assert.deepEqual(verifyJournal(r.journal, r.keys, r.checkpoint, r.trust), r.expected, r.id);
  for (const id of ["GV45", "GV49"]) assert.ok(!rows.find((r) => r.id === id).expected.failures.some((f: string) => f.includes("possession")), id);
});
