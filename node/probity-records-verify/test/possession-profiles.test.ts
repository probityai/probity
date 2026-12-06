// The binding profile in the possession record: the TypeScript twin of possession.possession_record_problem,
// possession_label and admit, held to the Python answers by tests/test_possession_profiles.py and the shared vectors.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { judgeVerified, vectorNonce } from "../src/verified.ts";
import { BINDING_LABELS, parsePy, possessionLabel, possessionRecordProblem } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const rows: any[] = JSON.parse(readFileSync(new URL("verified_identities.json", dir), "utf8"));
const JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY";
const DPOP = { binding: "dpop-content-digest", freshness: "clock", iat: 1, jkt: JKT, jti: "j-1", method: "dpop" };

test("every profile row and every row whose proof names a profile gives the Python verdict", () => {
  const profileRows = rows.filter((r) => r.id.startsWith("VP") || ["VI10", "VI11", "VI16", "VI17", "VN1", "VN2", "VN13"].includes(r.id));
  assert.equal(profileRows.length, 14);
  for (const r of profileRows) assert.deepEqual(judgeVerified(r), r.expected, r.id);
});

test("plain DPoP admitted only by name, and labelled arguments not bound", () => {
  const p = rows.find((r) => r.id === "VP1").expected.proof;
  const record = { binding: p.binding, freshness: p.freshness, iat: p.iat, jkt: p.jkt, jti: p.jti, method: p.method };
  assert.equal(possessionLabel(record), "holder-bound, arguments not bound; no freshness challenge");
});

test("a record names its binding and freshness, and a mismatched pair is refused", () => {
  assert.equal(possessionRecordProblem(DPOP, { jkt: JKT }), null);
  assert.equal(possessionRecordProblem({ ...DPOP, binding: "mtls" }, { jkt: JKT }), "possession_binding_invalid");
  assert.equal(possessionRecordProblem({ ...DPOP, binding: "constructor" }, { jkt: JKT }), "possession_binding_invalid");
  assert.equal(possessionRecordProblem({ ...DPOP, freshness: "soon" }, { jkt: JKT }), "possession_record_malformed");
  const { freshness: _f, ...noFreshness } = DPOP;
  assert.equal(possessionRecordProblem(noFreshness, { jkt: JKT }), "possession_record_malformed");
  const { binding: _b, freshness: _g, ...old } = DPOP;
  assert.equal(possessionRecordProblem(old, { jkt: JKT }), null);
  assert.equal(possessionLabel(old), "holder-bound, binding not recorded");
  assert.equal(possessionRecordProblem({ ...old, method: "httpsig" }, { jkt: JKT }), "possession_record_malformed");
  assert.throws(() => possessionLabel({ ...old, method: "httpsig" }));
});

test("every label is the table word for word", () => {
  assert.equal(possessionLabel(null), "not holder-bound");
  assert.equal(possessionLabel({ ...DPOP, freshness: "server-nonce" }), "holder-bound, arguments bound (DPoP and the content digest claim); fresh by server nonce, at most 15 s");
  assert.equal(possessionLabel({ binding: "mtls", method: "mtls", "x5t#S256": "A".repeat(43) }), BINDING_LABELS.mtls);
  assert.equal(BINDING_LABELS.mtls, "holder-bound, arguments bound to the TLS channel (mutual TLS, RFC 8705); not bound past the TLS terminator");
});

test("a nonce life written as a float is refused, as Python's ReplicaNonce refuses it", () => {
  const nonce = (life: string): any => parsePy(`{"nonce": {"keysB64": ["${Buffer.alloc(32, 7).toString("base64")}"], "server": "gw", "replica": "gw-a", "lifeS": ${life}}}`);
  assert.equal(vectorNonce(nonce("15"))?.lifeS, 15);
  for (const life of ["15.0", "1.0", "15.5"]) assert.throws(() => vectorNonce(nonce(life)), TypeError, life);
});

test("every record row of grants.json prints the Python label word for word, read from the record alone", () => {
  const grants: any[] = JSON.parse(readFileSync(new URL("grants.json", dir), "utf8"));
  for (let n = 31; n <= 52; n++) assert.ok(grants.some((r) => r.id === "GV" + String(n)), String(n));
  for (const row of grants) {
    const derived: Record<string, string | null> = {};
    row.journal.forEach((line: string, i: number) => {
      const pred = JSON.parse(Buffer.from(JSON.parse(line).payload, "base64").toString("utf8")).predicate;
      if (pred.phase !== "authorize" || pred.authority === null || typeof pred.authority !== "object" || !Object.hasOwn(pred.authority, "possession")) return;
      try { derived[String(i + 1)] = possessionLabel(pred.authority.possession); } catch { derived[String(i + 1)] = null; }
    });
    assert.deepEqual(derived, row.possessionLabels, row.id);
  }
});
