// The binding profile in the possession record: the TypeScript twin of possession.possession_record_problem,
// possession_label and admit, held to the Python answers by tests/test_possession_profiles.py and the shared vectors.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { judgeVerified, vectorNonce } from "../src/verified.ts";
import { admitWindow, BINDING_LABELS, duplicateProofs, iatProblem, parsePy, parseReceived, possessionLabel, possessionRecordProblem } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const rows: any[] = parsePy(readFileSync(new URL("verified_identities.json", dir), "utf8"));
const JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY";
const DPOP = { binding: "dpop-content-digest", checked: 1, freshness: "clock", iat: 1, jkt: JKT, jti: "j-1", method: "dpop" };

test("every profile row and every row whose proof names a profile gives the Python verdict", () => {
  const profileRows = rows.filter((r) => r.id.startsWith("VP") || ["VI10", "VI11", "VI16", "VI17", "VN1", "VN2", "VN13"].includes(r.id));
  assert.equal(profileRows.length, 14);
  for (const r of profileRows) assert.deepEqual(judgeVerified(r), r.expected, r.id);
});

test("plain DPoP admitted only by name, and labelled arguments not bound", () => {
  const p = rows.find((r) => r.id === "VP1").expected.proof;
  const record = { binding: p.binding, checked: p.checked, freshness: p.freshness, iat: p.iat, jkt: p.jkt, jti: p.jti, method: p.method };
  assert.equal(possessionLabel(record), "holder-bound, arguments not bound; no freshness challenge");
});

test("a record names its binding and freshness, and a mismatched pair is refused", () => {
  assert.equal(possessionRecordProblem(DPOP, { jkt: JKT }), null);
  assert.equal(possessionRecordProblem({ ...DPOP, binding: "mtls" }, { jkt: JKT }), "possession_binding_invalid");
  assert.equal(possessionRecordProblem({ ...DPOP, binding: "constructor" }, { jkt: JKT }), "possession_binding_invalid");
  assert.equal(possessionRecordProblem({ ...DPOP, freshness: "soon" }, { jkt: JKT }), "possession_record_malformed");
  const { freshness: _f, ...noFreshness } = DPOP;
  assert.equal(possessionRecordProblem(noFreshness, { jkt: JKT }), "possession_record_malformed");
  // A checked that is not an exact integer, read through the production loader, or absent, is malformed (I7); the
  // loader itself refuses 2**53, which is outside the I-JSON profile.
  assert.throws(() => parseReceived(Buffer.from(JSON.stringify({ ...DPOP, checked: 0 }).replace('"checked":0', '"checked":9007199254740992'))), /UnsafeInteger/);
  for (const spelling of ["1.0", "1e3", '"1"', "true", "null"]) {
    const read = parseReceived(Buffer.from(JSON.stringify({ ...DPOP, checked: 0 }).replace('"checked":0', `"checked":${spelling}`)));
    assert.equal(possessionRecordProblem(read, { jkt: JKT }), "possession_record_malformed", spelling);
    // Read the httpsig spelling from its own bytes: a spread copy drops the side table parsePy keeps of float spellings.
    const signed = parseReceived(Buffer.from(JSON.stringify({ ...DPOP, binding: "httpsig-content-digest", checked: 0, method: "httpsig" }).replace('"checked":0', `"checked":${spelling}`)));
    assert.equal(possessionRecordProblem(signed, { jkt: JKT }), "possession_record_malformed", spelling);
  }
  const { checked: _k, ...noChecked } = DPOP;
  assert.equal(possessionRecordProblem(noChecked, { jkt: JKT }), "possession_record_malformed");
  assert.equal(possessionRecordProblem({ ...noChecked, binding: "httpsig-content-digest", method: "httpsig" }, { jkt: JKT }), "possession_record_malformed");
  const { binding: _b, checked: _c, freshness: _g, ...old } = DPOP;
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
  // VN1 rewritten to a float life, read through the loader shared.test.ts uses: refused, as Python's judge refuses it.
  const vn1 = readFileSync(new URL("verified_identities.json", dir), "utf8");
  const row = parsePy(vn1).find((r: any) => r.id === "VN1");
  const text = JSON.stringify(row).replace(`"lifeS":${row.verifier.nonce.lifeS}`, '"lifeS":15.0');
  assert.ok(text.includes('"lifeS":15.0'));
  assert.throws(() => judgeVerified(parsePy(text)), TypeError);
});

test("every record row of grants.json prints the Python label word for word, read from the record alone", () => {
  const grants: any[] = JSON.parse(readFileSync(new URL("grants.json", dir), "utf8"));
  for (let n = 31; n <= 52; n++) if (n !== 43) assert.ok(grants.some((r) => r.id === "GV" + String(n)), String(n));  // GV43 was folded into GV46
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

// The one-clock rule (possession_time_is_read_from_the_check_never_the_journal in Python), seeded over a fixed grid: the
// call-site window reads only checked, at the literal online bounds (I1 to I3); the replay memory reads no clock (I4 to
// I6). Permits are strings; the twins agree row for row through grants.json (I8).
test("a proof's time is read from the check, never the journal: I1 to I6 over the edge grid", () => {
  const iat = 1795435200, iso = (s: number): string => new Date(s * 1000).toISOString();
  for (const skew of [0, 1, 5, 120, 3600, 2 ** 53 - 1]) {
    for (const method of ["httpsig", "dpop"]) {
      const huge = skew > 3600;
      const deltas = method === "httpsig" ? [-6, -5, 0, 14, 15] : huge ? [-7200, 0, 7200] : [-skew - 1, -skew, 0, skew, skew + 1];
      for (const d of deltas) {
        const checked = iat + d, inside = method === "httpsig" ? -5 <= d && d <= 14 : -skew <= d && d <= skew;
        const [lo, hi] = admitWindow(method, iat, skew);
        assert.equal(lo <= BigInt(checked) && BigInt(checked) <= hi, inside, `${method} ${skew} ${d}`);
        const rec = { binding: `${method}-content-digest`, checked, freshness: "clock", iat, jkt: JKT, jti: "j-grid-0001", method };
        assert.equal(possessionRecordProblem(rec, { jkt: JKT }), null);
        const ats = [iso(checked - 3600), iso(checked), iso(checked + 3600)];
        for (const at of ats) assert.equal(iatProblem(rec, at, skew), inside ? null : "possession_iat_outside_skew", `${method} ${skew} ${d} ${at}`);
        const spend = (n: number, r: any, at: string, permit: string): [number, any] => [n, { predicate: { phase: "authorize", at, permitId: permit, authority: { possession: r } } }];
        const other = { ...rec, iat: iat + 1000000, checked: iat + 1000000 };
        const [olo, ohi] = admitWindow(method, iat + 1000000, skew), meets = olo <= hi + 5n && lo <= ohi + 5n;
        for (const [first, last] of [["p1", "p2"], ["p2", "p1"]]) {
          const lines = [spend(1, rec, ats[0], first), spend(2, other, ats[1], "p3"), spend(3, { ...rec, checked: checked + 9 }, ats[2], last)];
          const want = [...(meets ? [`line_2:${method}_proof_replayed:1`] : []), `line_3:${method}_proof_replayed:1`];
          assert.deepEqual(duplicateProofs(lines, skew), want, `${method} ${skew} ${d}`);
          const permuted = lines.map(([n, b]) => spend(n, { ...b.predicate.authority.possession, checked: lines[3 - n][1].predicate.authority.possession.checked }, ats[3 - n], b.predicate.permitId));
          assert.deepEqual(duplicateProofs(permuted, skew), want);
        }
        assert.deepEqual(duplicateProofs(ats.map((at, i) => spend(i + 1, rec, at, "p1")), skew), []);
      }
    }
  }
});
