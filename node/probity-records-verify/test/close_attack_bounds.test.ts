// Attacks on the named bounds, the integer limits and the vector census in the TypeScript reader: the twin of
// packages/probity-records/tests/test_possession_close_attack_bounds.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { sameIdentifier } from "../src/identifiers.ts";
import { admitWindow, duplicateProofs, iatProblem, parsePy, TOOL_CALL_RECORD, verifyJournal } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const T = 1795435200, JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY";

test("a short-lived signature checked after its expires passes offline, as the source comment says", () => {
  const late = { binding: "httpsig-content-digest", checked: T + 3, freshness: "clock", iat: T, jkt: JKT, jti: "pop-short-0001", method: "httpsig" };
  assert.equal(iatProblem(late, "1970-01-01T00:00:00Z", 120), null);
  assert.equal(iatProblem({ ...late, checked: T + 15 }, "1970-01-01T00:00:00Z", 120), "possession_iat_outside_skew");
  const source = readFileSync(new URL("../src/verify.ts", import.meta.url), "utf8").replace(/\s*\n\s*\*?\s*/g, " ");
  assert.ok(source.includes("a short-lived signature checked after its own expires is not refused offline"));
});

const BAD_SKEWS: any[] = [-1, -200, 2 ** 53, true, false, 1.5, "120", null, Number.NaN, Infinity];

test("a skew no window can be built from is refused by every entry", () => {
  const spend: [number, any] = [1, { predicate: { phase: "authorize", permitId: "A", authority: { possession: { iat: T, jkt: "K", jti: "n", method: "dpop" } } } }];
  for (const skew of BAD_SKEWS) {
    assert.throws(() => admitWindow("dpop", T, skew), TypeError, String(skew));
    assert.throws(() => admitWindow("httpsig", T, skew), TypeError, String(skew));
    assert.throws(() => duplicateProofs([spend], skew), TypeError, String(skew));
  }
});

test("a trust document whose skew is no whole number of seconds is refused before any line is judged", () => {
  const row = JSON.parse(readFileSync(new URL("grants.json", dir), "utf8")).find((r: any) => r.id === "GV8");
  assert.deepEqual(verifyJournal(row.journal, row.keys, row.checkpoint, row.trust), row.expected);
  for (const skew of BAD_SKEWS) {
    assert.throws(() => verifyJournal(row.journal, row.keys, row.checkpoint, { ...row.trust, possessionSkewSeconds: skew }), TypeError, String(skew));
  }
  // A float spelling read through the float-aware loader is refused, as Python's Trust refuses 120.0.
  const doc = parsePy(JSON.stringify({ ...row.trust, possessionSkewSeconds: 0 }).replace('"possessionSkewSeconds":0', '"possessionSkewSeconds":120.0'));
  assert.throws(() => verifyJournal(row.journal, row.keys, row.checkpoint, doc), TypeError);
});

test("the largest skew both readers hold is admitted everywhere", () => {
  const top = 2 ** 53 - 1;
  assert.deepEqual(admitWindow("dpop", 0, top), [-BigInt(top), BigInt(top)]);
  assert.deepEqual(admitWindow("httpsig", 0, top), [-5n, 14n]);
});

test("the vector census agrees with the window and the memory on every row", () => {
  let seen = 0;
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
    const rows = JSON.parse(readFileSync(new URL(file, dir), "utf8"));
    if (!Array.isArray(rows)) continue;
    for (const row of rows) {
      if (row === null || typeof row !== "object" || !Array.isArray(row.journal) || row.expected === null || typeof row.expected !== "object") continue;
      const failures: string[] = (row.expected.failures ?? []).filter((f: any) => typeof f === "string");
      const skew = row.trust?.possessionSkewSeconds ?? 120;
      const bodies: [number, any][] = row.journal.map((t: string, i: number) => [i + 1, JSON.parse(Buffer.from(JSON.parse(t).payload, "base64").toString("utf8"))]);
      for (const [n, body] of bodies) {
        const pred = body.predicate ?? {}, record = pred.authority?.possession;
        if (record === null || typeof record !== "object" || !Number.isInteger(record.checked) || !Number.isInteger(record.iat) || pred.phase !== "authorize" || pred.decision !== "allow") continue;
        seen++;
        const [lo, hi] = admitWindow(record.method, record.iat, skew), checked = BigInt(record.checked);
        const mine = failures.filter((f) => f.startsWith(`line_${n}:possession_`));
        if (lo <= checked && checked <= hi) assert.ok(!mine.includes(`line_${n}:possession_iat_outside_skew`), `${file} ${row.id} ${n}`);
        else assert.ok(mine.length > 0, `${file} ${row.id} ${n}`);
      }
      const calls = bodies.filter(([, b]) => sameIdentifier(b.predicateType, TOOL_CALL_RECORD));
      assert.deepEqual(duplicateProofs(calls, skew), failures.filter((f) => f.includes("_proof_")), `${file} ${row.id}`);
    }
  }
  assert.ok(seen >= 17);
});
