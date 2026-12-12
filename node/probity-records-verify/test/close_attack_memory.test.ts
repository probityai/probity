// Attacks on the replay memory (duplicateProofs), read from the cases both readers judge: the twin of
// packages/probity-records/tests/test_possession_close_attack_memory.py on the same fixture rows (second reader).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { duplicateProofs, parsePy } from "../src/verify.ts";

const fixture: any = parsePy(readFileSync(new URL("../../../packages/probity-records/tests/fixtures/close_attack_memory.json", import.meta.url), "utf8"));

function bodies(c: any): [number, any][] {
  return c.spends.map((spend: any, i: number) => {
    const record: any = { iat: spend.iat, jkt: spend.jkt ?? fixture.jkt, jti: spend.jti ?? fixture.jti, method: spend.method };
    if (Object.hasOwn(spend, "checked")) record.checked = spend.checked;
    const pred: any = { phase: "authorize", decision: spend.decision ?? "allow", reason: spend.reason ?? "grant", at: spend.at ?? "2026-11-23T12:00:00Z", authority: { possession: record } };
    if (Object.hasOwn(spend, "permit")) pred.permitId = spend.permit;
    return [i + 1, { predicate: pred }];
  });
}

for (const c of fixture.cases) {
  test(`${c.id} ${c.family}: ${c.description}`, () => {
    if (!Array.isArray(c.expected)) {
      assert.throws(() => duplicateProofs(bodies(c), c.skew), TypeError);
      return;
    }
    assert.deepEqual(duplicateProofs(bodies(c), c.skew), c.expected);
  });
}

test("the memory reads the cases in any order of their journal times (I6)", () => {
  for (const c of fixture.cases) {
    if (!Array.isArray(c.expected)) continue;
    const lines = bodies(c), ats = lines.map(([, b]) => b.predicate.at).reverse();
    const moved = lines.map(([n, b], i): [number, any] => [n, { predicate: { ...b.predicate, at: ats[i] } }]);
    assert.deepEqual(duplicateProofs(moved, c.skew), duplicateProofs(lines, c.skew), c.id);
  }
});
