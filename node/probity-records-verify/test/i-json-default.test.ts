// The TypeScript half of the I-JSON default (packages/probity-records/tests/test_i_json_default.py reads the same
// fixture): received bytes holding a number whose value has magnitude 2**53 or more, or a Unicode noncharacter, are
// refused, and the canonical writer prints no such number, even from bytes read with the profile off.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonicalBytes, canonicalOfReceived, parseReceived } from "../src/verify.ts";

const fixture = JSON.parse(readFileSync(new URL("fixtures/i-json-numbers.json", import.meta.url), "utf8"));

test(`received bytes are read as I-JSON (${fixture.cases.length} cases)`, () => {
  for (const c of fixture.cases) {
    const raw = Buffer.from(c.raw, "utf8");
    if (c.refused !== undefined) {
      assert.throws(() => parseReceived(raw), (e: Error) => e.message === c.refused, c.raw);
      assert.throws(() => canonicalOfReceived(raw), (e: Error) => e.message === c.refused, c.raw);
    } else {
      assert.equal(canonicalOfReceived(raw).toString("utf8"), c.canonical, c.raw);
    }
  }
});

test("the writer refuses a number no reader holds", () => {
  for (const v of [2 ** 53, -(2 ** 53), 1e16, 1.5e300, { a: [1e20] }]) assert.throws(() => canonicalBytes(v), String(v));
});

test("bytes read with I-JSON off still print no unsafe number", () => {
  const old = parseReceived(Buffer.from('{"n":1e21,"m":{"k":9007199254740991.6}}', "utf8"), { iJson: false });
  assert.equal(old.n, 1e21);
  assert.throws(() => canonicalBytes(old), (e: Error) => e.message === "jcs_refused:UnsafeInteger");
  assert.throws(() => canonicalBytes(old.m), (e: Error) => e.message === "jcs_refused:UnsafeInteger");
});
