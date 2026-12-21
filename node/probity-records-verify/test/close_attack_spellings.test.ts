// Attacks on the spelling of `checked` through the production loader (parseReceived), the record check and the label
// printer: the twin of packages/probity-records/tests/test_possession_close_attack_spellings.py, on the same table.
import { test } from "node:test";
import assert from "node:assert/strict";
import { iatProblem, parseReceived, possessionLabel, possessionRecordProblem } from "../src/verify.ts";

const JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY";
const RECORD = { binding: "dpop-content-digest", checked: 0, freshness: "clock", iat: 1, jkt: JKT, jti: "j-1", method: "dpop" };
const SIGNED = { ...RECORD, binding: "httpsig-content-digest", method: "httpsig" };
const EXACT: Record<string, number> = { "-5": -5, "-0": 0, "9007199254740991": 2 ** 53 - 1, "-9007199254740991": -(2 ** 53 - 1) };
const INEXACT = ["1.0", "1e3", "1E3", "10e-1", "1.5", "-0.0", "true", "false", "null", '"1"', '"\\u0661"', "[1]", "{}"];
const read = (record: any, spelling: string): any => parseReceived(Buffer.from(JSON.stringify(record).replace('"checked":0', `"checked":${spelling}`)));

for (const [name, base] of [["dpop", RECORD], ["httpsig", SIGNED]] as const) {
  test(`${name}: every exact spelling is read and every other is malformed`, () => {
    for (const [spelling, value] of Object.entries(EXACT)) {
      const got = read(base, spelling);
      assert.ok(got.checked === value, spelling);  // -0 === 0: one second, as Python's int reads it
      assert.equal(possessionRecordProblem(got, { jkt: JKT }), null, spelling);
      assert.ok(possessionLabel(got).startsWith("holder-bound, arguments bound"), spelling);
    }
    for (const spelling of INEXACT) {
      const got = read(base, spelling);
      assert.equal(possessionRecordProblem(got, { jkt: JKT }), "possession_record_malformed", spelling);
      assert.throws(() => possessionLabel(got), spelling);
    }
  });
}

test("a spelling the loader refuses never reaches a reader", () => {
  // 2**53 either side of zero is outside the I-JSON profile the loader reads.
  for (const text of ['"checked":1,"checked":2', '"checked":١', '"checked":01', '"checked":+1', '"checked":9007199254740992',
    '"checked":-9007199254740992']) {
    assert.throws(() => parseReceived(Buffer.from(JSON.stringify(RECORD).replace('"checked":0', text))), text);
  }
});

test("checked on a form that has none is malformed", () => {
  const legacy = { checked: 1, iat: 1, jkt: JKT, jti: "j-1", method: "dpop" };
  const mtls = { binding: "mtls", checked: 1, method: "mtls", "x5t#S256": "A".repeat(43) };
  assert.equal(possessionRecordProblem(legacy, { jkt: JKT }), "possession_record_malformed");
  assert.equal(possessionRecordProblem(mtls, { "x5t#S256": "A".repeat(43) }), "possession_record_malformed");
  for (const record of [legacy, mtls]) assert.throws(() => possessionLabel(record));
});

test("a negative zero checked is the second 0 in the window, as Python reads it", () => {
  const got = read({ ...SIGNED, iat: 0 }, "-0");
  assert.equal(iatProblem(got, "2026-01-01T00:00:00Z", 120), null);
  assert.equal(iatProblem(read({ ...SIGNED, iat: 15 }, "-0"), "2026-01-01T00:00:00Z", 120), "possession_iat_outside_skew");
});
