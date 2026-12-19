// Attacks on the call-site window (iatProblem) under the journal moves: a write held 21 s, 121 s or 1 h, a second
// writer 30 s ahead, a 30 s step back. The twin of tests/test_possession_close_attack_window.py, at the record level
// (the TypeScript package has no journal writer): the record's at moves, the verdict of a profile-named record does not.
import { test } from "node:test";
import assert from "node:assert/strict";
import { iatProblem } from "../src/verify.ts";

const CHECKED = 1788220800;  // 2026-09-01T00:00:00Z, RECORDED_AT of the shared vectors
const iso = (s: number): string => new Date(s * 1000).toISOString();
const JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY";
const MOVES: Record<string, number> = { "hold-21s": 21, "hold-121s": 121, "hold-3600s": 3600, "writer-ahead-30s": 30, "step-back-30s": 30 };
const profile = (method: string, checked = CHECKED): any => ({ binding: `${method}-content-digest`, checked, freshness: "clock", iat: CHECKED, jkt: JKT, jti: "close-0001", method });

test("an honest profile record keeps its verdict under every journal move, in both proof kinds", () => {
  for (const method of ["httpsig", "dpop"]) {
    for (const [move, by] of Object.entries(MOVES)) assert.equal(iatProblem(profile(method), iso(CHECKED + by), 120), null, `${method} ${move}`);
  }
});

test("an honest earlier DPoP record is held when a move puts at after the check", () => {
  const legacy = { iat: CHECKED, jkt: JKT, jti: "close-0001", method: "dpop" };
  for (const [move, by] of Object.entries(MOVES)) assert.equal(iatProblem(legacy, iso(CHECKED + by), 120), null, move);
});

test("an earlier DPoP record made more than the skew after its at is refused under every move", () => {
  for (const [move, by] of Object.entries(MOVES)) {
    const at = CHECKED + by;
    for (const [ahead, want] of [[121, "possession_iat_outside_skew"], [120, null]] as const) {
      assert.equal(iatProblem({ iat: at + ahead, jkt: JKT, jti: "close-0001", method: "dpop" }, iso(at), 120), want, `${move} ${ahead}`);
    }
  }
});

test("a step back past every at still refuses an honest earlier DPoP record admitted ahead of its check", () => {
  // The remaining false refusal, fail-closed: at lands 30 s before the check, so a proof 91 s ahead is 121 s past it.
  for (const [ahead, want] of [[91, "possession_iat_outside_skew"], [90, null]] as const) {
    assert.equal(iatProblem({ iat: CHECKED + ahead, jkt: JKT, jti: "close-0001", method: "dpop" }, iso(CHECKED - 30), 120), want, `${ahead}`);
  }
});

test("a record no online check could have written is refused under every move", () => {
  for (const [method, past] of [["httpsig", 15], ["dpop", 121]] as const) {
    for (const [move, by] of Object.entries(MOVES)) {
      assert.equal(iatProblem(profile(method, CHECKED + past), iso(CHECKED + by), 120), "possession_iat_outside_skew", `${method} ${move}`);
      assert.equal(iatProblem(profile(method, CHECKED + past), iso(CHECKED + past), 120), "possession_iat_outside_skew", `${method} at = checked`);
    }
  }
});
