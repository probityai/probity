// Constraint nesting: a constraint deeper than CONSTRAINT_MAX_DEPTH (constraints.MAX_DEPTH in the Python twin) is
// refused as constraint_member_invalid:<type>.of before anything recurses, so constraintProblem, check and
// bodyProblem return a code for every depth and never throw RangeError. The codes are the ones
// packages/probity-records/tests/test_grant_tools.py expects of the Python reader for the same inputs; the shared
// vectors GBN1 to GBN6 in grant_bodies.json hold both twins to the bound itself.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bodyProblem, check, CONSTRAINT_MAX_DEPTH, constraintProblem, parsePy } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const base = parsePy(readFileSync(new URL("grant_bodies.json", dir), "utf8")).find((v: { id: string }) => v.id === "GB01").body;

/** grant_body_vectors.nested: depth - 1 composites of kind around leaf, built without recursion. */
function nested(kind: string, depth: number, leaf: unknown = { type: "range", min: 1 }): unknown {
  let c = leaf;
  for (let i = 0; i < depth - 1; i++) c = kind === "not" ? { type: "not", of: c } : { type: kind, of: [c] };
  return c;
}
const DEEP = [32, 33, 34, 990, 1000, 1500, 3000, 10_000, 100_000];

test("the bound is the Python twin's", () => assert.equal(CONSTRAINT_MAX_DEPTH, 32));

for (const kind of ["not", "all", "any"]) {
  for (const depth of DEEP) {
    test(`${kind} nested to depth ${depth} is a code, never a throw`, () => {
      const tools = { t: { args: { a: nested(kind, depth) } } };
      const want = depth <= CONSTRAINT_MAX_DEPTH ? null : `grant_arg_constraint_invalid:t.a:constraint_member_invalid:${kind}.of`;
      assert.equal(bodyProblem({ ...base, tools }), want);
      const ctx = depth <= CONSTRAINT_MAX_DEPTH ? null : `grant_context_constraint_invalid:w:constraint_member_invalid:${kind}.of`;
      assert.equal(bodyProblem({ ...base, context: { w: nested(kind, depth) } }), ctx);
    });
  }
}

test("the bound is named before a defect under it", () => {
  assert.equal(constraintProblem(nested("not", CONSTRAINT_MAX_DEPTH + 1, 5)), "constraint_member_invalid:not.of");
  assert.equal(constraintProblem(nested("not", CONSTRAINT_MAX_DEPTH, 5)), "constraint_unknown");
});

test("mixed composites count one depth", () => {
  let c: any = { type: "range", min: 1 };
  for (let n = 0; n < CONSTRAINT_MAX_DEPTH; n++) c = [{ type: "not", of: c }, { type: "all", of: [c] }, { type: "any", of: [c] }][n % 3];
  assert.equal(c.type, "all");
  assert.equal(constraintProblem(c), "constraint_member_invalid:not.of");
  assert.equal(constraintProblem(c.of[0]), null);
});

test("check on a deep constraint refuses with the code", () => {
  assert.throws(() => check(nested("not", 100_000), 1), { message: "constraint_member_invalid:not.of" });
});

test("a deep quorum approver object is a code, never a throw", () => {
  const deep: any = {};
  let cursor = deep;
  for (let i = 0; i < 100_000; i++) { cursor.k = {}; cursor = cursor.k; }
  const quorum = { approvers: { a: deep }, threshold: 1, proposerBound: true };
  assert.equal(bodyProblem({ ...base, tools: { t: { args: {}, approval: "required", quorum } } }),
    "grant_quorum_invalid:t:quorum_approver_key_shape");
});
