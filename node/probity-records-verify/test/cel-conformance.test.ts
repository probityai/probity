// The CEL conformance vectors pin the TypeScript verifier's answer to every case: celHolds gives the answer the shared
// file records for this twin. The file is the cel-expr/cel-conformance suite at one pinned commit, cut to the grant
// environment and recorded against both twins (packages/probity-records/scripts/make_cel_conformance_vectors.py); the
// Python twin runs packages/probity-records/tests/test_cel_conformance.py over the same file, and a case on which the two
// recorded answers differ is an open split (board row CEL-TWIN-EVALUATION-SPLITS).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { celHolds } from "../src/verify.ts";

const doc = JSON.parse(readFileSync(new URL("../../../packages/probity-records/vectors/shared/cel_conformance.json", import.meta.url), "utf8"));

test("the file names the commit it was cut from", () => {
  assert.equal(doc.commit, "549243b8796f7256d9a454c07c5faf0de220d850");
  assert.equal(doc.source, "https://github.com/cel-expr/cel-conformance");
  assert.ok(doc.cases.length >= 1500, `read ${doc.cases.length} cases`);
});

test("every case gives this twin's recorded answer", () => {
  const wrong = doc.cases.filter((c: { expr: string; ts: boolean }) => celHolds(c.expr, {}) !== c.ts).map((c: { id: string }) => c.id);
  assert.deepEqual(wrong, []);
});

test("the open splits are the recorded ones", () => {
  const splits = doc.cases.filter((c: { python: boolean; ts: boolean }) => c.python !== c.ts);
  assert.equal(splits.length, 51);
  assert.ok(splits.every((c: { class: string }) => c.class === "split"));
});
