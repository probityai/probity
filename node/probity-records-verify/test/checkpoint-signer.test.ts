// The journal checkpoint's signer is held to every rule a line's signer is held to, at the checkpoint's own `at`, and
// a checkpoint or line later than the pinned revocation chain's head keeps the run from PASS. The fixture is the Python
// reader's report on each journal (packages/probity-records/tests/test_checkpoint_signer.py writes and checks it).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parsePy, verifyJournal, verifyJournalText } from "../src/verify.ts";

const rows = parsePy(readFileSync(new URL("fixtures/checkpoint-signer.json", import.meta.url), "utf8"));

for (const v of rows) {
  test(`${v.id} ${v.description}: the Python report, field for field`, () => {
    assert.deepEqual(verifyJournal(v.journal, v.keys, v.checkpoint, v.trust), v.expected);
    const text = v.journal.map((line: string) => line + "\n").join("");
    assert.deepEqual(verifyJournalText(text, v.keys, v.checkpoint, v.trust), { ...v.expected, tornTailBytes: 0 });
  });
}

test("the fixture holds a refused checkpoint signer, a stale checkpoint and a stale line", () => {
  const verdicts = Object.fromEntries(rows.map((v: { id: string; expected: { verdict: string } }) => [v.id, v.expected.verdict]));
  assert.deepEqual(verdicts, { CS01: "PASS", CS02: "FAIL", CS03: "PASS", CS04: "NOT_ESTABLISHED", CS05: "NOT_ESTABLISHED",
    CS06: "FAIL", CS07: "FAIL", CS08: "FAIL" });
});
