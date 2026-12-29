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

// CS01 is a signed journal and matching checkpoint with no other policy requirements.
// Keep the signed bytes fixed and vary only the auditor's revocation decision.
const intact = rows.find((row: { id: string }) => row.id === "CS01");
const { journal, keys, checkpoint } = intact;
const text = journal.join("\n") + "\n";

test("an omitted or false waiver leaves revocation unestablished", () => {
  const expected = { ...intact.expected, verdict: "NOT_ESTABLISHED" };
  for (const trust of [null, {}, { waiveRevocation: false }, Object.create({ waiveRevocation: true })]) {
    assert.deepEqual(verifyJournal(journal, keys, checkpoint, trust), expected);
    assert.deepEqual(verifyJournalText(text, keys, checkpoint, trust), { ...expected, tornTailBytes: 0 });
  }
});

test("an explicit waiver permits PASS only when the other checks hold", () => {
  const waiver = { waiveRevocation: true };
  assert.deepEqual(verifyJournal(journal, keys, checkpoint, waiver), intact.expected);
  assert.equal(verifyJournal(journal, keys, null, waiver).verdict, "NOT_ESTABLISHED");
  assert.equal(verifyJournalText(text + "{", keys, checkpoint, waiver).verdict, "NOT_ESTABLISHED");
  for (const trust of [null, waiver]) {
    const truncated = verifyJournal(journal.slice(0, -1), keys, checkpoint, trust);
    assert.equal(truncated.verdict, "FAIL");
    assert.deepEqual(truncated.failures, ["checkpoint_count_mismatch:3:2"]);
  }
});

test("a waiver is a boolean and cannot override a pinned chain", () => {
  for (const waiveRevocation of ["false", "true", 0, 1, null, undefined, {}, []]) {
    assert.throws(() => verifyJournal(journal, keys, checkpoint, { waiveRevocation } as never), {
      name: "TypeError", message: "waive_revocation is a bool: the auditor's explicit statement, never a truthy value",
    });
  }
  assert.throws(() => verifyJournal(journal, keys, checkpoint, { ...intact.trust, waiveRevocation: true }), {
    name: "TypeError", message: "revocation_waived_and_pinned: a trust either pins a revocation chain or waives it",
  });
});
