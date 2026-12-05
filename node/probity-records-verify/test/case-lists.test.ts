// Every list of cases under vectors/shared names each case by a key no other case in the list uses: the runners name a
// test `id description`, and node:test accepts two tests of one name, so a repeated id would pass unseen. The Python twin
// is packages/probity-records/tests/test_shared_vector_ids.py; both run the attacks in vectors/case_list_attacks.json
// (inputs and the exact problem codes) against the one table vectors/case_lists.json, so the twins are held to the same
// answers. The functions are in ./case-lists.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkCaseList, checkCorpus, checkDocument, checkTable, loadDocuments, loadTable, walkLists } from "./case-lists.ts";

const VECTORS = fileURLToPath(new URL("../../../packages/probity-records/vectors/", import.meta.url));
const SHARED = join(VECTORS, "shared");
const TABLE = join(VECTORS, "case_lists.json");

type Attack = { id: string; family: string; description: string; expected: string[]; [k: string]: unknown };
const ATTACKS = loadTable(join(VECTORS, "case_list_attacks.json")) as { case_lists: Attack[]; documents: Attack[]; tables: Attack[] };

test("the attack file is read whole", () => {
  assert.deepEqual(Object.fromEntries(Object.entries(ATTACKS).map(([k, v]) => [k, v.length])), { case_lists: 23, documents: 17, tables: 14 });
  const families = new Set(Object.values(ATTACKS).flat().map((a) => a.family));
  for (const f of ["A1", "A2", "A3", "A4", "A5", "A7", "A8", "A9", "A10"]) assert.ok(families.has(f), f);
  for (const section of Object.values(ATTACKS)) assert.deepEqual(checkCaseList(section, "id"), [], "attack ids are unique and present");
});

for (const a of ATTACKS.case_lists) {
  test(`${a.id} ${a.description}`, () => {
    assert.deepEqual(checkCaseList(a.members as unknown[], a.key as string), a.expected);
  });
}
for (const a of ATTACKS.documents) {
  test(`${a.id} ${a.description}`, () => {
    assert.deepEqual(checkDocument(a.name as string, a.document, a.table), a.expected);
  });
}
for (const a of ATTACKS.tables) {
  test(`${a.id} ${a.description}`, () => {
    assert.deepEqual(checkTable(a.table), a.expected);
  });
}

test("the old check missed the ids-stripped list", () => {
  // The check this one replaces read only lists in which some member carried an id: a list with every id removed
  // returned nothing and passed. It is refused now, for every member.
  assert.deepEqual(checkCaseList([{ x: 1 }, { x: 1 }], "id"), ["missing_key:0", "missing_key:1"]);
});

// Loader attacks: bytes and files the strict read must fail, each in a directory of its own.
const directory = (files: Record<string, string | Uint8Array>): string => {
  const dir = mkdtempSync(join(tmpdir(), "case-lists-"));
  for (const [name, raw] of Object.entries(files)) writeFileSync(join(dir, name), raw);
  return dir;
};

test("a file that is not UTF-8 fails the load", () => {
  assert.throws(() => loadDocuments(directory({ "a.json": Buffer.from([0x5b, 0x7b, 0x22, 0x69, 0x64, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d, 0x5d]) })), TypeError);
});
test("a byte-order mark fails the load", () => {
  assert.throws(() => loadDocuments(directory({ "a.json": Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('[{"id":"a"}]')]) })), SyntaxError);
});
for (const constant of ["NaN", "Infinity", "-Infinity"]) {
  test(`${constant} fails the load`, () => {
    assert.throws(() => loadDocuments(directory({ "a.json": `[{"id":"a","v":${constant}}]` })), SyntaxError);
  });
}
test("a truncated file fails the load", () => {
  assert.throws(() => loadDocuments(directory({ "a.json": '[{"id":"a"},{"id":' })), SyntaxError);
});
test("an empty file fails the load", () => {
  assert.throws(() => loadDocuments(directory({ "a.json": "" })), SyntaxError);
});
for (const name of ["A.JSON", "a.json.bak", "README.md", "a"]) {
  test(`${name} is not a .json file and fails the load`, () => {
    assert.throws(() => loadDocuments(directory({ [name]: "[]" })), /is not a \.json file/);
  });
}
test("a subdirectory fails the load", () => {
  const dir = directory({});
  mkdirSync(join(dir, "sub.json"));
  assert.throws(() => loadDocuments(dir), /is not a \.json file/);
});
test("a missing directory fails the load", () => {
  assert.throws(() => loadDocuments(join(directory({}), "absent")), { code: "ENOENT" });
});
test("a missing table fails the load", () => {
  assert.throws(() => loadTable(join(directory({}), "case_lists.json")), { code: "ENOENT" });
});
test("a malformed table fails the load", () => {
  assert.throws(() => loadTable(join(directory({ "t.json": '{"cases": [' }), "t.json")), SyntaxError);
});

const REAL = loadDocuments(SHARED);
const REAL_TABLE = loadTable(TABLE) as { cases: Array<{ file: string; key: string }>; not_cases: Array<{ file: string }> };

test("an empty directory reports every table file absent", () => {
  const files = [...new Set([...REAL_TABLE.cases, ...REAL_TABLE.not_cases].map((e) => e.file))].sort();
  assert.equal(files.length, 30);
  assert.deepEqual(checkCorpus(loadDocuments(directory({})), REAL_TABLE), files.map((f) => `${f} absent`));
});
test("a directory whose list lost every id fails end to end", () => {
  const table = { cases: [{ file: "f.json", path: [], key: "id" }], not_cases: [] };
  assert.deepEqual(checkCorpus(loadDocuments(directory({ "f.json": '[{"x":1},{"x":1}]' })), table), ["f.json [] missing_key:0", "f.json [] missing_key:1"]);
});

// The real corpus: the files in vectors/shared against the table.
test("every list of the real corpus is classified and checked", () => {
  assert.deepEqual(checkCorpus(REAL, REAL_TABLE), []);
});

test("the real corpus census is the recorded one", () => {
  // The counts are literals: a file or list that disappears changes them, and so does a new one.
  assert.equal(REAL.size, 30);
  assert.equal(REAL_TABLE.cases.length, 32);
  assert.equal(REAL_TABLE.not_cases.length, 8);
  assert.equal([...REAL.values()].reduce<number>((n, d) => n + walkLists(d).length, 0), 40);
  assert.deepEqual([...new Set(REAL_TABLE.cases.map((e) => e.key))].sort(), ["id", "label", "name"]);
});

test("the table is valid and names only files the directory holds", () => {
  assert.deepEqual(checkTable(REAL_TABLE), []);
  for (const e of [...REAL_TABLE.cases, ...REAL_TABLE.not_cases]) assert.ok(REAL.has(e.file), e.file);
});

const mutated = (name: string, change: (doc: any) => void): Map<string, unknown> => {
  const documents = new Map(REAL);
  const copy = structuredClone(REAL.get(name));
  change(copy);
  documents.set(name, copy);
  return documents;
};

test("stripping every id of a real file is refused", () => {
  const problems = checkCorpus(mutated("authority.json", (doc) => doc.forEach((m: Record<string, unknown>) => delete m.id)), REAL_TABLE);
  assert.deepEqual(problems, Array.from({ length: 79 }, (_, n) => `authority.json [] missing_key:${n}`));
});
test("repeating an id of a real file is refused", () => {
  const problems = checkCorpus(mutated("approvers.json", (doc) => doc.push({ ...doc[0] })), REAL_TABLE);
  assert.deepEqual(problems, ["approvers.json [] duplicate_key:0:13"]);
});
test("a new list in a real file is refused", () => {
  const problems = checkCorpus(mutated("receipt-map.json", (doc) => (doc.extra = [{ id: "x" }])), REAL_TABLE);
  assert.deepEqual(problems, ['receipt-map.json unclassified:["extra"]']);
});
test("a removed list of a real file is refused", () => {
  const problems = checkCorpus(mutated("c2sp-conformance.json", (doc) => delete doc.vkeys), REAL_TABLE);
  assert.deepEqual(problems, ['c2sp-conformance.json not_found:["vkeys"]']);
});
test("a missing real file is refused", () => {
  const documents = new Map(REAL);
  documents.delete("loss.json");
  assert.deepEqual(checkCorpus(documents, REAL_TABLE), ["loss.json absent"]);
});
