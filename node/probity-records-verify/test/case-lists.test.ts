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
import { checkCaseList, checkCorpus, checkDocument, checkTable, loadDocuments, loadJson, pathText, walkLists } from "./case-lists.ts";

const VECTORS = fileURLToPath(new URL("../../../packages/probity-records/vectors/", import.meta.url));
const SHARED = join(VECTORS, "shared");
const TABLE = join(VECTORS, "case_lists.json");

type Attack = { id: string; family: string; description: string; expected: string[]; [k: string]: unknown };
const ATTACKS = loadJson(join(VECTORS, "case_list_attacks.json")) as { case_lists: Attack[]; documents: Attack[]; tables: Attack[]; corpora: Attack[] };

test("the attack file is read whole", () => {
  assert.deepEqual(Object.fromEntries(Object.entries(ATTACKS).map(([k, v]) => [k, v.length])), { case_lists: 23, documents: 25, tables: 17, corpora: 4 });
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
for (const a of ATTACKS.corpora) {
  test(`${a.id} ${a.description}`, () => {
    assert.deepEqual(checkCorpus(new Map(Object.entries(a.documents as Record<string, unknown>)), a.table), a.expected);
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
test("encoded surrogates in a file fail the load", () => {
  // ED A0 80 is U+D800 written as three UTF-8 style bytes: not UTF-8, so the load fails in both twins.
  const bytes = Buffer.from([0x5b, 0x7b, 0x22, 0x69, 0x64, 0x22, 0x3a, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x7d, 0x5d]);
  assert.throws(() => loadDocuments(directory({ "a.json": bytes })), TypeError);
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
  assert.throws(() => loadJson(join(directory({}), "case_lists.json")), { code: "ENOENT" });
});
test("a malformed table fails the load", () => {
  assert.throws(() => loadJson(join(directory({ "t.json": '{"cases": [' }), "t.json")), SyntaxError);
});

// U+FF61 sorts before U+1F600 by code point and after it by UTF-16 code unit (U+1F600 is the pair D83D DE00).
const FF61 = String.fromCodePoint(0xff61);
const GRIN = String.fromCodePoint(0x1f600);

for (const raw of [[0xff], [0xed, 0xa0, 0x80], [0xc0, 0x80]]) {
  test(`a file name of bytes ${raw.map((b) => b.toString(16)).join(" ")} fails the load`, () => {
    // Node lists such a name as U+FFFD and then cannot open it; Python lists surrogate escapes and opens it: both twins refuse the directory by name.
    const dir = directory({ "ok.json": "[]" });
    writeFileSync(Buffer.concat([Buffer.from(`${dir}/`), Buffer.from(raw), Buffer.from(".json")]), "[]");
    assert.throws(() => loadDocuments(dir), /is not a UTF-8 file name/);
  });
}
test("the loader names files in UTF-16 order", () => {
  const files = { [`${FF61}.json`]: "[]", [`${GRIN}.json`]: "[]" };
  assert.deepEqual([...loadDocuments(directory(files)).keys()], [`${GRIN}.json`, `${FF61}.json`]);
});

// The number model: every JSON number is an IEEE double. No number value is compared.
test("a five-thousand-digit integer loads as a double", () => {
  // Python's own int parse refuses more than 4300 digits and JavaScript reads the number as Infinity: the two twins gave different verdicts on one file until both read doubles.
  const loaded = loadDocuments(directory({ "a.json": `[{"id":"a","v":${"1".repeat(5000)}}]` }));
  assert.deepEqual([...loaded], [["a.json", [{ id: "a", v: Infinity }]]]);
});
test("a number beyond a double loads as Infinity", () => {
  const loaded = loadDocuments(directory({ "a.json": '[{"id":"a","v":1e400}]' }));
  assert.deepEqual([...loaded], [["a.json", [{ id: "a", v: Infinity }]]]);
});
for (const constant of ["NaN", "Infinity", "-Infinity"]) {
  test(`${constant} in the attack file fails the load`, () => {
    // The attack file is read by the same loader as the table and the corpus: it never takes a constant JSON lacks.
    const text = `{"case_lists":[${constant}],"documents":[],"tables":[],"corpora":[]}`;
    assert.throws(() => loadJson(join(directory({ "attacks.json": text }), "attacks.json")), SyntaxError);
  });
}

// The depth cap: a document with more than 128 nested containers (the top-level one is 1) is refused by the loader.
type Shape = "lists" | "objects" | "mixed";
const chain = (depth: number, shape: Shape): string => {
  const opens: string[] = [];
  const closes: string[] = [];
  for (let n = 0; n < depth; n++) {
    if (shape === "lists" || (shape === "mixed" && (depth - 1 - n) % 2 === 0)) {
      opens.push("[");
      closes.push("]");
    } else if (n === depth - 1) {
      opens.push("{");
      closes.push("}");
    } else {
      opens.push('{"a":');
      closes.push("}");
    }
  }
  return opens.join("") + closes.reverse().join("");
};
for (const shape of ["lists", "objects", "mixed"] as const) {
  test(`a ${shape} document at the depth cap loads`, () => {
    assert.doesNotThrow(() => loadDocuments(directory({ "a.json": chain(128, shape) })));
  });
  test(`a ${shape} document one level over the depth cap is refused`, () => {
    assert.throws(() => loadDocuments(directory({ "a.json": chain(129, shape) })));
  });
}
for (const shape of ["lists", "objects"] as const) {
  test(`a ${shape} document far over the depth cap is refused`, () => {
    assert.throws(() => loadDocuments(directory({ "a.json": chain(100000, shape) })));
  });
}
test("a document at the depth cap is walked in one piece", () => {
  // The deepest list a loadable document can hold: 127 objects and the list make 128 containers.
  let document: unknown = [];
  for (let n = 0; n < 127; n++) document = { a: document };
  const table = { cases: [], not_cases: [{ file: "f.json", path: Array<string>(127).fill("a") }] };
  const loaded = loadDocuments(directory({ "f.json": JSON.stringify(document) })).get("f.json");
  assert.deepEqual(checkDocument("f.json", loaded, table), []);
});

// Path text: ASCII, with every UTF-16 code unit from U+007F written as a lower-case escape.
test("path text is ASCII for every code unit", () => {
  const backslash = String.fromCharCode(92);
  for (let unit = 0; unit < 0x10000; unit++) {
    const text = pathText([String.fromCharCode(unit)]);
    assert.ok([...text].every((c) => c.charCodeAt(0) < 0x80), `${unit} is ASCII`);
    assert.deepEqual(JSON.parse(text), [String.fromCharCode(unit)], `${unit} round trip`);
    if (unit >= 0x7f) assert.equal(text, `["${backslash}u${unit.toString(16).padStart(4, "0")}"]`, `${unit} escape`);
  }
});

const REAL = loadDocuments(SHARED);
const REAL_TABLE = loadJson(TABLE) as { cases: Array<{ file: string; key: string }>; not_cases: Array<{ file: string }> };

test("an empty directory reports every table file absent", () => {
  const files = [...new Set([...REAL_TABLE.cases, ...REAL_TABLE.not_cases].map((e) => e.file))].sort();
  assert.equal(files.length, 32);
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
  assert.equal(REAL.size, 32);
  assert.equal(REAL_TABLE.cases.length, 34);
  assert.equal(REAL_TABLE.not_cases.length, 8);
  assert.equal([...REAL.values()].reduce<number>((n, d) => n + walkLists(d).length, 0), 42);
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
