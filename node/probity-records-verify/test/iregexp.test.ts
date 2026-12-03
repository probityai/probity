// The regex constraint is I-Regexp (RFC 9485) with Unicode tables pinned to UCD 18.0.0. The Python twin reads the same
// vectors/shared/regex.json (packages/probity-records/tests/test_iregexp.py): same verdict for every case.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { CACHE_SIZE, CHAR_PROPS, MAX_DEPTH, MAX_PATTERN, MAX_POSITIONS, MAX_QUANT, MAX_QUANT_DIGITS, WORK_BUDGET, matches, problem } from "../src/iregexp.ts";
import { IREGEXP_CATEGORIES, IREGEXP_SOURCE_SHA256, IREGEXP_TABLE_SHA256, IREGEXP_UNICODE } from "../src/iregexp-categories.ts";
import { check, constraintProblem } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const file = JSON.parse(readFileSync(new URL("regex.json", dir), "utf8"));
const header = file.header, cases: any[] = file.cases;
const text = (c: any, key: string): any => (`${key}_rep` in c ? c[`${key}_rep`].map(([u, n]: [string, number]) => u.repeat(n)).join("") : c[key]);
const seen = (r: boolean | null): boolean | string => (r === null ? "undecided" : r);

for (const c of cases) {
  const label = `${c.id} ${c.op} ${JSON.stringify(c.regex ?? c.constraint ?? c.regex_rep).slice(0, 60)}`;
  if (c.op === "problem") {
    test(label, () => {
      assert.equal(problem(text(c, "regex")), c.expect);
      assert.equal(constraintProblem({ type: "regex", regex: text(c, "regex") }), c.expect);
    });
  } else if (c.op === "check") {
    test(label, () => assert.equal(seen(matches(c.regex, text(c, "value"))), c.expect));
  } else {
    test(label, () => assert.equal(check(c.constraint, text(c, "value")), c.expect));
  }
}

test("vector ids are unique and every op is known", () => {
  const ids = cases.map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual([...new Set(cases.map((c) => c.op))].sort(), ["check", "judge", "problem"]);
});

test("every checked regex has a problem-null case", () => {
  const clean = new Set(cases.filter((c) => c.op === "problem" && c.expect === null).map((c) => text(c, "regex")));
  for (const c of cases.filter((x) => x.op === "check")) assert.ok(clean.has(c.regex), c.regex);
});

test("the header repeats the definition", () => {
  assert.equal(header.unicode, IREGEXP_UNICODE);
  assert.equal(header.unicode, "18.0.0");
  assert.equal(header.table_sha256, IREGEXP_TABLE_SHA256);
  assert.deepEqual([header.max_pattern, header.max_depth, header.max_quant_digits, header.max_quant], [MAX_PATTERN, MAX_DEPTH, MAX_QUANT_DIGITS, MAX_QUANT]);
  assert.deepEqual([header.max_positions, header.work_budget], [MAX_POSITIONS, WORK_BUDGET]);
  assert.deepEqual(header.names, CHAR_PROPS);
});

test("there are 36 property names and the vectors cover each", () => {
  assert.equal(CHAR_PROPS.length, 36);
  const covered = new Set(cases.filter((c) => c.op === "check").map((c) => c.regex));
  for (const n of CHAR_PROPS) { assert.ok(covered.has(`\\p{${n}}`)); assert.ok(covered.has(`\\P{${n}}`)); }
});

test("the table's recorded hash is the hash of its canonical JSON, and the python twin's file has the same one", () => {
  const sorted = Object.fromEntries(Object.keys(IREGEXP_CATEGORIES).sort().map((k) => [k, IREGEXP_CATEGORIES[k]]));
  assert.equal(createHash("sha256").update(JSON.stringify(sorted)).digest("hex"), IREGEXP_TABLE_SHA256);
  const py = JSON.parse(readFileSync(new URL("../src/probity_records/iregexp_categories.json", new URL("../../../packages/probity-records/", import.meta.url)), "utf8"));
  assert.equal(py.table_sha256, IREGEXP_TABLE_SHA256);
  assert.equal(py.source_sha256, IREGEXP_SOURCE_SHA256);
  assert.equal(Object.keys(IREGEXP_CATEGORIES).length, 30);
});

test("the table covers every code point once", () => {
  const spans = Object.values(IREGEXP_CATEGORIES).flat().sort((a, b) => a[0] - b[0]);
  assert.equal(spans[0][0], 0);
  assert.equal(spans[spans.length - 1][1], 0x10ffff);
  for (let i = 1; i < spans.length; i++) assert.equal(spans[i - 1][1] + 1, spans[i][0]);
});

test("no host engine syntax reaches the constraint", () => {
  for (const p of ["\\d", "(?P<n>a)", "(?=a)", "\\w+", "\\p{Cs}"]) assert.equal(constraintProblem({ type: "regex", regex: p }), "constraint_regex_invalid");
  assert.equal(constraintProblem({ type: "regex", regex: "\\p{Lu}\\p{Nd}*" }), null);
});

test("an over-budget check is undecided, not false", () => {
  const over = "a".repeat(WORK_BUDGET / 2 + 1);
  assert.equal(matches("a*", over), null);
  assert.equal(matches("a*", over.slice(0, -1)), true);
});

test("the cache is bounded and a miss changes nothing", () => {
  for (let i = 0; i < CACHE_SIZE + 40; i++) assert.equal(matches(`x${i}`, `x${i}`), true);
  assert.equal(matches("x0", "x0"), true);
});

test("adversarial patterns finish in linear time", () => {
  for (const [p, n] of [["(a|aa)*", WORK_BUDGET / 4], ["([\\p{L}a]|a)*", Math.floor(WORK_BUDGET / 3)], ["(a?){64}a{64}", Math.floor(WORK_BUDGET / 192)], ["(a*)*b", 40]] as [string, number][]) {
    const t = performance.now();
    matches(p, "a".repeat(n) + (p.endsWith("b") ? "c" : ""));
    assert.ok(performance.now() - t < 5000, p);
  }
});
