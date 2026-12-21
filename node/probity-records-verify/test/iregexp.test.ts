// The regex constraint is I-Regexp (RFC 9485) with Unicode tables pinned to UCD 18.0.0. The Python twin reads the same
// vectors/shared/regex.json (packages/probity-records/tests/test_iregexp.py): same verdict for every case.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { CACHE_SIZE, CACHE_STATES, CHAR_PROPS, Compiled, INVALID, cachedStates, cacheEntries, MAX_DEPTH, MAX_PATTERN, MAX_POSITIONS, MAX_QUANT, MAX_QUANT_DIGITS, MAX_STATES, Refused, WORK_BUDGET, compile, matches, parse, problem, type Node } from "../src/iregexp.ts";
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
  assert.deepEqual([header.max_positions, header.max_states, header.work_budget], [MAX_POSITIONS, MAX_STATES, WORK_BUDGET]);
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
  const py = JSON.parse(readFileSync(new URL("../../../packages/probity-records/src/probity_records/iregexp_categories.json", import.meta.url), "utf8"));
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
  const held = cacheEntries();
  assert.ok(held.length <= CACHE_SIZE, `${held.length} entries cached`);
  assert.equal(cachedStates(), held.reduce((n, c) => n + c.states, 0));
  assert.equal(matches("x0", "x0"), true);  // evicted: recompiled, same verdict
});

test("adversarial patterns finish in linear time", () => {
  // Each runs on the longest value the budget admits, ending in a c that no pattern accepts, so every way of matching
  // fails (a backtracker tries them all). A child with a deadline turns a hang into a failure.
  for (const p of ["(a|aa)*", "([\\p{L}a]|a)*", "(a?){64}a{64}", "(a*)*b"]) {
    const n = Math.floor(WORK_BUDGET / compile(p).states) - 1;
    const done = spawnSync(process.execPath, [fileURLToPath(new URL("./iregexp-linear-child.ts", import.meta.url)), p, String(n)],
      { encoding: "utf8", timeout: 60_000 });
    assert.equal(done.status, 0, `${p}: ${done.error ?? done.stderr}`);
    assert.equal(done.stdout, "false", p);
  }
});

test("a huge pattern or value is judged before any input-sized copy", () => {
  // The child runs under a 400 MB heap limit: a code point array of a 100 MB input (about 800 MB) cannot be built there.
  const done = spawnSync(process.execPath, ["--max-old-space-size=400", fileURLToPath(new URL("./iregexp-memory-child.ts", import.meta.url))],
    { encoding: "utf8", timeout: 300_000 });
  assert.equal(done.status, 0, String(done.error ?? done.stderr.slice(-2000)));
  assert.deepEqual(JSON.parse(done.stdout), {
    problemOfAHugePattern: "constraint_regex_invalid",
    matchesWithAHugePattern: "Error constraint_regex_invalid",
    starOverAHugeValue: null,
    emptyOverAHugeValue: false,
    emptyOverAHugeValueWithALoneSurrogate: null,
  });
});

test("a pattern over MAX_PATTERN code points is refused whatever it holds", () => {
  assert.equal(problem("a".repeat(MAX_PATTERN)), null);
  assert.equal(problem("a".repeat(MAX_PATTERN + 1)), INVALID);
  assert.equal(problem("\u{1F600}".repeat(MAX_PATTERN + 1)), INVALID);  // 2050 code units, 1025 code points
  assert.equal(problem("\ud800"), INVALID);
});

// Patterns that are short, under MAX_POSITIONS and far over MAX_STATES: each must be refused before any state is built.
const STATE_ATTACKS = [
  "((|){0,1000}){0,1000}", "(" + "|".repeat(500) + "){0,1000}", "(a|||||||||){1000}", "(((|){1000}){1000}){1000}",
  "(".repeat(30) + "(|){0,1000}" + "){0,1000}".repeat(30), "((a|){1000}){1000}",
];
// Built only from empty groups: the empty sequence, admitted with 0 states and answered without work.
const EMPTY_ONLY = [
  "((){0,1000}){0,1000}", "(((){0,1000}){0,1000}){0,1000}", "(((){0,1000})*){0,1000}", "((){0,1000}){1000}",
  "((){0,1000}){9,}", "((()*){0,1000}){5}", "((){1000}){1000}", "(((){1000}){100}){100}", "(((){1000}){1000}){1000}",
  "((((){1000}){1000}){1000}){1000}", "((((a){0}){1000}){1000}){1000}", "((((){1}){1000}){1000}){1000}",
  "((){1000,}){1000}", "(".repeat(31) + "(){1000}" + "){1000}".repeat(31),
];

test("the state rule counts exactly the states the compiler builds, for every admitted vector pattern", () => {
  const admitted = new Set(cases.filter((c) => c.op === "problem" && c.expect === null).map((c) => text(c, "regex") as string));
  for (const p of admitted) {
    const c = compile(p);
    assert.equal(c.states, c.kinds.length - 1, p);
    assert.ok(c.states <= MAX_STATES, p);
    assert.ok(c.calls <= 4 * c.states + 1, p);  // every visit emits, or is an empty branch
  }
});

test("the state rule on each construct", () => {
  const rows: [string, number][] = [
    ["", 0], ["a", 1], ["ab", 2], ["a|b", 3], ["a||", 3], ["()", 0], ["(|)", 1], ["a*", 2], ["a+", 2], ["a?", 2],
    ["()*", 0], ["(){0,1000}", 0], ["a{3}", 3], ["a{2,5}", 8], ["a{0,}", 2], ["a{4,}", 5], ["(ab){3,}", 7],
    ["(a|b){2}", 6], ["((){0,1000}){8}", 0], ["(a|||||||||){819}", 8190], ["a{0}", 0], ["(ab){0,0}", 0],
    ["(){1000,}", 0], ["a()()b", 2], ["((a))", 1], ["(|){0,1000}", 2000], ["((|)|)", 2],
  ];
  for (const [p, n] of rows) {
    const c = compile(p);
    assert.equal(c.states, n, p);
    assert.equal(c.kinds.length - 1, n, p);
  }
});

test("a pattern over the state limit is refused in milliseconds", () => {
  for (const p of STATE_ATTACKS) {
    assert.throws(() => parse(p), Refused, p);  // by the parser's count, before the compiler's backstop is reached
    const t = performance.now();
    assert.equal(problem(p), "constraint_regex_invalid", p);
    assert.equal(constraintProblem({ type: "regex", regex: p }), "constraint_regex_invalid", p);
    assert.ok(performance.now() - t < 100, p);
  }
});

test("the position limit still refuses what the state limit admits", () => {
  for (const p of ["(a{1000}){5}", "a{1000}b{1000}c{1000}d{1000}e{1000}"]) assert.equal(problem(p), "constraint_regex_invalid", p);
});

test("the compiler refuses past the state limit even when the parse gate is skipped", () => {
  const empty: Node = ["alt", [["seq", []], ["seq", []]]];
  const t = performance.now();
  assert.throws(() => new Compiled(["rep", ["rep", empty, 0, 1000], 0, 1000], 0), Refused);
  assert.ok(performance.now() - t < 500);
  const parts: Node[] = Array.from({ length: Math.floor(MAX_STATES / 2000) }, (): Node => ["rep", empty, 0, 1000]);
  parts.push(["rep", empty, 0, Math.floor((MAX_STATES % 2000) / 2)]);
  assert.equal(new Compiled(["seq", parts], MAX_STATES).kinds.length, MAX_STATES + 1);
});

test("the emit counter alone refuses a tree under the visit limit", () => {
  // x{8193} over a literal makes 8194 visits, far under the visit limit, and emits one state per copy, so only the
  // emit counter stops it; x{8192} is exactly MAX_STATES plus the accept state.
  const lit: Node = ["m", [97, 97]];
  assert.throws(() => new Compiled(["rep", lit, MAX_STATES + 1, MAX_STATES + 1], 0), Refused);
  const at = new Compiled(["rep", lit, MAX_STATES, MAX_STATES], MAX_STATES);
  assert.equal(at.kinds.length, MAX_STATES + 1);
  assert.equal(at.calls, MAX_STATES + 1);  // under 4 * MAX_STATES + 1: the visit backstop never fires here
  assert.equal(at.run(Array(MAX_STATES).fill(97)), true);
  assert.equal(at.run(Array(MAX_STATES - 1).fill(97)), false);
});

// Empty-group shapes with an outer quantifier past MAX_QUANT, and their in-limit siblings: a 0-state operand never
// lifts the quantifier limit, because the parser refuses the number before it counts a state.
const OVER_QUANT_EMPTY = ["((){1000,}){8191}", "((){1000}){1001}", "(a" + "()".repeat(500) + "){4000}", "((){0,1000}){0,1001}",
  "(){1001,}"];
const AT_QUANT_EMPTY: [string, number][] = [["((){1000,}){1000}", 0], ["((){1000}){1000}", 0],
  ["(a" + "()".repeat(500) + "){1000}", 1000], ["((){0,1000}){0,1000}", 0], ["(){1000,}", 0]];

test("a quantifier past MAX_QUANT is refused even over an empty operand", () => {
  for (const p of OVER_QUANT_EMPTY) {
    const t = performance.now();
    assert.throws(() => parse(p), Refused, p);
    assert.equal(problem(p), "constraint_regex_invalid", p);
    assert.equal(constraintProblem({ type: "regex", regex: p }), "constraint_regex_invalid", p);
    assert.ok(performance.now() - t < 100, p);
  }
});

test("the same shapes at MAX_QUANT are admitted in milliseconds", () => {
  for (const [p, n] of AT_QUANT_EMPTY) {
    const t = performance.now();
    assert.equal(problem(p), null, p);
    const c = compile(p);
    assert.equal(c.states, n, p);
    assert.equal(c.kinds.length - 1, n, p);
    assert.ok(c.calls <= 4 * c.states + 1, p);
    assert.equal(matches(p, ""), n === 0, p);
    assert.ok(performance.now() - t < 100, p);
  }
});

test("the compiler refuses past the visit limit on work that emits nothing", () => {
  const t = performance.now();
  assert.throws(() => new Compiled(["rep", ["rep", ["seq", []], 1000, 1000], 1000, 1000], 0), Refused);
  assert.ok(performance.now() - t < 500);
});

test("a pattern of empty groups is the empty sequence", () => {
  for (const p of EMPTY_ONLY) {
    const t = performance.now();
    assert.equal(problem(p), null, p);
    assert.equal(compile(p).states, 0, p);
    assert.equal(matches(p, ""), true, p);
    assert.equal(matches(p, "a".repeat(100000)), false, p);
    assert.ok(performance.now() - t < 100, p);
  }
});

test("the cache holds at most CACHE_STATES states", () => {
  const big = "(a|){0,1000}".repeat(2) + "(a|){0,600}";
  for (let i = 0; i < 300; i++) {
    assert.equal(matches(big + `x${i}`, "x"), false);
    const held = cacheEntries();
    assert.ok(held.reduce((n, c) => n + c.states, 0) <= CACHE_STATES);
    assert.ok(held.length <= CACHE_SIZE);
    assert.equal(cachedStates(), held.reduce((n, c) => n + c.states, 0));
  }
  assert.equal(matches(big + "x0", "ax0"), true);
});

test("the budget counts states, not positions", () => {
  assert.equal(matches("(|){0,1000}", "a".repeat(Math.floor(WORK_BUDGET / 2000))), false);
  assert.equal(matches("(|){0,1000}", "a".repeat(Math.floor(WORK_BUDGET / 2000) + 1)), null);
  assert.equal(matches("(a|aa)*", "a".repeat(Math.floor(WORK_BUDGET / 5) + 1)), null);
});

test("a wide class costs one state step, not one step per member", () => {
  const cjk = Array.from({ length: 900 }, (_, i) => String.fromCodePoint(0x4e00 + 2 * i)).join("");
  for (const p of ["([^" + "\\p{L}".repeat(195) + "]?){1000}", "([^" + "b".repeat(900) + "]?){1000}", "([^" + cjk + "]?){1000}",
    "([" + "\\P{Lu}\\P{Ll}".repeat(80) + "]?){1000}"]) {
    const n = Math.floor(WORK_BUDGET / compile(p).states);
    const t = performance.now();
    assert.equal(matches(p, "1".repeat(n)), true, p);
    assert.ok(performance.now() - t < 5000, p);
  }
});
