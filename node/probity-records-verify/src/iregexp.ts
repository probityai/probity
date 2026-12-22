// I-Regexp (RFC 9485): a checking parser and a linear-time matcher with Unicode tables pinned to UCD 18.0.0. The twin of
// packages/probity-records/src/probity_records/iregexp.py: same grammar, same limits, same semantics, the same
// generated table (iregexp-categories.ts), and one shared vector file (vectors/shared/regex.json).
//
// The regex constraint is a signed value, so it must mean the same thing to every verifier. Host engines (RegExp, re)
// disagree on \d, named groups, lookaround, $, astral code points and \p, and their Unicode tables drift with the
// runtime, so neither is used. problem accepts exactly RFC 9485 Figure 1 (plus the prose rule that bans [^]) within the
// limits below; matches runs a Thompson NFA (a Pike VM, no backtracking) over code points. The pin and every constant
// here are part of the constraint's definition: no release changes them.
//
// Limits, checked in this order on the pattern's code points: at most MAX_PATTERN code points; groups nested at most
// MAX_DEPTH deep; each quantifier number at most MAX_QUANT_DIGITS digits, then at most MAX_QUANT; {n,m} with m < n
// refused; at most MAX_POSITIONS expanded positions and at most MAX_STATES NFA states, both checked the moment a partial
// sum passes them. A lone surrogate in the pattern is refused.
//
// Positions count what a pattern can consume: an atom 1, x{n,m} pos(x)*m, x{n,} pos(x)*(n+1), x*, x+ and x? pos(x)+1.
// States count what the matcher walks, which positions miss: an empty group or an empty branch has no position, but
// every copy of it a quantifier makes is a SPLIT state. The state rule, with s the operand's states, is exactly the
// number of states the compiler builds (the accept state aside): an atom or a class 1; an alternation of k branches the
// sum plus k-1; x{n,m} n*s + (m-n)*(s+1); x{n,} max(n,1)*s + 1; x*, x+ and x? s+1. The compiler also counts each state
// it emits and refuses past MAX_STATES, so a rule that undercounted could still never build more.
//
// A subtree with no states (an empty group, or anything under {0}) matches only the empty string, and so does every
// repeat of it. The parser therefore makes any repeat whose operand has 0 states, or whose upper bound is 0, the empty
// sequence; drops 0-state items from a sequence; keeps a one-item sequence or one-branch alternation as that item; and
// keeps x{1} and x{1,1} as x. Then a visited node with one child emits a state of its own, a node with no state of its
// own has at least two children, and an empty leaf is a branch of an alternation (whose k-1 SPLITs pay for its k
// branches), so the compiler makes at most 4 * states + 1 visits. It counts them and refuses past 4 * MAX_STATES + 1,
// a second backstop that sees work which emits nothing.
//
// A step of the matcher visits each state at most once and tests a class with one lookup (a class is one sorted range
// list and one bit mask over the 30 general categories, however many members it was written with), so the work of a
// check is states times the value's code points. matches answers null (undecided, never false) when that product exceeds
// WORK_BUDGET or when the value holds a lone surrogate, so not never turns a refusal to decide into an admit.
// No limit is checked after an allocation the size of its input: the pattern's length is judged before its code points are
// listed, and the value's length before the value is listed. The compile cache has no lock: a call runs to its end on one thread.
import { IREGEXP_CATEGORIES } from "./iregexp-categories.ts";

export const MAX_PATTERN = 1024;
export const MAX_DEPTH = 32;
export const MAX_QUANT_DIGITS = 4;
export const MAX_QUANT = 1000;
export const MAX_POSITIONS = 4096;
export const MAX_STATES = 8192;
export const WORK_BUDGET = 1 << 18;
export const CACHE_SIZE = 256;
export const CACHE_STATES = 2 ** 20;  // the cache holds at most this many states in total (256 x 4096)
export const INVALID = "constraint_regex_invalid";

export const CHAR_PROPS: readonly string[] = (
  "L Lu Ll Lt Lm Lo M Mn Mc Me N Nd Nl No P Pc Pd Ps Pe Pi Pf Po S Sm Sc Sk So Z Zs Zl Zp C Cc Cf Cn Co"
).split(" ");
const UNION: Record<string, string[]> = {
  L: ["Lu", "Ll", "Lt", "Lm", "Lo"], M: ["Mn", "Mc", "Me"], N: ["Nd", "Nl", "No"],
  P: ["Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po"], S: ["Sm", "Sc", "Sk", "So"], Z: ["Zs", "Zl", "Zp"],
  C: ["Cc", "Cf", "Cs", "Co", "Cn"],
};
const cp = (c: string): number => c.codePointAt(0)!;
// Not NormalChar: ( ) * + . ? [ \ ] { | }. Inside a class, - [ \ ] are not CCchar.
const NOT_NORMAL = new Set([..."()*+.?[\\]{|}"].map(cp));
// NormalChar in RFC 9485 and refused outside a class, as iregexp.py says: a host engine reads both as anchors, so a
// constraint written for one would change its meaning without a word, and under ``not`` admit what it refused.
const ANCHORS = new Set([..."^$"].map(cp));
const NOT_CC = new Set([..."-[\\]"].map(cp));
const ESC = new Map<number, number>([..."()*+-.?[\\]^{|}"].map((c): [number, number] => [cp(c), cp(c)]));
ESC.set(cp("n"), 10); ESC.set(cp("r"), 13); ESC.set(cp("t"), 9);

/** The pattern is not an I-Regexp within the limits. Exported, with Compiled and Node, for the compiler backstop test. */
export class Refused extends Error {}

type Cat = [string[], boolean];
type Matcher = ((c: number) => boolean) | [number, number];
export type Node = ["m", Matcher] | ["seq", Node[]] | ["alt", Node[]] | ["rep", Node, number, number | null];

// The 30 general categories of the table, one bit each; a property name is the mask of its union.
const LEAVES = ["Cc", "Cf", "Cn", "Co", "Cs", "Ll", "Lm", "Lo", "Lt", "Lu", "Mc", "Me", "Mn", "Nd", "Nl", "No", "Pc", "Pd",
  "Pe", "Pf", "Pi", "Po", "Ps", "Sc", "Sk", "Sm", "So", "Zl", "Zp", "Zs"];
const ALL = 2 ** LEAVES.length - 1;
// The table as one partition of 0..0x10FFFF: the start of each run and the bit of its general category.
const RUNS = Object.entries(IREGEXP_CATEGORIES).flatMap(([name, spans]) => spans.map((r): [number, number] => [r[0], LEAVES.indexOf(name)]))
  .sort((x, y) => x[0] - y[0]);
const STARTS = Int32Array.from(RUNS, (r) => r[0]);
const BITS = Int32Array.from(RUNS, (r) => r[1]);
/** The index of the last entry of sorted starts that is at or below c, or -1. */
function last(starts: ArrayLike<number>, c: number): number {
  let lo = 0, hi = starts.length - 1, i = -1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (starts[mid] <= c) { i = mid; lo = mid + 1; } else hi = mid - 1; }
  return i;
}
function mask(names: string[], flip: boolean): number {
  let m = 0;
  for (const name of names) m |= 1 << LEAVES.indexOf(name);
  return flip ? ALL ^ m : m;
}
/** Sorted, disjoint, non-adjacent ranges as parallel arrays of starts and ends. */
function merged(ranges: [number, number][]): [number[], number[]] {
  const los: number[] = [], his: number[] = [];
  for (const [lo, hi] of [...ranges].sort((x, y) => x[0] - y[0] || x[1] - y[1])) {
    if (his.length && lo <= his[his.length - 1] + 1) his[his.length - 1] = Math.max(his[his.length - 1], hi);
    else { los.push(lo); his.push(hi); }
  }
  return [los, his];
}
/** A class: the code point is in a literal range or its general category is in the mask (each \p adds its categories,
 *  each \P the complement of them), then neg. The ranges are merged and the categories folded at compile time, so a
 *  test is one search in each, however many members the class was written with. A single literal range is the pair
 *  [lo, hi] itself, which the matcher compares without a call. */
function matcher(neg: boolean, ranges: [number, number][], cats: Cat[]): Matcher {
  if (cats.length === 0 && ranges.length === 1 && !neg) return ranges[0];
  const [los, his] = merged(ranges);
  let m = 0;
  for (const [names, flip] of cats) m |= mask(names, flip);
  return (c) => {
    const i = last(los, c);
    return ((i >= 0 && c <= his[i]) || ((m >>> BITS[last(STARTS, c)]) & 1) === 1) !== neg;
  };
}
function limit(positions: number, states: number): void {
  if (positions > MAX_POSITIONS || states > MAX_STATES) throw new Refused();
}
const dot = (c: number): boolean => c !== 10 && c !== 13;

class Parser {
  i = 0;
  cps: number[];
  constructor(cps: number[]) { this.cps = cps; }
  peek(ahead = 0): number | null { const j = this.i + ahead; return j < this.cps.length ? this.cps[j] : null; }
  alt(depth: number): [Node, number, number] {
    const branches: Node[] = [];
    let pos = 0, states = 0;
    for (;;) {
      const [node, p, s] = this.seq(depth);
      states += s + (branches.length ? 1 : 0);  // each branch after the first adds one SPLIT
      branches.push(node);
      pos += p;
      limit(pos, states);
      if (this.peek() !== cp("|")) return [branches.length === 1 ? branches[0] : ["alt", branches], pos, states];
      this.i++;
    }
  }
  seq(depth: number): [Node, number, number] {
    const items: Node[] = [];
    let pos = 0, states = 0;
    for (;;) {
      const c = this.peek();
      if (c === null || c === cp("|") || c === cp(")")) break;
      const [node, p, s] = this.piece(depth);
      if (s) items.push(node);  // a 0-state item matches only "" and adds nothing to a sequence
      pos += p;
      states += s;
      limit(pos, states);
    }
    return [items.length === 1 ? items[0] : ["seq", items], pos, states];
  }
  piece(depth: number): [Node, number, number] {
    const [node, p, s] = this.atom(depth);
    const c = this.peek();
    let lo: number, hi: number | null, pos: number, states: number;
    if (c === cp("*") || c === cp("+") || c === cp("?")) {
      this.i++;
      [lo, hi] = c === cp("*") ? [0, null] : c === cp("+") ? [1, null] : [0, 1];
      pos = p + 1; states = s + 1;
    } else if (c === cp("{")) {
      this.i++;
      [lo, hi] = this.quantity();
      if (hi === null) { pos = p * (lo + 1); states = Math.max(lo, 1) * s + 1; }
      else { pos = p * hi; states = lo * s + (hi - lo) * (s + 1); }
    } else return [node, p, s];
    if (s === 0 || hi === 0) return [["seq", []], 0, 0];  // matches only "", with no state and no compile work
    if (lo === 1 && hi === 1) return [node, p, s];  // x{1} is x
    limit(pos, states);
    return [["rep", node, lo, hi], pos, states];
  }
  number(): number | null {
    const start = this.i;
    for (let c = this.peek(); c !== null && c >= 0x30 && c <= 0x39; c = this.peek()) this.i++;
    const digits = this.cps.slice(start, this.i);
    if (digits.length > MAX_QUANT_DIGITS) throw new Refused();
    if (digits.length === 0) return null;
    const value = Number(String.fromCodePoint(...digits));
    if (value > MAX_QUANT) throw new Refused();
    return value;
  }
  quantity(): [number, number | null] {
    const lo = this.number();
    if (lo === null) throw new Refused();
    if (this.peek() === cp("}")) { this.i++; return [lo, lo]; }
    if (this.peek() !== cp(",")) throw new Refused();
    this.i++;
    const hi = this.number();
    if (this.peek() !== cp("}")) throw new Refused();
    this.i++;
    if (hi !== null && hi < lo) throw new Refused();
    return [lo, hi];
  }
  atom(depth: number): [Node, number, number] {
    const c = this.peek();
    if (c === null) throw new Refused();
    if (c === cp("(")) {
      if (depth + 1 > MAX_DEPTH) throw new Refused();
      this.i++;
      const r = this.alt(depth + 1);
      if (this.peek() !== cp(")")) throw new Refused();
      this.i++;
      return r;
    }
    if (c === cp(".")) { this.i++; return [["m", dot], 1, 1]; }
    if (c === cp("[")) { this.i++; return [["m", this.charClass()], 1, 1]; }
    if (c === cp("\\")) {
      const n = this.peek(1);
      if (n === cp("p") || n === cp("P")) return [["m", matcher(false, [], [this.catEsc()])], 1, 1];
      const e = this.singleEsc();
      return [["m", matcher(false, [[e, e]], [])], 1, 1];
    }
    if (NOT_NORMAL.has(c) || ANCHORS.has(c)) throw new Refused();
    this.i++;
    return [["m", matcher(false, [[c, c]], [])], 1, 1];
  }
  singleEsc(): number {
    this.i++;  // the backslash
    const c = this.peek();
    const v = c === null ? undefined : ESC.get(c);
    if (v === undefined) throw new Refused();
    this.i++;
    return v;
  }
  catEsc(): Cat {
    const flip = this.cps[this.i + 1] === cp("P");
    this.i += 2;
    if (this.peek() !== cp("{")) throw new Refused();
    this.i++;
    const start = this.i;
    while (this.peek() !== null && this.peek() !== cp("}")) this.i++;
    if (this.peek() === null) throw new Refused();
    const name = String.fromCodePoint(...this.cps.slice(start, this.i));
    this.i++;
    if (!CHAR_PROPS.includes(name)) throw new Refused();
    return [UNION[name] ?? [name], flip];
  }
  ccChar(): number | null {
    const c = this.peek();
    if (c === null) return null;
    if (c === cp("\\")) { const n = this.peek(1); return n !== null && ESC.has(n) ? this.singleEsc() : null; }
    if (NOT_CC.has(c)) return null;
    this.i++;
    return c;
  }
  charClass(): Matcher {
    const neg = this.peek() === cp("^");
    if (neg) this.i++;
    const ranges: [number, number][] = [];
    const cats: Cat[] = [];
    let first = true;
    if (this.peek() === cp("-")) { this.i++; ranges.push([45, 45]); first = false; }
    for (;;) {
      const c = this.peek();
      if (c === null) throw new Refused();
      if (c === cp("]")) {
        if (first) throw new Refused();
        this.i++;
        return matcher(neg, ranges, cats);
      }
      if (c === cp("-")) {
        if (this.peek(1) !== cp("]")) throw new Refused();
        this.i++;
        ranges.push([45, 45]);
      } else if (c === cp("\\") && (this.peek(1) === cp("p") || this.peek(1) === cp("P"))) {
        cats.push(this.catEsc());
        first = false;
      } else {
        const lo = this.ccChar();
        if (lo === null) throw new Refused();
        first = false;
        let hi = lo;
        if (this.peek() === cp("-") && this.peek(1) !== cp("]")) {
          this.i++;
          const got = this.ccChar();
          if (got === null || got < lo) throw new Refused();
          hi = got;
        }
        ranges.push([lo, hi]);
      }
    }
  }
}

const CHAR = 0, SPLIT = 1, MATCH = 2, LIT = 3;

/** A pattern's NFA: parallel arrays of state kind, first and second successor, class matcher, and literal upper bound.
 *  states is the parser's count, which the budget reads; emit refuses the state after MAX_STATES whatever the count. */
export class Compiled {
  kinds: number[] = []; a: number[] = []; b: number[] = []; fn: (((c: number) => boolean) | null)[] = []; hi: number[] = [];
  start: number;
  states: number;
  calls = 0;  // visits of comp: at most 4 * states + 1 for a parsed tree
  constructor(tree: Node, states: number) {
    this.states = states;
    const accept = this.emit(MATCH, -1, -1, null);
    this.start = this.comp(tree, accept);
  }
  emit(kind: number, a: number, b: number, fn: ((c: number) => boolean) | null): number {
    if (this.kinds.length > MAX_STATES) throw new Refused();  // the accept state is first: this would be MAX_STATES + 1
    this.kinds.push(kind); this.a.push(a); this.b.push(b); this.fn.push(fn); this.hi.push(-1);
    return this.kinds.length - 1;
  }
  comp(node: Node, nxt: number): number {
    if (++this.calls > 4 * MAX_STATES + 1) throw new Refused();  // the second backstop: work that emits no state
    switch (node[0]) {
      case "m": {
        const m = node[1];
        if (Array.isArray(m)) { const at = this.emit(LIT, m[0], nxt, null); this.hi[at] = m[1]; return at; }
        return this.emit(CHAR, -1, nxt, m);
      }
      case "seq":
        for (let k = node[1].length - 1; k >= 0; k--) nxt = this.comp(node[1][k], nxt);
        return nxt;
      case "alt": {
        const starts = node[1].map((br) => this.comp(br, nxt));
        let cur = starts[starts.length - 1];
        for (let k = starts.length - 2; k >= 0; k--) cur = this.emit(SPLIT, starts[k], cur, null);
        return cur;
      }
      case "rep": {
        const [, inner, lo, hi] = node;
        if (hi === null) {
          const loop = this.emit(SPLIT, -1, nxt, null);
          const body = this.comp(inner, loop);
          this.a[loop] = body;
          let cur = lo >= 1 ? body : loop;
          for (let k = 0; k < Math.max(lo - 1, 0); k++) cur = this.comp(inner, cur);
          return cur;
        }
        let cur = nxt;
        for (let k = 0; k < hi - lo; k++) cur = this.emit(SPLIT, this.comp(inner, cur), nxt, null);
        for (let k = 0; k < lo; k++) cur = this.comp(inner, cur);
        return cur;
      }
    }
  }
  /** Whether the whole value (as code points) matches. Each step walks the epsilon edges once per state, by a generation mark. */
  run(value: number[]): boolean {
    const { kinds, a, b, fn, hi } = this;
    const mark = new Int32Array(kinds.length);
    let gen = 1;
    let active: number[] = [];
    const stack: number[] = [this.start];
    while (stack.length) {
      const s = stack.pop()!;
      if (mark[s] !== gen) {
        mark[s] = gen;
        if (kinds[s] === SPLIT) { stack.push(b[s]); stack.push(a[s]); } else active.push(s);
      }
    }
    for (const c of value) {
      gen++;
      const nxt: number[] = [];
      for (const s of active) {
        const k = kinds[s];
        if (k === LIT) { if (c < a[s] || c > hi[s]) continue; }
        else if (k !== CHAR || !fn[s]!(c)) continue;
        stack.push(b[s]);
        while (stack.length) {
          const t = stack.pop()!;
          if (mark[t] !== gen) {
            mark[t] = gen;
            if (kinds[t] === SPLIT) { stack.push(b[t]); stack.push(a[t]); } else nxt.push(t);
          }
        }
      }
      if (nxt.length === 0) return false;
      active = nxt;
    }
    return active.some((s) => kinds[s] === MATCH);
  }
}

/** The parse tree and its state count; throws Refused. Exported for the test that the parser's count refuses first. */
export function parse(pattern: string): [Node, number] {
  // The length first: a code point is at most two code units, so a pattern over 2 * MAX_PATTERN units is over MAX_PATTERN
  // code points, and the list below stops at MAX_PATTERN + 1; no copy of a huge pattern is made.
  if (pattern.length > 2 * MAX_PATTERN) throw new Refused();
  const cps: number[] = [];
  for (const ch of pattern) {  // an unpaired surrogate is its own code point
    cps.push(ch.codePointAt(0)!);
    if (cps.length > MAX_PATTERN) throw new Refused();
  }
  if (cps.some((c) => c >= 0xd800 && c <= 0xdfff)) throw new Refused();
  const parser = new Parser(cps);
  const [tree, , states] = parser.alt(0);
  if (parser.peek() !== null) throw new Refused();
  return [tree, states];
}

const CACHE = new Map<string, Compiled>();
let held = 0;  // the states the cache holds
/** The states the cache holds, and its entries (for the cache bound test). */
export const cachedStates = (): number => held;
export const cacheEntries = (): Compiled[] => [...CACHE.values()];
/** The compiled pattern; throws Error(constraint_regex_invalid) when it is not an I-Regexp. A miss recompiles. */
export function compile(pattern: string): Compiled {
  const hit = CACHE.get(pattern);
  if (hit !== undefined) { CACHE.delete(pattern); CACHE.set(pattern, hit); return hit; }
  let compiled: Compiled;
  try { compiled = new Compiled(...parse(pattern)); } catch (e) { if (e instanceof Refused) throw new Error(INVALID); throw e; }
  CACHE.set(pattern, compiled);
  held += compiled.states;
  while (CACHE.size > CACHE_SIZE || held > CACHE_STATES) {  // least recently used first
    const [oldest, gone] = CACHE.entries().next().value!;
    CACHE.delete(oldest);
    held -= gone.states;
  }
  return compiled;
}

/** null when pattern is an I-Regexp within the limits, else constraint_regex_invalid. */
export function problem(pattern: string): string | null {
  try { compile(pattern); } catch (e) { if (e instanceof Error && e.message === INVALID) return INVALID; throw e; }
  return null;
}

/** Whether the whole value matches pattern: true or false; null (undecided) when the value holds a lone surrogate or the
 *  work (states times code points) exceeds WORK_BUDGET; false for a value that is not a string. Throws
 *  Error(constraint_regex_invalid) for a pattern that problem refuses. */
export function matches(pattern: string, value: unknown): boolean | null {
  const compiled = compile(pattern);
  if (typeof value !== "string") return false;
  // A code point is at most two code units, so the value holds at least ceil(length / 2) of them: the budget is judged on
  // that bound before the value is scanned or listed (an over-budget answer and a lone surrogate's are both null).
  if (compiled.states * Math.ceil(value.length / 2) > WORK_BUDGET) return null;
  if (!value.isWellFormed()) return null;
  if (compiled.states === 0) return value.length === 0;  // the empty sequence: no list of a value of any length
  const cps = Array.from(value, (ch) => ch.codePointAt(0)!);
  if (compiled.states * cps.length > WORK_BUDGET) return null;
  return compiled.run(cps);
}
