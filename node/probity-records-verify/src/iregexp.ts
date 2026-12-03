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
// refused; at most MAX_POSITIONS expanded positions. A lone surrogate in the pattern is refused. matches answers null
// (undecided, never false) when the value holds a lone surrogate or positions times the value's code points exceeds
// WORK_BUDGET, so not never turns a refusal to decide into an admit.
import { IREGEXP_CATEGORIES } from "./iregexp-categories.ts";

export const MAX_PATTERN = 1024;
export const MAX_DEPTH = 32;
export const MAX_QUANT_DIGITS = 4;
export const MAX_QUANT = 1000;
export const MAX_POSITIONS = 4096;
export const WORK_BUDGET = 1 << 18;
export const CACHE_SIZE = 256;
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
const NOT_CC = new Set([..."-[\\]"].map(cp));
const ESC = new Map<number, number>([..."()*+-.?[\\]^{|}"].map((c): [number, number] => [cp(c), cp(c)]));
ESC.set(cp("n"), 10); ESC.set(cp("r"), 13); ESC.set(cp("t"), 9);

class Refused extends Error {}

type Cat = [string[], boolean];
type Matcher = ((c: number) => boolean) | [number, number];
type Node = ["m", Matcher] | ["seq", Node[]] | ["alt", Node[]] | ["rep", Node, number, number | null];

const TABLE: Record<string, [number[], number[]]> = Object.fromEntries(
  Object.entries(IREGEXP_CATEGORIES).map(([k, v]): [string, [number[], number[]]] => [k, [v.map((r) => r[0]), v.map((r) => r[1])]]),
);
function inCategory(names: string[], c: number): boolean {
  for (const name of names) {
    const [starts, ends] = TABLE[name];
    let lo = 0, hi = starts.length - 1, i = -1;  // the last range that starts at or before c
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (starts[mid] <= c) { i = mid; lo = mid + 1; } else hi = mid - 1; }
    if (i >= 0 && c <= ends[i]) return true;
  }
  return false;
}
function matcher(neg: boolean, ranges: [number, number][], cats: Cat[]): Matcher {
  if (cats.length === 0 && ranges.length === 1 && !neg) return ranges[0];
  return (c) => (ranges.some(([lo, hi]) => lo <= c && c <= hi) || cats.some(([n, flip]) => inCategory(n, c) !== flip)) !== neg;
}
const dot = (c: number): boolean => c !== 10 && c !== 13;

class Parser {
  i = 0;
  cps: number[];
  constructor(cps: number[]) { this.cps = cps; }
  peek(ahead = 0): number | null { const j = this.i + ahead; return j < this.cps.length ? this.cps[j] : null; }
  alt(depth: number): [Node, number] {
    const branches: Node[] = [];
    let total = 0;
    for (;;) {
      const [node, pos] = this.seq(depth);
      branches.push(node);
      total += pos;
      if (total > MAX_POSITIONS) throw new Refused();
      if (this.peek() !== cp("|")) return [["alt", branches], total];
      this.i++;
    }
  }
  seq(depth: number): [Node, number] {
    const items: Node[] = [];
    let total = 0;
    for (;;) {
      const c = this.peek();
      if (c === null || c === cp("|") || c === cp(")")) break;
      const [node, pos] = this.piece(depth);
      items.push(node);
      total += pos;
      if (total > MAX_POSITIONS) throw new Refused();
    }
    return [["seq", items], total];
  }
  piece(depth: number): [Node, number] {
    const [node, pos] = this.atom(depth);
    const c = this.peek();
    let lo: number, hi: number | null, cost: number;
    if (c === cp("*") || c === cp("+") || c === cp("?")) {
      this.i++;
      [lo, hi] = c === cp("*") ? [0, null] : c === cp("+") ? [1, null] : [0, 1];
      cost = pos + 1;
    } else if (c === cp("{")) {
      this.i++;
      [lo, hi] = this.quantity();
      cost = pos * (hi === null ? lo + 1 : hi);
    } else return [node, pos];
    if (cost > MAX_POSITIONS) throw new Refused();
    return [["rep", node, lo, hi], cost];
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
  atom(depth: number): [Node, number] {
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
    if (c === cp(".")) { this.i++; return [["m", dot], 1]; }
    if (c === cp("[")) { this.i++; return [["m", this.charClass()], 1]; }
    if (c === cp("\\")) {
      const n = this.peek(1);
      if (n === cp("p") || n === cp("P")) return [["m", matcher(false, [], [this.catEsc()])], 1];
      const e = this.singleEsc();
      return [["m", matcher(false, [[e, e]], [])], 1];
    }
    if (NOT_NORMAL.has(c)) throw new Refused();
    this.i++;
    return [["m", matcher(false, [[c, c]], [])], 1];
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

/** A pattern's NFA: parallel arrays of state kind, first and second successor, class matcher, and literal upper bound. */
class Compiled {
  kinds: number[] = []; a: number[] = []; b: number[] = []; fn: (((c: number) => boolean) | null)[] = []; hi: number[] = [];
  start: number;
  positions: number;
  constructor(tree: Node, positions: number) {
    this.positions = positions;
    const accept = this.emit(MATCH, -1, -1, null);
    this.start = this.comp(tree, accept);
  }
  emit(kind: number, a: number, b: number, fn: ((c: number) => boolean) | null): number {
    this.kinds.push(kind); this.a.push(a); this.b.push(b); this.fn.push(fn); this.hi.push(-1);
    return this.kinds.length - 1;
  }
  comp(node: Node, nxt: number): number {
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

function parse(pattern: string): [Node, number] {
  const cps = Array.from(pattern, (ch) => ch.codePointAt(0)!);  // an unpaired surrogate is its own code point
  if (cps.some((c) => c >= 0xd800 && c <= 0xdfff) || cps.length > MAX_PATTERN) throw new Refused();
  const parser = new Parser(cps);
  const r = parser.alt(0);
  if (parser.peek() !== null) throw new Refused();
  return r;
}

const CACHE = new Map<string, Compiled>();
/** The compiled pattern; throws Error(constraint_regex_invalid) when it is not an I-Regexp. A miss recompiles. */
function compile(pattern: string): Compiled {
  const hit = CACHE.get(pattern);
  if (hit !== undefined) { CACHE.delete(pattern); CACHE.set(pattern, hit); return hit; }
  let parsed: [Node, number];
  try { parsed = parse(pattern); } catch (e) { if (e instanceof Refused) throw new Error(INVALID); throw e; }
  const compiled = new Compiled(parsed[0], parsed[1]);
  CACHE.set(pattern, compiled);
  if (CACHE.size > CACHE_SIZE) CACHE.delete(CACHE.keys().next().value!);
  return compiled;
}

/** null when pattern is an I-Regexp within the limits, else constraint_regex_invalid. */
export function problem(pattern: string): string | null {
  try { compile(pattern); } catch (e) { if (e instanceof Error && e.message === INVALID) return INVALID; throw e; }
  return null;
}

/** Whether the whole value matches pattern: true or false; null (undecided) when the value holds a lone surrogate or the
 *  work (positions times code points) exceeds WORK_BUDGET; false for a value that is not a string. Throws
 *  Error(constraint_regex_invalid) for a pattern that problem refuses. */
export function matches(pattern: string, value: unknown): boolean | null {
  const compiled = compile(pattern);
  if (typeof value !== "string") return false;
  if (!value.isWellFormed()) return null;
  const cps = Array.from(value, (ch) => ch.codePointAt(0)!);
  if (compiled.positions * cps.length > WORK_BUDGET) return null;
  return compiled.run(cps);
}
