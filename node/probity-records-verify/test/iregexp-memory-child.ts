// The memory test's child (test/iregexp.test.ts): runs under a 400 MB heap limit, where a code point array of a 100 MB
// input (about 800 MB) cannot be built, and prints each answer of the limits as JSON.
import { matches, problem } from "../src/iregexp.ts";

const N = 100_000_000;
const big = "a".repeat(N);
const bad = "a".repeat(N - 1) + "\ud800";
const out: Record<string, unknown> = {};
const attempt = (key: string, call: () => unknown): void => {
  try { out[key] = call(); } catch (e) { out[key] = e instanceof Error ? `Error ${e.message}` : "thrown"; }
};
attempt("problemOfAHugePattern", () => problem(big));
attempt("matchesWithAHugePattern", () => matches(big, "a"));
attempt("starOverAHugeValue", () => matches("a*", big));
attempt("emptyOverAHugeValue", () => matches("", big));
attempt("emptyOverAHugeValueWithALoneSurrogate", () => matches("", bad));
process.stdout.write(JSON.stringify(out));
