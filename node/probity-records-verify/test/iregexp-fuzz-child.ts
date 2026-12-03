// The differential fuzz test's Node side (packages/probity-records/tests/test_iregexp_fuzz.py): reads a JSON array of
// {regex, value} from stdin and writes, for each, the problem code, the state count and the match result of this twin.
import { readFileSync } from "node:fs";
import { compile, matches, problem } from "../src/iregexp.ts";

const batch: { regex: string; value: string }[] = JSON.parse(readFileSync(0, "utf8"));
const out = batch.map(({ regex, value }) => {
  const found = problem(regex);
  return found !== null ? { problem: found, states: null, matches: null }
    : { problem: null, states: compile(regex).states, matches: matches(regex, value) };
});
process.stdout.write(JSON.stringify(out));
