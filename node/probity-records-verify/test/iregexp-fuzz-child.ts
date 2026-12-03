// The differential fuzz test's Node side (packages/probity-records/tests/test_iregexp_fuzz.py): reads a JSON array of
// {regex, value} from stdin and writes, for each, the problem code and the match result of this twin.
import { readFileSync } from "node:fs";
import { matches, problem } from "../src/iregexp.ts";

const batch: { regex: string; value: string }[] = JSON.parse(readFileSync(0, "utf8"));
const out = batch.map(({ regex, value }) => {
  const found = problem(regex);
  return found !== null ? { problem: found, matches: null } : { problem: null, matches: matches(regex, value) };
});
process.stdout.write(JSON.stringify(out));
