// Reads [{id, expr}] on stdin and prints the TypeScript verifier's answer (celHolds, every variable null) to each, as JSON
// by id. packages/probity-records/scripts/make_cel_conformance_vectors.py runs it to record the twin's answers.
import { readFileSync } from "node:fs";
import { celHolds } from "../src/verify.ts";

const asked: Array<{ id: string; expr: string }> = JSON.parse(readFileSync(0, "utf8"));
const answers: Record<string, boolean> = {};
for (const c of asked) answers[c.id] = celHolds(c.expr, {});
process.stdout.write(JSON.stringify(answers));
