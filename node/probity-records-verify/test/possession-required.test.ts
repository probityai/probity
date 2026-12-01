// An allow under a grant rests on a proof of possession of the key the grant's cnf names (authority._check_grant).
// A record that leaves the possession member out is a bearer presentation, refused for either cnf method; the
// shared vectors GV16 (DPoP) and GV17 (mTLS) carry such records, GV18 the mTLS record that holds.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyJournal } from "../src/verify.ts";

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const grants: any[] = JSON.parse(readFileSync(new URL("grants.json", dir), "utf8"));
const vector = (id: string) => {
  const v = grants.find((g) => g.id === id);
  assert.ok(v, `vector ${id} is in grants.json`);
  return v;
};

for (const [id, method] of [["GV16", "dpop"], ["GV17", "mtls"]] as const) {
  test(`${id}: an allow with no ${method} possession record is refused`, () => {
    const v = vector(id);
    const got = verifyJournal(v.journal, v.keys, v.checkpoint, v.trust);
    assert.equal(got.verdict, "FAIL");
    assert.ok(got.failures.includes("line_1:possession_record_missing"), JSON.stringify(got.failures));
  });
}

test("GV18: an allow whose mTLS possession record names the grant's certificate holds", () => {
  const v = vector("GV18");
  const got = verifyJournal(v.journal, v.keys, v.checkpoint, v.trust);
  assert.ok(!got.failures.some((f: string) => f.startsWith("line_1:")), JSON.stringify(got.failures));
});
