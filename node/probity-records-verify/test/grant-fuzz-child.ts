// The signed-bundle slice of the differential fuzz test (packages/probity-records/tests/test_iregexp_fuzz.py): reads a
// JSON array of call cases {chainB64, argsB64, roots, tool, ctx, at} from stdin and writes, for each, the verdict this
// twin gives: the grant records and the argument bytes are read through jcs-admit (parseReceived, callArgsOf), as
// shared.test.ts reads the grant_calls.json vectors, and a refusal there is the verdict.
import { readFileSync } from "node:fs";
import { callArgsOf, parseReceived, verifyGrantAllow } from "../src/verify.ts";

const cases: any[] = JSON.parse(readFileSync(0, "utf8"));
const out = cases.map((c) => {
  try {
    const chain = c.chainB64.map((t: string) => parseReceived(Buffer.from(t, "base64")));
    const args = callArgsOf({ argsB64: c.argsB64 })[1];
    const { decision, reason } = verifyGrantAllow(chain, c.tool, args, c.at, new Set(c.roots), c.ctx);
    return { decision, reason };
  } catch (e) { return { refused: (e as Error).message }; }
});
process.stdout.write(JSON.stringify(out));
