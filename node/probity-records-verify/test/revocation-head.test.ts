// The twin's reader of the signed revocation head and of the pinned chain, held to the Python reader's verdicts by the
// shared vectors revocation_head.json, revocation.json and revocation_query.json.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  applyRevocationList,
  headDigest,
  HEAD_OUTCOMES,
  HEAD_REFUSAL_CODES,
  newRevocationState,
  revocationCurrencyAt,
  revocationSummary,
  revoked,
  REVOCATION_LIST,
  verifyRevocationHead,
} from "../src/revocation.ts";
import { canonicalBytes, sha256Hex, verifyJournal } from "../src/verify.ts";

type J = any; // eslint-disable-line @typescript-eslint/no-explicit-any

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
const load = (name: string): J[] => JSON.parse(readFileSync(new URL(name, dir), "utf8"));

function fold(roots: string[], listId: string, lists: J[]): J {
  let state = newRevocationState(roots, listId);
  for (const signed of lists) state = applyRevocationList(state, signed);
  return state;
}

test("revocation_head_vectors_give_the_python_verdict", () => {
  const outcomes = new Set<string>(), codes = new Set<string | null>();
  for (const v of load("revocation_head.json")) {
    const state = fold(v.roots, v.listId, v.lists);
    const presented = "headBytes" in v ? new Uint8Array(Buffer.from(v.headBytes, "base64")) : v.head;
    const got = revocationCurrencyAt(state, presented, BigInt(v.nowNs), v.windowS ?? undefined);
    assert.deepEqual({ currency: got.outcome, code: got.code }, v.expected, `${v.id} ${v.description}`);
    outcomes.add(got.outcome);
    codes.add(got.code);
    if ("head" in v && got.outcome !== "unverified") {
      assert.equal(headDigest(v.head), "sha256:" + sha256Hex(canonicalBytes(v.head.body)), v.id);
      assert.deepEqual(verifyRevocationHead(v.head, state.roots), v.head.body, v.id);
    }
  }
  assert.deepEqual([...outcomes].sort(), [...HEAD_OUTCOMES].sort());
  assert.deepEqual(new Set(codes), new Set([null, ...HEAD_REFUSAL_CODES]));
});

test("pinned_list_and_query_vectors_give_the_python_verdict", () => {
  const ids = new Set<string>();
  for (const v of load("revocation.json")) {
    ids.add(v.id);
    let state = newRevocationState(v.roots, v.listId);
    let got: J = null;
    for (const [index, signed] of v.lists.entries()) {
      try {
        state = applyRevocationList(state, signed);
      } catch (e) {
        got = { index, refused: (e as Error).message.split(":")[0] };
        break;
      }
    }
    assert.deepEqual(got ?? { state: revocationSummary(state) }, v.expected, `${v.id} ${v.description}`);
  }
  assert.ok(ids.has("RL53") && ids.has("RL54"));
  for (const v of load("revocation_query.json")) {
    const state = fold(v.roots, v.listId, v.lists);
    let got: J;
    try {
      got = { revoked: revoked(state, v.query.kind, v.query.id) };
    } catch (e) {
      got = { refused: (e as Error).message.split(":")[0] };
    }
    assert.deepEqual(got, v.expected, `${v.id} ${v.description}`);
  }
});

test("a_fresh_state_refuses_a_first_list_of_another_chain", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const rootId = sha256Hex(raw);
  const body = { entries: [], issuedAt: "2026-06-01T00:00:00Z", issuerKey: raw.toString("base64"),
    listId: "probity-revocations-test", previous: null, seq: 1, type: REVOCATION_LIST };
  const signed = { body, sig: sign(null, Buffer.concat([Buffer.from("probity-revocation-v1\u0000", "latin1"),
    canonicalBytes(body)]), privateKey).toString("base64") };
  for (const pin of ["probity-revocations", "Probity-Revocations-Test", "PROBITY-REVOCATIONS-TEST"]) {
    assert.throws(() => applyRevocationList(newRevocationState([rootId], pin), signed), /^Error: revocation_list_other_chain$/);
  }
  assert.equal(applyRevocationList(newRevocationState([rootId], "probity-revocations-test"), signed).seq, 1);
  // @ts-expect-error: the pin is required, and a caller that omits it is refused at run time too
  assert.throws(() => newRevocationState([rootId]), TypeError);
  for (const bad of [null, undefined, "", " probity-revocations", "probity\trevocations", 7]) {
    assert.throws(() => newRevocationState([rootId], bad as unknown as string), TypeError, String(bad));
  }
});

test("a_trust_document_without_a_list_id_is_refused_before_any_line", () => {
  const withLists = load("authority.json").find((c: J) => c.trust.revocations !== undefined);
  assert.ok(withLists);
  const pems: string[] = withLists.trust.recordSigners;
  // the unspoiled document is read: its one line is judged, and no refusal of the document is thrown
  assert.doesNotThrow(() => verifyJournal(["not a journal line"], pems, null, JSON.parse(JSON.stringify(withLists.trust))));
  for (const spoiled of ["absent", null, "rl ", "", 7]) {
    const trust = JSON.parse(JSON.stringify(withLists.trust));
    if (spoiled === "absent") delete trust.revocations.listId;
    else trust.revocations.listId = spoiled;
    assert.throws(() => verifyJournal(["not a journal line"], pems, null, trust),
      (e: unknown) => e instanceof TypeError && /^revocations\.listId is required/.test(e.message), String(spoiled));
  }
});
