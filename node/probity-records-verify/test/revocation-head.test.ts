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
  MAX_HEAD_BYTES,
  newRevocationState,
  parseRevocationHead,
  revocationCurrencyAt,
  revocationSummary,
  revoked,
  REVOCATION_LIST,
  verifyRevocationHead,
} from "../src/revocation.ts";
import { canonicalBytes, parsePy, sha256Hex, verifyJournal } from "../src/verify.ts";

type J = any; // eslint-disable-line @typescript-eslint/no-explicit-any

const dir = new URL("../../../packages/probity-records/vectors/shared/", import.meta.url);
// parsePy keeps a float spelling of an integer (2.0, 2e0) where JSON.parse folds it, as a received document is read.
const load = (name: string): J[] => parsePy(readFileSync(new URL(name, dir), "utf8"));

function fold(roots: string[], listId: string, lists: J[]): J {
  let state = newRevocationState(roots, listId);
  for (const signed of lists) state = applyRevocationList(state, signed);
  return state;
}

/** The verdict a row states for a reader: its currency and code, or the refusal of a window the reader will not take. */
function judge(v: J): J {
  const state = fold(v.roots, v.listId, v.lists);
  const presented = "headBytes" in v ? new Uint8Array(Buffer.from(v.headBytes, "base64")) : v.head;
  try {
    const got = revocationCurrencyAt(state, presented, BigInt(v.nowNs), v.windowS ?? undefined);
    return { code: got.code, currency: got.outcome };
  } catch (e) {
    if (e instanceof RangeError) return { refused: "window_s_out_of_range" };
    if (e instanceof TypeError) return { refused: "window_s_not_an_exact_integer" };
    throw e;
  }
}

/** The digest a record names as the head it was judged under, where the head reads and verifies; else null. */
function recomputedDigest(v: J): string | null {
  const state = fold(v.roots, v.listId, v.lists);
  const presented = "headBytes" in v ? new Uint8Array(Buffer.from(v.headBytes, "base64")) : v.head;
  try {
    verifyRevocationHead(presented, state.roots);
  } catch {
    return null;
  }
  return headDigest(presented instanceof Uint8Array ? parseRevocationHead(presented) : presented);
}

test("revocation_head_vectors_give_the_python_verdict", () => {
  const outcomes = new Set<string>(), codes = new Set<string | null>();
  for (const v of load("revocation_head.json")) {
    const got = judge(v);
    assert.deepEqual(got, v.expected, `${v.id} ${v.description}`);
    if ("refused" in v.expected) {
      assert.ok(!("headDigest" in v), v.id);
      continue;
    }
    outcomes.add(got.currency);
    codes.add(got.code);
    // the digest is the Python reader's, recomputed here from the head's bytes: present exactly when the head verifies
    assert.equal(recomputedDigest(v), v.headDigest ?? null, `${v.id} head digest`);
    if ("head" in v && v.headDigest !== undefined) {
      const state = fold(v.roots, v.listId, v.lists);
      assert.deepEqual(verifyRevocationHead(v.head, state.roots), v.head.body, v.id);
    }
  }
  assert.deepEqual([...outcomes].sort(), [...HEAD_OUTCOMES].sort());
  assert.deepEqual(new Set(codes), new Set([null, ...HEAD_REFUSAL_CODES]));
});

test("every_order_step_and_refusal_row_gives_the_python_verdict", () => {
  const rows = new Map<string, J>(load("revocation_head.json").map((v: J) => [v.id, v]));
  const ids = ["RH22", ...Array.from({ length: 40 }, (_, i) => `RH${25 + i}`)];
  for (const id of ids) {
    const v = rows.get(id);
    assert.ok(v, `${id} is a row`);
    assert.deepEqual(judge(v), v.expected, `${id} ${v.description}`);
  }
  // a head signed for 60 s ends at its own nextUpdate under the default reader window: the row and the one before it
  const [ends, before] = [rows.get("RH25"), rows.get("RH26")];
  assert.equal(BigInt(ends.nowNs), BigInt(before.nowNs) + 1n);
  assert.equal("windowS" in ends || "windowS" in before, false);
  assert.deepEqual([judge(ends).currency, judge(before).currency], ["expired", "current"]);
  // a reader's 60 s window ends a head signed for 300 s at issuedAt + 60 s: the boundary row and the one before it
  const [cut, justBefore] = [rows.get("RH22"), rows.get("RH57")];
  assert.equal(BigInt(cut.nowNs), BigInt(justBefore.nowNs) + 1n);
  assert.deepEqual([cut.windowS, justBefore.windowS], [60, 60]);
  assert.deepEqual(cut.head, justBefore.head);
  assert.deepEqual([judge(cut).currency, judge(justBefore).currency], ["expired", "current"]);
  // every string spelling of a signature that is not its canonical base64 is the signature's failure
  for (const id of ["RH42", "RH43", "RH44", "RH45", "RH58", "RH59", "RH60", "RH61", "RH62", "RH63", "RH64"]) {
    assert.equal(typeof rows.get(id).head.sig, "string", id);
    assert.equal(judge(rows.get(id)).code, "revocation_head_signature_unverified", id);
  }
  // each decision of the one order is a row: a failing step is never the one a later step would have given
  assert.equal(judge(rows.get("RH38")).code, "revocation_head_signer_not_a_root");
  assert.equal(judge(rows.get("RH41")).code, "revocation_head_signature_unverified");
  // the byte cap is exactly 4096 bytes
  const sizes = ["RH49", "RH50"].map((id) => Buffer.from(rows.get(id).headBytes, "base64").length);
  assert.deepEqual(sizes, [MAX_HEAD_BYTES, MAX_HEAD_BYTES + 1]);
});

const FLOAT_SPELLINGS = ["2.0", "2e0", "2E0", "2.0e0", "0.2e1", "20e-1", "2.00", "2E+0"];

test("a_float_spelled_seq_in_head_or_list_bytes_is_shape_in_both_readers", () => {
  const row = load("revocation_head.json").find((v: J) => v.id === "RH01");
  const state = fold(row.roots, row.listId, row.lists);
  const now = BigInt(row.nowNs);
  const compact = canonicalBytes(row.head).toString("utf8");
  assert.ok(compact.includes('"seq":2,'));
  const read = (text: string) => revocationCurrencyAt(state, new Uint8Array(Buffer.from(text, "utf8")), now);
  assert.deepEqual(read(compact), { outcome: "current", code: null });
  for (const spelling of FLOAT_SPELLINGS) {
    const spelled = compact.replace('"seq":2,', `"seq":${spelling},`);
    // JCS prints each of them 2, so the root's signature holds: the refusal is the shape
    assert.deepEqual(read(spelled), { outcome: "unverified", code: "revocation_head_shape" }, spelling);
    assert.throws(() => parseRevocationHead(new Uint8Array(Buffer.from(spelled, "utf8"))), /^Error: revocation_head_shape:/, spelling);
  }
  // the same in a list: a first and a later list, read as received documents are
  const lists = load("revocation.json").find((v: J) => v.id === "RL02").lists;
  const roots: string[] = load("revocation.json").find((v: J) => v.id === "RL02").roots;
  const listId: string = load("revocation.json").find((v: J) => v.id === "RL02").listId;
  const first = newRevocationState(roots, listId);
  const spell = (list: J, seq: number, spelling: string): J =>
    parsePy(canonicalBytes(list).toString("utf8").replace(`"seq":${seq},`, `"seq":${spelling},`));
  for (const spelling of ["1.0", "1e0"]) {
    assert.throws(() => applyRevocationList(first, spell(lists[0], 1, spelling)), /^Error: revocation_list_shape:/, spelling);
  }
  const one = applyRevocationList(first, lists[0]);
  for (const spelling of FLOAT_SPELLINGS) {
    assert.throws(() => applyRevocationList(one, spell(lists[1], 2, spelling)), /^Error: revocation_list_shape:/, spelling);
  }
  assert.equal(applyRevocationList(one, spell(lists[1], 2, "2")).seq, 2);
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
