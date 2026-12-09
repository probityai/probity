// Reader of the one signed revocation list, the TypeScript twin of probity_records.revocation.
//
// The format, the order of checks and the ten refusal codes are the Python reader's; the shared vectors
// (packages/probity-records/vectors/shared/revocation.json) hold the two to the same verdict. A refused list
// throws an Error whose message is the code, `<code>` or `<code>:<detail>`, and leaves the state unchanged.
// Each list is a delta: its entries are only the subjects it newly revokes, the state is the union of the chain's
// lists, and a list naming a subject an earlier list revoked is refused (revocation_entry_repeated). Applying a list
// costs what the delta holds, not what the chain has revoked: a state's entries are a read-only view of a store shared
// along one chain, and only the state at the store's tip extends it.
// An identity provider's token-signing key is kind "idp-key", named by its RFC 7638 thumbprint, never kind "key".

import { identifier, sameIdentifier } from "./identifiers.ts";
import { canonicalBytes, edOk, isFloat, parseReceived, rawKey, sha256Hex, ts, unb64 } from "./verify.ts";

type J = any; // eslint-disable-line @typescript-eslint/no-explicit-any

const REVOCATION_DOMAIN = Buffer.from("probity-revocation-v1\u0000", "latin1");
export const REVOCATION_LIST = identifier("agent-evidence-vectors/predicate/v2/revocation-list");
/** Every subject kind a list names. A digest kind's id is 64 lowercase hex, an idp-key id an RFC 7638 thumbprint, the rest identifiers. */
export const REVOCATION_KINDS = ["agent", "build", "grant", "idp-key", "key", "permit", "sponsor", "stream"] as const;
/** Every refusal applyRevocationList reports, in the order it checks them. */
export const REFUSAL_CODES = [
  "revocation_list_shape",
  "revocation_list_signer_not_a_root",
  "revocation_list_signature_unverified",
  "revocation_list_other_chain",
  "revocation_list_rollback",
  "revocation_list_gap",
  "revocation_list_previous_mismatch",
  "revocation_list_time_reversed",
  "revocation_entry_from_future",
  "revocation_entry_repeated",
] as const;

const BODY_MEMBERS = ["entries", "issuedAt", "issuerKey", "listId", "previous", "seq", "type"];
const ENTRY_REQUIRED = ["kind", "id", "revokedAt"];
const ENTRY_OPTIONAL = ["reason", "successor"];
const IDENTIFIER = /^[\x21-\x7e]{1,512}$/;
const HEX64 = /^[0-9a-f]{64}$/;
// A SHA-256 thumbprint in base64url without padding: 43 digits, the last carrying two zero bits (one spelling per key).
const THUMBPRINT = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const ID_FORMS: ReadonlyMap<string, RegExp> = new Map([["grant", HEX64], ["key", HEX64], ["permit", HEX64], ["idp-key", THUMBPRINT]]);
const LIST_DIGEST = /^sha256:[0-9a-f]{64}$/;
const TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;

const isObj = (v: J): boolean => v !== null && typeof v === "object" && !Array.isArray(v);
const shape = (why: string): Error => new Error(`revocation_list_shape:${why}`);
const sameMembers = (v: J, names: string[]): boolean => {
  const keys = Object.keys(v).sort();
  return keys.length === names.length && keys.every((k, i) => k === names[i]);
};

/** The verifier's side: pinned roots and the list in force (none: seq 0, nothing revoked). Never mutated. */
export interface RevocationState {
  readonly roots: ReadonlySet<string>;
  /** The one chain this reader follows, from its configuration. */
  readonly listId: string;
  readonly seq: number;
  readonly head: string | null;
  readonly issuedAt: string | null;
  /** Every entry the chain published up to seq, keyed `kind` NUL `id`. */
  readonly entries: ReadonlyMap<string, J>;
}

/** The entries of one chain, each key with the seq of the list that added it, in the order they were added. */
interface ChainStore {
  added: Map<string, { seq: number; entry: J }>;
  order: string[];
  tip: number;
}

/** A read-only view of a chain store as of one seq: the keys some list at or before seq added. */
class EntriesView {
  store: ChainStore;
  seq: number;
  size: number;

  constructor(store: ChainStore, seq: number, size: number) {
    this.store = store;
    this.seq = seq;
    this.size = size;
  }

  /** A view of a store of its own holding `entries` as of `seq` (a copy). */
  static of(entries: ReadonlyMap<string, J>, seq: number): EntriesView {
    const store: ChainStore = { added: new Map(), order: [], tip: seq };
    for (const [key, entry] of entries) {
      store.added.set(key, { seq, entry });
      store.order.push(key);
    }
    return new EntriesView(store, seq, store.order.length);
  }

  get(key: string): J {
    const held = this.store.added.get(key);
    return held !== undefined && held.seq <= this.seq ? held.entry : undefined;
  }

  has(key: string): boolean {
    const held = this.store.added.get(key);
    return held !== undefined && held.seq <= this.seq;
  }

  keys(): IterableIterator<string> {
    return this.store.order.slice(0, this.size)[Symbol.iterator]();
  }

  values(): IterableIterator<J> {
    return this.store.order.slice(0, this.size).map((key) => this.store.added.get(key)!.entry)[Symbol.iterator]();
  }

  entries(): IterableIterator<[string, J]> {
    return this.store.order.slice(0, this.size).map((key): [string, J] => [key, this.store.added.get(key)!.entry])[Symbol.iterator]();
  }

  [Symbol.iterator](): IterableIterator<[string, J]> {
    return this.entries();
  }

  forEach(fn: (value: J, key: string, map: ReadonlyMap<string, J>) => void, thisArg?: unknown): void {
    for (const [key, value] of this.entries()) fn.call(thisArg, value, key, this as unknown as ReadonlyMap<string, J>);
  }

  /** The view as of `seq` holding this view's keys and `delta`'s: in place at the store's tip, else on a copy. */
  extended(seq: number, delta: Map<string, J>): EntriesView {
    if (this.store.tip === this.seq) {
      for (const [key, entry] of delta) {
        this.store.added.set(key, { seq, entry });
        this.store.order.push(key);
      }
      this.store.tip = seq;
      return new EntriesView(this.store, seq, this.store.order.length);
    }
    const branch = EntriesView.of(this as unknown as ReadonlyMap<string, J>, this.seq);
    return branch.extended(seq, delta);
  }
}

const asMap = (view: EntriesView): ReadonlyMap<string, J> => view as unknown as ReadonlyMap<string, J>;

/** The state's entries as a view this reader can extend (a plain map is copied once). */
const viewOf = (state: RevocationState): EntriesView =>
  state.entries instanceof EntriesView && state.entries.seq === state.seq ? state.entries : EntriesView.of(state.entries, state.seq);

/** The chain id a reader pins, held to a list's own listId form: 1 to 512 printable ASCII characters, no space. */
export function checkListId(listId: unknown): string {
  if (typeof listId !== "string" || !IDENTIFIER.test(listId)) {
    throw new TypeError("listId is required: the listId of the one chain this reader follows, 1 to 512 printable ASCII characters with no space");
  }
  return listId;
}

/** A reader of the one chain `listId` under `rootKeyIds`: a list of any other chain is refused, the first one included. */
export function newRevocationState(rootKeyIds: Iterable<string>, listId: string): RevocationState {
  return { roots: new Set(rootKeyIds), listId: checkListId(listId), seq: 0, head: null, issuedAt: null, entries: asMap(EntriesView.of(new Map(), 0)) };
}

/** The digest a list's successor names as `previous` and a permit names as the list it was minted under. */
export function listDigest(body: J): string {
  return "sha256:" + sha256Hex(canonicalBytes(body));
}

/** The instant a TIME match names, or null when it names no real calendar instant. */
function utcInstant(m: RegExpExecArray): Date | null {
  const [year, month, day, hour, minute, second] = m.slice(1).map(Number);
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day);
  at.setUTCHours(hour, minute, second, 0);
  const real = year >= 1 && at.getUTCFullYear() === year && at.getUTCMonth() === month - 1 && at.getUTCDate() === day
    && at.getUTCHours() === hour && at.getUTCMinutes() === minute && at.getUTCSeconds() === second;
  return real ? at : null;
}

function checkTime(value: J, what: string): string {
  const m = typeof value === "string" ? TIME.exec(value) : null;
  if (!m) throw shape(`${what}_not_a_utc_second`);
  if (utcInstant(m) === null) throw shape(`${what}_not_a_calendar_instant`);
  return value;
}

/** The 32 raw bytes of a padded canonical base64 Ed25519 key, or a shape refusal. */
function rawKeyBytes(value: J, what: string): Buffer {
  let raw: Buffer;
  try { raw = unb64(value); } catch { throw shape(`${what}_not_base64`); }
  if (raw.length !== 32) throw shape(`${what}_not_an_ed25519_key`);
  return raw;
}

function checkEntry(entry: J): [string, string] {
  if (!isObj(entry)) throw shape("entry_not_an_object");
  const members = Object.keys(entry);
  if (!ENTRY_REQUIRED.every((k) => members.includes(k)) || !members.every((k) => ENTRY_REQUIRED.includes(k) || ENTRY_OPTIONAL.includes(k))) {
    throw shape("entry_members");
  }
  const { kind, id } = entry;
  if (!(REVOCATION_KINDS as readonly string[]).includes(kind)) throw shape("entry_kind_unknown");
  const pattern = ID_FORMS.get(kind) ?? IDENTIFIER;
  if (typeof id !== "string" || !pattern.test(id)) throw shape(`entry_id_form:${kind}`);
  checkTime(entry.revokedAt, "revokedAt");
  if ("reason" in entry && typeof entry.reason !== "string") throw shape("entry_reason_not_text");
  if ("successor" in entry) {
    if (kind !== "key") throw shape("successor_on_non_key_entry");
    rawKeyBytes(entry.successor, "successor");
  }
  return [kind, id];
}

/** Throw revocation_list_shape unless body is exactly the format (signature and order against a chain not checked). */
function checkBody(body: J): void {
  if (!isObj(body) || !sameMembers(body, BODY_MEMBERS)) throw shape("body_members");
  if (!sameIdentifier(body.type, REVOCATION_LIST)) throw shape("type");
  if (typeof body.listId !== "string" || !IDENTIFIER.test(body.listId)) throw shape("list_id_form");
  const { seq, previous } = body;
  // a seq spelled as a float (2.0, 2e0) is no integer, though JCS prints it 2 and the signature holds: Python refuses it too
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || isFloat(body, "seq", seq) || seq < 1) throw shape("seq_not_a_positive_exact_integer");
  if ((seq === 1) !== (previous === null) || (previous !== null && !(typeof previous === "string" && LIST_DIGEST.test(previous)))) {
    throw shape("previous_form");
  }
  checkTime(body.issuedAt, "issuedAt");
  rawKeyBytes(body.issuerKey, "issuerKey");
  if (!Array.isArray(body.entries)) throw shape("entries_not_a_list");
  const order = body.entries.map(checkEntry);
  for (let i = 1; i < order.length; i++) {
    const [ak, ai] = order[i - 1];
    const [bk, bi] = order[i];
    if (ak > bk || (ak === bk && ai >= bi)) throw shape("entries_not_strictly_ascending");
  }
}

function signatureHolds(issuerKey: Buffer, sig: J, body: J): boolean {
  try {
    const raw = unb64(sig);
    if (raw.length !== 64) return false;
    return edOk(rawKey(issuerKey), Buffer.concat([REVOCATION_DOMAIN, canonicalBytes(body)]), raw);
  } catch {
    return false;
  }
}

/** The state with `signed` as the list in force, or an Error whose message is the refusal code (state unchanged). */
export function applyRevocationList(state: RevocationState, signed: J): RevocationState {
  if (!isObj(signed) || !sameMembers(signed, ["body", "sig"])) throw shape("signed_list_members");
  const body = signed.body;
  checkBody(body);
  const issuerKey = rawKeyBytes(body.issuerKey, "issuerKey");
  if (!state.roots.has(sha256Hex(issuerKey))) throw new Error("revocation_list_signer_not_a_root");
  if (!signatureHolds(issuerKey, signed.sig, body)) throw new Error("revocation_list_signature_unverified");
  const seq: number = body.seq;
  if (body.listId !== state.listId) throw new Error("revocation_list_other_chain");
  if (seq <= state.seq) throw new Error(`revocation_list_rollback:${seq}<=${state.seq}`);
  if (seq > state.seq + 1) throw new Error(`revocation_list_gap:${seq}>${state.seq + 1}`);
  if (body.previous !== state.head) throw new Error("revocation_list_previous_mismatch");
  if (state.issuedAt !== null && body.issuedAt < state.issuedAt) throw new Error("revocation_list_time_reversed");
  const delta = new Map<string, J>(body.entries.map((e: J): [string, J] => [`${e.kind}\u0000${e.id}`, e]));
  for (const e of delta.values()) if (e.revokedAt > body.issuedAt) throw new Error("revocation_entry_from_future");
  const held = state.entries;
  for (const e of delta.values()) {
    if (held.has(`${e.kind}\u0000${e.id}`)) throw new Error(`revocation_entry_repeated:${e.kind}:${e.id.slice(0, 12)}`);
  }
  // A revoked key is never a root, whatever the order of the entries and whichever list revoked it: the successors of
  // the roots this list revokes join unless an earlier list revoked them, then every key id this list revokes leaves,
  // so a successor the same list revokes does not stay either.
  const roots = new Set(state.roots);
  for (const e of delta.values()) {
    if (e.kind !== "key" || !state.roots.has(e.id) || !("successor" in e)) continue;
    const successor = sha256Hex(unb64(e.successor));
    if (!held.has(`key\u0000${successor}`)) roots.add(successor);
  }
  for (const e of delta.values()) if (e.kind === "key") roots.delete(e.id);
  return { roots, listId: state.listId, seq, head: listDigest(body), issuedAt: body.issuedAt,
    entries: asMap(viewOf(state).extended(seq, delta)) };
}

// -- the signed revocation head: the twin of probity_records.revocation's head reader ------------------------------
// A head is {"body": {"type", "listId", "seq", "head", "issuedAt", "nextUpdate", "issuerKey"}, "sig"}, signed over
// REVOCATION_HEAD_DOMAIN || JCS(body). The twin verifies heads; it signs none.

const REVOCATION_HEAD_DOMAIN = Buffer.from("probity-revocation-head-v1\u0000", "latin1");
export const REVOCATION_HEAD = identifier("agent-evidence-vectors/predicate/v2/revocation-head");
export const MAX_HEAD_WINDOW_S = 300;
export const MAX_SKEW_S = 5;
export const HEAD_RESIGN_S = MAX_HEAD_WINDOW_S / 4;
export const MAX_HEAD_BYTES = 4096;
export const HEAD_OUTCOMES = ["current", "behind", "stale", "fork", "expired", "other_chain", "unverified"] as const;
export const HEAD_REFUSAL_CODES = [
  "revocation_head_shape",
  "revocation_head_signer_not_a_root",
  "revocation_head_signature_unverified",
  "revocation_head_from_future",
  "revocation_head_other_chain",
  "revocation_head_fork",
  "revocation_head_behind",
  "revocation_head_stale",
  "revocation_head_expired",
] as const;
const HEAD_MEMBERS = ["head", "issuedAt", "issuerKey", "listId", "nextUpdate", "seq", "type"];
const NS = 1_000_000_000n;

export interface HeadCurrency { readonly outcome: (typeof HEAD_OUTCOMES)[number]; readonly code: string | null }

class Unverified extends Error {
  code: string;

  constructor(code: string) {
    super(code);
    this.code = code;
  }
}
const headShape = (why: string): Error => new Error(`revocation_head_shape:${why}`);

/** Seconds since 1970 of a whole-second UTC time in the list's form, or a head shape refusal. */
function epochSeconds(value: J, what: string): bigint {
  const m = typeof value === "string" ? TIME.exec(value) : null;
  if (!m) throw headShape(`${what}_not_a_utc_second`);
  const at = utcInstant(m);
  if (at === null) throw headShape(`${what}_not_a_calendar_instant`);
  return BigInt(at.getTime()) / 1000n;
}

function checkHeadBody(body: J): [bigint, bigint] {
  if (!isObj(body) || !sameMembers(body, HEAD_MEMBERS)) throw headShape("body_members");
  if (body.type !== REVOCATION_HEAD) throw headShape("type");
  if (typeof body.listId !== "string" || !IDENTIFIER.test(body.listId)) throw headShape("list_id_form");
  const seq = body.seq;
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || isFloat(body, "seq", seq) || seq < 1) throw headShape("seq_not_a_positive_exact_integer");
  if (typeof body.head !== "string" || !LIST_DIGEST.test(body.head)) throw headShape("head_form");
  const issued = epochSeconds(body.issuedAt, "issuedAt");
  const update = epochSeconds(body.nextUpdate, "nextUpdate");
  if (!(issued < update)) throw headShape("next_update_not_after_issued_at");
  if (update - issued > BigInt(MAX_HEAD_WINDOW_S)) throw headShape("window_over_the_cap");
  let raw: Buffer;
  try { raw = unb64(body.issuerKey); } catch { throw headShape("issuerKey_not_base64"); }
  if (raw.length !== 32) throw headShape("issuerKey_not_an_ed25519_key");
  canonicalBytes(body);
  return [issued, update];
}

function checkHead(signed: J): [J, bigint, bigint] {
  if (!isObj(signed) || !sameMembers(signed, ["body", "sig"])) throw headShape("signed_head_members");
  if (typeof signed.sig !== "string") throw headShape("sig_not_text");
  const [issued, update] = checkHeadBody(signed.body);
  return [signed.body, issued, update];
}

/** The head received bytes hold, read only through the strict reader (parseReceived) and held to the format. */
export function parseRevocationHead(raw: Uint8Array): J {
  if (!(raw instanceof Uint8Array)) throw headShape("not_bytes");
  if (raw.length > MAX_HEAD_BYTES) throw headShape("not_i_json");
  let signed: J;
  try { signed = parseReceived(raw); } catch { throw headShape("not_i_json"); }
  checkHead(signed);
  return signed;
}

function verified(signed: J, roots: ReadonlySet<string>): [J, bigint, bigint] {
  let body: J, issued: bigint, update: bigint;
  try {
    if (signed instanceof Uint8Array) signed = parseRevocationHead(signed);
    [body, issued, update] = checkHead(signed);
  } catch {
    throw new Unverified("revocation_head_shape");
  }
  let issuerKey: Buffer;
  try {
    issuerKey = unb64(body.issuerKey);
    if (!roots.has(sha256Hex(issuerKey))) throw new Error("not a root");
  } catch {
    throw new Unverified("revocation_head_signer_not_a_root");
  }
  let holds = false;
  try {
    const sig = unb64(signed.sig);
    holds = sig.length === 64 && edOk(rawKey(issuerKey), Buffer.concat([REVOCATION_HEAD_DOMAIN, canonicalBytes(body)]), sig);
  } catch {
    holds = false;
  }
  if (!holds) throw new Unverified("revocation_head_signature_unverified");
  return [body, issued, update];
}

/** The body of a head whose shape, signer (one of `roots`) and signature hold, or an Error naming the first failure. */
export function verifyRevocationHead(signed: J, roots: Iterable<string>): J {
  try {
    return verified(signed, new Set(roots))[0];
  } catch (err) {
    if (err instanceof Unverified) throw new Error(err.code);
    throw err;
  }
}

/** The digest a record names as the head it was judged under. */
export function headDigest(signed: J): string {
  return "sha256:" + sha256Hex(canonicalBytes(signed.body));
}

/** What `state` may admit under `head` (bytes or a parsed head) at `nowNs` nanoseconds since 1970, in Python's one order. */
export function revocationCurrencyAt(state: RevocationState, head: J, nowNs: bigint, windowS: number = MAX_HEAD_WINDOW_S): HeadCurrency {
  if (typeof windowS !== "number" || !Number.isSafeInteger(windowS)) throw new TypeError("windowS is an exact integer number of seconds");
  if (windowS < 1 || windowS > MAX_HEAD_WINDOW_S) throw new RangeError(`windowS is 1 to ${MAX_HEAD_WINDOW_S} seconds`);
  if (typeof nowNs !== "bigint") throw new TypeError("nowNs is a bigint of nanoseconds");
  let body: J, issued: bigint, update: bigint;
  try {
    [body, issued, update] = verified(head, state.roots);
  } catch (err) {
    return { outcome: "unverified", code: err instanceof Unverified ? err.code : "revocation_head_shape" };
  }
  try {
    const skew = BigInt(MAX_SKEW_S) * NS;
    const issuedNs = issued * NS, updateNs = update * NS;
    if (issuedNs > nowNs + skew) return { outcome: "unverified", code: "revocation_head_from_future" };
    if (body.listId !== state.listId) return { outcome: "other_chain", code: "revocation_head_other_chain" };
    if (body.seq === state.seq) {
      if (body.head !== state.head) return { outcome: "fork", code: "revocation_head_fork" };
    } else if (body.seq > state.seq) {
      return { outcome: "behind", code: "revocation_head_behind" };
    } else {
      return { outcome: "stale", code: "revocation_head_stale" };
    }
    const end = updateNs < issuedNs + BigInt(windowS) * NS ? updateNs : issuedNs + BigInt(windowS) * NS;
    if (nowNs + skew >= end) return { outcome: "expired", code: "revocation_head_expired" };
    return { outcome: "current", code: null };
  } catch {
    return { outcome: "unverified", code: "revocation_head_shape" };
  }
}

/** Whether the list in force names `id` under `kind` (in force from install). */
export function revoked(state: RevocationState, kind: string, id: string): boolean {
  if (!(REVOCATION_KINDS as readonly string[]).includes(kind)) throw new Error(`unknown_revocation_kind:${kind}`);
  return state.entries.has(`${kind}\u0000${id}`);
}

/** Whether `id` was revoked at or before `at`: anything it signs or authorises from then on is refused. */
export function revokedAt(state: RevocationState, kind: string, id: string, at: string): boolean {
  if (!revoked(state, kind, id)) return false;
  return ts(state.entries.get(`${kind}\u0000${id}`).revokedAt) <= ts(at);
}

/** Whether the identity provider key with RFC 7638 `thumbprint` was revoked at or before `at`. */
export function idpKeyRevoked(state: RevocationState, thumbprint: string, at: string): boolean {
  return revokedAt(state, "idp-key", thumbprint, at);
}

/** The state as the shared vectors state it. */
export function revocationSummary(state: RevocationState): J {
  const revokedByKind: Record<string, string[]> = {};
  for (const kind of REVOCATION_KINDS) revokedByKind[kind] = [];
  for (const e of state.entries.values()) revokedByKind[e.kind].push(e.id);
  for (const kind of REVOCATION_KINDS) revokedByKind[kind].sort();
  return { head: state.head, issuedAt: state.issuedAt, listId: state.listId, revoked: revokedByKind,
    roots: [...state.roots].sort(), seq: state.seq };
}
