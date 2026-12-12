// The TypeScript twin of packages/probity-records/tests/test_shared_vector_ids.py: the check that every list of cases
// under vectors/shared names each case by a key no other case in the list uses. The functions return the same problem
// codes as the Python twin and never assert; packages/probity-records/vectors/case_list_attacks.json holds inputs and
// the exact codes both twins must return, and vectors/case_lists.json is the one table both read.
//
// What makes the twins agree on every file they read (the corpus, the table and the attack file go through the one
// strict loader, parse): every JSON number is an IEEE double (JavaScript's own, and Python's parse_int=float); more than
// MAX_DEPTH nested containers raises; path text is ASCII, every UTF-16 code unit from U+007F an escape; every sort that
// orders codes is by UTF-16 code unit; a file name that is not UTF-8 fails the load.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

export type ListPath = readonly string[];
export type Table = unknown;

/** Containers a loaded document may nest, the top-level one counting 1. The real corpus reaches 71. */
export const MAX_DEPTH = 128;

const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const BACKSLASH = String.fromCharCode(92);

/** A path as compact ASCII JSON, the form both twins put in a problem code: every UTF-16 code unit from U+007F is a
 *  lower-case escape (JSON.stringify leaves DEL and everything above raw, except a lone surrogate, which it escapes). */
export const pathText = (path: ListPath): string => {
  const json = JSON.stringify(path);
  let text = "";
  for (let i = 0; i < json.length; i++) {
    const unit = json.charCodeAt(i);
    text += unit < 0x7f ? json[i] : `${BACKSLASH}u${unit.toString(16).padStart(4, "0")}`;
  }
  return text;
};

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/** True when the object's own member names are exactly `fields`, compared as a list and never as one joined string,
 *  in which the single name "file,path" would read like the two names "file" and "path". */
const hasMembers = (x: Record<string, unknown>, fields: readonly string[]): boolean => {
  const own = Object.keys(x);
  return own.length === fields.length && fields.every((f) => Object.hasOwn(x, f));
};

/** Throw when the document nests more than MAX_DEPTH containers. Iterative and run after the parse: Python's parser and
 *  walk run out of stack near depth 1000 and this walk near 10000, so without a cap the twins would disagree between. */
function checkDepth(document: unknown): void {
  const stack: Array<[unknown, number]> = [[document, 1]];
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const [node, depth] = top;
    if (typeof node !== "object" || node === null) continue;
    if (depth > MAX_DEPTH) throw new Error(`nested more than ${MAX_DEPTH} containers deep`);
    for (const child of Array.isArray(node) ? node : Object.values(node)) if (typeof child === "object" && child !== null) stack.push([child, depth + 1]);
  }
}

/** The one strict loader of every file both twins read: strict UTF-8 (fatal, and the byte-order mark kept so JSON.parse
 *  refuses it, as Python's json.loads does), no NaN or Infinity, every number a double, at most MAX_DEPTH containers deep. */
export function parse(raw: Uint8Array): unknown {
  const document: unknown = JSON.parse(UTF8.decode(raw));
  checkDepth(document);
  return document;
}

/** Every file of a vector directory by name; anything that is not a `.json` file is a failure, not a skip. A name that
 *  is not UTF-8 fails too: Node would list it as U+FFFD and fail to open it, where Python lists and opens it. */
export function loadDocuments(directory: string): Map<string, unknown> {
  const names = readdirSync(directory, { encoding: "buffer" }).map((raw) => {
    try {
      return UTF8.decode(raw);
    } catch {
      throw new Error(`name bytes ${raw.toString("hex")} is not a UTF-8 file name`);
    }
  });
  const documents = new Map<string, unknown>();
  // The default sort is by UTF-16 code unit, the order every sort of codes uses in both twins.
  for (const name of names.sort()) {
    const path = join(directory, name);
    if (!statSync(path).isFile() || !name.endsWith(".json")) throw new Error(`${name} is not a .json file`);
    documents.set(name, parse(readFileSync(path)));
  }
  return documents;
}

/** One file, through the same loader as every other: the table and the attack file. */
export function loadJson(path: string): unknown {
  return parse(readFileSync(path));
}

/** Every list of a document with its path: the document itself if it is a list, else the lists found through object
 *  members at any depth. The walk never enters a list, so lists inside a case are not lists of the file. */
export function walkLists(document: unknown, path: ListPath = []): Array<[ListPath, unknown[]]> {
  if (Array.isArray(document)) return [[path, document]];
  const found: Array<[ListPath, unknown[]]> = [];
  // Member names in UTF-16 code unit order (the default sort): Object.entries would put integer-like names first, Python keeps file order.
  if (isObject(document)) for (const name of Object.keys(document).sort()) found.push(...walkLists(document[name], [...path, name]));
  return found;
}

/** Problem codes of one case list: empty, a member that is not an object, a member without the key (a failure for every
 *  member, never a skip), a key that is not a string, a key another member already uses. */
export function checkCaseList(members: unknown[], key: string): string[] {
  if (members.length === 0) return ["empty"];
  const problems: string[] = [];
  const first = new Map<string, number>();
  members.forEach((member, n) => {
    if (!isObject(member)) problems.push(`not_object:${n}`);
    else if (!Object.hasOwn(member, key)) problems.push(`missing_key:${n}`);
    else if (typeof member[key] !== "string") problems.push(`key_not_string:${n}`);
    else {
      const value = member[key] as string;
      const seen = first.get(value);
      if (seen !== undefined) problems.push(`duplicate_key:${seen}:${n}`);
      else first.set(value, n);
    }
  });
  return problems;
}

function entryOk(entry: unknown, fields: string[]): entry is Record<string, unknown> {
  if (!isObject(entry) || !hasMembers(entry, fields)) return false;
  const { file, path } = entry;
  if (typeof file !== "string" || !file.endsWith(".json") || file.includes("/")) return false;
  if (!Array.isArray(path) || !path.every((p) => typeof p === "string")) return false;
  return !fields.includes("key") || (typeof entry.key === "string" && entry.key !== "");
}

/** Problem codes of the table: its shape, each entry's shape (no extra or missing member), and an entry named twice,
 *  in either list or across both. */
export function checkTable(table: Table): string[] {
  if (!isObject(table) || !hasMembers(table, ["cases", "not_cases"])) return ["table:shape"];
  if (!Array.isArray(table.cases) || !Array.isArray(table.not_cases)) return ["table:shape"];
  const problems: string[] = [];
  const seen = new Set<string>();
  const lists: Array<[string, unknown[], string[]]> = [["cases", table.cases, ["file", "path", "key"]], ["not_cases", table.not_cases, ["file", "path"]]];
  for (const [which, entries, fields] of lists) {
    entries.forEach((entry, n) => {
      if (!entryOk(entry, fields)) {
        problems.push(`table:bad_entry:${which}:${n}`);
        return;
      }
      const path = entry.path as string[];
      const ident = `${entry.file as string}\u0000${pathText(path)}`;
      if (seen.has(ident)) problems.push(`table:duplicate:${entry.file as string}:${pathText(path)}`);
      seen.add(ident);
    });
  }
  return problems;
}

type Entry = { file: string; path: string[]; key?: string };
const entriesOf = (table: Table): { cases: Entry[]; not_cases: Entry[] } => table as { cases: Entry[]; not_cases: Entry[] };

/** Problem codes of one file: a list the table does not classify, a case list that fails its check, a table entry for
 *  this file whose list the walk did not find. */
export function checkDocument(name: string, document: unknown, table: Table): string[] {
  const bad = checkTable(table);
  if (bad.length > 0) return bad;
  const { cases, not_cases } = entriesOf(table);
  const caseKeys = new Map(cases.filter((e) => e.file === name).map((e) => [pathText(e.path), e.key as string] as const));
  const notCases = new Set(not_cases.filter((e) => e.file === name).map((e) => pathText(e.path)));
  const problems: string[] = [];
  const found = new Set<string>();
  for (const [path, members] of walkLists(document)) {
    const text = pathText(path);
    found.add(text);
    const key = caseKeys.get(text);
    if (key !== undefined) problems.push(...checkCaseList(members, key).map((p) => `${text} ${p}`));
    else if (!notCases.has(text)) problems.push(`unclassified:${text}`);
  }
  for (const text of [...caseKeys.keys(), ...notCases]) if (!found.has(text)) problems.push(`not_found:${text}`);
  return problems;
}

/** Problem codes of a whole directory: the table's own, each file's, and a table file the directory lacks. */
export function checkCorpus(documents: Map<string, unknown>, table: Table): string[] {
  const bad = checkTable(table);
  if (bad.length > 0) return bad;
  const { cases, not_cases } = entriesOf(table);
  const problems: string[] = [];
  for (const name of [...documents.keys()].sort()) problems.push(...checkDocument(name, documents.get(name), table).map((p) => `${name} ${p}`));
  const listed = [...new Set([...cases, ...not_cases].map((e) => e.file))].sort();
  problems.push(...listed.filter((name) => !documents.has(name)).map((name) => `${name} absent`));
  return problems;
}
