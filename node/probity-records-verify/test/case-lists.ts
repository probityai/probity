// The TypeScript twin of packages/probity-records/tests/test_shared_vector_ids.py: the check that every list of cases
// under vectors/shared names each case by a key no other case in the list uses. The functions return the same problem
// codes as the Python twin and never assert; packages/probity-records/vectors/case_list_attacks.json holds inputs and
// the exact codes both twins must return, and vectors/case_lists.json is the one table both read.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

export type ListPath = readonly string[];
export type Table = unknown;

const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** A path as compact JSON, the form both twins put in a problem code. */
export const pathText = (path: ListPath): string => JSON.stringify(path);

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/** Strict UTF-8 (fatal, and the byte-order mark kept so JSON.parse refuses it, as Python's json.loads does), no NaN or Infinity. */
export function parse(raw: Uint8Array): unknown {
  return JSON.parse(UTF8.decode(raw));
}

/** Every file of a vector directory by name; anything that is not a `.json` file is a failure, not a skip. */
export function loadDocuments(directory: string): Map<string, unknown> {
  const documents = new Map<string, unknown>();
  for (const name of readdirSync(directory).sort()) {
    const path = join(directory, name);
    if (!statSync(path).isFile() || !name.endsWith(".json")) throw new Error(`${name} is not a .json file`);
    documents.set(name, parse(readFileSync(path)));
  }
  return documents;
}

export function loadTable(path: string): Table {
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
  if (!isObject(entry) || Object.keys(entry).sort().join() !== [...fields].sort().join()) return false;
  const { file, path } = entry;
  if (typeof file !== "string" || !file.endsWith(".json") || file.includes("/")) return false;
  if (!Array.isArray(path) || !path.every((p) => typeof p === "string")) return false;
  return !fields.includes("key") || (typeof entry.key === "string" && entry.key !== "");
}

/** Problem codes of the table: its shape, each entry's shape (no extra or missing member), and an entry named twice,
 *  in either list or across both. */
export function checkTable(table: Table): string[] {
  if (!isObject(table) || Object.keys(table).sort().join() !== "cases,not_cases") return ["table:shape"];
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
