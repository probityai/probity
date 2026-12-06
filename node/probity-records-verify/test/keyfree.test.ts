// The verifier holds no signing code. The scan reads each module's syntax tree (the TypeScript compiler's) and
// refuses, as `line:what`:
// - an import of a module outside ALLOWED_IMPORTS, a require, a dynamic import(), an `import x = require(...)`, and
//   from node:crypto anything but the named imports in CRYPTO_IMPORTS (no namespace, default or re-export), so no
//   signing or private-key function of node:crypto is bound by an import;
// - an identifier in REFUSED_NAMES: a node:crypto or WebCrypto name that makes a signature or makes or loads a
//   private key, the globals that reach node:crypto or WebCrypto without an import (crypto, globalThis,
//   getBuiltinModule, _linkedBinding, dlopen), and code from text (eval, Function, constructor);
// - the same names written as a string or template literal anywhere (an element key, a destructuring key, a
//   Reflect.get argument, a computed member), since the compiler resolves each to the same property;
// - any use of `process` but one: the receiver of a member named in PROCESS_MEMBERS (`process.argv`), so no route
//   reaches process.binding or the other node internals on it (an alias, an argument, a destructuring, an element
//   key, `this.process`, the string "process"); from node:process only the default import, named `process`, and the
//   named imports in PROCESS_MEMBERS, and no re-export. The word `binding` is not refused: it is a member of the
//   possession record, and its one route to node internals is a member of `process`, which this rule closes.
// Verifying a signature and loading a public key are not signing code, and neither is createHmac: the server-nonce
// tag is an HMAC-SHA-256 under a key the caller supplies, which the reader computes to check a nonce (and a replica
// to issue one); it is no signature a third party could rely on, loads no private key and makes no evidence record.
// A comment, or a string that is not exactly a refused name, does not count. The scan is a guard against a change
// that adds signing code, not a proof against code written to hide from it: a property name computed at run time on
// a receiver other than `process` is not followed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";

const SIGNING_NAMES = [
  "sign", "createSign", "signSync", "createPrivateKey", "generateKeyPair", "generateKeyPairSync", "generateKey",
  "generateKeySync", "privateKey", "privateEncrypt", "ECDH", "createECDH", "diffieHellman", "importKey", "unwrapKey",
  "deriveKey", "deriveBits", "pkcs8",
];
const DYNAMIC_NAMES = [
  "require", "getBuiltinModule", "createRequire", "globalThis", "global", "crypto", "webcrypto", "subtle", "eval",
  "Function", "Reflect", "constructor", "__proto__", "_linkedBinding", "dlopen", "mainModule", "execve",
  "WebAssembly",
];
const REFUSED_NAMES = new Set([...SIGNING_NAMES, ...DYNAMIC_NAMES]);
// Runtime dependencies, read for signing code; adding one means reading it first.
const RUNTIME_DEPENDENCIES = ["@bufbuild/cel", "jcs-admit"];
const ALLOWED_IMPORTS = new Set(["node:crypto", "node:fs", "node:net", "node:path", "node:url", "node:process", "node:buffer",
  ...RUNTIME_DEPENDENCIES]);
// What a module may bind from node:crypto: hashing, the server-nonce HMAC, public keys and verification.
const CRYPTO_IMPORTS = new Set(["createHash", "createHmac", "createPublicKey", "verify", "timingSafeEqual", "KeyObject"]);
// The members of `process` the package reads; every other use of `process` is refused.
const PROCESS_MEMBERS = new Set(["argv", "exit", "exitCode", "stdout", "stderr", "env"]);

// `process` as the receiver of a member in PROCESS_MEMBERS (`process.argv`, `process.exit(1)`), or as the name of the
// default import of node:process. Anything else (an alias, an argument, a shorthand, a parameter, `typeof`, an element
// access, a parenthesised or cast receiver, the name of another object's member) is a route to its internals.
function processUseAllowed(n: ts.Identifier): boolean {
  const p = n.parent;
  if (ts.isPropertyAccessExpression(p) && p.expression === n) return ts.isIdentifier(p.name) && PROCESS_MEMBERS.has(p.name.text);
  return ts.isImportClause(p) && p.name === n && ts.isImportDeclaration(p.parent)
    && ts.isStringLiteral(p.parent.moduleSpecifier) && p.parent.moduleSpecifier.text === "node:process";
}

export function signingCode(name: string, text: string): string[] {
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found: string[] = [];
  const line = (n: ts.Node) => file.getLineAndCharacterOfPosition(n.getStart(file)).line + 1;
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) {
      const spec = n.moduleSpecifier;
      if (spec && !ts.isStringLiteral(spec)) found.push(`${line(n)}:import of a computed module`);
      if (spec && ts.isStringLiteral(spec) && !spec.text.startsWith(".") && !ALLOWED_IMPORTS.has(spec.text)) {
        found.push(`${line(n)}:import ${spec.text}`);
      }
      if (spec && ts.isStringLiteral(spec) && spec.text === "node:crypto") {
        const clause = ts.isImportDeclaration(n) ? n.importClause : undefined;
        const named = clause?.namedBindings && ts.isNamedImports(clause.namedBindings) ? clause.namedBindings : undefined;
        if (ts.isExportDeclaration(n) || clause?.name || (clause?.namedBindings && !named)) {
          found.push(`${line(n)}:node:crypto bound whole`);
        }
        for (const el of named?.elements ?? []) {
          const imported = (el.propertyName ?? el.name).text;
          if (!CRYPTO_IMPORTS.has(imported)) found.push(`${line(n)}:node:crypto ${imported}`);
        }
      }
      if (spec && ts.isStringLiteral(spec) && spec.text === "node:process") {
        const clause = ts.isImportDeclaration(n) ? n.importClause : undefined;
        const named = clause?.namedBindings && ts.isNamedImports(clause.namedBindings) ? clause.namedBindings : undefined;
        if (ts.isExportDeclaration(n) || (clause?.namedBindings && !named)) found.push(`${line(n)}:node:process bound whole`);
        // The default import is `process` itself, so the rule on `process` reads every use of it; any other name is an alias.
        if (clause?.name && clause.name.text !== "process") found.push(`${line(n)}:node:process as ${clause.name.text}`);
        for (const el of named?.elements ?? []) {
          const imported = (el.propertyName ?? el.name).text;
          if (!PROCESS_MEMBERS.has(imported)) found.push(`${line(n)}:node:process ${imported}`);
        }
      }
    }
    if (ts.isIdentifier(n) && n.text === "process" && !processUseAllowed(n)) found.push(`${line(n)}:process`);
    if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference)) {
      found.push(`${line(n)}:import = require`);
    }
    if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      found.push(`${line(n)}:import()`);
    }
    if ((ts.isIdentifier(n) || ts.isPrivateIdentifier(n)) && REFUSED_NAMES.has(n.text)) found.push(`${line(n)}:${n.text}`);
    if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && (REFUSED_NAMES.has(n.text) || n.text === "process")
      && !(n.parent && (ts.isImportDeclaration(n.parent) || ts.isExportDeclaration(n.parent)))) {
      found.push(`${line(n)}:"${n.text}"`);
    }
    ts.forEachChild(n, visit);
  };
  visit(file);
  return found;
}

const src = new URL("../src/", import.meta.url);

test("no module of the verifier holds signing code", () => {
  const modules = readdirSync(src).filter((f) => f.endsWith(".ts")).sort();
  assert.ok(modules.length >= 10, "the scan read the package, not an empty directory");
  const found: Record<string, string[]> = {};
  for (const m of modules) {
    const hits = signingCode(m, readFileSync(new URL(m, src), "utf8"));
    if (hits.length) found[m] = hits;
  }
  assert.deepEqual(found, {});
});

test("the runtime dependencies are the read ones", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}).sort(), [...RUNTIME_DEPENDENCIES].sort());
  assert.equal(pkg.optionalDependencies, undefined);
  assert.equal(pkg.peerDependencies, undefined);
});

// Each form the scan must refuse: its original cases, then the forms a review found it missed (template,
// parenthesised, as-const and destructuring keys, Reflect.get, getBuiltinModule, importKey, import = require) and
// their siblings, among them the escapes the compiler resolves to the same name.
const FORMS: readonly (readonly [string, string])[] = [
  ["a node:crypto sign import", 'import { sign } from "node:crypto";\n'],
  ["a key-pair generator", 'import * as c from "node:crypto";\nc.generateKeyPairSync("ed25519");\n'],
  ["a private key loader", 'import { createPrivateKey } from "node:crypto";\n'],
  ["a WebCrypto sign", "await crypto.subtle.sign(alg, k, data);\n"],
  ["a sign reached by a string key", 'const s = c["sign"];\n'],
  ["a package outside the read set", 'import jose from "jose";\n'],
  ["a require", 'const c = require("node:crypto");\n'],
  ["a template literal key", "const s = c[`sign`];\n"],
  ["a template key on WebCrypto", "const s = globalThis.crypto.subtle[`sign`];\n"],
  ["a template key on webcrypto", 'import { webcrypto } from "node:crypto";\nwebcrypto.subtle[`sign`];\n'],
  ["a string-keyed destructuring", 'const { "sign": s } = c;\n'],
  ["a parenthesised key", 'const s = c[("sign")];\n'],
  ["an as-const key", 'const s = c["sign" as const];\n'],
  ["a satisfies key", 'const s = c["sign" satisfies string];\n'],
  ["an optional element access", 'const s = c?.["sign"];\n'],
  ["Reflect.get", 'const s = Reflect.get(c, "sign");\n'],
  ["a computed member name", 'const o = { ["sign"]: 1 };\n'],
  ["a hex escape in a key", 'const s = c["\\x73ign"];\n'],
  ["a unicode escape in a key", 'const s = c["\\u0073ign"];\n'],
  ["a code point escape in a key", 'const s = c["\\u{73}ign"];\n'],
  ["a unicode escape in an identifier", "const s = c.\\u0073ign;\n"],
  ["a code point escape in an identifier", "const s = c.\\u{73}ign;\n"],
  ["a string import name", 'import { "sign" as s } from "node:crypto";\n'],
  ["a renamed import", 'import { sign as s } from "node:crypto";\n'],
  ["a node:crypto namespace import", 'import * as c from "node:crypto";\n'],
  ["a node:crypto default import", 'import c from "node:crypto";\n'],
  ["a node:crypto re-export", 'export * from "node:crypto";\n'],
  ["a node:crypto named re-export", 'export { createPrivateKey as k } from "node:crypto";\n'],
  ["an unlisted node:crypto import", 'import { createDiffieHellman } from "node:crypto";\n'],
  ["importKey of pkcs8", 'await s.importKey("pkcs8", der, alg, false, ["sign"]);\n'],
  ["a WebCrypto global", "const k = crypto.getRandomValues(b);\n"],
  ["getBuiltinModule", 'const c = process.getBuiltinModule("node:crypto");\n'],
  ["getBuiltinModule of child_process", 'process.getBuiltinModule("node:child_process");\n'],
  ["process.binding", 'process.binding("crypto");\n'],
  ["createRequire", 'import { createRequire } from "node:module";\n'],
  ["import = require", 'import j = require("jose");\n'],
  ["a dynamic import", 'const c = await import("node:crypto");\n'],
  ["new Function", 'new Function("return 1")();\n'],
  ["eval", 'eval("1");\n'],
  ["a constructor chain", "const F = [].constructor.constructor;\n"],
  ["a constructor by string key", 'const F = f["constructor"];\n'],
  ["globalThis", "const g = globalThis;\n"],
  ["global", "const g = global;\n"],
  ["KeyObject.from on a CryptoKey", 'import { KeyObject } from "node:crypto";\nKeyObject.from(crypto.subtle);\n'],
  ["a child process import", 'import { execFileSync } from "node:child_process";\n'],
  ["a vm import", 'import vm from "node:vm";\n'],
  ["a worker import", 'import { Worker } from "node:worker_threads";\n'],
  ["WebAssembly", "WebAssembly.instantiate(b);\n"],
  ["process.execve", 'process.execve("/usr/bin/openssl", []);\n'],
];
for (const [label, text] of FORMS) {
  test(`the scan finds ${label}`, () => assert.ok(signingCode("m.ts", text).length > 0, label));
}

// Each route to process.binding and the other node internals on `process`, among them forms that never spell
// `binding` (a key held in a variable, a template with a substitution), so the rule that closes them is the one on
// `process` itself and not the word. Each must be refused.
const PROCESS_FORMS: readonly (readonly [string, string])[] = [
  ["process.binding", 'process.binding(x);\n'],
  ["an alias of process", 'const p = process;\np.binding(x);\n'],
  ["an alias of process with a variable key", "const p = process;\np[k](x);\n"],
  ["process passed as an argument", "f(process);\n"],
  ["process destructured", "const { binding: b } = process;\n"],
  ["process destructured by a computed key", "const { [k]: b } = process;\n"],
  ["process destructured with a rest", "const { argv, ...rest } = process;\n"],
  ["an element access on process", 'process["binding"](x);\n'],
  ["an element access on process with a variable key", 'process[k](x);\n'],
  ["an optional element access on process", 'process?.[k](x);\n'],
  ["a template key on process", "process[`binding`](x);\n"],
  ["a template key with a substitution on process", 'process[`bind${"ing"}`](x);\n'],
  ["a parenthesised process", "(process)[k]();\n"],
  ["a comma-expression process", "(0, process)[k]();\n"],
  ["an as-any process", "(process as any)[k]();\n"],
  ["a non-null process", "process![k]();\n"],
  ["an unlisted member of process", 'process.dlopen(m, "x.node");\n'],
  ["process._linkedBinding", 'process._linkedBinding("x");\n'],
  ["process.mainModule", 'process.mainModule.require("node:crypto");\n'],
  ["process.getBuiltinModule", 'process.getBuiltinModule("node:crypto");\n'],
  ["an escaped member of process", 'process.\\u0062inding(x);\n'],
  ["Reflect.get of process", 'Reflect.get(process, "binding")(x);\n'],
  ["Reflect.get of process with a variable key", "Reflect.get(process, k)();\n"],
  ["a shorthand process", "const o = { process };\n"],
  ["typeof process", "const t = typeof process;\n"],
  ["a local binding named process", "function f(process) { return process[k](); }\n"],
  ["process reached as a member of this", "this.process[k]();\n"],
  ["process reached as a member of globalThis", "globalThis.process[k]();\n"],
  ["process reached as a member of global", "global.process[k]();\n"],
  ["process reached by a string key", 'g["process"][k]();\n'],
  ["process reached by a template key", "g[`process`][k]();\n"],
  ["a named binding import from node:process", 'import { binding } from "node:process";\n'],
  ["a renamed binding import from node:process", 'import { binding as b } from "node:process";\nb(x);\n'],
  ["a string binding import from node:process", 'import { "binding" as b } from "node:process";\nb(x);\n'],
  ["a default import of node:process under another name", 'import p from "node:process";\np.binding(x);\n'],
  ["a default import of node:process with a variable key", 'import p from "node:process";\np[k](x);\n'],
  ["a default import of node:process as a named default", 'import { default as p } from "node:process";\np[k]();\n'],
  ["a namespace import of node:process", 'import * as p from "node:process";\np[k]();\n'],
  ["a re-export of node:process", 'export * from "node:process";\n'],
  ["a named re-export of node:process", 'export { default as p } from "node:process";\n'],
  ["an import of process without the node: prefix", 'import p from "process";\n'],
  ["module.require", 'module.require("node:crypto");\n'],
  ["module.constructor._load", 'module.constructor._load("node:crypto");\n'],
  ["import.meta.require", 'import.meta.require("node:crypto");\n'],
  ["a require through process.env", 'process.env.constructor.constructor("return process")();\n'],
];
for (const [label, text] of PROCESS_FORMS) {
  test(`the scan finds ${label}`, () => assert.ok(signingCode("m.ts", text).length > 0, label));
}

// What a module may bind from node:crypto besides hashing and public keys: createHmac, for the server-nonce tag.
// Every signing and private-key name stays refused next to it.
for (const [label, text] of [
  ["createSign beside createHmac", 'import { createHmac, createSign } from "node:crypto";\n'],
  ["sign beside createHmac", 'import { createHmac, sign } from "node:crypto";\n'],
  ["createPrivateKey beside createHmac", 'import { createHmac, createPrivateKey } from "node:crypto";\n'],
  ["generateKeyPair beside createHmac", 'import { createHmac, generateKeyPair } from "node:crypto";\n'],
  ["generateKeyPairSync beside createHmac", 'import { createHmac, generateKeyPairSync } from "node:crypto";\n'],
  ["createECDH beside createHmac", 'import { createHmac, createECDH } from "node:crypto";\n'],
  ["diffieHellman beside createHmac", 'import { createHmac, diffieHellman } from "node:crypto";\n'],
  ["webcrypto beside createHmac", 'import { createHmac, webcrypto } from "node:crypto";\n'],
  ["createHmac imported whole", 'import * as c from "node:crypto";\nc.createHmac("sha256", k);\n'],
] as const) {
  test(`the scan finds ${label}`, () => assert.ok(signingCode("m.ts", text).length > 0, label));
}

for (const [label, text] of [
  ["a verify", 'import { verify, createPublicKey } from "node:crypto";\nverify(null, m, createPublicKey(k), s);\n'],
  ["the words in a comment or a longer string", '// sign with privateKey\nconst x = "sign with a privateKey";\n'],
  ["a type-only KeyObject import and hashing", 'import { createHash, type KeyObject } from "node:crypto";\ncreateHash("sha256");\n'],
  ["a class constructor and a signature member", "class A { constructor(x: number) {} }\nconst s = r.signature;\nconst t = r.signer;\n"],
  ["process.exit and argv", "process.exit(process.argv.length);\n"],
  ["a computed key from a variable", "const v = o[k];\n"],
  ["the record member binding read", "const b = rec.binding;\n"],
  ["the record member binding written", "const o = { binding: x, method: \"dpop\" };\n"],
  ["the record member binding as a shorthand", "const binding = \"dpop\";\nconst o = { binding };\n"],
  ["the record member binding as a type member", "interface P { readonly binding: string }\n"],
  ["the record member binding compared as a string", 'if (k === "binding") f();\n'],
  ["the record member binding as a string key", 'const b = rec["binding"];\n'],
  ["the server-nonce tag", 'import { createHmac, timingSafeEqual } from "node:crypto";\ncreateHmac("sha256", k).update(m).digest();\n'],
  ["the process members the package uses",
    'process.exit(process.argv.length);\nprocess.exitCode = 1;\nprocess.stdout.write("x");\nprocess.stderr.write("x");\nconst h = process.env.HOME;\n'],
  ["an escaped process receiver", "const a = \\u0070rocess.argv;\n"],
  ["the default import of node:process as process", 'import process from "node:process";\nprocess.exit(0);\n'],
  ["named imports of node:process from the closed set", 'import { argv, env, exit, exitCode, stdout, stderr } from "node:process";\n'],
] as const) {
  test(`the scan passes ${label}`, () => assert.deepEqual(signingCode("m.ts", text), []));
}
