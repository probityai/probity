// The verifier holds no signing code. "Signing code" is exact: a node:crypto (or WebCrypto) name that makes a
// signature or holds or makes a private key, any `.sign(...)` call, or an import of a package outside the read
// dependency set. Verifying a signature and loading a public key are not signing code. The scan reads each module's
// syntax tree (the TypeScript compiler's), so a name in a string or a comment does not count.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";

const SIGNING_NAMES = new Set([
  "sign", "createSign", "signSync", "createPrivateKey", "generateKeyPair", "generateKeyPairSync", "generateKey",
  "generateKeySync", "privateKey", "privateEncrypt", "ECDH", "createECDH", "diffieHellman",
]);
// Runtime dependencies, read for signing code; adding one means reading it first.
const RUNTIME_DEPENDENCIES = ["@bufbuild/cel", "jcs-admit"];
const ALLOWED_IMPORTS = new Set(["node:crypto", "node:fs", "node:net", "node:path", "node:url", "node:process", "node:buffer",
  ...RUNTIME_DEPENDENCIES]);

export function signingCode(name: string, text: string): string[] {
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found: string[] = [];
  const line = (n: ts.Node) => file.getLineAndCharacterOfPosition(n.getStart(file)).line + 1;
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) {
      const spec = n.moduleSpecifier;
      if (spec && ts.isStringLiteral(spec) && !spec.text.startsWith(".") && !ALLOWED_IMPORTS.has(spec.text)) {
        found.push(`${line(n)}:import ${spec.text}`);
      }
    }
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "require") {
      found.push(`${line(n)}:require`);
    }
    if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      found.push(`${line(n)}:import()`);
    }
    if (ts.isIdentifier(n) && SIGNING_NAMES.has(n.text)) found.push(`${line(n)}:${n.text}`);
    if (ts.isStringLiteral(n) && ts.isElementAccessExpression(n.parent) && SIGNING_NAMES.has(n.text)) {
      found.push(`${line(n)}:["${n.text}"]`);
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

for (const [label, text] of [
  ["a node:crypto sign import", 'import { sign } from "node:crypto";\n'],
  ["a key-pair generator", 'import * as c from "node:crypto";\nc.generateKeyPairSync("ed25519");\n'],
  ["a private key loader", 'import { createPrivateKey } from "node:crypto";\n'],
  ["a WebCrypto sign", "await crypto.subtle.sign(alg, k, data);\n"],
  ["a sign reached by a string key", 'const s = c["sign"];\n'],
  ["a package outside the read set", 'import jose from "jose";\n'],
  ["a require", 'const c = require("node:crypto");\n'],
] as const) {
  test(`the scan finds ${label}`, () => assert.ok(signingCode("m.ts", text).length > 0));
}

for (const [label, text] of [
  ["a verify", 'import { verify, createPublicKey } from "node:crypto";\nverify(null, m, createPublicKey(k), s);\n'],
  ["the words in a comment or a string", '// sign with privateKey\nconst x = "sign";\n'],
] as const) {
  test(`the scan passes ${label}`, () => assert.deepEqual(signingCode("m.ts", text), []));
}
