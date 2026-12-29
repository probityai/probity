// npm includes a package-local license automatically. Guard against a tarball that
// names Apache-2.0 but ships only the README and compiled modules.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);

test("npm retains the repository license and reader guide", () => {
  const output = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: fileURLToPath(root),
    encoding: "utf8",
    shell: process.platform === "win32",
  });
  const [pack] = JSON.parse(output);
  const files = new Set(pack.files.map((item: {path: string}) => item.path));
  for (const name of ["README.md", "LICENSE"]) {
    assert.ok(files.has(name), `npm omitted ${name}`);
  }
  assert.deepEqual(readFileSync(new URL("LICENSE", root)), readFileSync(new URL("../../LICENSE", root)));
});
