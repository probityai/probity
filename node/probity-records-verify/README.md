# @probityai/records-verify

Check a signed journal of tool calls offline in Node.js. This reader is for teams that receive a Python `probity-records` journal and want to check it in their own JavaScript or TypeScript process.

## Try the source

The current npm placeholder is unsuitable for verification. Use a reviewed checkout of [Probity](https://github.com/probityai/probity) with Node.js 22.18 or later. From the repository root, run the tests, build the reader and inspect the files selected for packaging.

```sh
cd node/probity-records-verify
npm ci
npm run typecheck
npm test
npm run build
npm pack --dry-run
```

Check that the pack list includes the compiled CLI and modules. The journal command exits 0 on `PASS` and 1 on a completed check with a different verdict. Keep errors distinct from a completed decision.

[CLI source](https://github.com/probityai/probity/blob/main/node/probity-records-verify/src/cli.ts) · [Shared records](https://github.com/probityai/probity/tree/main/packages/probity-records)
