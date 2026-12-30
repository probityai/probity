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

## Choose a revocation policy

A matching checkpoint alone used to allow `PASS`. The journal reader now follows Python `probity-records`. Without a pinned chain or an explicit waiver, an otherwise valid journal returns `NOT_ESTABLISHED`. A failed check still returns `FAIL`.

Supply a trust document controlled by the auditor. In its `revocations` object, pin the expected `listId`, trusted `rootKeyIds` and signed `lists` from sequence 1. Obtain the identity and roots independently of the journal. From the package directory after building, run

```sh
node dist/cli.js journal.jsonl --key public.pem --checkpoint checkpoint.json --trust trust.json
```

If the latest signed list predates a record or the checkpoint, refresh the chain. When an auditor explicitly excludes revocation from the scope of a check, set `"waiveRevocation": true` in the trust document and omit `revocations`. This corresponds to `Trust(waive_revocation=True)` in Python. A waiver gives no evidence of revocation status. A non-boolean waiver or a waiver combined with a chain is a configuration error.

[CLI source](https://github.com/probityai/probity/blob/main/node/probity-records-verify/src/cli.ts) · [Shared records](https://github.com/probityai/probity/tree/main/packages/probity-records)
