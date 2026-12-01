# Release @probityai/records-verify

The package is the TypeScript twin of the `probity-records` verifier. It is published to npm by
`.github/workflows/release-npm.yml`, separately from the PyPI releases in `release.yml`.

## Cut a release

1. Set `version` in `package.json` (and `package-lock.json`) and land it on `main`.
2. Create a non-prerelease GitHub release tagged `records-verify-v<version>` on that commit of `main`.
3. The workflow checks that the tag matches `package.json`, runs `npm ci` and `node --test test/*.test.ts`, then runs
   `npm publish --access public --provenance` in the `npm` environment by npm trusted publishing (the registry checks
   the job's OIDC identity, so there is no token and no one-time password). The environment allows only tags that match
   `records-verify-v*`.
4. The last step reads the version back with `npm view @probityai/records-verify version`. A release whose version is
   already on npm publishes nothing and ends green.

`prepack` builds `dist/` from `src/` with `scripts/build.mjs`, so a packed tarball holds plain JavaScript.

## Trusted publisher (set once per package)

The package's trusted-publisher entry on npmjs.com is: owner `probityai`, repository `probity`, workflow
`release-npm.yml`, environment `npm`. Without it the publish ends in `EOTP`/`E404`, as the first run of tag
`records-verify-v0.2.0` did (`npm error code EOTP`, run 46593996501): the registry asks for a one-time password that
a stored token cannot give. After the entry exists, a release needs no second factor. To retry a release whose publish
failed before the entry existed, delete the release and its tag and create the release again on the current `main`
(a re-run would use the old workflow file).

## Publish by hand

When the workflow cannot run, publish from this directory with a granular token that bypasses the second factor
(a token without that bypass ends in `EOTP`), passed through the environment, never written to a file:

```sh
npm ci && node --test test/*.test.ts
NODE_AUTH_TOKEN="$token" npm publish --access public
npm view @probityai/records-verify version
```

`release.yml` skips every tag that starts with `records-verify-v`, so this prefix never reaches the PyPI resolver.
