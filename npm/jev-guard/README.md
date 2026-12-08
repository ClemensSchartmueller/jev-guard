# jev-guard installer

Run `npx --yes @clemensschartmueller/jev-guard@latest` from the project you want to protect. The launcher downloads the jev-guard GitHub Release matching its npm package version, checks the binary against the SHA-256 digests embedded in this package's `checksums.json` at release time, installs it under `~/.jevguard/bin`, and runs `jev-guard init`. It never downloads a checksum file: if `checksums.json` is missing or has no valid digest for your platform, or the download does not match, the launcher stops and keeps any binary already installed. When the installed binary already matches, it runs without network access.

Options after the package name go to `jev-guard init`. For example:

```sh
npx --yes @clemensschartmueller/jev-guard@latest --agent codex --scope project
```

See the [project README](https://github.com/ClemensSchartmueller/jev-guard#readme) for supported agents and other installation methods.

## Releasing

The `release.yml` workflow publishes this package after uploading the matching GitHub Release and its checksum file. Its `npm` job generates `checksums.json` from the `build` job's workflow artifacts, checks all five platform digests, runs `npm test`, and confirms that `npm pack --dry-run` lists `checksums.json`. The generated manifest is git-ignored. The npm package version must equal the Git tag without its leading `v`.

### Manual first publication

1. Sign in to npm as a publisher for the package's scope. Use an unpublished npm version whose matching GitHub Release already serves the binaries built from the same tag.
2. Extract all five binaries from that tag's `build` job artifacts into one directory (they expire after one day; otherwise download them from the GitHub Release and check each against its `checksums.txt`). From `npm/jev-guard`, generate the embedded manifest and inspect the package.

   ```sh
   node scripts/write-checksums.js /path/to/build-artifacts checksums.json
   npm test
   npm pack --dry-run
   ```

3. Confirm the dry run lists `checksums.json`, then run `npm publish --access public`.
4. Configure a GitHub Actions trusted publisher with organization/user `ClemensSchartmueller`, repository `jev-guard`, workflow filename `release.yml`, environment `npm-publish`, and permission to run `npm publish`. Subsequent version tags trigger publication via OIDC. [npm trusted publishing documentation](https://docs.npmjs.com/trusted-publishers/)
