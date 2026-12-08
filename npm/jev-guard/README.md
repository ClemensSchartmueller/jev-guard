# jev-guard installer

Run `npx --yes @clemensschartmueller/jev-guard@latest` from the project you want to protect. The launcher downloads the jev-guard GitHub Release matching its npm package version, checks the binary against the SHA-256 digests embedded in this package's `checksums.json` at release time, installs it under `~/.jevguard/bin`, and runs `jev-guard init`. It never downloads a checksum file: if `checksums.json` is missing or has no valid digest for your platform, or the download does not match, the launcher stops and keeps any binary already installed. When the installed binary already matches, it runs without network access.

Options after the package name go to `jev-guard init`. For example:

```sh
npx --yes @clemensschartmueller/jev-guard@latest --agent codex --scope project
```

See the [project README](https://github.com/ClemensSchartmueller/jev-guard#readme) for supported agents and other installation methods.

## Releasing

The `release.yml` workflow publishes this package only after the matching GitHub Release and its checksum file are uploaded. Its `npm` job writes `checksums.json` from the `build` job's workflow artifacts with `scripts/write-checksums.js` (never from the public release), checks that all five platform digests are present, runs `npm test`, and confirms with `npm pack --dry-run` that `checksums.json` is packed before publishing. `checksums.json` is git-ignored; a package published without it fails closed. The npm package version must equal the Git tag without its leading `v`. The package configuration and workflow are ready for public publishing, but npm account setup remains with the owner:

1. Confirm that the npm user or organization scope `@clemensschartmueller` exists and that you can publish within it.
2. Before merging a version bump, bootstrap `@clemensschartmueller/jev-guard@0.2.0` from `npm/jev-guard` in an owner-authenticated environment with `npm publish --access public`. First review it with `npm pack --dry-run`. The first npm publication must use a version whose GitHub Release already contains `checksums.txt` and matching binaries; `v0.2.0` has those assets. Otherwise the launcher installs but cannot download its binary.
3. In the new package's npm settings, configure a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) with organization/user `ClemensSchartmueller`, repository `jev-guard`, workflow filename `release.yml`, environment `npm-publish`, and permission to run `npm publish`. Configure it just before the next release: npm requires its first successful trusted publish within two days.
4. After the other release changes and version bump are merged, tag the next version (for example, `v0.3.0`) and let `release.yml` publish it via OIDC. Verify the npm package is public and installable. A published name/version cannot be reused, so bump the version for each later release.
