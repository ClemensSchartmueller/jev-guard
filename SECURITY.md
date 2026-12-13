# Security policy

## Supported versions

Only the latest release of `jev-guard` gets security fixes. Upgrade to it, then re-run `jev-guard init`.

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/ClemensSchartmueller/jev-guard/security/advisories/new). Please don't open a public issue, pull request or discussion for a vulnerability.

Include the affected version, the harness (Claude Code, Codex or Antigravity) and your operating system, and the steps to reproduce the issue.

You can expect an acknowledgement within a week. Confirmed issues are fixed in a release and published as a GitHub security advisory, with credit to the reporter unless you'd rather not be named.

## Scope

`jev-guard` decides which agent tool calls are allowed, need approval or are denied. A way to make it allow a call that its [security model](docs/security-model.md) says should need approval or be denied is in scope. Weaknesses in the harnesses themselves, or in the TypeSafe service, should be reported to their maintainers.

## How fixes are disclosed

Every security fix is listed in the release notes. Whether it also gets a GitHub security advisory depends on what it fixes:

- **Advisory:** the fix restores a property the [security model](docs/security-model.md) promises (a call it says is denied, needs approval or stays inside the workspace), in a supported configuration, and an attacker can reach the gap, for example by steering the agent with injected content. An automatic `ALLOW` that should not have happened raises the severity. So does a check that was skipped without the call reaching semantic evaluation.
- **Release note only, under "Security hardening":** the fix adds a new check or depth behind another control, or makes a control stricter while a human still had to approve (an `ASK` that becomes a `DENY`), or the gap needs a setting or access that only a trusted local user has.

Bypasses with the same root cause, fixed by one change and affecting the same versions, share one advisory. Independent fixes get separate advisories.

Advisories name the affected and patched versions of the npm package, the conditions and impact, the fix and any workaround. They don't include step-by-step reproduction. They are published on the day of the patched release, after the release is verified on npm, and linked from its release notes. `npm audit` and Dependabot read them from the GitHub Advisory Database. A CVE ID is requested for advisories of medium severity or higher.
