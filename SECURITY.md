# Security policy

## Supported versions

Only the latest release of `jev-guard` gets security fixes. Upgrade to it, then re-run `jev-guard init`.

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/ClemensSchartmueller/jev-guard/security/advisories/new). Please don't open a public issue, pull request or discussion for a vulnerability.

Include the affected version, the harness (Claude Code, Codex or Antigravity) and your operating system, and the steps to reproduce the issue.

You can expect an acknowledgement within a week. Confirmed issues are fixed in a release and published as a GitHub security advisory, with credit to the reporter unless you'd rather not be named.

## Scope

`jev-guard` decides which agent tool calls are allowed, need approval or are denied. A way to make it allow a call that its [security model](docs/security-model.md) says should need approval or be denied is in scope. Weaknesses in the harnesses themselves, or in the TypeSafe service, should be reported to their maintainers.
