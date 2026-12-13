# AGENTS.md

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues on `ClemensSchartmueller/jev-guard` (via `gh`). See `docs/agents/issue-tracker.md`.

### AI disclosure

End every GitHub issue, pull request, comment and review body you write with a disclosure footer naming the agent and model, e.g. `🤖 Written by Claude Code (claude-opus-5-5)`. This applies whether you post through `gh`, an MCP tool or the API, and also when you edit an existing body.

### Triage labels

Default canonical labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Verification

Run `./scripts/check.sh` before pushing (pins Go from `go.mod`, checks formatting, cross-OS `go vet`, Go tests, workflow decision tests, and npm launcher tests).

### Stitch Loop triage

Reviewing Stitch Loop findings (insights) and proposals (solutions) for this repo, by hand or on a schedule: see `docs/agents/stitch-loop-triage.md`.

### Automated PR reviews

- Before acting, check the PR history and [review status rules](docs/agents/triage-labels.md). Allow at most two autonomous CodeRabbit fix pushes per PR across all sessions. Count each distinct earlier commit reviewed by CodeRabbit as a spent round, even if a human pushed the next change. Repeated reviews of the same commit count once.
- Verify findings against the code. Batch confirmed Major and Critical fixes into one tested push per round. Include Minor fixes only when clearly correct, cheap and in scope. Never push solely for advisory feedback. Defer unrelated changes and speculative improvements.
- Stop autonomous review fixes when CodeRabbit pauses, the budget runs out, or the PR has `pr:needs-human-decision`. Stop the review watcher and summarize outstanding concerns, evidence and suggested next steps for the human. Do not restart the cycle in another session.
- Never automatically resume CodeRabbit, request a full review to obtain approval, bulk-resolve discussions, approve on the user's behalf or bypass required checks. A human can request a final incremental review with `@coderabbitai review`.
- Treat CI failures and human change requests separately. Address those within scope without restarting automated review fixes. A local CodeRabbit pass is optional and limited to one per PR.
