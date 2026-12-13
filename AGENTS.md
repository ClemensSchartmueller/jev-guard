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

Before responding to PR feedback, follow the [review policy](docs/agents/automated-reviews.md), including the two-round limit, required fix commit trailer and human handoff rules.
