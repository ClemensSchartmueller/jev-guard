# AGENTS.md

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues on `ClemensSchartmueller/jev-guard` (via `gh`). See `docs/agents/issue-tracker.md`.

### Triage labels

Default canonical labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Verification

Run `./scripts/check.sh` before pushing (pins Go from `go.mod`, checks formatting, cross-OS `go vet`, Go tests, the macOS CI retry decision test, and npm launcher tests).

### Stitch Loop triage

Reviewing Stitch Loop findings (insights) and proposals (solutions) for this repo, by hand or on a schedule: see `docs/agents/stitch-loop-triage.md`.
