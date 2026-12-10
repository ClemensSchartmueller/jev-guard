# Stitch Loop triage

Stitch Loop runs standing **loops** (objective + autonomy level) against this repo and produces **insights** (findings, with `priority` P0–P3 and `altitude`) and **solutions** (proposals answering an insight; some become `stitch/*` PRs). A triage run reads them, sorts them into urgent / major / rest, and tells the maintainer about the urgent and major ones.

## Setup (once per machine)

1. `stitch --version`; if missing, `npm install -g @google/stitch` (Node 20+).
2. `stitch enable loop`.
3. `stitch agent-skills add --target claude` installs the Stitch skill into `.claude/skills/stitch/` (git-ignored; reinstall to update). Its `references/priorities-and-insights.md` and `references/chat.md` are the source of truth for the commands below.
4. Auth: `stitch status --json` must show `"authenticated": true`. Interactive: `stitch login` (opens a browser; ask the maintainer first). Headless or scheduled: `STITCH_API_KEY` in the environment, or `stitch login --api-key` (stored in `~/.stitch.json`, never in the repo).
5. Bind the workspace: `stitch config set workspace <workspace-id>`. This writes `./.stitch.json`, which is git-ignored; the workspace id is in the maintainer's private notes.

## Triage run

Always pass `--json`, which keeps the CLI out of its interactive TUI. Field masks (`--fields`) reject unknown fields with `VALIDATION_ERROR`, so fetch whole records and project with `jq`.

1. **Loops**: `stitch find loops --json`. Note each loop's `id`, `title`, `autonomyLevel`, and `isBlocked`.
2. **Insights**: `stitch find insights --json`, then
   `jq -r '.data.items[] | [.priority,.altitude,.state,(.read//false),(.goals[0]|split("/")|last),.id,.title] | @tsv' | sort`.
   `goals[0]` is the owning loop id; `read: false` marks insights nobody has opened yet. Fetch one in full with `stitch get insight <id> --json`.
3. **Solutions**: `stitch find solutions --json`. `insights[]` links each to its insight, `spec.summary` is the proposal, `comparisonData.axes` grades value / scope / risk, `solutionSetInfo.recommendedRank` is Stitch's pick, and `taskCreated: true` means Stitch opened a branch or PR for it. Full spec: `stitch get solution <id> --json`.
4. **Cross-check** every P0/P1 insight and every `taskCreated` solution against the repo before reporting: open issues and PRs (`gh issue list`, `gh pr list`, including `stitch/*` heads), commits on `main` and active branches, and the maintainer's private security notes. Mark each as new, already tracked (name the issue/PR/commit), or already fixed.
5. **Classify**:
   - **Urgent**: any P0; any P1 from the security loop; any blocked loop.
   - **Major**: other P1s; `taskCreated` solutions whose PR is open and unreviewed.
   - **Rest**: P2/P3, counted per loop.
6. **Report** to the maintainer: urgent and major items first (title, loop, tracked-or-new, recommended solution), then the per-loop counts of the rest. When nothing is urgent or major, say so in one line.

## Security-loop findings stay private

Insights from the security loop can describe unfixed bypasses. Report them to the maintainer only, in the private channel. Public issues, PR bodies, commit messages, and docs use neutral wording ("hardening", "path handling") until the fix ships, following the project's existing advisory process.

## Scheduling

A recurring check runs the **Triage run** headlessly with `STITCH_API_KEY` set, and notifies the maintainer only when the run finds urgent or major items that were not in the previous report. Insight generation is server-side and slow (15 minutes or more per pass), so a daily cadence is enough.
