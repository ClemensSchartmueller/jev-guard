# Stitch Loop triage

Stitch Loop runs standing **loops** (objective + autonomy level) against this repo and produces **insights** (findings, with `priority` P0–P3 and `altitude`) and **solutions** (proposals answering an insight; some become `stitch/*` PRs). A triage run reads them, sorts them into urgent / major / rest, and tells the maintainer about the urgent and major ones.

## Setup (once per machine)

Run every step from the repository root (`cd "$(git rev-parse --show-toplevel)"`). `stitch agent-skills add` and `stitch config set workspace` write into the current directory, and only the root copies are git-ignored, so never run them from a subdirectory such as `docs/`.

1. `stitch --version`; if missing, `npm install -g @google/stitch` (Node 20+).
2. `stitch enable loop`.
3. `stitch agent-skills add --target claude` installs the Stitch skill into `.claude/skills/stitch/` (git-ignored; reinstall to update). Its `references/priorities-and-insights.md` and `references/chat.md` are the source of truth for the commands below.
4. Auth: `stitch status --json` must show `"authenticated": true`. Interactive: `stitch login` (opens a browser; ask the maintainer first). Headless or scheduled: `STITCH_API_KEY` in the environment, or `stitch login --api-key "$STITCH_API_KEY"` to persist it in `~/.stitch.json` (never in the repo).
5. Bind the workspace: `stitch config set workspace <workspace-id>`. This writes `./.stitch.json`. The workspace id is in the maintainer's private notes.

## Triage run

Always pass `--json`, which keeps the CLI out of its interactive TUI. Field masks (`--fields`) reject unknown fields with `VALIDATION_ERROR`, so fetch whole records and project with `jq`.

Listings are paged. Without `--page-size`, `stitch find` stops at 50 items and sets `data.isTruncated: true`, but gives no `nextPageToken`. Records past the first 50 are dropped silently, and a P0 among them would be missed. Fetch every listing with this helper, which follows `nextPageToken` to the last page. It fails if any page fails, and it fails if the last page is still truncated:

```bash
set -o pipefail
# stitch_all <resource>: every item as one JSON array; non-zero exit on any failure.
stitch_all() {
  local tok="" page out rc
  out=$(mktemp) || return
  while :; do
    page=$(stitch find "$1" --json --page-size 100 ${tok:+--page-token "$tok"}) &&
      jq -c 'if .success == true then .data.items[] else error("stitch find failed") end' <<<"$page" >>"$out" &&
      tok=$(jq -r '.data.nextPageToken // empty' <<<"$page") || { rm -f "$out"; return 1; }
    [ -n "$tok" ] && continue
    jq -e '.data.isTruncated == false' >/dev/null <<<"$page" || { echo "stitch find $1: truncated, no nextPageToken" >&2; rm -f "$out"; return 1; }
    jq -s . "$out"; rc=$?; rm -f "$out"; return "$rc"
  done
}
```

If any step below exits non-zero, stop and report the failure. Do not report it as "no findings".

1. **Loops**: `stitch_all loops`. Note each loop's `id`, `title`, `autonomyLevel`, and `isBlocked`.
2. **Insights**:
   `stitch_all insights | jq -r 'def v: if type == "object" then .value else . end; .[] | [(.priority|v),(.altitude|v),.state,(.read//false),((.goals//[])|map(split("/")|last)|join(",")),.id,.title] | @tsv' | sort`.
   `priority` and `altitude` can come back either as a string or as `{"value": ...}`. `v` reads either shape. The loop column lists every loop id in `goals`, comma-separated (an insight can belong to more than one loop; empty if it has none); `read: false` marks insights nobody has opened yet. Fetch one in full with `stitch get insight <id> --json`.
3. **Solutions**: `stitch_all solutions`. `insights[]` links each to its insight, `spec.summary` is the proposal, `comparisonData.axes` grades value / scope / risk, `solutionSetInfo.recommendedRank` is Stitch's pick, and `taskCreated: true` means Stitch opened a branch or PR for it. Full spec: `stitch get solution <id> --json`.
4. **Cross-check** every P0/P1 insight and every `taskCreated` solution against the repo before reporting: all open issues and PRs (`gh issue list --limit 1000`, `gh pr list --limit 1000`, including `stitch/*` heads; the default limit is 30), commits on `main` and active branches, and the maintainer's private security notes. Mark each as new, already tracked (name the issue/PR/commit), or already fixed.
5. **Classify**:
   - **Urgent**: any P0; any P1 whose loop column includes the security loop; any blocked loop.
   - **Major**: other P1s; `taskCreated` solutions whose PR is open and unreviewed.
   - **Rest**: P2/P3, counted per loop.
6. **Report** to the maintainer: urgent and major items first (title, loop, tracked-or-new, recommended solution), then the per-loop counts of the rest. When nothing is urgent or major, say so in one line.

## Security-loop findings stay private

Insights from the security loop can describe unfixed bypasses. Report them to the maintainer only, in the private channel. Public issues, PR bodies, commit messages, and docs use neutral wording ("hardening", "path handling") until the fix ships, following the project's existing advisory process.
