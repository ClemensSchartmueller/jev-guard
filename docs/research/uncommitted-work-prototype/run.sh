#!/usr/bin/env bash
# PROTOTYPE (#232). Everything runs in disposable repositories under a new temporary folder, with
# the rest of the disk read-only (bubblewrap). Linux only. Needs git, go, node, npm, make, perl, python3, rsync.
#   run.sh           all cases, then the demo against real Git (about a minute)
#   run.sh timing    added time per command (about a minute; run it on an idle machine)
#   run.sh sessions  real Claude Code sessions with the small model; uses your plan
#   run.sh semantic  the small-model comparison; uses your plan
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/uwp-XXXXXX")
trap 'chmod -R u+w "$tmp" && rm -rf "$tmp"' EXIT
cd "$here"
go build -o "$tmp/runner" ./runner
mkdir "$tmp/repos" "$tmp/empty"
case ${1:-cases} in
cases)
  # The two parts share nothing and mostly wait, so they run side by side.
  mkdir "$tmp/demo"
  node demo/check.mjs demo.html 60 > "$tmp/presses.json"
  "$tmp/runner" demo-check -scratch "$tmp/demo" -demo "$tmp/presses.json" > "$here/results/demo-check.txt" & demo=$!
  "$tmp/runner" cases -scratch "$tmp/repos" -out "$here/results/cases.jsonl" > "$here/results/cases.md"
  ok=0; wait $demo || ok=1
  cat "$here/results/cases.md" "$here/results/demo-check.txt"; exit $ok ;;
timing) "$tmp/runner" timing -scratch "$tmp/repos" -out "$here/results/timing.md" ;;
sessions)
  cp "$tmp/runner" "$tmp/repos/runner"
  for t in "$here"/sessions/tasks/*.txt; do "$here/sessions/run.sh" "$tmp/repos/runner" "$tmp/repos" "$(basename "$t" .txt)"; done
  python3 "$here/sessions/summary.py" "$tmp"/repos/session-* ;;
semantic)
  "$tmp/runner" judgments > "$tmp/judgments.json"
  UWP_EMPTY=$tmp/empty node semantic/run.mjs "$tmp/judgments.json" "$tmp/semantic.json" 3
  python3 semantic/score.py "$tmp/semantic.json" ;;
*) sed -n 2,8p "$0"; exit 2 ;;
esac
