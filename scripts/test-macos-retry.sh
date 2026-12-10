#!/usr/bin/env bash
# Tests the decision filter of .github/workflows/macos-retry.yml against job
# metadata recorded from real CI runs (scripts/testdata/macos-retry/, trimmed
# to run and job metadata). The filter is extracted from the workflow
# itself, between its "# BEGIN decision" and "# END decision" markers, so the
# workflow never has to check out repository code.
set -euo pipefail

if ! command -v jq >/dev/null; then
  echo "error: jq is required to test the macOS retry decision" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workflow="$repo_root/.github/workflows/macos-retry.yml"
testdata="$repo_root/scripts/testdata/macos-retry"

filter="$(awk '/# BEGIN decision/ { on = 1 } on { print } /# END decision/ { on = 0 }' "$workflow")"
if [[ -z "$filter" ]]; then
  echo "error: no decision filter between markers in $workflow" >&2
  exit 1
fi

failures=0

# expect <description> <fixture> <jq edit applied to the fixture> <expected rerun ids as JSON>
expect() {
  local description="$1" fixture="$2" edit="$3" want="$4" got
  got="$(jq "$edit" "$testdata/$fixture.json" | jq -c "$filter"$'\n'"| .rerun")"
  if [[ "$got" == "$want" ]]; then
    echo "ok   - $description"
  else
    echo "FAIL - $description: want rerun $want, got $got" >&2
    failures=$((failures + 1))
  fi
}

not_acquired_job=148410569743

expect "re-runs a macOS job never acquired on a push to main" \
  main-push-macos-not-acquired '.' "[$not_acquired_job]"
expect "re-runs on the second attempt" \
  main-push-macos-not-acquired '.run.run_attempt = 2' "[$not_acquired_job]"
expect "stops at the attempt cap" \
  main-push-macos-not-acquired '.run.run_attempt = 3' '[]'
expect "skips a pull request run" \
  pr-macos-not-acquired '.' '[]'
expect "skips a push to another branch" \
  main-push-macos-not-acquired '.run.head_branch = "release/v9"' '[]'
expect "skips a successful run" \
  main-push-success '.' '[]'
expect "skips a real macOS test failure, even on a push to main" \
  pr-macos-test-failure '.run.event = "push" | .run.head_branch = "main"' '[]'
expect "skips a macOS job cancelled after it started" \
  main-push-success '.run.conclusion = "cancelled" | (.jobs[] | select(.name == "Test (macos-latest)") | .conclusion) = "cancelled"' '[]'
expect "skips a cancelled macOS job that has a runner but no steps" \
  main-push-macos-not-acquired '(.jobs[] | select(.name == "Test (macos-latest)")) |= (.runner_id = 7 | .runner_name = "GitHub Actions 7")' '[]'
expect "skips a non-macOS job that was never acquired" \
  main-push-macos-not-acquired '(.jobs[] | select(.name == "Test (macos-latest)") | .name) = "Test (windows-latest)"' '[]'
expect "treats a null runner as no runner" \
  main-push-macos-not-acquired '(.jobs[] | select(.name == "Test (macos-latest)")) |= (.runner_id = null | .runner_name = null)' "[$not_acquired_job]"

if ((failures > 0)); then
  echo "$failures macOS retry decision test(s) failed" >&2
  exit 1
fi
