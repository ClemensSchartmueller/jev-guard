#!/usr/bin/env bash
# Tests the decision filter of .github/workflows/pr-review-status.yml against
# trimmed GraphQL pullRequest metadata in scripts/testdata/pr-review-status/.
# The filter is extracted from the workflow itself, between its
# "# BEGIN decision" and "# END decision" markers, so the workflow never has to
# check out repository code.
set -euo pipefail

if ! command -v jq >/dev/null; then
  echo "error: jq is required to test the PR review status decision" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workflow="$repo_root/.github/workflows/pr-review-status.yml"
testdata="$repo_root/scripts/testdata/pr-review-status"
fixture="$testdata/base-open-clean.json"

filter="$(awk '/# BEGIN decision/ { on = 1 } on { print } /# END decision/ { on = 0 }' "$workflow")"
if [[ -z "$filter" ]]; then
  echo "error: no decision filter between markers in $workflow" >&2
  exit 1
fi

failures=0

# expect_label <description> <jq edit applied to base fixture> <expected JSON label>
expect_label() {
  local description="$1" edit="$2" want="$3" got
  got="$(jq "$edit" "$fixture" | jq -c "$filter"$'\n'"| .label")"
  if [[ "$got" == "$want" ]]; then
    echo "ok   - $description"
  else
    echo "FAIL - $description: want label $want, got $got" >&2
    failures=$((failures + 1))
  fi
}

# expect_result <description> <jq edit applied to base fixture> <expected JSON {label,add,remove}>
expect_result() {
  local description="$1" edit="$2" want="$3" got
  got="$(jq "$edit" "$fixture" | jq -c "$filter"$'\n'"| {label, add, remove}")"
  if [[ "$got" == "$want" ]]; then
    echo "ok   - $description"
  else
    echo "FAIL - $description: want $want, got $got" >&2
    failures=$((failures + 1))
  fi
}

# CodeRabbit formats severity in the first comment's markdown header.
minor_thread='.reviewThreads.nodes = [{"isResolved":false,"comments":{"nodes":[{
  "author":{"login":"coderabbitai"},
  "body":"<!-- coderabbit-ai-generated:v1 -->\n\n**<picture><img src=\"amber.svg\"></picture> Minor** · **Functional Correctness**"
}]}}]'
major_thread="$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].body |= sub(\"Minor\";\"Major\")"
one_fix_push='.history.nodes = [{commit:{message:"fix one\n\nCodeRabbit-Fix-Round: 1"}}]'
two_fix_pushes="$one_fix_push | .history.nodes += [{commit:{message:\"fix two\\n\\nCodeRabbit-Fix-Round: 2\"}}]"
paused='.issueComments = [{author:{login:"coderabbitai[bot]"},
  body:"@author CodeRabbit paused automatic reviews for this PR after reaching the reviewed commit limit.",
  createdAt:"2026-12-12T19:00:00Z",updatedAt:"2026-12-12T19:06:00Z"}]'
running='.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[0].status = "IN_PROGRESS"'
missing_check='.commits.nodes[0].commit.statusCheckRollup.contexts.nodes |= map(select(.name != "CodeRabbit"))'

expect_label "minor bot thread remains advisory" "$minor_thread" '"pr:ready-for-human"'
expect_label "trivial bot thread remains advisory" \
  "$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].body = \"**Trivial**\"" '"pr:ready-for-human"'
expect_label "human quoting the same header still needs follow-up" \
  "$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].author.login = \"alice\"" '"pr:needs-agent"'
expect_label "unknown format with minor text needs human triage" \
  "$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].body = \"New format **Minor**\"" '"pr:needs-human-decision"'
expect_label "legacy emoji severity header is advisory" \
  "$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].body = \"_⚠️ Potential issue_ | _🟡 Minor_\\nMajor in prose\"" '"pr:ready-for-human"'
expect_label "Critical header cannot be downgraded by later text" \
  "$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].body = \"**Critical** | Minor\\nMinor\"" '"pr:needs-agent"'
expect_label "minor in body cannot classify an unknown header" \
  "$minor_thread | .reviewThreads.nodes[0].comments.nodes[0].body = \"Feedback\\n**Minor**\"" '"pr:needs-human-decision"'
expect_label "advisory thread cannot override an explicit changes request" \
  "$minor_thread | .latestOpinionatedReviews.nodes = [.reviews.nodes[0] + {state:\"CHANGES_REQUESTED\"}]" '"pr:needs-agent"'
expect_label "human pushes and reviews do not consume the fix budget" \
  "$major_thread | .reviews.nodes += [.reviews.nodes[0] + {commit:{oid:\"old\"}}, .reviews.nodes[0] + {commit:{oid:\"older\"}}]" '"pr:needs-agent"'
expect_label "rebased first fix leaves another round" \
  "$major_thread | $one_fix_push | .history.nodes[0].commit.oid = \"rebased\"" '"pr:needs-agent"'
expect_label "second trailer preserves the stop if earlier fixes are squashed" \
  "$major_thread | $two_fix_pushes | .history.nodes |= .[1:]" '"pr:needs-human-decision"'
expect_result "two explicit fix pushes escalate remaining major feedback" \
  "$major_thread | $two_fix_pushes | .labels.nodes = [{name:\"pr:needs-agent\"}]" \
  '{"label":"pr:needs-human-decision","add":["pr:needs-human-decision"],"remove":["pr:needs-agent"]}'
expect_result "clean final review clears escalation" \
  "$minor_thread | $two_fix_pushes | .labels.nodes = [{name:\"pr:needs-human-decision\"}]" \
  '{"label":"pr:ready-for-human","add":["pr:ready-for-human"],"remove":["pr:needs-human-decision"]}'
expect_label "spent budget without a new check stops waiting" "$two_fix_pushes | $missing_check" '"pr:needs-human-decision"'
expect_label "paused with outstanding finding stops fixes" "$paused | $major_thread" '"pr:needs-human-decision"'
expect_label "pause without a new check stops waiting" "$paused | $missing_check" '"pr:needs-human-decision"'
expect_label "later review supersedes pause" \
  "$paused | .reviews.nodes[0].submittedAt = \"2026-12-12T19:07:00Z\"" '"pr:ready-for-human"'
expect_label "CI failure still needs attention after review budget" \
  "$two_fix_pushes | $major_thread | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes[1].conclusion = \"FAILURE\"" '"pr:needs-agent"'
expect_label "human change request takes priority over pause" \
  "$paused | .latestOpinionatedReviews.nodes = [{author:{login:\"alice\",__typename:\"User\"},state:\"CHANGES_REQUESTED\"}]" '"pr:needs-agent"'

expect_label "clean head stays ready after an edited pause notice" "$paused" '"pr:ready-for-human"'
expect_label "advisory head stays ready while paused" "$paused | $minor_thread" '"pr:ready-for-human"'
expect_label "edited walkthrough pauses fixes for bare bot login" \
  "$paused | $major_thread | .issueComments[0].author.login = \"coderabbitai\"" '"pr:needs-human-decision"'
expect_label "other users cannot pause fixes by quoting a notice" \
  "$paused | $major_thread | .issueComments[0].author.login = \"alice\"" '"pr:needs-agent"'
expect_label "later review reopens remaining budget" \
  "$paused | $major_thread | .reviews.nodes[0].submittedAt = \"2026-12-12T19:07:00Z\"" '"pr:needs-agent"'
expect_label "skipped unreviewed head needs a decision while paused" \
  "$paused | .reviews.nodes = [] | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes[0].conclusion = \"SKIPPED\"" '"pr:needs-human-decision"'
expect_label "running review takes priority over failed CI" \
  "$running | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes[1].conclusion = \"FAILURE\"" '"pr:ai-reviewing"'
expect_label "running review takes priority over human request" \
  "$running | .latestOpinionatedReviews.nodes = [{author:{login:\"alice\",__typename:\"User\"},state:\"CHANGES_REQUESTED\"}]" '"pr:ai-reviewing"'
expect_label "running review takes priority over open discussion" \
  "$running | .reviewThreads.nodes = [{isResolved:false}]" '"pr:ai-reviewing"'

metrics="$(jq "$two_fix_pushes | $major_thread" "$fixture" | jq '
  .readyEvents.nodes = [{createdAt:"2026-12-12T19:00:00Z"}]
  | .reviews.nodes += [.reviews.nodes[0] + {commit:{oid:"old"}, submittedAt:"2026-12-12T19:03:00Z"},
                       .reviews.nodes[0] + {commit:{oid:"old"}, submittedAt:"2026-12-12T19:04:00Z"}]
  | .reviewThreads.nodes[0].comments.nodes[0].createdAt = "2026-12-12T19:06:00Z"
  | .reviewThreads.nodes += [.reviewThreads.nodes[0]]
  | .reviewThreads.nodes[1].comments.nodes[0].createdAt = "2026-12-12T19:04:30Z"
' | jq -c "$filter"$'\n'"| .metrics")"
if ! jq -e '. == {reviews:2,fix_pushes:2,reviewed_head:true,ready_at:"2026-12-12T19:00:00Z",late_serious:1}' <<< "$metrics" >/dev/null; then
  echo "FAIL - trial measurements: $metrics" >&2
  failures=$((failures + 1))
else
  echo "ok   - trial measurements count unique reviewed heads and late serious findings"
fi

expect_label "clean open PR is ready for human review" \
  '.' '"pr:ready-for-human"'

expect_label "null statusCheckRollup waits in ai-reviewing" \
  '.commits.nodes[0].commit.statusCheckRollup = null' '"pr:ai-reviewing"'

expect_label "missing CodeRabbit check waits in ai-reviewing" \
  '.commits.nodes[0].commit.statusCheckRollup.contexts.nodes |= map(select(.name != "CodeRabbit"))' '"pr:ai-reviewing"'

expect_label "spoofed CodeRabbit CheckRun from another app is ignored" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == "CodeRabbit")).checkSuite.app.slug = "other-app"' \
  '"pr:ai-reviewing"'

expect_label "spoofed CodeRabbit StatusContext from another creator is ignored" \
  '.commits.nodes[0].commit.statusCheckRollup.contexts.nodes |= map(
    if .name == "CodeRabbit" then
      {"__typename": "StatusContext", "context": "CodeRabbit", "state": "SUCCESS", "createdAt": "2026-12-12T19:06:00Z", "creator": {"login": "other-bot"}}
    else . end
  )' '"pr:ai-reviewing"'

expect_label "CodeRabbit IN_PROGRESS overrides earlier completed check" \
  '.commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
    "__typename": "CheckRun",
    "name": "CodeRabbit",
    "status": "IN_PROGRESS",
    "conclusion": null,
    "startedAt": "2026-12-12T19:06:00Z",
    "completedAt": null,
    "checkSuite": {"app": {"slug": "coderabbitai"}, "workflowRun": null}
  }]' '"pr:ai-reviewing"'

expect_label "CodeRabbit QUEUED with null startedAt overrides earlier completed check" \
  '.commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
    "__typename": "CheckRun",
    "name": "CodeRabbit",
    "status": "QUEUED",
    "conclusion": null,
    "startedAt": null,
    "completedAt": null,
    "checkSuite": {"app": {"slug": "coderabbitai"}, "workflowRun": null}
  }]' '"pr:ai-reviewing"'

expect_label "CodeRabbit StatusContext PENDING is ai-reviewing" \
  '.commits.nodes[0].commit.statusCheckRollup.contexts.nodes |= map(
    if .name == "CodeRabbit" then
      {"__typename": "StatusContext", "context": "CodeRabbit", "state": "PENDING", "createdAt": "2026-12-12T19:06:00Z", "creator": {"login": "coderabbitai"}}
    else . end
  )' '"pr:ai-reviewing"'

for cr_conclusion in FAILURE TIMED_OUT CANCELLED; do
  expect_label "CodeRabbit CheckRun $cr_conclusion needs agent" \
    "(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == \"CodeRabbit\")).conclusion = \"$cr_conclusion\"" \
    '"pr:needs-agent"'
done

for cr_conclusion in SKIPPED NEUTRAL; do
  expect_label "CodeRabbit CheckRun $cr_conclusion with green CI is ready for human" \
    "(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == \"CodeRabbit\")).conclusion = \"$cr_conclusion\"" \
    '"pr:ready-for-human"'
done

expect_label "CodeRabbit CHANGES_REQUESTED with 0 unresolved threads needs agent" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "CHANGES_REQUESTED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "submittedAt": "2026-12-12T19:05:00Z"
  }]' '"pr:needs-agent"'

expect_label "active CodeRabbit CHANGES_REQUESTED from an earlier commit keeps needs-agent" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "CHANGES_REQUESTED",
    "commit": {"oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    "submittedAt": "2026-12-12T19:00:00Z"
  }]' '"pr:needs-agent"'

expect_label "CodeRabbit APPROVED does not count as human approval" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "APPROVED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "submittedAt": "2026-12-12T19:05:00Z"
  }]' '"pr:ready-for-human"'

expect_label "unresolved active review thread needs agent even if CodeRabbit approved" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "APPROVED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "submittedAt": "2026-12-12T19:05:00Z"
  }] | .reviewThreads.nodes += [{"isResolved": false, "isOutdated": false}]' '"pr:needs-agent"'

expect_label "unresolved outdated review thread needs agent" \
  '.reviewThreads.nodes += [{"isResolved": false, "isOutdated": true}]' '"pr:needs-agent"'

expect_label "legacy CodeRabbit architecture finding on HEAD needs agent when unopinionated" \
  '.reviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "COMMENTED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "body": "<!-- actionable-architecture-row:start -->\nFinding",
    "submittedAt": "2026-12-12T19:05:10Z"
  }]' '"pr:needs-agent"'

expect_label "legacy CodeRabbit architecture finding on older commit does not block HEAD" \
  '.reviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "COMMENTED",
    "commit": {"oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    "body": "<!-- actionable-architecture-row:start -->\nFinding",
    "submittedAt": "2026-12-12T19:00:00Z"
  }]' '"pr:ready-for-human"'

expect_label "stale CodeRabbit APPROVED on older commit does not suppress architecture finding on HEAD" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "APPROVED",
    "commit": {"oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    "submittedAt": "2026-12-12T19:00:00Z"
  }] | .reviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "COMMENTED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "body": "<!-- actionable-architecture-row:start -->\nFinding",
    "submittedAt": "2026-12-12T19:05:10Z"
  }]' '"pr:needs-agent"'

expect_label "CodeRabbit explicit APPROVED on HEAD overrides legacy architecture finding marker on HEAD" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "APPROVED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "submittedAt": "2026-12-12T19:06:00Z"
  }] | .reviews.nodes += [{
    "author": {"__typename": "Bot", "login": "coderabbitai"},
    "state": "COMMENTED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "body": "<!-- actionable-architecture-row:start -->\nFinding",
    "submittedAt": "2026-12-12T19:05:10Z"
  }]' '"pr:ready-for-human"'

expect_label "human CHANGES_REQUESTED overrides CodeRabbit approval" \
  '.latestOpinionatedReviews.nodes += [
    {
      "author": {"__typename": "Bot", "login": "coderabbitai"},
      "state": "APPROVED",
      "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
      "submittedAt": "2026-12-12T19:05:00Z"
    },
    {
      "author": {"__typename": "User", "login": "ClemensSchartmueller"},
      "state": "CHANGES_REQUESTED",
      "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
      "submittedAt": "2026-12-12T19:06:00Z"
    }
  ]' '"pr:needs-agent"'

expect_label "human COMMENTED review without unresolved threads stays ready for human" \
  '.reviews.nodes += [{
    "author": {"__typename": "User", "login": "ClemensSchartmueller"},
    "state": "COMMENTED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "body": "Looks promising so far",
    "submittedAt": "2026-12-12T19:06:00Z"
  }]' '"pr:ready-for-human"'

expect_label "human APPROVED on HEAD transitions to human-approved" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "User", "login": "ClemensSchartmueller"},
    "state": "APPROVED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "submittedAt": "2026-12-12T19:06:00Z"
  }]' '"pr:human-approved"'

expect_label "stale human APPROVED on older commit requires new human review" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "User", "login": "ClemensSchartmueller"},
    "state": "APPROVED",
    "commit": {"oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    "submittedAt": "2026-12-12T19:00:00Z"
  }]' '"pr:ready-for-human"'

expect_label "failing CI CheckRun needs agent" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == "Test (windows-latest)")).conclusion = "FAILURE"' \
  '"pr:needs-agent"'

expect_label "cancelled CI CheckRun needs agent" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == "Test (windows-latest)")).conclusion = "CANCELLED"' \
  '"pr:needs-agent"'

expect_label "failed CI CheckRun superseded by newer SUCCESS rerun is ready for human" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == "Test (windows-latest)")).conclusion = "FAILURE"
   | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
     "__typename": "CheckRun",
     "name": "Test (windows-latest)",
     "status": "COMPLETED",
     "conclusion": "SUCCESS",
     "startedAt": "2026-12-12T19:10:00Z",
     "completedAt": "2026-12-12T19:12:00Z",
     "checkSuite": {"app": {"slug": "github-actions"}, "workflowRun": {"workflow": {"name": "CI"}}}
   }]' '"pr:ready-for-human"'

expect_label "competing publisher CheckRun with same name does not supersede failed CI CheckRun" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == "Test (windows-latest)")).conclusion = "FAILURE"
   | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
     "__typename": "CheckRun",
     "name": "Test (windows-latest)",
     "status": "COMPLETED",
     "conclusion": "SUCCESS",
     "startedAt": "2026-12-12T19:10:00Z",
     "completedAt": "2026-12-12T19:12:00Z",
     "checkSuite": {"app": {"slug": "third-party-ci"}, "workflowRun": null}
   }]' '"pr:needs-agent"'

expect_label "failed CI CheckRun superseded by QUEUED rerun with null startedAt waits instead of ready" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name == "Test (windows-latest)")).conclusion = "FAILURE"
   | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
     "__typename": "CheckRun",
     "name": "Test (windows-latest)",
     "status": "QUEUED",
     "conclusion": null,
     "startedAt": null,
     "completedAt": null,
     "checkSuite": {"app": {"slug": "github-actions"}, "workflowRun": {"workflow": {"name": "CI"}}}
   }]' 'null'

expect_label "IN_PROGRESS CI CheckRun waits instead of human-approved even if human approved HEAD" \
  '.latestOpinionatedReviews.nodes += [{
    "author": {"__typename": "User", "login": "ClemensSchartmueller"},
    "state": "APPROVED",
    "commit": {"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    "submittedAt": "2026-12-12T19:06:00Z"
  }] | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
    "__typename": "CheckRun",
    "name": "Release pack dry-run",
    "status": "IN_PROGRESS",
    "conclusion": null,
    "startedAt": "2026-12-12T19:06:00Z",
    "completedAt": null,
    "checkSuite": {"app": {"slug": "github-actions"}, "workflowRun": {"workflow": {"name": "CI"}}}
  }]' 'null'

expect_result "successful CI CheckRun rerun IN_PROGRESS strips pr:ready-for-human" \
  '.labels.nodes = [{"name": "pr:ready-for-human"}]
   | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
     "__typename": "CheckRun",
     "name": "Test (windows-latest)",
     "status": "IN_PROGRESS",
     "conclusion": null,
     "startedAt": "2026-12-12T19:10:00Z",
     "completedAt": null,
     "checkSuite": {"app": {"slug": "github-actions"}, "workflowRun": {"workflow": {"name": "CI"}}}
   }]' '{"label":null,"add":[],"remove":["pr:ready-for-human"]}'

expect_label "missing CI workflow checks on main waits even when unrelated StatusContext passed" \
  '.commits.nodes[0].commit.statusCheckRollup.contexts.nodes |= (
    map(select(.name == "CodeRabbit")) + [{
      "__typename": "StatusContext",
      "context": "ci/external",
      "state": "SUCCESS",
      "createdAt": "2026-12-12T19:04:00Z",
      "creator": {"login": "ci-bot"}
    }]
  )' 'null'

expect_label "all-SKIPPED CI workflow checks on main needs agent" \
  '(.commits.nodes[0].commit.statusCheckRollup.contexts.nodes[] | select(.name != "CodeRabbit")).conclusion = "SKIPPED"' \
  '"pr:needs-agent"'

expect_label "non-main base branch without CI workflow checks is ready when CodeRabbit is clean" \
  '.baseRefName = "release/v0.7.0"
   | .commits.nodes[0].commit.statusCheckRollup.contexts.nodes |= map(select(.name == "CodeRabbit"))' \
  '"pr:ready-for-human"'

for ci_state in ERROR FAILURE; do
  expect_label "failing CI StatusContext ($ci_state) needs agent" \
    ".commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
      \"__typename\": \"StatusContext\",
      \"context\": \"ci/external\",
      \"state\": \"$ci_state\",
      \"createdAt\": \"2026-12-12T19:04:00Z\",
      \"creator\": {\"login\": \"ci-bot\"}
    }]" '"pr:needs-agent"'
done

for self_wf in "Sync PR review status" "Relay PR event" "Relay PR review event"; do
  expect_label "own $self_wf check failure is ignored" \
    ".commits.nodes[0].commit.statusCheckRollup.contexts.nodes += [{
      \"__typename\": \"CheckRun\",
      \"name\": \"$self_wf\",
      \"status\": \"COMPLETED\",
      \"conclusion\": \"FAILURE\",
      \"startedAt\": \"2026-12-12T19:06:00Z\",
      \"completedAt\": \"2026-12-12T19:06:30Z\",
      \"checkSuite\": {\"app\": {\"slug\": \"github-actions\"}, \"workflowRun\": {\"workflow\": {\"name\": \"$self_wf\"}}}
    }]" '"pr:ready-for-human"'
done

expect_result "draft PR strips pr:* labels while preserving unrelated labels" \
  '.isDraft = true | .labels.nodes = [{"name": "bug"}, {"name": "pr:ready-for-human"}]' \
  '{"label":null,"add":[],"remove":["pr:ready-for-human"]}'

for closed_state in CLOSED MERGED; do
  expect_result "$closed_state PR is a strict no-op even with pr:* labels" \
    ".state = \"$closed_state\" | .labels.nodes = [{\"name\": \"pr:ready-for-human\"}]" \
    '{"label":null,"add":[],"remove":[]}'
done

expect_result "transition removes stale pr:* labels and preserves unrelated labels" \
  '.labels.nodes = [{"name": "bug"}, {"name": "documentation"}, {"name": "pr:ai-reviewing"}, {"name": "pr:needs-agent"}]' \
  '{"label":"pr:ready-for-human","add":["pr:ready-for-human"],"remove":["pr:ai-reviewing","pr:needs-agent"]}'

expect_result "converged PR produces empty add and remove" \
  '.labels.nodes = [{"name": "bug"}, {"name": "pr:ready-for-human"}]' \
  '{"label":"pr:ready-for-human","add":[],"remove":[]}'

# GitHub's default Actions event policy blocks pull_request_target in public
# repositories (runs end in startup_failure); PR events go through the
# zero-permission relay in pr-review-relay.yml instead.
shopt -s nullglob
workflow_files=("$repo_root"/.github/workflows/*.yml "$repo_root"/.github/workflows/*.yaml)
shopt -u nullglob
if grep -nE '\bpull_request_target\b' "${workflow_files[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' >&2; then
  echo "FAIL - workflows must not trigger on pull_request_target" >&2
  failures=$((failures + 1))
else
  echo "ok   - no workflow triggers on pull_request_target"
fi

if ((failures > 0)); then
  echo "$failures PR review status decision test(s) failed" >&2
  exit 1
fi
