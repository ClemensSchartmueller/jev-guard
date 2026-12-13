# Triage Labels

The skills speak in terms of five canonical triage roles. This file maps those roles to the actual label strings used in this repo's issue tracker.

| Label in mattpocock/skills | Label in our tracker | Meaning                                  |
| -------------------------- | -------------------- | ---------------------------------------- |
| `needs-triage`             | `needs-triage`       | Maintainer needs to evaluate this issue  |
| `needs-info`               | `needs-info`         | Waiting on reporter for more information |
| `ready-for-agent`          | `ready-for-agent`    | Fully specified, ready for an AFK agent  |
| `ready-for-human`          | `ready-for-human`    | Requires human implementation            |
| `wontfix`                  | `wontfix`            | Will not be actioned                     |

When a skill mentions a role (e.g. "apply the AFK-ready triage label"), use the corresponding label string from this table.

Edit the "Label in our tracker" column to match whatever vocabulary you actually use.

## PR review status labels

Pull requests use four mutually exclusive `pr:*` labels managed automatically by `.github/workflows/pr-review-status.yml` (with `.github/workflows/pr-review-relay.yml` relaying pull request and review events, including fork PRs, and `.coderabbit.yaml` configuring `review_progress`, `fail_commit_status`, and `auto_approvals`):

| Label                | Meaning                                                                             |
| -------------------- | ----------------------------------------------------------------------------------- |
| `pr:ai-reviewing`    | Waiting for CodeRabbit review on head commit, or CodeRabbit check is in progress    |
| `pr:needs-agent`     | Needs follow-up: CodeRabbit findings/changes requested, failing CI, or human changes requested |
| `pr:ready-for-human` | CodeRabbit clean and CI passing; waiting on human review                            |
| `pr:human-approved`  | Approved by a human reviewer on the latest commit                                   |

Agents looking for PRs that need follow-up can filter with `gh pr list --label pr:needs-agent`. Draft PRs and PRs where CodeRabbit finished while CI is still running keep `pr:*` labels cleared until CI completes.
