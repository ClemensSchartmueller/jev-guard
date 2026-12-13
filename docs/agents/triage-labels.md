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

The [status workflow](../../.github/workflows/pr-review-status.yml) manages one PR status at a time. These labels route work. They do not grant approval, resolve conversations or change branch protection.

| Label | Meaning |
| --- | --- |
| `pr:ai-reviewing` | Waiting for CodeRabbit on the current commit |
| `pr:needs-agent` | CI failed, a reviewer needs a response, or CodeRabbit follow-up is within budget |
| `pr:needs-human-decision` | Automated review stopped. A maintainer should assess outstanding feedback or decide whether to request another review |
| `pr:ready-for-human` | CI passed and no blocking feedback remains. Advisory comments may still be open |
| `pr:human-approved` | A human approved the current commit and no higher-priority action remains |

Draft PRs have no status label. When review is clear but CI is pending, the workflow clears the status until CI completes. It creates the decision label on first use.

### When to stop

[CodeRabbit](../../.coderabbit.yaml) pauses after two reviewed commits. Its counter can reset. The workflow independently counts distinct commits other than the current head with submitted CodeRabbit reviews over the PR's lifetime. This conservative estimate counts human pushes and rebases too. Two reviews of the same commit count once. For example, after reviews of A and B, a push of C spends the second round. A clean final review can still move C to human review.

A pause notice from CodeRabbit stops follow-up until a later review. After two rounds, a missing or skipped review or remaining blocking feedback goes to a maintainer. A running review can finish. CI failures, human change requests and unresolved discussions from other reviewers still need attention, even when CodeRabbit work has stopped. Check the history before acting on `pr:needs-agent`.

Only recognized Minor and Trivial headers in CodeRabbit's opening thread comments are advisory. Unknown formats, explicit change requests and unapproved architecture findings still require triage. If GitHub requires conversation resolution, review any outstanding discussions before merging.

For a final pass, a maintainer can comment `@coderabbitai review` to check new commits. Keep automatic review paused. Follow the [agent policy](../../AGENTS.md#automated-pr-reviews) for batching and handoff.

### Evaluate after 20 PRs

For the first 20 non-draft PRs under this policy, compare distinct reviewed commits, agent fix pushes, elapsed time from ready-for-review to human handoff and confirmed Major or Critical findings first raised after round two. Record unreviewed final commits separately so a pause is never counted as a clean review.
