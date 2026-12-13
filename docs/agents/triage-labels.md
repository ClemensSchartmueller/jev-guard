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

The [PR relay](../../.github/workflows/pr-review-relay.yml) forwards PR and review events. CodeRabbit comment edits also trigger reconciliation. Find follow-up work with `gh pr list --label pr:needs-agent` and check the [review policy](automated-reviews.md) before acting.
