# Bounded review trial

The repository maintainer owns the evaluation of the first 20 PRs made ready for review after rollout. Use the **Sync PR review status** GitHub Actions run summaries as the measurement record. Each successful reconciliation records a timestamped snapshot for the PR. Count each PR once.

- Use the first handoff to `pr:ready-for-human`, `pr:needs-human-decision` or `pr:human-approved` for elapsed seconds. The clock starts at the first ready-for-review event or PR creation if opened ready.
- Use the last snapshot before merge or closure for distinct commits with submitted CodeRabbit reviews and marked autonomous fix pushes. A squash can hide earlier pushes. Check earlier snapshots in that case.
- Review the Major and Critical inline threads first posted after the second distinct reviewed commit. Confirm actual defects manually and exclude duplicates. Summary-only findings require manual inspection too.
- Report heads without a submitted review separately. A skipped check is not evidence of a clean review.

After 20 PRs compare median handoff time, reviewed commits and fix pushes, plus the number of confirmed late defects. Use those results to decide whether to retain the two-round budget.
