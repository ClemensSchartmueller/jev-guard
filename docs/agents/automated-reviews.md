# Automated PR reviews

Wait for the current CodeRabbit review to finish before pushing a batch, even when CI fails or a reviewer requests changes. Check the [status label](triage-labels.md#pr-review-status-labels), open discussions and PR history at the start of every session and again before pushing.

## Count autonomous fixes

Allow at most two autonomous CodeRabbit fix pushes per PR across all sessions. Only one agent should own a batch at a time. Inspect the PR commits, including earlier batches, with the following command.

```sh
gh pr view <number> --json commits --jq '.commits[] | [.oid, .messageBody] | @tsv'
```

- End the final commit message in the first batch with a separate trailer line `CodeRabbit-Fix-Round: 1`. Use `CodeRabbit-Fix-Round: 2` for the second batch. For example, use `git commit --trailer "CodeRabbit-Fix-Round: 1"` when preparing the first fix commit.
- Preserve the trailers through rebases. If squashing, retain the highest round as the last line. Two marked commits or a round-two trailer exhaust the budget. A new review, human push or CI-only change spends no round.
- If prior autonomous fixes lack markers or history was rewritten, check the PR timeline and count known pushes. If the count is unclear, stop and hand off. Never remove markers to regain budget.

## Decide what to fix

Verify findings against the code. Batch confirmed Major and Critical fixes in one tested push per round. Include Minor fixes only when clearly correct, cheap and in scope. Never push solely for advisory feedback. Defer unrelated changes and speculative improvements. Local CodeRabbit review is optional.

[CodeRabbit](../../.coderabbit.yaml) also pauses after two reviewed commits. Its counter is independent of the agent budget. Stop autonomous fixes on a pause, exhausted budget or `pr:needs-human-decision`. Stop watching for automated fixes and summarize remaining concerns, evidence and next steps for the maintainer. Address CI failures and human requests separately without restarting review fixes.

A clean reviewed head can proceed to human review while paused. The workflow recognizes Minor and Trivial headers as advisory and sends unknown CodeRabbit formats to a maintainer. Explicit change requests and unapproved architecture findings still need triage. Respect human threads and all required checks.

Never automatically resume CodeRabbit, request a full review to get approval, bulk-resolve discussions, approve on the user's behalf or bypass required checks. A maintainer can request a final incremental pass with `@coderabbitai review`.

See the [20-PR evaluation](review-trial.md) for measurements.
