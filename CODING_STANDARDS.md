# Coding Standards

Reviewers enforce these judgment rules on diffs. Mechanical checks (formatting, Go 1.23 compatibility, cross-OS `go vet`, tests, version parity) run in `scripts/check.sh`.

## Public security regression tests

- Compose regression test inputs from named parts with neutral case names rather than embedding literal exploit payloads.
- Verify that every new security regression test fails when the fix is reverted and passes with the fix applied.
