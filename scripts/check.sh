#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

go_version="$(awk '/^go[[:space:]]+/ { print $2; exit }' go.mod)"
if [[ -z "$go_version" ]]; then
  echo "error: could not read Go version from go.mod" >&2
  exit 1
fi
export GOTOOLCHAIN="go${go_version}"

echo "==> Checking formatting (gofmt)"
unformatted="$(git ls-files --cached --others --exclude-standard -- '*.go' | xargs -r gofmt -l)"
if [[ -n "$unformatted" ]]; then
  echo "Unformatted Go files:" >&2
  echo "$unformatted" >&2
  exit 1
fi

echo "==> Verifying Go module ($GOTOOLCHAIN)"
go mod verify

echo "==> Running cross-OS go vet ($GOTOOLCHAIN)"
go vet ./...
GOOS=windows go vet ./...
GOOS=darwin go vet ./...

echo "==> Running Go tests ($GOTOOLCHAIN)"
go test -count=1 ./...

echo "==> Testing macOS retry decision"
./scripts/test-macos-retry.sh

echo "==> Testing PR review status decision"
./scripts/test-pr-review-status.sh

echo "==> Running npm launcher tests"
npm --prefix npm/jev-guard test
