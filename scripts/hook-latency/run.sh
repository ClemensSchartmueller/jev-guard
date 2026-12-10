#!/usr/bin/env bash
# Hook latency benchmark (Linux). Builds jev-guard and times end-to-end hook
# invocations for the #113 workloads, then prints a Markdown results table.
#
#   scripts/hook-latency/run.sh [--ref REF] [--runs N] [--warmup N]
#
# --ref REF   benchmark another commit or tag (for example v0.5.0, the #113
#             baseline) instead of the working tree. Its source is exported with
#             `git archive`; the driver always comes from the working tree.
#             Path checks are skipped for a ref, since older releases defer the
#             Phase 2 commands to TypeSafe.
# --runs N    timed runs per workload (default 30, minimum 30).
# --warmup N  untimed runs before each workload (default 3).
#
# With an API key, it also measures the cold connection and a full TypeSafe
# round trip. The key comes from TYPESAFE_API_KEY or, when that is unset, from
# api_key / typesafe_api_key in your ~/.jevguard/.jevguard.json, the same
# precedence jev-guard uses. It is passed only to the round-trip hook process's
# environment; it is never written to disk or printed. Without a key those rows
# read "not measured".
#
# Isolation: jev-guard resolves its state directory from the OS account home
# (/etc/passwd), not $HOME. The driver therefore runs under bubblewrap with a copy
# of /etc/passwd whose entry for the current user points at a temp home, and the
# real ~/.jevguard (if any) hidden behind a tmpfs. The driver also refuses to
# run when `jev-guard status` reports a state directory outside the temp dir.
#
# Not part of ./scripts/check.sh or CI: it is slow and environment-dependent.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ref=""
runs=30
warmup=3
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref) ref="${2:?--ref needs a value}"; shift 2 ;;
    --runs) runs="${2:?--runs needs a value}"; shift 2 ;;
    --warmup) warmup="${2:?--warmup needs a value}"; shift 2 ;;
    -h|--help) awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: this benchmark runs on Linux only (see docs/research/hook-latency.md for Windows)" >&2
  exit 1
fi
for tool in bwrap git go awk; do
  if ! command -v "$tool" >/dev/null; then
    echo "error: $tool is required (bubblewrap provides bwrap)" >&2
    exit 1
  fi
done

tmp="$(mktemp -d "${TMPDIR:-/tmp}/jevguard-hook-latency.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/home" "$tmp/src"

if [[ -n "$ref" ]]; then
  commit="$(git -C "$repo_root" rev-parse --verify "$ref^{commit}")"
  git -C "$repo_root" archive "$commit" | tar -x -C "$tmp/src"
  src="$tmp/src"
  check_paths=false
  # Older refs lack the CA benchmark; the function it calls exists since v0.5.0.
  if [[ ! -f "$src/pkg/evaluator/roots_bench_test.go" ]] && grep -q 'func readTrustedSystemRoots' "$src/pkg/evaluator/roots.go" 2>/dev/null; then
    cp "$repo_root/pkg/evaluator/roots_bench_test.go" "$src/pkg/evaluator/"
  fi
else
  commit="$(git -C "$repo_root" rev-parse HEAD)"
  if [[ -n "$(git -C "$repo_root" status --porcelain)" ]]; then
    commit="$commit (with uncommitted changes)"
  fi
  src="$repo_root"
  check_paths=true
fi

go_version="$(awk '/^go[[:space:]]+/ { print $2; exit }' "$src/go.mod")"
export GOTOOLCHAIN="go${go_version}"

echo "==> Building jev-guard (${ref:-working tree}, $GOTOOLCHAIN)" >&2
(cd "$src" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X 'jev-guard/pkg/cli.Commit=${commit%% *}'" -o "$tmp/jev-guard" .)
(cd "$repo_root" && GOTOOLCHAIN=auto go build -o "$tmp/hook-latency" ./scripts/hook-latency)

ca_bench=""
if [[ -f "$src/pkg/evaluator/roots_bench_test.go" ]]; then
  echo "==> Timing CA trust loading" >&2
  (cd "$src" && go test -run '^$' -bench '^BenchmarkReadTrustedSystemRoots$' -benchtime=1x -count="$runs" ./pkg/evaluator) >"$tmp/ca-bench.txt"
  ca_bench="$tmp/ca-bench.txt"
fi

# A passwd copy whose entry for this UID has the temp home.
uid="$(id -u)"
if ! awk -F: -v OFS=: -v uid="$uid" -v home="$tmp/home" \
    '$3 == uid { $6 = home; found = 1 } { print } END { exit !found }' /etc/passwd >"$tmp/passwd"; then
  echo "$(id -un):x:$uid:$(id -g)::$tmp/home:/bin/sh" >>"$tmp/passwd"
fi

sandbox=(bwrap --dev-bind / / --ro-bind "$tmp/passwd" /etc/passwd)
real_home="$(getent passwd "$uid" | cut -d: -f6 || true)"
if [[ -n "$real_home" && -d "$real_home/.jevguard" ]]; then
  sandbox+=(--tmpfs "$real_home/.jevguard")
fi

# The sandbox hides the real ~/.jevguard, so open the user config here and hand
# the driver the open descriptor. It reads the API key from it only when
# TYPESAFE_API_KEY is unset, and keeps the key in memory.
user_config_args=()
if [[ -z "${TYPESAFE_API_KEY:-}" && -n "$real_home" && -f "$real_home/.jevguard/.jevguard.json" ]]; then
  exec 3<"$real_home/.jevguard/.jevguard.json"
  user_config_args=(-user-config /dev/fd/3)
fi
sandbox+=(--setenv HOME "$tmp/home" --setenv JEV_GUARD_HOME "$tmp/home/.jevguard")

echo "==> Timing hook invocations ($runs runs per workload)" >&2
"${sandbox[@]}" "$tmp/hook-latency" \
  -bin "$tmp/jev-guard" \
  -work "$tmp" \
  -runs "$runs" \
  -warmup "$warmup" \
  -ca-bench "$ca_bench" \
  -check-paths="$check_paths" \
  -go-version "$(go version | awk '{ print $3 }'), CGO_ENABLED=0 -trimpath" \
  -commit "$commit" \
  "${user_config_args[@]}"
