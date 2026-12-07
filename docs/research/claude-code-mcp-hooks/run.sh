#!/bin/bash
# One probe run of `claude -p` against the probe MCP server, with hook.py on
# PreToolUse, PostToolUse and PostToolUseFailure.
#
# usage: [MATCHER=regex] [OUT=dir] [MCP90_POST_SLEEP=s] run.sh <name> <code-mode 0|1> <hook-mode> [claude args...] <prompt>
#   MATCHER  hook matcher for every event (default ".*")
#   OUT      parent output directory (default ./logs); the run writes to a fresh OUT/<name>/
# OUT/<name>/ gets hooks.jsonl (hook payloads with timestamps), exec.jsonl (calls that
# reached the server), stream.jsonl (claude stream-json), stderr, settings.json and
# mcp.json. Read them with summ.py. Exits with claude's exit status.
#
# Code Mode is only turned on from a settings file (an env var set only in the shell is
# refused), and not when CLAUDE_CODE_ENTRYPOINT says a host app started Claude Code, so
# the variables a parent Claude Code session exports are cleared.
set -euo pipefail

usage() { sed -n '5,6p' "$0" >&2; exit 64; }
[ $# -ge 4 ] || usage
HERE=$(cd "$(dirname "$0")" && pwd)
name=$1; cm=$2; mode=$3; shift 3
prompt="${*: -1}"; set -- "${@:1:$(($#-1))}"

case "$name" in ''|*/*|.*) echo "run.sh: bad run name '$name'" >&2; exit 64 ;; esac
case "$cm" in 0|1) ;; *) echo "run.sh: code-mode must be 0 or 1, got '$cm'" >&2; exit 64 ;; esac
case "$mode" in record|deny|ask|exit2|allow) ;; *) echo "run.sh: unknown hook mode '$mode'" >&2; exit 64 ;; esac

OUT=${OUT:-$HERE/logs}
mkdir -p "$OUT"
RUN="$(cd "$OUT" && pwd)/$name"
if [ -e "$RUN" ]; then echo "run.sh: $RUN already exists; pick another name or remove it" >&2; exit 65; fi
mkdir -p "$RUN/work"

python3 - "$HERE" "$RUN" "$cm" "${MATCHER:-.*}" <<'PY'
import json, shlex, sys
here, run, cm, matcher = sys.argv[1:]
hook = [{"matcher": matcher,
         "hooks": [{"type": "command", "command": "python3 " + shlex.quote(here + "/hook.py")}]}]
settings = {"hooks": {"PreToolUse": hook, "PostToolUse": hook, "PostToolUseFailure": hook}}
if cm == "1":
    settings["env"] = {"CLAUDE_CODE_EXPERIMENTAL_CODE_MODE": "1"}
json.dump(settings, open(run + "/settings.json", "w"), indent=1)
mcp = {"mcpServers": {"probe": {"type": "stdio", "command": "python3", "args": [here + "/mcpserver.py"]}}}
json.dump(mcp, open(run + "/mcp.json", "w"), indent=1)
PY

cd "$RUN/work"
status=0
env -u CLAUDECODE -u CLAUDE_CODE_ENTRYPOINT -u CLAUDE_CODE_CHILD_SESSION -u CLAUDE_CODE_SESSION_ID \
    -u CLAUDE_PID -u CLAUDE_CODE_MESSAGING_SOCKET -u CLAUDE_CODE_MESSAGING_TOKEN -u CLAUDE_AGENT_SDK_VERSION \
    -u CLAUDE_CODE_CHILD_NOTES_DIR -u CLAUDE_CODE_SESSION_ATTENDED -u CLAUDE_CODE_TASK_LIST_ID \
    -u CLAUDE_CODE_EXPERIMENTAL_CODE_MODE -u CLAUDE_CODE_EXECPATH \
    MCP90_MODE="$mode" MCP90_HOOKLOG="$RUN/hooks.jsonl" MCP90_LOG="$RUN/exec.jsonl" \
    timeout 300 claude -p --setting-sources "" --settings "$RUN/settings.json" \
    --mcp-config "$RUN/mcp.json" --strict-mcp-config \
    --output-format stream-json --verbose --no-session-persistence "$@" -- "$prompt" \
    > "$RUN/stream.jsonl" 2> "$RUN/stderr" || status=$?
echo "$name exit=$status" >&2
exit "$status"
