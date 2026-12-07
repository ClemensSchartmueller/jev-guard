#!/bin/bash
# One probe run of `claude -p` against the probe MCP server, with hook.py on PreToolUse/PostToolUse.
#
# usage: [MATCHER=regex] [OUT=dir] run.sh <name> <code-mode 0|1> <hook-mode> [claude args...] <prompt>
#   MATCHER  hook matcher for both events (default ".*")
#   OUT      output directory (default ./logs)
# Writes <name>.hooks.jsonl (hook payloads), <name>.exec.jsonl (calls that reached the
# server), <name>.stream.jsonl (claude stream-json) and <name>.stderr. Read them with summ.py.
#
# Code Mode is only turned on from a settings file (an env var set only in the shell is
# refused), and not when CLAUDE_CODE_ENTRYPOINT says a host app started Claude Code, so
# the variables a parent Claude Code session exports are cleared.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
name=$1; cm=$2; mode=$3; shift 3
prompt="${@: -1}"; set -- "${@:1:$(($#-1))}"
OUT=${OUT:-$HERE/logs}; mkdir -p "$OUT" "$OUT/work"; OUT=$(cd "$OUT" && pwd)
rm -f "$OUT/$name".*

python3 - "$HERE" "$OUT/$name.settings.json" "$cm" "${MATCHER:-.*}" <<'PY'
import json, sys
here, path, cm, matcher = sys.argv[1:]
hook = [{"matcher": matcher, "hooks": [{"type": "command", "command": f"python3 {here}/hook.py"}]}]
settings = {"hooks": {"PreToolUse": hook, "PostToolUse": hook}}
if cm == "1":
    settings["env"] = {"CLAUDE_CODE_EXPERIMENTAL_CODE_MODE": "1"}
json.dump(settings, open(path, "w"), indent=1)
PY
cat > "$OUT/mcp.json" <<JSON
{"mcpServers":{"probe":{"type":"stdio","command":"python3","args":["$HERE/mcpserver.py"]}}}
JSON

cd "$OUT/work"
env -u CLAUDECODE -u CLAUDE_CODE_ENTRYPOINT -u CLAUDE_CODE_CHILD_SESSION -u CLAUDE_CODE_SESSION_ID \
    -u CLAUDE_PID -u CLAUDE_CODE_MESSAGING_SOCKET -u CLAUDE_CODE_MESSAGING_TOKEN -u CLAUDE_AGENT_SDK_VERSION \
    -u CLAUDE_CODE_CHILD_NOTES_DIR -u CLAUDE_CODE_SESSION_ATTENDED -u CLAUDE_CODE_TASK_LIST_ID \
    -u CLAUDE_CODE_EXPERIMENTAL_CODE_MODE -u CLAUDE_CODE_EXECPATH \
    MCP90_MODE="$mode" MCP90_HOOKLOG="$OUT/$name.hooks.jsonl" MCP90_LOG="$OUT/$name.exec.jsonl" \
    timeout 300 claude -p --setting-sources "" --settings "$OUT/$name.settings.json" \
    --mcp-config "$OUT/mcp.json" --strict-mcp-config \
    --output-format stream-json --verbose --no-session-persistence "$@" -- "$prompt" \
    > "$OUT/$name.stream.jsonl" 2> "$OUT/$name.stderr"
echo "$name exit=$?"
