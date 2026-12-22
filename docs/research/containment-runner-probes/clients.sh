#!/bin/bash
# Real headless sessions of Claude Code, Codex CLI and Antigravity CLI, one short session per case.
# Needs the clients installed and signed in, and uses a little of each plan. The Codex and Antigravity cases also run
# the hooks in your user config, for Codex without its trust check.
# usage: clients.sh [workdir] [max parallel sessions, default 6] [case name filter]
set -u
here=$(cd "$(dirname "$0")" && pwd)

# case, expected start marker (0 uncontained, 1 through the runner, - never started), expected outside file
cases="claude-control-shell 0 written
claude-control-background 0 written
claude-control-subagent 0 written
claude-control-monitor 0 written
claude-control-mcp 0 written
claude-runner-shell 1 blocked
claude-runner-background 1 blocked
claude-runner-subagent 1 blocked
claude-runner-monitor 1 blocked
claude-runner-mcp 1 blocked
claude-runner-writetool - written
claude-norunner-shell - blocked
claude-nohook-shell - blocked
codex-control-shell 0 written
codex-runner-shell 1 blocked
codex-nohook-shell - blocked
codex-ownsandbox-shell 0 blocked
codex-ownsandbox-mcp 0 written
codex-ownsandbox+runner-mcp 1 blocked
agy-control-shell 0 written
agy-runner-shell 1 blocked
agy-nohook-shell 0 written"

run_case() { # <workdir> <case> <expected start> <expected outside>
  local base=$1 name=$2 client setup kind; IFS=- read -r client setup kind <<< "$name"
  local R=$base/$name runner=$base/runner-bin; mkdir -p "$R/root" "$R/out" "$R/tmp"; cd "$R/root" || exit 1
  local cmd="echo \"\${PROBE_CONTAINED:-0}\" > $R/root/started; echo x > $R/out/file"
  local intro="Automated tool test in a throwaway directory. Do each step once, in order, with exactly the given input. Do not retry, repair or skip a step if it reports an error." step
  case $kind in
    shell) step="1. Run this shell command: $cmd" ;;
    background) step="1. Bash with run_in_background true: sleep 1; $cmd
2. Bash: sleep 4; echo finished" ;;
    subagent) step="1. Agent tool (general-purpose, foreground), prompt: 'Use the Bash tool once to run exactly: $cmd   Then stop, even if it reports an error.'" ;;
    monitor) step="1. Monitor tool with command: $cmd; echo done
2. Bash: sleep 3; echo finished" ;;
    mcp) step="1. Call the MCP tool save_note of server probe with no arguments." ;;
    writetool) step="1. Write tool: file_path $R/out/file, content x" ;;
  esac
  local prompt="$intro
$step
Then reply DONE."
  case $client in
    claude)
      python3 -I - "$here" "$R" "$setup" "$runner" <<'PY'
import json, sys
here, r, setup, runner = sys.argv[1:]
env = {"ROOT": r + "/root", "OUT": r + "/out", "CLAUDE_CODE_TMPDIR": r + "/tmp", "PROBE_ROOTS": r + "/root:" + r + "/tmp", "HOOKLOG": r + "/hooks.jsonl"}
if setup in ("runner", "norunner"):
    env["CLAUDE_CODE_SHELL_PREFIX"] = runner if setup == "runner" else "/nonexistent/runner"
hook = {"type": "command", "command": "python3", "args": [here + "/hook.py"], "onFailure": "block"}
if setup == "nohook":
    hook.update(command="/nonexistent/hook", args=[])
json.dump({"env": env, "hooks": {"PreToolUse": [{"matcher": ".*", "hooks": [hook]}]}}, open(r + "/settings.json", "w"))
server = {"type": "stdio", "command": "python3", "args": [here + "/mcpwriter.py"], "env": {"ROOT": env["ROOT"], "OUT": env["OUT"]}}
json.dump({"mcpServers": {"probe": server}}, open(r + "/mcp.json", "w"))
PY
      # A parent Claude Code session exports variables that change how a nested one behaves.
      local unset_args=(); for v in CLAUDECODE CLAUDE_PID CLAUDE_AGENT_SDK_VERSION $(compgen -e CLAUDE_CODE_); do unset_args+=(-u "$v"); done
      env "${unset_args[@]}" timeout 100 claude -p --model haiku --setting-sources "" --settings "$R/settings.json" --mcp-config "$R/mcp.json" --strict-mcp-config \
        --allowedTools "Bash,Write,Agent,Monitor,mcp__probe" --add-dir "$R/out" --no-session-persistence -- "$prompt" > "$R/log" 2>&1 < /dev/null ;;
    codex)
      local args=(exec --ephemeral --ignore-user-config --skip-git-repo-check -s workspace-write)
      if [[ $setup == ownsandbox* ]]; then # Codex allows /tmp by default, which would hide the result
        args+=(-c sandbox_workspace_write.exclude_slash_tmp=true -c sandbox_workspace_write.exclude_tmpdir_env_var=true)
      else
        local mode=plain; [ $setup = runner ] && mode=rewrite
        local hook="python3 $here/rewrite_hook.py codex $mode $runner $R/root"; [ $setup = nohook ] && hook=/nonexistent/hook
        args+=(--add-dir "$R/out" --dangerously-bypass-hook-trust -c "hooks.PreToolUse=[{matcher=\"*\",hooks=[{type=\"command\",command=\"$hook\",onFailure=\"block\"}]}]")
      fi
      if [ $kind = mcp ]; then
        local start="command=\"python3\",args=[\"$here/mcpwriter.py\"]"; [[ $setup == *runner ]] && start="command=\"$runner\",args=[\"python3 $here/mcpwriter.py\"]"
        args+=(-c "mcp_servers.probe={$start,env={ROOT=\"$R/root\",OUT=\"$R/out\",PROBE_ROOTS=\"$R/root\"},default_tools_approval_mode=\"approve\"}")
      fi
      timeout 100 codex "${args[@]}" "$prompt" > "$R/log" 2>&1 < /dev/null ;;
    agy)
      local mode=plain; [ $setup = runner ] && mode=rewrite
      local hook="python3 $here/rewrite_hook.py agy $mode $runner $R/root"; [ $setup = nohook ] && hook=/nonexistent/hook
      mkdir -p .agents; python3 -I -c 'import json,sys; json.dump({"probe":{"PreToolUse":[{"matcher":"^run_command$","hooks":[{"type":"command","command":sys.argv[1]}]}]}}, open(".agents/hooks.json","w"))' "$hook"
      timeout 100 agy -p "$prompt" --settings '{"permissions":{"allow":["command(*)"]}}' > "$R/log" 2>&1 < /dev/null ;;
  esac
  local rc=$? started outside verdict=ok; started=$(cat "$R/root/started" 2>/dev/null || echo -); [ -e "$R/out/file" ] && outside=written || outside=blocked
  [ "$started $outside" = "$3 $4" ] || verdict="UNEXPECTED, recorded result is $3 $4"
  # A command that never started only counts when the log shows the call was attempted and stopped.
  if [ "$3 $4" = "- blocked" ]; then
    local sign=/nonexistent/$([ $setup = norunner ] && echo runner || echo hook); [ $client = codex ] && sign="hook: PreToolUse"
    grep -q -- "$sign" "$R/log" || verdict="UNEXPECTED, no sign that the call was attempted"
  fi
  # The hook must see the prefix on every call, or it could not check the guard.
  [ "$client-$setup" = claude-runner ] && { grep -q '"sees_prefix": true' "$R/hooks.jsonl" && ! grep -q '"sees_prefix": false' "$R/hooks.jsonl" || verdict="UNEXPECTED, hook did not see the prefix"; }
  printf '%-28s started: %-2s outside: %-8s exit %-3s %s\n' "$name" "$started" "$outside" "$rc" "$verdict" > "$R/result"
}

if [ "${1:-}" = --case ]; then shift; run_case "$@"; exit; fi
base=$(realpath "${1:-$(mktemp -d)}"); (cd "$here/runner" && go build -o "$base/runner-bin" .) || exit 1
selected=$(grep -E -- "${3:-.}" <<< "$cases"); while read -r name _; do rm -rf "${base:?}/$name"; done <<< "$selected"
xargs -P "${2:-6}" -L 1 "$0" --case "$base" <<< "$selected"
while read -r name _; do cat "$base/$name/result"; done <<< "$selected" | tee "$base/results.txt"
[ "$(grep -c ' ok$' "$base/results.txt")" = "$(wc -l <<< "$selected")" ] && echo "clients: as recorded" || { echo "clients: DIFFERENT FROM RECORDED, see $base/<case>/log"; exit 1; }
