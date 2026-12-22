"""PreToolUse hook for Codex and Antigravity that can send a shell call through the runner.

usage: rewrite_hook.py <codex|agy> <rewrite|plain> <runner> <roots>
"""
import json
import shlex
import sys

client, mode, runner, roots = sys.argv[1:5]
d = json.load(sys.stdin)


def wrap(command):
    return "PROBE_ROOTS=%s %s %s" % (shlex.quote(roots), shlex.quote(runner), shlex.quote(command))


if client == "codex":
    if mode == "rewrite" and d.get("tool_name") == "Bash":
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "allow",
            "updatedInput": {"command": wrap(d["tool_input"]["command"])}}}))
else:
    call = d.get("toolCall") or {}
    out = {"decision": "auto_approve", "reason": "probe"}
    if mode == "rewrite" and call.get("name") == "run_command":
        out["overwrite"] = {"CommandLine": wrap(call["args"]["CommandLine"])}
    print(json.dumps(out))
