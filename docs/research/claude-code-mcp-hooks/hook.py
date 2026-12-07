"""Recording hook for the #90 probe (PreToolUse, PostToolUse, PostToolUseFailure).

Appends every payload to $MCP90_HOOKLOG, wrapped as
{"t_start", "t_end", "payload"} (Unix seconds), so runs show hook ordering.

MCP90_MODE picks the PreToolUse answer for mcp__probe__delete_record (every
other call gets no output):
  record  no output (Claude Code's own permission check decides)
  deny    permissionDecision "deny"
  ask     permissionDecision "ask"
  exit2   stderr message + exit code 2
  allow   permissionDecision "allow" for every PreToolUse call

MCP90_POST_SLEEP (seconds, default 0) delays PostToolUse/PostToolUseFailure
hooks, to see whether the next tool call waits for them.
"""
import json
import os
import sys
import time

MODES = {"record", "deny", "ask", "exit2", "allow"}

t_start = time.time()
d = json.load(sys.stdin)
mode = os.environ.get("MCP90_MODE", "record")
if mode not in MODES:
    sys.stderr.write(f"hook.py: unknown MCP90_MODE {mode!r}\n")
    sys.exit(1)
event = d.get("hook_event_name")
tool = d.get("tool_name", "")

if event in ("PostToolUse", "PostToolUseFailure"):
    time.sleep(float(os.environ.get("MCP90_POST_SLEEP", "0")))

with open(os.environ["MCP90_HOOKLOG"], "a") as f:
    f.write(json.dumps({"t_start": t_start, "t_end": time.time(), "payload": d}) + "\n")


def decide(decision, reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }}))


if event != "PreToolUse":
    sys.exit(0)
if mode == "allow":
    decide("allow", "jev-guard probe: allowed")
elif "delete_record" in tool:
    if mode == "deny":
        decide("deny", "jev-guard probe: delete_record denied")
    elif mode == "ask":
        decide("ask", "jev-guard probe: delete_record needs approval")
    elif mode == "exit2":
        sys.stderr.write("jev-guard probe: delete_record blocked via exit 2\n")
        sys.exit(2)
