"""Recording PreToolUse/PostToolUse hook for the #90 probe.

Appends every payload to $MCP90_HOOKLOG. MCP90_MODE picks the answer it gives
to PreToolUse for mcp__probe__delete_record (every other call gets no output):
  record  no output (Claude Code's own permission check decides)
  deny    permissionDecision "deny"
  ask     permissionDecision "ask"
  exit2   stderr message + exit code 2
  allow   permissionDecision "allow" for every PreToolUse call
"""
import json
import os
import sys

d = json.load(sys.stdin)
with open(os.environ["MCP90_HOOKLOG"], "a") as f:
    f.write(json.dumps(d) + "\n")

mode = os.environ.get("MCP90_MODE", "record")
event = d.get("hook_event_name")
tool = d.get("tool_name", "")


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
