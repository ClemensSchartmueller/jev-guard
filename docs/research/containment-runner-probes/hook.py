"""Recording PreToolUse hook for Claude Code: logs whether the hook itself sees the shell prefix. Never decides."""
import json
import os
import sys

d = json.load(sys.stdin)
with open(os.environ["HOOKLOG"], "a") as f:
    f.write(json.dumps({"tool": d.get("tool_name"), "sees_prefix": bool(os.environ.get("CLAUDE_CODE_SHELL_PREFIX"))}) + "\n")
