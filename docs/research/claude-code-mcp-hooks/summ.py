"""Summarize probe runs: hook events, calls that reached the server, tool results, denials.

usage: summ.py [--out DIR] <name>...
"""
import json
import os
import sys

args = sys.argv[1:]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
if args[:1] == ["--out"]:
    out, args = args[1], args[2:]

for n in args:
    print("=====", n)
    p = f"{out}/{n}.hooks.jsonl"
    if os.path.exists(p):
        for line in open(p):
            d = json.loads(line)
            extra = ""
            if "mcp_server" in d:
                extra += " mcp_server=" + json.dumps(d["mcp_server"])
            resp = d.get("tool_response")
            if isinstance(resp, dict) and "toolsUsed" in resp:
                extra += f" toolsUsed={resp['toolsUsed']}"
            print(" HOOK", d["hook_event_name"], d.get("tool_name"),
                  json.dumps(d.get("tool_input", {}))[:160].replace("\\n", " ") + extra)
    p = f"{out}/{n}.exec.jsonl"
    print(" EXEC", [json.loads(l)["executed"] for l in open(p)] if os.path.exists(p) else [])
    for line in open(f"{out}/{n}.stream.jsonl"):
        d = json.loads(line)
        if d.get("type") == "system" and d.get("subtype") == "notification":
            print(" NOTE", d.get("text", "")[:200])
        if d.get("type") == "user":
            for c in d["message"]["content"]:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    print(" RESULT", c["tool_use_id"][:12], "err" if c.get("is_error") else "ok",
                          json.dumps(c.get("content"))[:400])
        if d.get("type") == "result":
            print(" FINAL", d.get("result", "")[:500].replace("\n", " "))
            print(" DENIALS", d.get("permission_denials"))
