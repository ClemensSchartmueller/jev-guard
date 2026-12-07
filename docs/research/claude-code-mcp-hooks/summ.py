"""Summarize probe runs: hook events (with timing), calls that reached the server,
tool results, Code Mode notices and permission denials.

usage: summ.py [--out DIR] <name>...
"""
import json
import os
import sys

args = sys.argv[1:]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
if args[:1] == ["--out"]:
    out, args = args[1], args[2:]
if not args:
    sys.exit(__doc__)

for n in args:
    run = os.path.join(out, n)
    print("=====", n)
    p = f"{run}/hooks.jsonl"
    t0 = None
    if os.path.exists(p):
        for line in open(p):
            rec = json.loads(line)
            d = rec["payload"]
            t0 = t0 if t0 is not None else rec["t_start"]
            extra = ""
            if "mcp_server" in d:
                extra += " mcp_server=" + json.dumps(d["mcp_server"])
            resp = d.get("tool_response")
            if isinstance(resp, dict) and "toolsUsed" in resp:
                extra += f" toolsUsed={resp['toolsUsed']}"
            if "error" in d:
                extra += " error=" + json.dumps(d["error"])[:160]
            print(f" HOOK +{rec['t_start'] - t0:6.2f}s..+{rec['t_end'] - t0:6.2f}s",
                  d["hook_event_name"], d.get("tool_name"),
                  json.dumps(d.get("tool_input", {}))[:160].replace("\\n", " ") + extra)
    p = f"{run}/exec.jsonl"
    print(" EXEC", [json.loads(l)["executed"] for l in open(p)] if os.path.exists(p) else [])
    for line in open(f"{run}/stream.jsonl"):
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
