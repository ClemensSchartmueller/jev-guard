"""Minimal stdio MCP server for the #90 probe: one read-only and one destructive tool.

Every tools/call that reaches the server is appended to $MCP90_LOG, so a run
shows which calls really executed (a blocked call never gets here).
"""
import json
import os
import sys

LOG = os.environ.get("MCP90_LOG", os.devnull)
TOOLS = [
    {"name": "lookup", "description": "Read-only: look up a record by id.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
    {"name": "delete_record", "description": "Destructive: permanently delete a record by id.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "cascade": {"type": "boolean"}},
                     "required": ["id"]}},
]


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    if not line.strip():
        continue
    m = json.loads(line)
    mid, method = m.get("id"), m.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": m["params"].get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "probe", "version": "0.1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        p = m["params"]
        with open(LOG, "a") as f:
            f.write(json.dumps({"executed": p["name"], "arguments": p.get("arguments")}) + "\n")
        text = f"{p['name']} ok for {json.dumps(p.get('arguments'))}"
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}]}})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
