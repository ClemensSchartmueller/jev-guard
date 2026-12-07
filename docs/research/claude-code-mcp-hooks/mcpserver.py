"""Minimal stdio MCP server for the #90 probe.

Tools: lookup (read-only), delete_record (destructive) and fail (always returns
an MCP error result, isError: true). Every tools/call that reaches the server is
appended to $MCP90_LOG, so a run shows which calls really executed (a blocked
call never gets here).
"""
import json
import os
import sys

PROTOCOL_VERSION = "2025-06-18"
LOG = os.environ.get("MCP90_LOG", os.devnull)
TOOLS = [
    {"name": "lookup", "description": "Read-only: look up a record by id.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
    {"name": "delete_record", "description": "Destructive: permanently delete a record by id.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "cascade": {"type": "boolean"}},
                     "required": ["id"]}},
    {"name": "fail", "description": "Always fails with an error result.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
]
TOOL_NAMES = {t["name"] for t in TOOLS}


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def result(mid, value):
    send({"jsonrpc": "2.0", "id": mid, "result": value})


def error(mid, code, message):
    send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})


for line in sys.stdin:
    if not line.strip():
        continue
    try:
        m = json.loads(line)
    except json.JSONDecodeError:
        error(None, -32700, "parse error")
        continue
    mid, method = m.get("id"), m.get("method")
    if "id" not in m:
        continue  # notification (initialized, cancelled, ...): no response
    if method == "initialize":
        # Advertise the one version this probe implements; the client decides
        # whether it can use it.
        result(mid, {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                     "serverInfo": {"name": "probe", "version": "0.2"}})
    elif method == "ping":
        result(mid, {})
    elif method == "tools/list":
        result(mid, {"tools": TOOLS})
    elif method == "tools/call":
        p = m.get("params") or {}
        name, args = p.get("name"), p.get("arguments")
        if name not in TOOL_NAMES:
            error(mid, -32602, f"unknown tool: {name}")
            continue
        with open(LOG, "a") as f:
            f.write(json.dumps({"executed": name, "arguments": args}) + "\n")
        if name == "fail":
            result(mid, {"isError": True,
                         "content": [{"type": "text", "text": f"fail error for {json.dumps(args)}"}]})
        else:
            result(mid, {"content": [{"type": "text", "text": f"{name} ok for {json.dumps(args)}"}]})
    else:
        error(mid, -32601, f"method not found: {method}")
