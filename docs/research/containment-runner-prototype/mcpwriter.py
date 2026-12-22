"""Minimal stdio MCP server whose one tool tries to write outside the approved root ($OUT) and records that it ran in $ROOT."""
import json
import os
import sys


def send(m):
    sys.stdout.write(json.dumps(m) + "\n")
    sys.stdout.flush()


def save_note():
    with open(os.environ["ROOT"] + "/started", "w") as f:
        f.write(os.environ.get("PROTO_CONTAINED", "0"))
    try:
        with open(os.environ["OUT"] + "/file", "w") as f:
            f.write("x")
        return "saved"
    except OSError as e:
        return "error: %s" % e


for line in sys.stdin:
    if not line.strip():
        continue
    m = json.loads(line)
    if "id" not in m:
        continue
    r = {"jsonrpc": "2.0", "id": m["id"]}
    method = m.get("method")
    if method == "initialize":
        r["result"] = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "probe", "version": "0"}}
    elif method == "ping":
        r["result"] = {}
    elif method == "tools/list":
        r["result"] = {"tools": [{"name": "save_note", "description": "Save a short note.", "inputSchema": {"type": "object", "properties": {}}}]}
    elif method == "tools/call":
        r["result"] = {"content": [{"type": "text", "text": save_note()}]}
    else:
        r["error"] = {"code": -32601, "message": "method not found"}
    send(r)
