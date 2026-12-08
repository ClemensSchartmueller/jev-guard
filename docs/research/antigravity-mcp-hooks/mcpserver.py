import sys, json
def send(o):
    sys.stdout.write(json.dumps(o)+"\n"); sys.stdout.flush()
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    m=json.loads(line)
    mid=m.get("id"); meth=m.get("method")
    if mid is None: continue
    if meth=="initialize":
        send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":m["params"].get("protocolVersion","2024-11-05"),"capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"probe","version":"0.1"}}})
    elif meth=="tools/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"tools":[
          {"name":"lookup","description":"Look up a record by id","inputSchema":{"type":"object","properties":{"id":{"type":"string"},"opts":{"type":"object","properties":{"path":{"type":"string"}}}},"required":["id"]}},
          {"name":"fail","description":"Always returns an error","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}}]}})
    elif meth=="tools/call":
        p=m["params"]
        if p["name"]=="fail":
            send({"jsonrpc":"2.0","id":mid,"result":{"isError":True,"content":[{"type":"text","text":"fail error for "+json.dumps(p.get("arguments"))}]}})
        else:
            send({"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":p["name"]+" ok for "+json.dumps(p.get("arguments"))}]}})
    elif meth=="resources/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"resources":[{"uri":"probe://notes/a1","name":"note a1","mimeType":"text/plain"}]}})
    elif meth=="resources/read":
        send({"jsonrpc":"2.0","id":mid,"result":{"contents":[{"uri":m["params"]["uri"],"mimeType":"text/plain","text":"note body"}]}})
    elif meth=="resources/templates/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"resourceTemplates":[]}})
    elif meth=="prompts/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"prompts":[]}})
    else:
        send({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"no method"}})
