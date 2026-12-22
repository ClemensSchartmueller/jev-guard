"""A scripted stand-in for the model, for the real Claude Code and Codex clients. No sign-in, no plan usage.

usage: fakemodel.py <steps.json> <port file> <log file>
Speaks just enough of the Anthropic Messages and OpenAI Responses streaming protocols. Every request from an agent loop
gets the next step: {"tool": name, "input": {...}} or {"text": "..."}. A step with "only_if" or "unless" (a regular expression
on the newest tool result) is skipped when it does not apply. The log records what the client sent back: the agent's view.
"""
import http.server
import json
import re
import sys

steps_file, port_file, log_file = sys.argv[1:4]
position, counter = 0, 0


def log(**k):
    with open(log_file, "a") as f:
        f.write(json.dumps(k) + "\n")


def next_step(last):
    global position
    steps = json.load(open(steps_file))
    while position < len(steps):
        s = steps[position]
        position += 1
        if ("only_if" in s and not re.search(s["only_if"], last)) or ("unless" in s and re.search(s["unless"], last)):
            continue
        return s
    return {"text": "Done."}


def flat(content):
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        content = [content]
    return "\n".join(str(b.get("text") or flat(b.get("content") or b.get("output") or "")) for b in content or [] if isinstance(b, dict))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, body, kind="application/json", code=200):
        b = body.encode()
        self.send_response(code)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_HEAD(self):
        self.reply("")

    def do_GET(self):
        self.reply('{"data":[],"models":[]}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            return self.reply("{}")
        path = self.path.split("?")[0]
        if path.endswith("/count_tokens"):
            return self.reply('{"input_tokens":10}')
        if path.endswith("/messages"):
            return self.anthropic(body)
        if path.endswith("/responses"):
            return self.openai(body)
        self.reply("{}")

    def events(self, events):
        self.reply("".join("event: %s\ndata: %s\n\n" % (e["type"], json.dumps(e)) for e in events), "text/event-stream")

    def anthropic(self, body):
        global counter
        counter += 1
        tools = [t.get("name") for t in body.get("tools") or []]
        blocks = []
        for m in reversed(body["messages"]):
            if m["role"] == "assistant":
                break
            blocks = (m["content"] if isinstance(m["content"], list) else [{"type": "text", "text": m["content"]}]) + blocks
        last = blocks
        result = "\n".join(flat(b.get("content")) for b in blocks if b.get("type") == "tool_result")
        notes = [b["text"] for b in blocks if b.get("type") == "text"]
        if "Bash" in tools or "Write" in tools:
            step = next_step(result + "\n".join(notes))
            log(client="claude", model=body.get("model"), tools=tools if counter < 3 else len(tools), tool_result=result, other_text=notes[-3:], step=step)
        else:  # titles, summaries, the auto mode classifier
            system = flat(body.get("system"))
            log(client="claude", side_request=system[:160], tools=tools, messages=flat(last)[-300:])
            step = {"text": "ok"}
        if "tool" in step:
            block, delta = {"type": "tool_use", "id": "toolu_%06d" % counter, "name": step["tool"], "input": {}}, {"type": "input_json_delta", "partial_json": json.dumps(step["input"])}
        else:
            block, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": step["text"]}
        message = {"id": "msg_%06d" % counter, "type": "message", "role": "assistant", "model": body.get("model"), "content": [], "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 1}}
        if not body.get("stream"):
            content = dict(block, input=step["input"]) if "tool" in step else {"type": "text", "text": step["text"]}
            return self.reply(json.dumps(dict(message, content=[content], stop_reason="tool_use" if "tool" in step else "end_turn")))
        self.events([
            {"type": "message_start", "message": message},
            {"type": "content_block_start", "index": 0, "content_block": block},
            {"type": "content_block_delta", "index": 0, "delta": delta},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "tool_use" if "tool" in step else "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 5}},
            {"type": "message_stop"}])

    def openai(self, body):
        global counter
        counter += 1
        tools = [t.get("name") or t.get("type") for t in body.get("tools") or []]
        outputs = []
        for item in reversed(body.get("input") or []):
            if not str(item.get("type")).endswith("_output"):
                if outputs or item.get("role") == "user" or item.get("type") in ("function_call", "custom_tool_call"):
                    break
                continue
            outputs.append(flat(item.get("output")))
        users = []
        for i in reversed(body.get("input") or []):
            if i.get("type") in ("function_call", "custom_tool_call") or i.get("role") == "assistant":
                break
            if i.get("role") == "user":
                users.append(flat(i.get("content")))
        developer = [flat(i.get("content")) for i in (body.get("input") or [])[-3:] if i.get("role") == "developer"]
        # Code mode models get their tools as an input item. A request with no tools at all asks for a thread title.
        if not tools and not any(i.get("type") == "additional_tools" for i in body.get("input") or []):
            step = {"text": "Publish page"}
        else:
            step = next_step("\n".join(outputs + developer + users))
        log(client="codex", tools=body.get("tools") if counter == 1 else tools, tool_result="\n".join(outputs), other_text=developer, step=step)
        ident = "call_%06d" % counter
        if "patch" in step:
            item = {"type": "custom_tool_call", "id": "ctc_" + ident, "call_id": ident, "name": "apply_patch", "input": step["patch"], "status": "completed"}
        elif "custom" in step:  # code mode: JavaScript that calls the tools
            item = {"type": "custom_tool_call", "id": "ctc_" + ident, "call_id": ident, "name": step["tool"], "input": step["custom"], "status": "completed"}
        elif "tool" in step:
            item = {"type": "function_call", "id": "fc_" + ident, "call_id": ident, "name": step["tool"], "arguments": json.dumps(step["input"]), "status": "completed"}
            if "namespace" in step:
                item["namespace"] = step["namespace"]
        else:
            item = {"type": "message", "id": "msg_" + ident, "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": step["text"], "annotations": []}]}
        usage = {"input_tokens": 10, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 5, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 15}
        response = {"id": "resp_" + ident, "object": "response", "status": "completed", "output": [item], "usage": usage}
        self.events([
            {"type": "response.created", "response": dict(response, status="in_progress", output=[])},
            {"type": "response.output_item.added", "output_index": 0, "item": item},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": response}])


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file + ".tmp", "w") as f:
    f.write(str(server.server_port))
import os  # noqa: E402
os.replace(port_file + ".tmp", port_file)
server.serve_forever()
