// PROTOTYPE. A stand-in for the model, so the real clients can run in CI without an account.
// It asks once for the shell command in FAKE_COMMAND through the tool in FAKE_TOOL, then says it is done.
import http from 'node:http';
import { appendFileSync } from 'node:fs';
const { FAKE_TOOL: tool, FAKE_COMMAND: command, FAKE_LOG: log = 'fake-model.log', FAKE_PORT: port = 8787 } = process.env;
const say = (s) => appendFileSync(log, s + '\n');
http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => (body += d));
  req.on('end', () => {
    let j = {};
    try { j = JSON.parse(body); } catch {}
    const names = (j.tools ?? []).map((t) => t.name ?? t.type);
    const text = JSON.stringify(j.input ?? j.messages ?? '');
    const done = text.includes('"tool_result"') || text.includes('function_call_output');
    const call = names.includes(tool) && !done;
    say(`${req.method} ${req.url} tools=${names.length} has=${names.includes(tool)} call=${call}`);
    if (names.length && !names.includes(tool)) say('tools: ' + names.join(' '));
    if (done) say('result: ' + text.slice(-700));
    const sse = (events) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      for (const e of events) res.write(`event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`);
      res.end();
    };
    if (req.url.includes('/messages') && !req.url.includes('count_tokens')) {
      const block = call ? { type: 'tool_use', id: 'toolu_1', name: tool, input: {} } : { type: 'text', text: '' };
      const delta = call ? { type: 'input_json_delta', partial_json: JSON.stringify({ command, description: 'probe' }) } : { type: 'text_delta', text: 'done' };
      const msg = { id: 'msg_1', type: 'message', role: 'assistant', model: j.model, content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } };
      if (!j.stream) return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ...msg, content: [{ type: 'text', text: 'done' }], stop_reason: 'end_turn' }));
      return sse([
        { type: 'message_start', message: msg },
        { type: 'content_block_start', index: 0, content_block: block },
        { type: 'content_block_delta', index: 0, delta },
        { type: 'content_block_stop', index: 0 },
        { type: 'message_delta', delta: { stop_reason: call ? 'tool_use' : 'end_turn', stop_sequence: null }, usage: { output_tokens: 1 } },
        { type: 'message_stop' },
      ]);
    }
    if (req.url.includes('/responses')) {
      const arg = tool === 'exec_command' ? { cmd: command } : { command };
      const item = call
        ? { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: tool, arguments: JSON.stringify(arg) }
        : { type: 'message', id: 'm_1', role: 'assistant', content: [{ type: 'output_text', text: 'done' }] };
      return sse([
        { type: 'response.created', response: { id: 'r1' } },
        { type: 'response.output_item.done', output_index: 0, item },
        { type: 'response.completed', response: { id: 'r1', output: [item], usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } } },
      ]);
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ input_tokens: 1, data: [], models: [] }));
  });
}).listen(port, '127.0.0.1', () => say('listening'));
