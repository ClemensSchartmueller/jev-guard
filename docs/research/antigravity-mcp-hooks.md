# Research: how Antigravity hooks see MCP calls (#164)

**Question.** Before jev-guard normalizes Antigravity MCP calls, what do Antigravity's `PreToolUse` and `PostToolUse` hooks show for MCP tool and resource calls, and how does each `PreToolUse` decision interact with Antigravity's own permission rules?

**Answer.**

- MCP calls reach hooks as the lazy tools `call_mcp_tool` (`ServerName`, `ToolName`, `Arguments` as a JSON object), `list_resources` (`ServerName`) and `read_resource` (`ServerName`, `Uri`). Before a lazy call the model usually reads the tool's schema with `read_file` from `~/.gemini/antigravity-cli/mcp/<server>/<tool>.json`.
- Plugin MCP servers are lazy too: their server name is prefixed with the plugin name (`pp_srv` for server `srv` in plugin `pp`).
- No eager `mcp_<server>_<tool>` call appeared in this version, for a global or a plugin server. The adapter still treats such names (documented for Antigravity plugins, for example `mcp_<plugin>_<server>_<tool>`) as MCP calls with an unverified identity.
- `"allow"` does **not** auto-approve an MCP call: Antigravity still requires its own `mcp` permission. Without an allow rule, headless `agy -p` denies the call; with `permissions.allow: ["mcp(*)"]` it runs. `"auto_approve"` runs the call with no allow rule. `"ask"` and `"force_ask"` are denied in headless mode, and `"force_ask"` overrides the `mcp(*)` allow rule.
- `PostToolUse` uses the same envelope as `PreToolUse` with `hookEventName: "PostToolUse"` (camel case, unlike Claude Code's `hook_event_name`), the tool output in `result`, and `error` (empty on success). An MCP error result (`isError: true`) arrives as `PostToolUse` with the server's text in `error` and an empty `result`; there is no separate failure event.

So jev-guard answers an allowed Antigravity MCP call with `"allow"`, which leaves the decision to Antigravity's permission rules, and never sends `"auto_approve"`.

Tested 2026-12-08 with **agy 1.5.26** (`agy -p`, model `gemini-4-neon-high`) on Linux. Each case was run once; model behavior can vary between runs. The recorded payloads are in [`pkg/harness/testdata/antigravity-mcp/`](../../pkg/harness/testdata/antigravity-mcp/) (paths rewritten to `/home/user/work`) and are covered by `pkg/harness/mcp_normalization_test.go`.

## Method

- [`mcpserver.py`](antigravity-mcp-hooks/mcpserver.py) is a stdio MCP server called `probe` with tools `lookup` and `fail` (always returns `isError: true`) and one resource, `probe://notes/a1`. It was added with `agy mcp add probe python3 mcpserver.py` and removed afterwards.
- [`capture.sh`](antigravity-mcp-hooks/capture.sh) is installed for `PreToolUse` and `PostToolUse` with matcher `.*` in the workspace's `.agents/hooks.json` ([`hooks.json`](antigravity-mcp-hooks/hooks.json)). It saves each payload and answers `PreToolUse` with the decision in a file.
- The plugin case installed a plugin directory with `plugin.json` and `mcp_config.json` (`agy plugin install <dir>`), and was uninstalled afterwards.

## Runs

| Hook answer | Flags | Outcome for `call_mcp_tool` |
|---|---|---|
| `allow` | `--dangerously-skip-permissions` | runs |
| `allow` | none | denied: needs the `mcp` permission |
| `auto_approve` | none | runs |
| `ask` | none | denied (headless cannot prompt) |
| `force_ask` | none | denied (headless cannot prompt) |
| `allow` | `--settings '{"permissions":{"allow":["mcp(*)"]}}'` | runs |
| `force_ask` | same allow rule | denied: `force_ask` overrides the rule |
