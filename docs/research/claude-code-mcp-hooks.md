# Research: how Claude Code hooks see MCP tool calls, including Code Mode (#90)

**Question.** Before jev-guard gates MCP tools in Claude Code (#89), what do Claude Code's hooks show for MCP calls, both direct and from Code Mode scripts? Can a hook block them, and can any MCP call run without a hook firing?

**Answer: MCP calls look the same to hooks in both modes, and a hook can block each one.** In Code Mode every MCP call the script makes fires its own `PreToolUse` and `PostToolUse`, with the same `tool_name` and `tool_input` as a direct call. A deny blocks only that call. The script itself (`REPL`) fires only `PostToolUse`, never `PreToolUse`. We found no way for a script to reach an MCP server, the file system, a process or the network without a tool call. Two things need care in #89. A hook `allow` approves MCP tools that Claude Code would otherwise refuse. Matchers that contain regex characters are unanchored.

Tested 2026-12-07 with **Claude Code 2.1.337** (`claude -p`, model `claude-sonnet-5-5`) on Linux. The scripts are in [`claude-code-mcp-hooks/`](claude-code-mcp-hooks/). The recorded payloads are in [`pkg/harness/testdata/claude-code-mcp/`](../../pkg/harness/testdata/claude-code-mcp/) and are covered by `pkg/harness/claude_mcp_fixtures_test.go`.

## Method

- [`mcpserver.py`](claude-code-mcp-hooks/mcpserver.py) is a stdio MCP server called `probe` with two tools: `lookup` (read-only) and `delete_record` (destructive). It logs every `tools/call` it receives, so a run shows which calls actually ran.
- [`hook.py`](claude-code-mcp-hooks/hook.py) is the hook for `PreToolUse` and `PostToolUse`. It logs every payload. Depending on the run, it answers `delete_record` with no output, `deny`, `ask` or exit code 2, or it answers `allow` to every call.
- [`run.sh`](claude-code-mcp-hooks/run.sh) runs `claude -p` with only these settings (`--setting-sources ""`, `--strict-mcp-config`) and asks the model to call `lookup` and then `delete_record`. [`summ.py`](claude-code-mcp-hooks/summ.py) summarizes a run.

Each case was run once in direct mode and once in Code Mode. Code Mode was turned on by `CLAUDE_CODE_EXPERIMENTAL_CODE_MODE=1` in the settings file's `env`. Claude Code refuses Code Mode if that variable is set only in the shell, or if `CLAUDE_CODE_ENTRYPOINT` says a host app started the session. That is why `run.sh` clears the variables a parent Claude Code session exports.

## Results

### Payload

Direct and Code Mode `PreToolUse` payloads have the same fields:

```json
{
  "session_id": "…", "transcript_path": "…", "cwd": "/home/user/work", "prompt_id": "…",
  "permission_mode": "default", "effort": {"level": "medium"},
  "hook_event_name": "PreToolUse",
  "tool_name": "mcp__probe__delete_record",
  "tool_input": {"id": "a1"},
  "tool_use_id": "toolu_0194M9cEeHfUW3VQz9jHzF2C",
  "mcp_server": {"name": "probe", "source": "dynamic"}
}
```

- `tool_name` is `mcp__<server>__<tool>`, and `tool_input` contains the tool's arguments exactly as sent to the server.
- Only MCP calls carry `mcp_server` (`name`, plus `source`, which was `dynamic` for a server from `--mcp-config`; other sources were not tested). No payload includes the server's transport or command.
- In Code Mode, `tool_use_id` starts with `toolu_cc_`. The payload has no link to the `REPL` call that made it.
- `PostToolUse` adds `tool_response` (the MCP content blocks) and `duration_ms`.

### Which hooks fire

| | Direct | Code Mode |
|---|---|---|
| `PreToolUse` per MCP call | yes | yes, once per call inside the script |
| `PostToolUse` per MCP call | yes | yes |
| `PreToolUse` for the script (`REPL`) | n/a | **no**, not even with matcher `.*` |
| `PostToolUse` for the script (`REPL`) | n/a | yes: `tool_input.code` and `tool_response.{result,stdout,stderr,toolsUsed}` |
| Built-in tool called from a script (`Bash`) | n/a | `PreToolUse`/`PostToolUse` as `Bash`, with `tool_input.command` |

### Matchers

- `.*`, `mcp__probe__.*` and the current built-in list with `|mcp__.*` added all matched MCP calls in both modes.
- **Matcher regexes are unanchored.** For tool events, Claude Code treats a matcher made only of letters, digits, `_`, `|`, `,`, spaces and `-` as an exact list of names. Any other matcher is a regex that can match anywhere in the name. The matcher `Bash|look.p` fired for `mcp__probe__lookup`. If `|mcp__.*` is added to today's list, `Write` will also match `TodoWrite`, `Bash` will match `BashOutput`, and so on.

### Decisions

`delete_record` was blocked in every one of these runs, and `lookup` still ran.

| Hook answer | Direct | Code Mode | What the model sees |
|---|---|---|---|
| `deny` | blocked | blocked (that call only) | Direct: a tool error `PreToolUse:<tool> hook error: <reason>`. Code Mode: the call throws `Permission denied for <tool>: <reason>`. The script continues if it catches the error. |
| exit code 2 | blocked | blocked (that call only) | The same, with the hook's command line before the stderr text. |
| `ask`, with `-p` | blocked | blocked | `<reason>`. The call is listed in `permission_denials`. |
| `ask`, with `--dangerously-skip-permissions` | blocked | blocked | Same as above: `ask` is not skipped in bypass mode. |
| no output | Claude Code decides | Claude Code decides | With no allow rule and `-p`: "Claude requested permissions to use …, but you haven't granted it yet." |
| `allow` | **runs, even without an allow rule** | **runs, even without an allow rule** | No prompt and no denial. |

Interactive sessions were not tested, so we did not see what an `ask` prompt looks like for an MCP call in the terminal UI.

### Can Code Mode bypass hooks?

We did not find a bypass. The script runs in a sealed VM. `require` and `import(` are refused before the script runs, and `Bun`, `process`, `fetch` and `Deno` are `undefined`. The only way a script can reach an MCP server, the shell or the files is through the tool globals (`tools.mcp__…`, `$`…, `Read`, …), and each of those fired the same hooks as a direct call. The script's own helpers, such as `searchTools`, fire no hook, but they only list tools. This was a probe, not a full audit of the sandbox. Claude Code also warns that in auto mode it refuses to run Code Mode code after a hook has rewritten a call (`updatedInput`).

## Recommendation for the Claude Code adapter (#89)

1. **Matcher.** Add MCP tools to the managed `PreToolUse` matcher and anchor the whole regex, for example `^(Bash|PowerShell|Read|…|LS|mcp__.*)$`. This keeps the built-in names exact. Do the same for the `PostToolUse` taint matcher (`WebFetch|WebSearch|mcp__.*`), which is already an unanchored regex. Re-running `init` should replace the old matcher.
2. **One code path for both modes.** Normalize any `PreToolUse` whose `tool_name` starts with `mcp__` into `{client: claude-code, server, tool, arguments}`. Take `server` from `mcp_server.name` and fall back to splitting `tool_name`. Server and tool names can contain underscores, so splitting the name can be ambiguous; prefer the field. `arguments` is `tool_input`. Code Mode needs no special case. #89's "evaluate the code payload as one compound operation" does not apply to Claude Code, because hooks never see the script before it runs. Each call is gated by itself instead.
3. **Do not answer `allow` for MCP calls.** When jev-guard allows an MCP call, it should exit 0 with no decision so that Claude Code's own permission rules and prompts still apply. Answering `allow` would silently approve MCP tools that the user never approved. (This may also be worth revisiting for built-in tools.)
4. **Block as today.** Exit code 2 (or `deny`) blocks the single call in both modes, and in Code Mode the script sees an error it can handle. jev-guard's existing mapping of ask/force-ask to exit 2 behaves the same for MCP calls.
5. **Fail safe.** If an `mcp__` payload cannot be parsed, block it, like any other unparsable payload.
6. **Taint.** The `PostToolUse` for each MCP call in a script fires before the script's `REPL` `PostToolUse`, so per-call tainting covers Code Mode. The `REPL` `PostToolUse` does not need a hook.
7. **Document** that Code Mode is covered call by call, that `REPL` has no pre-hook, and that the payload does not identify the MCP server's transport or command.
