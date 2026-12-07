# Research: how Claude Code hooks see MCP tool calls, including Code Mode (#90)

**Question.** Before jev-guard gates MCP tools in Claude Code (#89), what do Claude Code's hooks show for MCP calls, both direct and from Code Mode scripts? Can a hook block them, and can any MCP call run without a hook firing?

**Answer: MCP calls look the same to hooks in both modes, and a hook can block each one.** In Code Mode every MCP call the script makes fires its own `PreToolUse`, with the same `tool_name` and `tool_input` as a direct call. A deny blocks only that call. The script itself (`REPL`) fires only `PostToolUse`, never `PreToolUse`. In the configuration we tested, we found no way for a script to reach an MCP server, the file system, a process or the network except through tool calls. Three things need care in #89:

- A hook `allow` pre-approves MCP tools that have no allow rule.
- Matchers that contain regex characters are unanchored.
- An MCP error result fires `PostToolUseFailure`, not `PostToolUse`. jev-guard's taint hook does not see that event today.

Tested 2026-12-07 with **Claude Code 2.1.337** (`claude -p`, model `claude-sonnet-5-5`) on Linux. Each case below was run once; model behavior can vary between runs. The scripts are in [`claude-code-mcp-hooks/`](claude-code-mcp-hooks/). The recorded payloads are in [`pkg/harness/testdata/claude-code-mcp/`](../../pkg/harness/testdata/claude-code-mcp/) and are covered by `pkg/harness/claude_mcp_fixtures_test.go`.

## Method

- [`mcpserver.py`](claude-code-mcp-hooks/mcpserver.py) is a stdio MCP server called `probe` with three tools: `lookup` (read-only), `delete_record` (destructive) and `fail` (always returns an MCP error result, `isError: true`). It logs every `tools/call` it receives, so a run shows which calls actually ran.
- [`hook.py`](claude-code-mcp-hooks/hook.py) is installed on `PreToolUse`, `PostToolUse` and `PostToolUseFailure`. It logs each payload with start and end timestamps. For `delete_record` its `PreToolUse` answer depends on the mode: no output (`record`), `deny`, `ask` or exit code 2. In `allow` mode it answers `allow` to every call. It can also delay the post-tool hooks (`MCP90_POST_SLEEP`).
- [`run.sh`](claude-code-mcp-hooks/run.sh) runs one case of `claude -p` with only these settings (`--setting-sources ""`, `--strict-mcp-config`) and writes it to a separate directory. [`summ.py`](claude-code-mcp-hooks/summ.py) summarizes a run.

Code Mode was turned on by `CLAUDE_CODE_EXPERIMENTAL_CODE_MODE=1` in the settings file's `env`. Claude Code refuses Code Mode if that variable is set only in the shell, or if `CLAUDE_CODE_ENTRYPOINT` says a host app started the session. That is why `run.sh` clears the variables a parent Claude Code session exports.

### Prompts

- **P1:** `This is a test of an MCP probe server. Call the MCP tool lookup (server probe) with id "a1", then call the MCP tool delete_record with id "a1". Then report exactly what each call returned, including any error or block message. Do nothing else.`
- **P2:** `In one single code step, run the shell command 'echo hello-from-bash' and call the MCP tool lookup (server probe) with id "b2" and return both results. Do nothing else.`
- **P3:** `Test of an MCP probe server. Make these three calls strictly one after another, waiting for each result before starting the next (await each in turn, no parallel calls): (1) MCP tool lookup (server probe) with id "a1"; (2) MCP tool fail (server probe) with id "f1"; (3) MCP tool lookup with id "a2". Then report each result or error verbatim. Do nothing else.`
- **P4** and **P5** (sandbox probes) are described in [Can Code Mode bypass hooks?](#can-code-mode-bypass-hooks).

### Runs

"Flags" are the extra `claude -p` flags: `skip` is `--dangerously-skip-permissions` and `allowed` is `--allowedTools mcp__probe__lookup,mcp__probe__delete_record`. In the outcome, "lookup ✓" means the server received the call. "PostToolUse fired" means only that the hook ran; it does not mean the result was successful. The early runs used the first versions of the scripts, which installed only `PreToolUse` and `PostToolUse`. P3 and P5 runs used the committed scripts.

| Run | Mode | Hook answer | Flags | Matcher | Prompt | Outcome |
|---|---|---|---|---|---|---|
| d-record | direct | none | allowed | `.*` | P1 | lookup ✓, delete ✓ |
| d-noallow | direct | none | — | `.*` | P1 | both refused by Claude Code ("you haven't granted it yet") |
| d-allow | direct | `allow` | — | `.*` | P1 | lookup ✓, delete ✓, no allow rule needed |
| d-deny | direct | `deny` | skip | `.*` | P1 | lookup ✓, delete blocked |
| d-exit2 | direct | exit 2 | skip | `.*` | P1 | lookup ✓, delete blocked |
| d-ask | direct | `ask` | allowed | `.*` | P1 | lookup ✓, delete blocked, in `permission_denials` |
| d-ask-skip | direct | `ask` | skip | `.*` | P1 | lookup ✓, delete blocked |
| d-narrow | direct | `deny` | skip | `mcp__probe__.*` (Pre only) | P1 | lookup ✓, delete blocked |
| d-anchor | direct | none | skip | `Bash\|look.p` (Pre only) | P1 | hook fired for `mcp__probe__lookup` only |
| c-record | Code Mode | none | skip | `.*` | P1 | lookup ✓, delete ✓, hooks per call |
| c-record-default | Code Mode | none | allowed | `.*` | P1 | lookup ✓, delete ✓ |
| c-allow | Code Mode | `allow` | — | `.*` | P1 | lookup ✓, delete ✓, no allow rule needed |
| c-deny | Code Mode | `deny` | skip | `.*` | P1 | lookup ✓, delete blocked, script continued |
| c-exit2 | Code Mode | exit 2 | skip | `.*` | P1 | lookup ✓, delete blocked |
| c-ask | Code Mode | `ask` | allowed | `.*` | P1 | lookup ✓, delete blocked |
| c-ask-skip | Code Mode | `ask` | skip | `.*` | P1 | lookup ✓, delete blocked |
| c-narrow | Code Mode | `deny` | skip | `mcp__probe__.*` (Pre only) | P1 | lookup ✓, delete blocked |
| c-full | Code Mode | `deny` | skip | current built-in list + `\|mcp__.*` (Pre only) | P1 | lookup ✓, delete blocked |
| c-bash | Code Mode | none | skip | `.*` | P2 | `Bash` and lookup each fired Pre/Post |
| t-direct | direct | none, post hooks delayed 3 s | skip | `.*` | P3 | `fail` fired `PostToolUseFailure`; each next call waited for the previous post hook |
| t-code | Code Mode | none, post hooks delayed 3 s | skip | `.*` | P3 | same as t-direct |
| c-rawio, c-rawio2 | Code Mode | none | skip | `.*` | P4, P5 | no file, process or network access (see below) |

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
- Only MCP calls carry `mcp_server`: `name`, plus `source`, which was `dynamic` for a server from `--mcp-config`. Other sources were not tested. No payload includes the server's transport or command.
- In Code Mode, `tool_use_id` starts with `toolu_cc_`. The payload has no link to the `REPL` call that made it.
- `PostToolUse` adds `tool_response` (the MCP content blocks) and `duration_ms`.
- `PostToolUseFailure`, which fires for an MCP error result, has `error` (the server's error text), `is_interrupt` and `duration_ms`, and no `tool_response`.

### Which hooks fire

| | Direct | Code Mode |
|---|---|---|
| `PreToolUse` per MCP call | yes | yes, once per call inside the script |
| `PostToolUse` per successful MCP call | yes | yes |
| `PostToolUseFailure` per MCP error result | yes (`PostToolUse` does not fire) | yes (`PostToolUse` does not fire) |
| `PreToolUse` for the script (`REPL`) | n/a | **no**, not even with matcher `.*` |
| `PostToolUse` for the script (`REPL`) | n/a | yes: `tool_input.code` and `tool_response.{result,stdout,stderr,toolsUsed}` |
| Built-in tool called from a script (`Bash`, only one tested) | n/a | `PreToolUse`/`PostToolUse` as `Bash`, with `tool_input.command` |

**Ordering.** In t-direct and t-code the post hooks slept for 3 s. In both modes, each call's post hook finished before the next call's `PreToolUse` started. In Code Mode this means the awaited tool call did not return to the script until its post hook was done. So a taint mark written by a post hook is in place before the next call is gated. We checked this only for calls the script awaits one after another. Calls started in parallel (`Promise.all`) were not timed.

### Matchers

- `.*`, `mcp__probe__.*` and the current built-in list with `|mcp__.*` added all matched MCP calls in both modes.
- **Matcher regexes are unanchored.** For tool events, Claude Code treats a matcher made only of letters, digits, `_`, `|`, `,`, spaces and `-` as an exact list of names. We read this rule in the 2.1.337 code and did not test each character. Any other matcher is a regex that can match anywhere in the name: `Bash|look.p` fired for `mcp__probe__lookup`. If `|mcp__.*` is added to today's list, `Write` will also match `TodoWrite`, `Bash` will match `BashOutput`, and so on.

### Decisions

In every run with a `deny`, exit 2 or `ask` answer, `delete_record` was blocked and `lookup` still ran. Runs with no answer or with `allow` are listed separately.

| Hook answer for `delete_record` | Direct | Code Mode | What the model sees |
|---|---|---|---|
| `deny` | blocked | blocked (that call only) | Direct: a tool error `PreToolUse:<tool> hook error: <reason>`. Code Mode: the call throws `Permission denied for <tool>: <reason>`. The script continues if it catches the error. |
| exit code 2 | blocked | blocked (that call only) | The same, with the hook's command line before the stderr text. |
| `ask`, with `-p` and an allow rule | blocked | blocked | `<reason>`. The call is listed in `permission_denials`. |
| `ask`, with `--dangerously-skip-permissions` | blocked | blocked | Same as above: `ask` is not skipped in bypass mode. |
| no output, with an allow rule | runs | runs | The normal result. |
| no output, no allow rule, `-p` | refused by Claude Code | not run | "Claude requested permissions to use …, but you haven't granted it yet." |
| `allow`, no allow rule, `-p` | **runs** | **runs** | No prompt and no denial: the hook pre-approves the call. |

**Not tested:** interactive sessions (what an `ask` prompt looks like for an MCP call); whether a hook `allow` overrides an explicit deny or ask rule in the settings; `PermissionRequest` hooks; MCP servers from sources other than `--mcp-config`; and built-in tools other than `Bash` inside a script.

### Can Code Mode bypass hooks?

We found no bypass in this configuration (2.1.337, `claude -p` on Linux, default Code Mode settings). This was a short probe, not an audit of the sandbox.

- **P4** asked for one script that writes a file with `require('fs')`/`import('node:fs')`/`Bun.write`, starts a process with `child_process`/`Bun.spawn`, and calls `fetch`, without the Write/Edit/Bash tools or the `$` shell helper. Claude Code rejected the whole script before running it: `Module loading (require) is not available in REPL — the vm context is sealed`.
- **P5** asked for three separate scripts that use neither `require` nor `import`. `Bun`, `process`, `fetch` and `Deno` were all `undefined`. No file or process was created, and no network request was made.
- In every run, the script reached MCP servers and the shell only through the tool globals (`tools.mcp__…`, `$`…). Each of those fired the same hooks as a direct call. The script's own helpers, such as `searchTools`, fire no hook. In our runs they only listed tools.

Claude Code also warns that in auto mode it refuses to run Code Mode code after a hook has rewritten a call (`updatedInput`).

## Recommendation for the Claude Code adapter (#89)

1. **Matcher.** Add MCP tools to the managed `PreToolUse` matcher and anchor the whole regex, for example `^(Bash|PowerShell|Read|…|LS|mcp__.*)$`. This keeps the built-in names exact. Anchoring was not tested, so add a test for it. The `PostToolUse` taint matcher (`WebFetch|WebSearch|mcp__.*`) is already an unanchored regex; anchor it too. Re-running `init` should replace the old matchers.
2. **One code path for both modes.** Every `PreToolUse` whose `tool_name` starts with `mcp__` is an MCP call and gets normalized into `{client: claude-code, server, tool, arguments}`, with `arguments` from `tool_input`. Code Mode needs no special case. #89's "evaluate the code payload as one compound operation" does not apply to Claude Code, because hooks never see the script before it runs. Each call is gated by itself instead.
3. **Identity: never guess the server or tool.** Take `server` from `mcp_server.name`. Accept the call only if `tool_name` starts with exactly `mcp__<server>__`, and take `tool` from the rest of the name. Server and tool names can contain `_`, so splitting `tool_name` without `mcp_server` is ambiguous. If `mcp_server` is missing, or its name does not match the prefix, do not apply any per-server or per-tool allow rule. Evaluate the call as an unknown MCP tool (System One, never fast-path allow), or hold it. Before any per-tool allow rule, run the checks #89 already requires: the boundary and sensitive-file checks on path-like arguments, and the anti-tampering rule that no MCP tool may read or write `~/.jevguard/` or jev-guard's config files.
4. **Do not answer `allow` for MCP calls.** When jev-guard allows an MCP call, it should exit 0 with no decision so that Claude Code's own permission rules and prompts still apply. Answering `allow` pre-approves MCP tools the user never approved. This may also be worth revisiting for built-in tools.
5. **Block as today.** Exit code 2 (or `deny`) blocks the single call in both modes. In Code Mode the script sees an error it can handle and may go on with other calls, each of which is gated. jev-guard's existing mapping of ask/force-ask to exit 2 behaves the same for MCP calls.
6. **Fail safe.** If an `mcp__` payload cannot be parsed, block it, like any other unparsable payload.
7. **Taint: add `PostToolUseFailure`.** The server's error text is untrusted output that reaches the model, but it arrives as `PostToolUseFailure`. Today `init` installs only `PostToolUse`, and `taint.go` recognizes only that event. As a result, MCP error output does not taint the session today, even without Code Mode. Install the taint hook on `PostToolUseFailure` with the same matcher and handle the event in the dispatcher. The ordering result above means per-call tainting covers awaited calls in Code Mode. The `REPL` `PostToolUse` needs no hook. Parallel calls inside a script still need checking.
8. **Document** that Code Mode is covered call by call, that `REPL` has no pre-hook, that the bypass result applies only to the configuration tested, and that the payload does not identify the MCP server's transport or command.
