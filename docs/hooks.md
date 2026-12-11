# Manual hook setup

`jev-guard init` writes these hooks for you, and is the recommended route. Use this page if you manage hook files by hand or want to see what `init` generates. The examples call `jev-guard` from `PATH`; `init` uses the binary's absolute path instead.

`init` writes to these files:

- Project scope: `.claude/settings.json`, `.codex/hooks.json`, `.agents/hooks.json`.
- User scope (`--scope user`): `~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.gemini/config/hooks.json`.

In project scope, `init` refuses to write when `.claude`, `.codex`, or `.agents` in the current directory is a symbolic link, junction, or file instead of a real directory. User-scope directories may be symlinks (for example, from a dotfile manager). A new settings file is created with mode `0600`. When `init` rewrites an existing one, it keeps the owner's read and write bits and drops any group or other write and execute bits (`(mode & 0644) | 0600`).

Contents:

- [Claude Code](#claude-code-claudesettingsjson)
- [Codex CLI](#codex-cli-codexhooksjson)
- [Antigravity](#antigravity-agentshooksjson)

The managed `PreToolUse` matchers cover the tools in the examples below, including MCP calls (`mcp__.*` in Claude Code and Codex; `call_mcp_tool`, `mcp_.*`, `list_resources` and `read_resource` in Antigravity). The gate treats MCP calls as potential network egress, including calls to local servers. See [Egress policy](security-model.md#threat-injected-instructions-in-the-prompt), and [MCP coverage per agent](security-model.md#mcp-coverage-per-agent) for the MCP paths no hook sees.

Each matcher is written as `^(name|name|…)$`. The clients read matchers differently:

- **Claude Code** reads a matcher made only of letters, digits, `_`, `|`, `,`, spaces and `-` as an exact list of tool names, and any other matcher as an unanchored regular expression ([research](research/claude-code-mcp-hooks.md#matchers)).
- **Codex** reads a matcher made only of letters, digits, `_` and `|` as an exact list, and any other matcher as an unanchored regular expression ([Codex matcher source](https://github.com/openai/codex/blob/3130843a53d1543cc67bbd98d971d15552303fe6/codex-rs/hooks/src/engine/matcher.rs)). A comma or space therefore makes a Codex matcher a regular expression.
- **Antigravity** documents the matcher as a regular expression and does not say how it is anchored.

In Claude Code and Codex an empty matcher or `*` selects every tool. Adding `mcp__.*` to a plain list makes the whole matcher a regular expression, so `Write` would also match `TodoWrite`. The anchors keep every listed name exact under each reading. `jev-guard init` and `jev-guard doctor` decide which list form a matcher has with the rule of the client it belongs to, but they evaluate regular expressions with Go's `regexp` package (RE2 syntax), not the client's engine. Claude Code uses JavaScript regular expressions, so a matcher with features RE2 lacks, such as lookahead (`(?=…)`) or backreferences, cannot be checked: `doctor` reports its coverage as unverified instead of missing, and `init` says it cannot check it. A pattern such as `mcp__.*` counts as covered only when the matcher has it as a top-level alternative exactly as `init` writes it (`mcp__.*` in Claude Code and Codex; `mcp_.*` in Antigravity, beside the literal `call_mcp_tool`, `list_resources` and `read_resource`), or selects every tool (empty, `*` or `.*`). For any other matcher, `init` and `doctor` try several sample names with different servers and tools, using the characters each client allows (Codex builds MCP hook names from letters, digits and underscores only, so its samples have no dashes). A sample the matcher skips is a gap, reported as missing; a plain list of names never covers the pattern. A matcher that selects every sample, such as `mcp__.+`, is reported as unverified, because samples cannot show that it selects every MCP tool. Write the pattern as `init` does to clear the warning.

Managed `PreToolUse` hooks have a harness timeout of at least 20 seconds. The gate gives itself 10 seconds and caps each hook payload at 8 MiB. Deadline, input, and recoverable evaluation failures return the harness's hold response. Post-tool events are not held; see [Semantic evaluation with TypeSafe AI](security-model.md#semantic-evaluation-with-typesafe-ai) for oversized post-tool payloads.

- Claude Code blocks `PreToolUse` on exit code 2. With the installed `onFailure: "block"` setting, Claude Code 2.1.295 and later also blocks when a command hook fails to start, crashes, or times out. [Claude Code hooks reference](https://code.claude.com/docs/en/hooks#exit-code-output)
- Codex CLI 0.117.0 and later honor `PreToolUse` JSON `permissionDecision: "deny"` on stdout with exit code 0. Version 0.117.0 introduced `PreToolUse` for shell tools, but disabled hooks on Windows; Codex runs hooks on Windows only from 0.120.0 ([openai/codex#17268](https://github.com/openai/codex/pull/17268)), so on Windows the gate needs Codex 0.120.0 or later. `jev-guard` uses this response because older Codex releases on Windows lose exit code 2 under PowerShell. Codex documents a default timeout of 600 seconds for most command hooks. With the installed `onFailure: "block"` setting, Codex 0.173.0 and later also block when the hook fails to start, crashes or times out. Older versions ignore the setting and let the tool run. [Codex 0.117.0 release](https://github.com/openai/codex/releases/tag/rust-v0.117.0) · [Exit-0 deny test in Codex 0.117.0](https://github.com/openai/codex/blob/rust-v0.117.0/codex-rs/hooks/src/events/pre_tool_use.rs#L246-L274) · [Codex hooks reference](https://developers.openai.com/codex/hooks) · [Codex 0.173.0 change](https://github.com/openai/codex/pull/62831)
- Antigravity uses a JSON decision on stdout. Its native hook reference describes a 30-second default timeout. Its plugin hook documentation says it treats nonzero exits as hook errors and ignores them. The native reference does not specify a blocking guarantee for a crashed or timed-out process. [Antigravity hooks reference](https://antigravity.google/docs/hooks#hook-handler-configuration) · [Antigravity plugin development](https://antigravity.google/docs/build-plugins#lifecycle-hooks)

Run `jev-guard init` again to update existing managed hook commands, matchers and timeouts. It adds hooks that are missing (such as `PostToolUseFailure`) and leaves other hooks alone. It replaces a jev-guard hook's matcher only when that matcher is one an earlier jev-guard version installed or showed on this page. A matcher you set or edited yourself, including `*` and lists wider than the one `init` writes, stays as it is. When such a matcher skips tools that this version's matcher selects, `init` prints a notice that names the agent, event, file and those tools, and `jev-guard doctor` warns until you add them. If several jev-guard hooks for one event would end up under this version's matcher, `init` removes one only when another runs for every call it ran for: the hooks differ in nothing but what `init` writes (the command and the `PreToolUse` timeout). A hook with a filter of its own, such as Claude Code's `if`, never replaces an unrestricted one; both stay, and the unrestricted one moves to this version's matcher. A jev-guard hook that shares a group with other handlers moves into its own group, so the other handlers keep their matcher. Running it again changes nothing.

`init` keeps every value it does not edit, including integers beyond floating-point precision. It refuses a settings file with a duplicated object key, because clients may read either value. It also refuses a Codex handler that runs jev-guard through one of `command` and `commandWindows` and another program through the other, when updating it would change or move that program or change a field both share, such as `timeout` or `onFailure`. In both cases it leaves the file unchanged and explains the conflict. `jev-guard doctor` warns while a jev-guard hook uses a matcher from an earlier version, names the scope to run `init` for, and says when a matcher does not cover MCP calls. In Codex, approve the updated hooks in `/hooks`: `init` prints a reminder whenever it changes Codex's `hooks.json`. `init` also adds `--codex-hook` to a Codex `PreToolUse` hook that an earlier version wrote as bare `jev-guard`, editing it in place, and `jev-guard doctor` warns while a registered Codex `PreToolUse` hook lacks the flag.

## Claude Code (`.claude/settings.json`)

Add hooks to `.claude/settings.json` (project) or `~/.claude/settings.json` (global):

- `UserPromptSubmit` stores your prompt as session intent.
- `Stop` clears that intent when the reply finishes.
- `PreToolUse` gates each tool call.
- `PostToolUse` marks the session as tainted after `WebFetch`, `WebSearch` or an MCP tool returns content (see [Tool-output taint](security-model.md#tool-output-taint)). It sends no tool output anywhere.
- `PostToolUseFailure` does the same when one of these tools fails. Claude Code sends this event instead of `PostToolUse` when an MCP tool returns an error result (`isError: true`), and the error text reaches the model like any other output.

Do not add `SubagentStop`: a subagent finishing must not clear the main reply's intent.

`init` writes these hooks in exec form: `command` is the jev-guard executable and `args` holds its arguments (`"args": []` when there are none). Claude Code 2.1.139 and later start an exec-form hook directly, without a shell. That matters on Windows, where Claude Code otherwise runs a hook command in Git Bash, or in PowerShell when Git Bash isn't installed, and PowerShell does not run a quoted path. Exec form needs nothing new: `onFailure: "block"` already needs Claude Code 2.1.295. `jev-guard doctor` warns about Claude Code hooks still written as a shell command. Run `jev-guard init` again to convert them.

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard",
            "args": ["ingest"]
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard",
            "args": ["end-turn"]
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "^(Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard",
            "args": [],
            "timeout": 20,
            "onFailure": "block"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "^(WebFetch|WebSearch|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard",
            "args": []
          }
        ]
      }
    ],
    "PostToolUseFailure": [
      {
        "matcher": "^(WebFetch|WebSearch|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard",
            "args": []
          }
        ]
      }
    ]
  }
}
```

> [!NOTE]
> `jev-guard` formats Claude Code `PreToolUse` verdicts using the standard `hookSpecificOutput.permissionDecision` schema. `ALLOW` is returned as `permissionDecision: "allow"`, except for MCP calls, which get exit code 0 and no output so Claude Code's own permission rules decide. `ASK` and `DENY` verdicts are returned as exit code 2 with the reason on stderr (Codex uses a JSON deny instead, and answers every `ALLOW` with exit code 0 and no output; see below). Ingest confirmations go to stderr so they never pollute your prompt. When jev-guard recognizes a `PostToolUse` or `PostToolUseFailure` event from its `hook_event_name`, the hook exits 0. With `taint_mode: "enforce"`, a matching tool gets a `hookSpecificOutput.additionalContext` warning (with the matching `hookEventName`) when the handler runs to completion.

## Codex CLI (`.codex/hooks.json`)

The hooks do the same jobs as in Claude Code:

- `UserPromptSubmit` stores your prompt as session intent, scoped to the event's `turn_id`.
- `Stop` clears that intent when the turn finishes.
- `PreToolUse` gates each tool call, and uses the intent only if its `turn_id` matches.

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard ingest"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard end-turn"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "^(Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard --codex-hook",
            "timeout": 20,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

Codex intent does not depend on `antigravity_transcript_intent`. Codex loads project hooks only when the project is trusted, and runs a new or changed hook only after you approve it in `/hooks`. Whenever `init` changes `hooks.json` (a new hook, a migrated command, an upgraded matcher), the changed hooks are off until you review and re-approve them there, and `init` prints a reminder. Codex names MCP tools `mcp__<server>__<tool>`. `jev-guard doctor` checks whether hooks are registered. Use `/hooks` to check their trust status.

`ingest` and `end-turn` print nothing to stdout, because Codex would inject that text into the model's context.

Every `ASK`, `force_ask`, and `DENY`, and every hold when the gate cannot finish, returns a JSON deny on stdout with exit code 0 on every platform. Codex CLI 0.117.0 and later honor this response (0.120.0 and later on Windows, where earlier releases do not run hooks at all).

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"<reason>"}}
```

The reason is never empty, because Codex rejects a deny without one. `jev-guard` never emits `permissionDecision: "ask"` or `"allow"` to Codex. Every `ALLOW`, for shell, `apply_patch`, MCP and `code_mode` calls alike, is exit code 0 with no output, so Codex's own approval rules decide as if no hook had answered. Codex releases up to at least 0.176.0 reject `permissionDecision: "allow"` without `updatedInput` as an unsupported decision and mark the hook run as failed. Up to 0.172.0 the call still ran. From 0.173.0, Codex applies the installed `onFailure: "block"` setting to that failure, so with those releases jev-guard before 0.7.1 blocked every allowed Codex call, even `pwd`. An exit code alone is not used, because Codex releases before 0.174.0 lose exit code 2 under PowerShell on Windows. [Codex 0.176.0 test: `allow` without `updatedInput` fails](https://github.com/openai/codex/blob/rust-v0.176.0/codex-rs/hooks/src/events/pre_tool_use.rs#L498-L525), [Codex 0.173.0: `PreToolUse` applies `onFailure`](https://github.com/openai/codex/blob/rust-v0.173.0/codex-rs/hooks/src/events/pre_tool_use.rs#L302-L305)

`--codex-hook` tells `jev-guard` it runs as a Codex `PreToolUse` hook before it reads the payload, like `--antigravity-hook`. Input that cannot be read or parsed, an oversized payload, a deadline, and an internal error are then answered with the same JSON deny. A payload without a usable `turn_id` is still answered in the Codex protocol, and an Antigravity payload is held. Without the flag, such failures exit with code 2, which older Codex releases on Windows can lose.

On Windows, Codex runs hook commands in PowerShell (`pwsh`, or Windows PowerShell), and in cmd.exe only when no PowerShell is installed. Codex has no exec form, so `init` writes a command string that PowerShell runs. A path with only letters, digits and `.`, `_`, `-`, `~` is written unquoted, which also works in cmd.exe. Otherwise `init` uses the 8.3 short form of the binary's directory when the volume has one. Any other path is written as `& 'C:\path with spaces\jev-guard.exe'`, because PowerShell prints a quoted path instead of running it unless it follows the call operator `&`. `init` also removes a jev-guard `commandWindows` left by an earlier setup, since Codex would run it instead.

`init` does not install a `PostToolUse` hook for Codex, so tool-output taint does not cover Codex. Codex's hosted web search also bypasses hooks.

## Antigravity (`.agents/hooks.json`)

```json
{
  "jev-guard": {
    "PreToolUse": [
      {
        "matcher": "^(run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file|search_web|call_mcp_tool|mcp_.*|list_resources)$",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard --antigravity-hook",
            "timeout": 20
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "^(call_mcp_tool|mcp_.*|list_resources|read_resource|read_url_content|search_web)$",
        "hooks": [
          {
            "type": "command",
            "command": "jev-guard --antigravity-hook"
          }
        ]
      }
    ]
  }
}
```

If the `jev-guard` section already exists with `"enabled": false`, `init` sets it to `true`. The `PreToolUse` matcher covers Antigravity IDE tools (`view_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`), Antigravity CLI (`agy`) file tools (`read_file`, `write_file`, `edit_file`, which pass their target in `Path`), outbound page fetches (`read_url_content`) and web searches (`search_web`), and MCP calls: lazy `call_mcp_tool`, `list_resources` and `read_resource`, and eager `mcp_<server>_<tool>` names.

On Windows, Antigravity runs hook commands as `cmd /s /c "<command>"`, passing the command to cmd.exe unchanged. `init` writes the path unquoted when it has only letters, digits and `.`, `_`, `-`, `~`, or else with the 8.3 short form of its directory (such as `C:\Users\JANEDO~1\.jevguard\bin\jev-guard.exe`) when the volume has one. Only when neither exists does it fall back to a double-quoted path, such as `"C:\Users\Jane Doe\.jevguard\bin\jev-guard.exe"`, which cmd.exe runs as is. For that quoted fallback, `init` refuses a path that contains `%`, `!`, `^`, `$`, a backtick or a double quote, conservatively excluding characters cmd.exe could expand or read as the end of the quotes. `doctor` warns when an Antigravity command contains `!`, which cmd.exe rewrites when delayed expansion is enabled.

`PostToolUse` marks the session (the `conversationId`) as tainted after an MCP tool or resource call (`call_mcp_tool`, `mcp_<server>_<tool>`, `list_resources`, `read_resource`), a page fetch (`read_url_content`), or a web search (`search_web`) returns. Antigravity sends `PostToolUse` for failed calls too, with the error text in `error`, so an MCP error result taints the session as well. Once jev-guard identifies a `PostToolUse` event, the hook exits 0 and replies with `{}`. Enforcement changes later verdicts for the conversation. [Tool-output taint](security-model.md#tool-output-taint)

If an oversized payload cuts off the event marker, `--antigravity-hook` replies with `force_ask` and records taint when the prefix still identifies the conversation and taint is enabled. When the prefix also cuts off the conversation ID, jev-guard cannot record taint for that conversation. [Gate failure handling](security-model.md#semantic-evaluation-with-typesafe-ai)

Antigravity needs no other hooks. Its payload has a transcript path but not the prompt text, so by default it gets no intent. `jev-guard init --agent antigravity` installs the tool gates and removes any older managed `PreInvocation` ingest hook. Do not add that hook back.

To read your latest request from the conversation transcript at each `PreToolUse`, set `antigravity_transcript_intent` to `true` in `~/.jevguard/.jevguard.json`. It needs no extra hooks. It is off by default because an agent with shell access can still forge a transcript. See [Intent per agent](security-model.md#intent-per-agent). Prompt-bearing payloads remain supported through the explicit `jev-guard ingest` command.
