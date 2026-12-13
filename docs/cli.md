# CLI reference

Run `jev-guard --help` for the built-in summary. When run in an interactive terminal without piped input or flags, `jev-guard` shows help instead of waiting on stdin.

- [Commands at a glance](#commands-at-a-glance)
- [Setup and diagnostics](#setup-and-diagnostics)
- [Simulating decisions with `eval`](#simulating-decisions-with-eval)
- [Session intent](#session-intent)

## Commands at a glance

| Command | What it does |
| :--- | :--- |
| `jev-guard init` | Add hooks for your agents to the current project |
| `jev-guard doctor` | Check config, API key, network, audit log, and hook setup |
| `jev-guard config show` | Show effective policy and its source, without secrets |
| `jev-guard eval` / `explain` | Simulate how a tool call would be judged |
| `jev-guard status` | Show active sessions, judgment cache summary, and the cache directory |
| `jev-guard cache stats` | Show judgment cache settings, entry counts, and disk usage |
| `jev-guard cache clear` | Clear session intent, cached judgments (`--judgments`), or both (`--all`) |
| `jev-guard ingest` | Store the user's prompt as session intent (used by hooks) |
| `jev-guard end-turn` | Clear intent when a reply ends (Claude Code and Codex `Stop` hook) |
| `jev-guard clear-intent` | Clear intent for one session, or all sessions and cached judgments with `--all` |
| `jev-guard config trust` / `untrust` | Prepare or revoke a project config trust record ([details](configuration.md#project-configs-and-trust)) |
| `<payload-json> \| jev-guard` | Evaluate a hook payload; this is what the hooks run |

## Setup and diagnostics

```bash
# Add hooks for detected agents (or all, if none are detected)
jev-guard init
jev-guard init --agent claude      # claude | codex | antigravity | all
jev-guard init --scope user        # user-level hooks where supported (default: project)

# Diagnose config, API key, network, audit log, and hook setup (exit 1 on any [FAIL])
jev-guard doctor
jev-guard doctor --offline         # skip the network check

# Version and help
jev-guard --version
jev-guard --help
```

Without `--agent`, `init` prints the agents it detected. With `--scope user`, it writes `~/.claude/settings.json` (Claude Code), `~/.codex/hooks.json` (Codex), and `~/.gemini/config/hooks.json` (Antigravity). See [Manual hook setup](hooks.md) for what is written.

`init` preserves existing hook configuration, and running it again does not add duplicate hooks. On an existing setup it replaces the matchers that earlier jev-guard versions installed, so they cover MCP calls, and adds hooks that are missing (Claude Code `PostToolUseFailure`, Antigravity `PostToolUse`). Other hooks are left alone. A matcher you set yourself on a jev-guard hook is kept; when it skips tools that this version's matcher selects, `init` prints a notice naming them. `init` refuses a settings file with a duplicated key, or a Codex handler shared with another program that it cannot update without changing that program, and leaves the file unchanged. The hooks call the installed binary by its absolute path, so they work without a `PATH` change. Whenever `init` changes Codex's `hooks.json`, it reminds you to re-approve the changed hooks in Codex's `/hooks`, because Codex does not run them until then.

`doctor` reports each check as `[OK]`, `[WARN]`, or `[FAIL]`. It exits 1 if any check fails. A missing API key is only a `[WARN]`, but without a key, every call the fast path cannot decide is held for confirmation. For an agent with a registered gate it also reports the taint hooks and the effective `taint_mode`: `PostToolUse` and `PostToolUseFailure` for Claude Code, `PostToolUse` for Antigravity (Codex has none). It checks the project and user scopes separately. A missing taint hook is a `[WARN]`. So is a jev-guard gate or taint hook whose matcher an earlier version installed, and one with a matcher you set that skips tools this version's matcher selects or whose coverage `doctor` cannot establish (reported as unverified; see [Hook matchers](hooks.md)). The warning says when the matcher does not cover MCP calls and names the `jev-guard init --agent <agent> --scope <project|user>` command to run, or the tools to add to a matcher you set. It also reports where the [MCP policy](configuration.md#mcp-policy) comes from, and warns when an invalid `mcp` object put it on the safe fallback, which asks for every MCP call.

The `Model:` line names the configured model and whether it is a floating alias (`jev-latest`, `jev-preview`) or a pinned version (any other name, such as `jev-1.14.0`). Without `--offline`, with an API key configured, and with a `base_url` that passes endpoint validation and ends in `/v1/systemone`, `doctor` also sends `GET /v1/models` to the same host (for example `https://api.typesafe.ai/v1/models`) with the API key, to check that the model is offered:

- `[OK]` when the model is listed.
- `[FAIL]` when a floating alias is not listed, for example a mistyped alias, and the names the listing does include. With that model, every call the fast path cannot decide would fail safe to confirmation.
- `[WARN]` when a pinned version is not listed. TypeSafe's listing currently names aliases only and accepts versioned IDs whether or not they are listed, so `doctor` cannot verify the version this way.
- `[FAIL]` when the endpoint rejects the API key (HTTP 401 or 403).
- `[WARN]` for any other HTTP status (including a redirect), a network error or timeout, a response that is not a model list (a `models` array of entries with string `name`s), or one larger than 1 MiB.

The request uses the same isolated transport and timeout as the network check and does not follow redirects. Errors report the HTTP status or a fixed message only; the response body, transport error text, and the API key are never printed, and listed names that contain the API key are not shown. When any condition above is not met, or the user config's `base_url` was rejected (so the API key is not sent to the default endpoint instead), `doctor` skips the request and reports `[OK]` with the floating or pinned label and the reason the check was skipped. Feature flags are reported on a separate `Features:` line.

`doctor` is read-only: it never creates, opens for writing, locks, renames or changes a file, including the user config, which other commands create on first launch. It checks an existing audit log with `lstat` and an access check instead of opening it. An audit log that is a link, is not a regular file, has more than one hard link, or that you cannot write is reported as `[FAIL]`; so is a log on a filesystem that reports an unusual link count. On Unix, a log with permission bits outside `0600` gets a `[WARN]` saying the next audit write restricts it; `doctor` leaves the mode as it is. A missing log directory is checked by testing whether its nearest existing parent is writable, without creating anything. On Windows, `doctor` checks the read-only attribute but not access control lists. `doctor` also prints the audit log's size limit (`audit_log_max_bytes`) and where it comes from, and the current size of an existing log. It reports the size of an existing regular `<log>.1` only when the limit is positive and the platform supports rotation. A negative `audit_log_max_bytes` is shown as no limit: the log is never rotated. `audit_log_max_bytes` set to `0` turns audit logging off, and `doctor` reports `[OK]   Audit log: off (user config sets audit_log_max_bytes to 0)`: that is your choice, not a failure. An audit log turned off for any other reason, such as a relative `audit_log_path` that cannot be anchored, is `[FAIL]`. With a size limit, a link or other non-regular file at `<log>.1` or at the rotation lock `<log>.lock` is reported as `[FAIL]`, because rotation refuses to touch it and the log then grows past its limit; loose permissions on either are a `[WARN]`, since the next rotation restricts them. With no limit, `doctor` does not check either file, since nothing uses them. See [Size limit and rotation](configuration.md#size-limit-and-rotation).

For each registered jev-guard hook (the gate, the taint hooks, and Claude Code's and Codex's `UserPromptSubmit` and `Stop` hooks), `doctor` checks that the hook command starts an existing jev-guard binary. An exec-form hook (`command` plus an `args` array, which `init` writes for Claude Code) starts that executable directly, with no shell, so its `command` must be the binary's path as written. A shell-form command is read the way the harness's shell will read it. On macOS and Linux that is a POSIX shell, which expands `$HOME`, `${HOME}` and a leading `~`. On Windows, Claude Code uses the hook's `shell` field, or else Git Bash when it is installed, or else PowerShell. Codex uses PowerShell, and runs `commandWindows` instead of `command` when it is set. PowerShell runs a quoted path only after the call operator `&` and expands `$HOME` and `$env:NAME`. Antigravity uses `cmd /s /c "<command>"`, which runs a double-quoted path as is and expands `%NAME%`. Other variables are not resolved, and the check fails. A Claude Code hook that still starts but is written as a shell command gets a `[WARN]`, since it depends on which shell Claude Code finds; run `jev-guard init` again to switch it to exec form.

A Codex `PreToolUse` hook that runs jev-guard without `--codex-hook`, in `command` or `commandWindows`, gets a `[WARN]` on every platform: an earlier version wrote it that way, and its holds rely on exit code 2, which older Codex releases on Windows lose. Run `jev-guard init --agent codex` to migrate it in place, then re-approve it in `/hooks`. `doctor` does not run `codex --version`.

When an agent has a registered gate, `doctor` also reports where it gets prompt intent, and warns if Claude Code or Codex is missing the `UserPromptSubmit` or `Stop` hook, which older setups can be. It always reports `antigravity_transcript_intent`: `[OK]` when off, and `[WARN]` when on, because an agent with shell access can still forge a transcript.

`doctor` warns when `JEV_GUARD_HOME` is set. Session state lives in `~/.jevguard/sessions` under the OS account home, alongside the user config and trust registry. These paths are independent of `JEV_GUARD_HOME` and `HOME`. On Linux, release builds require a usable home for the current UID in `/etc/passwd`. If the account home is unavailable, the PreToolUse gate holds tool calls. `doctor` reports a `[FAIL]` and `status` reports that session state is unavailable. Both exit 1. `help` and `version` still work. `ingest` and `end-turn` exit 1 so Claude Code can continue the prompt submission or stop.

`version`/`-v` and `help`/`-h` also work as aliases for `--version` and `--help`.

## Simulating decisions with `eval`

`jev-guard eval` runs the real gate pipeline (config, normalization, anti-tampering, session hold, boundary, fast path, TypeSafe, policy, harness formatting) without a live agent:

```bash
jev-guard eval --cmd "git diff .env"
jev-guard eval --tool Write --target ../outside.txt --cwd /path/to/project --offline
jev-guard eval --payload payload.json --explain   # any supported harness payload ('-' reads stdin)
jev-guard eval --cmd "cat .env" --json
jev-guard eval --cmd "rm -rf build" --intent "Delete the build folder" --explain
jev-guard explain --cmd "git diff .env"           # shorthand for eval --explain
```

Example output:

```text
$ jev-guard eval --cmd "cat .env" --offline
ASK: Access to sensitive file or credential pattern: .env (source: fastpath_sensitive)
```

### Flags

- `--cmd CMD` simulates a Claude Code `Bash` call.
- `--tool NAME --target PATH` simulates any other tool in a Claude Code-shaped payload, passing the target under the tool's canonical path argument (`TargetFile` for `write_to_file`/`replace_file_content`, `AbsolutePath` for `view_file`, `Path` for `write_file`/`edit_file`, `notebook_path` for `NotebookEdit`, `path` for Glob/Grep/LS, otherwise `file_path`).
- `--payload FILE` uses a raw hook JSON payload of any harness. Use it to reproduce an exact Antigravity or Codex call.
- `--cwd DIR` sets the working directory (default: current directory for synthesized calls). With `--payload`, it supplies the harness working directory. Any declared workspace roots still apply.
- `--intent TEXT` simulates the user's prompt for intent-aware decisions, for example `--cmd "rm -rf build" --intent "Delete the build folder"`. It sets the intent exactly as the hook does, so the fast path defers intent-covered sensitive access to TypeSafe. A stop/cancel prompt (such as `--intent stop`) reproduces the hook's aborted-session hold. It is ignored when `context_awareness_enabled` is false (reported in `--explain` and `--json` as `intent_applied: false`). The session cache is never read or written and the Antigravity transcript is never read, so a cached intent, an abort, or a live conversation never affects `eval`, even with a `--payload` that has a `transcriptPath`. `--explain` and `--json` report `antigravity_transcript_intent`, and with it on, `eval` applies the transcript guard as the hook does.
- `--offline` skips the TypeSafe network call. If the fast path has no verdict, the result says the call "would be sent to TypeSafe".
- `--explain` prints the user config and applied trusted project config paths, mode and rule sources, normalized tool call, anti-tampering result, boundary result, fast path result, TypeSafe judgments, final decision, harness-specific output, and the exit code the hook would return.
- `--json` emits a machine-readable result. The default output is one line: decision, reason, and source.

`jev-guard explain ...` is shorthand for `jev-guard eval --explain ...` and rejects `--json` and `--explain`.

### Flag syntax

Flags take values as `--flag value` or `--flag=value`. Boolean flags accept explicit values such as `--offline=false` and `--json=true` (`false`/`0` disables). A string flag never consumes a following `--option` as its value: `--cmd --offline` is a usage error. To pass a literal value beginning with `--`, use the `=` form, such as `--cmd=--version`. Each flag may be given only once.

### Side effects and exit codes

- `eval` never writes session state, ingests intents, or writes audit-log entries. When online and `judgment_cache_enabled` is true, `eval` reads and writes the shared semantic judgment cache (reported as `judgment_cache_hit` in `--json` and noted in `--explain`); pass `--offline` to skip TypeSafe and avoid cache reads/writes.
- Exit code `0` whenever the evaluation succeeded, regardless of the decision (the hook's exit code is reported in `--explain`/`--json`).
- Exit code `2` on usage errors or unreadable payloads, with a `jev-guard eval: usage error: ...` diagnostic on stderr and nothing on stdout.

### Boundary fields in `--json` output

| `boundary_status` | Meaning | `boundary_contained` |
| :--- | :--- | :--- |
| `contained` | The call passed the workspace check for its targets, including additional path arguments and patch targets. | `true` |
| `escaped` | A target or working directory is outside the workspace or could not be verified. | `false` |
| `no_workspace_root` | The call requires a workspace root and the harness did not supply one. | `false` |
| `no_target` | There are no targets to check and the call passed the workspace check. | `true` |
| `skipped` | The boundary stage did not run, either because a stop/cancel `--intent` held the call as an aborted session or because anti-tampering denied it (`tampering_denied: true`). | `null` |

Use `boundary_status` to tell a skipped check from an uncontained target. `boundary_contained` is kept for compatibility and is `null` only when the stage was skipped.

### Anti-tampering fields in `--json` output

`tampering_denied` is `true` when anti-tampering denied the call. Anti-tampering runs before every other stage, so in that case `fastpath_ran` and `typesafe_ran` are `false`, `fastpath_decision` and `fastpath_reason` are omitted, and `boundary_status` is `skipped`. The verdict keeps `source: "fastpath_tampering"` for compatibility with existing audit logs.

A command too large for anti-tampering to read word by word is not denied: `tampering_denied` is `false` and the later stages run as usual, but the final verdict is at least `ASK`. When their verdict was weaker, the final verdict is that `ASK`, with `source: "anti_tampering_limit"` (see [Anti-tampering](security-model.md#anti-tampering)). `--explain` shows it in the Anti-tampering stage as `floor: ask - ...`.

Self-invocation of read/evaluation CLI commands also sets an ASK floor. The fast path, judge (unless offline), and policy still run; a stricter verdict wins. When the floor wins, JSON reports `source: "fastpath_self_invocation"`; `--explain` shows `floor: ask - ...` in the Anti-tampering stage. State-changing self-invocations short-circuit with DENY and the same source.

### MCP policy fields in `--json` output

For an MCP call, `mcp_policy_rule` and `mcp_policy_action` name the [MCP policy](configuration.md#mcp-policy) rule that applies, such as `mcp.servers.github.tools.list_issues` and `allow` (`mcp.default` and `evaluate` without an `mcp` object). `mcp_policy_note` is set when an `allow` rule matched but the call was not eligible to skip the judge, and gives the reason. `--explain` shows these as `mcp policy:` and `mcp policy note:` lines in the Normalized tool call stage. The fields are omitted for built-in tools, and for an MCP call that a terminal verdict decided before the MCP policy ran: an anti-tampering denial (`tampering_denied: true`) or a stop/cancel `--intent` held as an aborted session. `--explain` then shows `mcp policy: not reached` with the stage that decided.

### Model field in `--json` output

`typesafe_model` is the model id exactly as TypeSafe reported it in the response, after a charset check (an id outside letters, digits and `._:/-`, or longer than 64 characters, is recorded as `invalid`). TypeSafe documents that this is the versioned id that answered, even when a floating alias such as `jev-latest` is configured; jev-guard records the reported value as is and does not verify it. To fix which version is requested, pin a version in the user config (see [Model pinning](configuration.md#model-pinning)). The field is omitted when TypeSafe was not consulted (the fast path decided, `--offline`, or the request failed) or when the response did not report a model. `--explain` prints it as `model:` in the TypeSafe stage. `jev-guard doctor` shows the *configured* model.

## Session intent

These commands are normally called by hooks. See [Context-aware intent](security-model.md#context-aware-intent) for how intent affects decisions.

```bash
# Store the active user prompt in the session cache (space-separated or --flag=value)
jev-guard ingest --session "my-session" --turn 1 --prompt "Delete the build folder"
jev-guard ingest --session="my-session" --turn=1 --prompt="Delete the build folder"

# Or pipe a hook event JSON payload on stdin
cat hook_payload.json | jev-guard ingest

# End the current reply for the session named in a hook payload (Claude Code Stop hook)
cat stop_payload.json | jev-guard end-turn
jev-guard end-turn --session "my-session"

# Clear intent for one session, or every session and cached judgments with --all
jev-guard clear-intent --session "my-session"
jev-guard clear-intent --all

# Inspect or clear the semantic judgment cache
jev-guard cache stats              # show judgment cache settings, counts, and disk usage
jev-guard cache clear --judgments  # clear cached judgments only (keeps active sessions)
jev-guard cache clear --all        # clear all sessions and cached judgments
jev-guard cache clear --session "my-session"

# Show active sessions, judgment cache summary, and the cache directory
jev-guard status                   # also: jev-guard cache status, jev-guard cache
```

- `ingest` sends its confirmation to stderr, so it never pollutes the user's prompt.
- `ingest` exits 1 when it records no prompt (an empty prompt, or a payload it cannot read or parse). If it still knows the session, from `--session`, the payload, or `default` for valid JSON without a session ID, it first clears that session's previous prompt and turn. A recorded abort, a taint, and an unreadable session file are kept.
- `end-turn` clears only that session's intent, prints nothing to stdout, and always exits 0. A recorded abort ("stop") is kept until the TTL expires or the next prompt replaces it. A session file that cannot be read is also kept, since its abort state is unknown.
- `clear-intent` without `--session`, a stdin payload, or `--all` prints usage and exits 1.
- `clear-intent --all` (and `cache clear --all`) deletes all session files (including legacy 32-digit hex files and markers) and all cached semantic judgments under `~/.jevguard/cache/judgments/`. Permanent cache coordination files (`.invalidated`, `.invalidated.lock`, `.invalidated.fence`, `.sweep`, `.commit.lock`) are kept.
- `cache clear --judgments` (shorthand `-j`) deletes only cached semantic judgments while keeping active sessions intact. It cannot be combined with `--all` or `--session`, and `cache clear` rejects unknown flags. If an authentication failure left the cache fenced off, or the invalidation stamp `.invalidated` is damaged, it also publishes a fresh invalidation epoch so caching can resume.
- `cache stats` prints the effective judgment cache settings and active, expired, corrupt, and total byte counts. Both `cache stats` and `status` surface an unsafe (symlinked or non-directory) cache path rather than reporting empty counts.
- Session loads and `status` ignore legacy files named with a bare 32-digit hexadecimal hash. `clear-intent --all` also removes those files and their markers.
- `status` lists unreadable session files together with their error, reports `antigravity_transcript_intent`, and shows when a session is tainted by untrusted tool output, with the tool name and time.
- `ingest --turn-key <id>` stores an opaque string turn ID, the same value a Codex `turn_id` provides. Payloads with a string `turn_id` set it automatically, and a tool call whose `turn_id` differs or is missing does not get that intent. A blank key gives no intent for any call, though a stop prompt saved with one still holds. `status` shows it as the session's turn.
- The bare `jev-guard` command also handles Claude Code `PostToolUse` and `PostToolUseFailure` payloads and Antigravity `PostToolUse` payloads, which taint the session. `--antigravity-hook` handles Antigravity `PostToolUse` payloads the same way. It never gates them.
- Aliases: `--turn_key` works for `--turn-key`, `--session-id` and `--session_id` work for `--session`, and `--turn-id` and `--turn_id` work for `--turn`. The underscore command aliases `end_turn` and `clear_intent` also work.
