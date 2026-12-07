# Research: exec-form hooks and the Windows hook shell in Codex and Antigravity

**Question.** jev-guard is moving its Claude Code hooks to exec form (`command` = absolute executable, `args` = argument array), because Claude Code runs string hooks in PowerShell on Windows when Git Bash is missing, and a bare quoted path does nothing there. Can Codex CLI and Google Antigravity take the same shape? If not, which shell runs a string `command` on Windows, does `"C:\Users\x\.jevguard\bin\jev-guard.exe" ingest` work in it, and (Codex) how does `onFailure` fit in?

**Answer: neither client has an exec form today, and writing one is harmful.** Both clients take `command` as a single shell string. An `args` field is silently ignored, so the executable starts with **no arguments**. An array `command` is a parse error: Antigravity drops the whole `hooks.json`, and Codex refuses to load the config.

- **Codex** runs a string hook in the **session shell**. On Windows that is always PowerShell (`pwsh`, else Windows PowerShell 5.1), with cmd.exe only as a last-resort fallback. jev-guard's `hookShellFor` assumes cmd.exe, which is wrong for Codex. Under PowerShell, `"C:\…\jev-guard.exe" ingest` is a parse error: the hook fails and, by default, the tool runs. `commandWindows` is a real Windows-only override, but it runs in the same PowerShell.
- **Antigravity** documents `sh -c` on Unix and `cmd /c` on Windows. The bundled docs are the only source for the Windows shell, and they do not say how the string is quoted on the `cmd /c` command line. The Windows behavior is unverified.
- **Codex `onFailure: "block"`** exists since **0.173.0**. Older versions ignore it, and it is the only fail-closed setting in either client. It does not interact with exec form, which does not exist.

Researched 2026-12-07 against `openai/codex` `main` at `2233acc357b9f60c7076f6873042c5c41d3846ff` (latest release `rust-v0.174.0`), the Codex hooks docs, `antigravity.google/docs/hooks.md`, and the docs bundled with `agy` 1.5.14. Probes ran on **Linux only**, with codex-cli 0.174.0 and agy 1.5.14. No claim below about Windows was tested on Windows.

## Codex CLI

### 1. Exec form: not supported

- **Documented and in source.** The handler type is `HookHandlerConfig::Command { command: String, command_windows: Option<String>, timeout_sec, async, status_message, on_failure, additional_context_limit }` ([`codex-rs/protocol/src/hooks.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/protocol/src/hooks.rs)). There is no `args` field, and `command` is a `String`. The docs' field list has no argument array ([Codex hooks](https://developers.openai.com/codex/hooks)).
- **Open feature request.** [openai/codex#54960](https://github.com/openai/codex/issues/54960), "Support direct executable hook commands with an args array", is open. [#49716](https://github.com/openai/codex/issues/49716) asks for a setting that picks the hook shell, and is also open.
- **Tested (Linux, 0.174.0).** `-c 'hooks.SessionStart=[{hooks=[{type="command",command="/…/probe2.sh",args=["x","y"]}]}]'`: the hook ran with `argc=0`. The `args` field was accepted and ignored. The struct has no `deny_unknown_fields`. With `command=["/…/probe3.sh","z"]`, Codex exited with `Error loading config.toml: invalid type: sequence, expected a string in hooks`.
- **Consequence.** If jev-guard wrote Claude-style exec form into `.codex/hooks.json`, Codex would start `jev-guard` with no subcommand for `UserPromptSubmit` and `Stop`. It would also lose `ingest` / `end-turn`.

### 2. Which shell runs a string `command`

From source (not tested on Windows):

1. `build_hooks_config` in [`codex-rs/core/src/session/mod.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/core/src/session/mod.rs) takes the hook shell from the turn environment's shell. It calls `shell.derive_exec_args("", false)` and keeps the program and every argument except the last. The same derivation existed in `build_hooks_for_config` at `rust-v0.131.0` (from `user_shell`), so this is long-standing.
2. The local session shell comes from `default_user_shell` in [`codex-rs/shell-command/src/shell_detect.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/shell-command/src/shell_detect.rs). **On Windows this is always PowerShell**: `pwsh` from PATH or `C:\Program Files\PowerShell\7\pwsh.exe`, otherwise `powershell` or `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`. Only when neither is found does `ultimate_fallback_shell` return `cmd.exe`. On macOS and Linux it is the user's `$SHELL` (zsh or bash, else `/bin/sh`).
3. `derive_exec_args` in [`codex-rs/core/src/shell.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/core/src/shell.rs) gives `<pwsh> -NoProfile -Command <cmd>` for PowerShell, `<sh> -c <cmd>` for POSIX shells and `cmd.exe /c <cmd>` for cmd.
4. `build_command` in [`codex-rs/hooks/src/engine/command_runner.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/hooks/src/engine/command_runner.rs) does the following:
   - **No shell configured** (no session shell, for example some environment-scoped paths): `%COMSPEC%` (default `cmd.exe`) `/C` on Windows, `$SHELL` (default `/bin/sh`) `-lc` elsewhere.
   - **A `/c` shell** (cmd): passes `"<command>"` as a raw argument (`raw_arg`). This is the fix from [#33926](https://github.com/openai/codex/pull/33926), shipped in **0.145.0**. Before it, outer quotes were escaped and quoted paths broke.
   - **A `-Command` shell** (PowerShell): appends `\nif ($?) { exit 0 }\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 1`, so a native exit code of 2 survives. This is [#64013](https://github.com/openai/codex/pull/64013), shipped in **0.174.0**. Before it, Windows PowerShell 5.1 turned a hook's exit 2 into 1, so a documented exit-2 deny did not block ([#54072](https://github.com/openai/codex/issues/54072), closed).
5. **`commandWindows`** (TOML: `command_windows` or `commandWindows`) is the exact name. It was added in [#22159](https://github.com/openai/codex/pull/22159), shipped in **0.131.0**, and is documented in the [Codex hooks docs](https://developers.openai.com/codex/hooks). During discovery, `if cfg!(windows) { command_windows.unwrap_or(command) } else { command }` ([`codex-rs/hooks/src/engine/discovery.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/hooks/src/engine/discovery.rs)). It **replaces** `command` on a Windows host, and trust hashing uses the effective command. It still runs through the same session shell, which is PowerShell, not a direct spawn. For environment hooks, the override is chosen by the executor's path convention instead.

**Documentation gap.** The docs do not name the Windows hook shell. [#57050](https://github.com/openai/codex/issues/57050) (open) reports this.

### 3. Does `"C:\…\jev-guard.exe" ingest` work?

**Not under PowerShell, which is the default on Windows.** In PowerShell a leading quoted string is an expression. `"C:\…\jev-guard.exe"` alone prints the path and exits 0, so the hook never runs. `"C:\…\jev-guard.exe" ingest` is a parse error ("Unexpected token"), and the process exits non-zero. The behavior of a lone quoted path is reported with a pwsh 7.6.9 / PowerShell 5.1 / cmd.exe matrix in [#57050](https://github.com/openai/codex/issues/57050). The parse error for a quoted path followed by arguments is standard PowerShell grammar and was not run here. Forms that work in PowerShell:

| Form | PowerShell | cmd.exe (fallback) |
|---|---|---|
| `"C:\p\jev-guard.exe" ingest` | parse error, hook fails | works (≥ 0.145.0) |
| `C:\p\jev-guard.exe ingest` (no spaces or metacharacters in path) | works | works |
| `& 'C:\p q\jev-guard.exe' ingest` | works | fails (`&` is a command separator) |

Other known Windows hook issues (open unless noted):

- [#47810](https://github.com/openai/codex/issues/47810): every command hook fails with `os error 5` when the session shell resolves to Store/MSIX `pwsh.exe`.
- [#33564](https://github.com/openai/codex/issues/33564), [#35863](https://github.com/openai/codex/issues/35863): Desktop app hooks that never reach the script.
- [#66000](https://github.com/openai/codex/issues/66000) (0.174.0) reports an empty environment for Windows hooks. The plain runner replays a full environment snapshot, and its `%VAR%` evidence would also appear under PowerShell, so treat this as **unverified**. Do not rely on environment variables in the command string.
- [#49716](https://github.com/openai/codex/issues/49716): PowerShell adds about 230 ms per hook (reported measurement).

### 4. `onFailure`

- **Documented in release notes and in source.** Per-handler `onFailure: "continue" | "block"`, with `continue` as the default ([#62831](https://github.com/openai/codex/pull/62831), shipped in **0.173.0**, whose release notes say "A failed `PreToolUse` check then prevents the tool from running"). `ConfiguredHandler::failure_block_reason` applies it only to synchronous handlers on events other than `SessionEnd` ([`hooks/src/engine/mod.rs`](https://github.com/openai/codex/blob/2233acc357b9f60c7076f6873042c5c41d3846ff/codex-rs/hooks/src/engine/mod.rs)). A config that sets `block` on `async` hooks or on `SessionEnd`/`PreModelRequest`/`PostModelRequest` is recorded as a load failure. It is not yet on the main [hooks page](https://developers.openai.com/codex/hooks), which still says a `PreToolUse` error, timeout or malformed response "can let the tool run".
- **Failures it covers.** A spawn error, timeout, a non-zero exit other than 2, and invalid output are all hook failures. So on Windows it also blocks when PowerShell cannot parse the command. On 0.173.0, where exit 2 under PowerShell 5.1 still becomes 1, it turns a lost deny into a block, though the deny reason may be lost.
- **Older versions.** Because unknown fields are ignored (inferred from the `args` probe above, not tested for `onFailure` itself), versions before 0.173.0 should accept the field and keep failing open.
- **Exec form.** There is nothing to interact with, since exec form does not exist. `onFailure` sits alongside `command`/`commandWindows` on the same handler.

## Google Antigravity (`agy`)

### 1. Exec form: not supported

- **Documented.** [antigravity.google/docs/hooks.md](https://antigravity.google/docs/hooks.md) lists only `type`, `command` ("Required. The shell command to execute.") and `timeout`. The bundled `agy-customizations/docs/hooks.md` (shipped with agy 1.5.14 under `~/.gemini/antigravity-cli/builtin/skills/`) says the same and states that only `type: "command"` is supported.
- **Binary.** The agy 1.5.14 binary's hook protos expose only `CommandHook.GetCommand` and `ResolvedCommandHook.GetCommand` / `GetWorkingDir`. There is no args getter.
- **Tested (Linux, agy 1.5.14, `agy -p`, project `.agents/hooks.json`, `PreInvocation`).**
  - A string command `'/…/probe.sh' a b` ran with `argc=2`.
  - `"command": "/…/probe2.sh", "args": ["x","y"]` ran with **`argc=0`**. `args` is silently ignored.
  - `"command": ["/…/probe3.sh","z"]` logged `failed to parse hooks.json … cannot unmarshal array into Go struct field handlerJSON.command of type string`, and **the whole file loaded 0 hooks**, including the valid one next to it. jev-guard would then gate nothing.

### 2. Which shell runs a string `command` on Windows

- **Bundled docs only.** "The shell command to execute (run via `sh -c` on Unix, `cmd /c` on Windows). `~` is expanded to the home directory. The working directory is set to the directory containing `hooks.json`." The public docs page does not mention the shell or Windows.
- **Unverified.** How the string reaches `cmd /c`. agy is a Go program. If it uses `exec.Command("cmd", "/c", command)` without setting `SysProcAttr.CmdLine`, Go's argument escaping turns embedded `"` into `\"`, which cmd.exe does not understand. That is the same class of bug Codex fixed in #33926. This could not be checked from the Linux build. There is no public source and no public Antigravity issue tracker found.
- **Partly verified.** On Linux, single-quoted POSIX strings work, which is consistent with `sh -c`.

### 3. Does `"C:\…\jev-guard.exe" ingest --antigravity-hook` work?

**Unknown.** It works if agy passes the string to `cmd /c` verbatim (cmd strips the outer quote pair only when the line starts with a quote and has exactly two, otherwise it uses its "old" behavior). It fails if Go escapes the inner quotes. A path with no spaces or cmd metacharacters, written unquoted, works either way. No known public Antigravity Windows hook issues were found.

### 4. Fail-closed setting

None is documented. A non-zero exit, timeout or invalid JSON is a hook failure, and the tool runs (see [`antigravity-mcp-hooks.md`](https://github.com/ClemensSchartmueller/jev-guard/blob/research/antigravity-mcp-hooks/docs/research/antigravity-mcp-hooks.md)). jev-guard should keep returning exit 0 with JSON, and keep the `force_ask` fallback for format errors.

## Recommendations for `jev-guard init`

**Codex**

- **macOS and Linux:** keep the current POSIX single-quoted string, for example `'/home/u/.jevguard/bin/jev-guard' ingest`. The hook runs in the user's `$SHELL -c`.
- **Windows:** keep `command` (it is unused there), and add `commandWindows`:
  - If the absolute path matches `^[A-Za-z]:\\[A-Za-z0-9._\\-]+$`, write it **unquoted**: `C:\Users\x\.jevguard\bin\jev-guard.exe ingest`. This works in pwsh, Windows PowerShell and the cmd fallback.
  - Otherwise write `& '<path with '' doubled>' ingest`, which is PowerShell-only. As another option on Windows, use the 8.3 short path (`GetShortPathNameW`) when one exists. The current double-quoted form is broken under Codex's default shell.
- **Fail-closed:** set `onFailure: "block"` on `PreToolUse`. It works from 0.173.0 and older versions ignore it.
- **Deny path:** consider answering ASK/DENY for Codex with exit 0 plus `hookSpecificOutput.permissionDecision: "deny"` JSON instead of exit 2. That avoids the PowerShell exit-code loss on versions before 0.174.0.
- **Doctor:** change `hookShellFor` to report PowerShell for Codex on Windows, applying `commandWindows` there.
- **Do not** write `args` or an array `command`.

**Antigravity**

- **macOS and Linux:** keep the POSIX single-quoted string. It runs in `sh -c`.
- **Windows:** write the path **unquoted** when it is free of spaces and cmd metacharacters (`&|<>^%!()"` and whitespace). Otherwise prefer the 8.3 short path, or have init warn, until a live Windows test confirms that a quoted path survives agy's `cmd /c` launch.
- **Do not** write `args` or an array `command`. An array `command` disables every hook in the file.

**Follow-up:** run one live Windows probe per client (a quoted path with a space, unquoted, `& '…'`) before changing `hookShellFor` for Antigravity.
