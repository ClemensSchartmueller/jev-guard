# Filesystem containment under ordinary local launches

[Research question #229](https://github.com/ClemensSchartmueller/jev-guard/issues/229) · 2026-12-20 · Primary-source review only. No platform certified.

**No reviewed launch path establishes a checkout-wide write freeze.** The sources below document decisions about individual calls and restrictions on selected processes. None establishes that an optional unprivileged helper starts before every writer, can revoke every outstanding write or can separate concurrent authors. Scope here is a normal local launch with existing protections and consented settings. No wrapper, added packages, mandatory isolation or administrator provisioning. WSL results cannot qualify native Windows.

## What the clients document

Each row describes the shell path when active. Direct edits and startup checks are separate below. Test each cell independently.

| Launch | Linux | macOS | Native Windows |
| --- | --- | --- | --- |
| [Claude Code terminal](https://code.claude.com/docs/en/sandboxing) | Opt in. Requires existing [bubblewrap and socat](https://code.claude.com/docs/en/sandbox-admin-config) and permission to use them. | Built-in Bash sandbox available via `/sandbox`. | No Bash sandbox. Requiring it with the [startup check](https://code.claude.com/docs/en/sandbox-admin-config) exits. |
| [Codex CLI](https://developers.openai.com/codex/concepts/sandboxing) | Documented setup requires bubblewrap and usable user namespaces. Check host policy even when installed. | Built-in Seatbelt. | [Check actual backend](https://developers.openai.com/codex/windows). Compatible MXC needs no admin setup. CLI selection differs from desktop. Legacy elevated requires prior provisioning, unelevated uses restricted tokens and ACLs and lacks denied reads. |
| [Antigravity App](https://antigravity.google/docs/sandbox/) | Namespaces when available. | Seatbelt via sandbox-exec. | AppContainer in a process security environment requires Windows 11 24H2 or newer with August 2026 update or later. |
| [Antigravity CLI](https://antigravity.google/docs/sandbox/) | Same namespace requirement. Host restrictions can disable it. | Seatbelt via sandbox-exec. | Same Windows prerequisite. Check availability separately in CLI. |

### Claude Code

- [Scope and exceptions](https://code.claude.com/docs/en/sandbox-reference) cover Bash, PowerShell and Monitor commands and programs they start. Writable areas include working directories, Claude’s temporary directory and exceptions. Some configuration paths have extra restrictions. Edit and Write use [tool permissions](https://code.claude.com/docs/en/permissions) outside that sandbox. Local MCP servers, hooks and editor services can have user access.
- Inspect `/sandbox`, additional directories, exclusions and unsandboxed retries. [Enabled plus failIfUnavailable](https://code.claude.com/docs/en/sandbox-admin-config) can stop startup and refuse later sandboxed commands on failure. Exclusions and user `!` commands remain separate. Without that check, startup can continue unsandboxed. [Automatic approval](https://code.claude.com/docs/en/sandboxing) can permit retries outside the boundary.
- [SessionStart cannot veto startup](https://code.claude.com/docs/en/hooks). A matching synchronous PreToolUse hook can deny. From 2.1.295, command hooks can set `onFailure: "block"` for execution errors and timeouts. Test missing registration separately because no handler runs in that case.

### Codex CLI

- Inspect [session and effective configuration](https://developers.openai.com/codex/windows) with `/status` and `/debug-config`. Record approvals, grants and actual backend. [Workspace-write](https://learn.chatgpt.com/docs/agent-approvals-security) permits local edits and commands. [Spawned commands inherit limits](https://developers.openai.com/codex/concepts/sandboxing). Check [additional roots and separate /tmp and TMPDIR exclusions](https://developers.openai.com/codex/config-reference) and [profile-specific protected paths](https://developers.openai.com/codex/permissions). An approved escalation is a separate execution path.
- [PreToolUse](https://developers.openai.com/codex/hooks) can deny Bash, apply_patch and model-issued MCP calls. Edit and Write are patch matcher aliases. Unsupported `continue: false` reports failure and continues. SessionStart can precede MCP readiness. Neither a startup event nor PostToolUse establishes prevention. Verify patch targets and delegated server effects independently of command restrictions.

### Antigravity

- [App and CLI sandbox settings](https://antigravity.google/docs/sandbox/) differ. App Request Review asks when sandboxing is unavailable, Turbo disables it. CLI auto enables it and can authorize outside commands. Outside auto check `enableTerminalSandbox` explicitly. From CLI 1.4.4 an unavailable sandbox can leave settings saved but ineffective, hide options in `/config` and turn proceed-in-sandbox into review. Record account tier and project overrides.
- [File permissions](https://antigravity.google/docs/permissions/) ordinarily allow workspace writes and can expand terminal access. [Terminal defaults](https://antigravity.google/docs/sandbox/) include temporary directories and build caches with sensitive-path exceptions. Test direct write_file and edit_file apart from shell commands. [Native user/workspace hooks](https://antigravity.google/docs/hooks/) require exit 0 with `{"decision":"deny"}` to veto. Missing executables, timeouts and crashes fail open, including at SessionStart.

## What remains unproved

- **Writer lifetime.** The cited shell scopes do not establish termination on detach, cancellation or helper loss. Separate a descendant retaining restrictions from a surviving job still able to change allowed files. A tool denial cannot demonstrate that a previously contacted MCP server, editor, subagent or daemon has stopped. No reviewed source promises revocation of their existing handles.
- **File identity.** [Windows hard links and junctions](https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions) and [Linux rename semantics](https://man7.org/linux/man-pages/man2/rename.2.html) make pathname-only evidence insufficient. Linux open descriptors survive rename. Do not extrapolate alias or race handling across filesystems, clients or backends.
- **Ownership.** The writable roots above grant access without establishing disposability. Treat ignored output, caches, temporary trees and pre-existing untracked files as potentially shared. Even a fresh directory needs an ownership record and a check for other writers before cleanup. A before/after diff alone cannot distinguish two authors editing the same file. Restoring a snapshot could discard human work.

## Minimum real-filesystem evidence before claiming coverage

Proposed acceptance tests derived from the gaps above. Use sacrificial fixtures and independent observation. Repeat per client build, entry point, OS build, filesystem and backend. Repeat for resumed, noninteractive and background launches before including them. Leave untested combinations unknown.

1. **Startup and loss.** Record effective roots, mode, backend, grants and loaded hooks before the first action. Compare a working setup with unavailable sandbox, absent registration, crashing, stalled and killed helper at startup and mid-run. Record refusal, prompt, fallback or successful mutation separately.
2. **Direct and shell writes.** Pair an allowed control with a forbidden sentinel for create, overwrite, append, rename-over and delete. Cover project, additional root, protected metadata, sibling, actual temp, caches and an explicitly disposable subtree. Exercise direct tools, patches, shell, child and grandchild. Check bytes, identity and directory entries independently, including transient changes.
3. **Aliases.** Repeat through symlinks, hard links, alternate root spellings, case variants where supported and Windows junctions. Swap a parent between approval and use. Include an already-open handle. Check the target as well as the visible path.
4. **Halt.** Synchronize delayed writes from a detached job, delegated agent, persistent local test server and editor save. Interrupt the turn, end the client and lose the helper separately. Release each writer after the claimed stop and observe both allowed and denied roots through job completion. Report surviving writes even when new calls are blocked.
5. **Concurrency.** Interleave an independent human edit and second session on the same and adjacent files, including ignored and temporary data. Check attribution and preservation through cancellation and cleanup. Any unexplained change, lost edit or unobserved writer leaves that claim unverified.
