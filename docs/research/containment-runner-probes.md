# Can a bundled runner contain agent commands on an ordinary launch?

[Choose enforceable filesystem guarantees from the feasibility evidence](https://github.com/ClemensSchartmueller/jev-guard/issues/230) · 2026-12-22 · Throwaway probes on one Linux host. No client or platform certified.

**On this host, yes for shell commands.** A small unprivileged runner restricts itself with Landlock, then runs the command. It blocked all 12 tested ways of changing files outside the approved root that worked without it. Claude Code, Codex CLI and Antigravity CLI can all start shell commands through it without a changed launch command. When the hook is missing, Codex and Claude Code stop the command. Antigravity runs it uncontained.

## Run the probes

```bash
cd docs/research/containment-runner-probes
./battery.sh   # about 6 seconds, no agent involved
./clients.sh   # about 45 seconds, 22 short headless sessions
```

Both scripts build the runner, compare it with an uncontained control and exit nonzero when a result differs from the one recorded here. They need Linux with Landlock ABI 3 (kernel 6.2 or later), Go, Python 3 and Git.

`clients.sh` also needs the three clients signed in, and uses a little of each plan. Its Codex and Antigravity cases run the hooks in your user config too, for Codex without the usual trust check. A jev-guard hook in `enforcing` mode there can block the test commands.

## How each client reaches the runner

| Client | Setting | Covered in these tests | Not covered |
| --- | --- | --- | --- |
| Claude Code | [`CLAUDE_CODE_SHELL_PREFIX`](https://code.claude.com/docs/en/env-vars) in the settings `env` | Bash, background jobs, subagents, Monitor, a local MCP server | `Write`. The documentation does not list the PowerShell tool |
| Codex CLI | [`updatedInput`](https://learn.chatgpt.com/docs/hooks) from a `PreToolUse` hook | Shell | A local MCP server, unless its start command is changed |
| Antigravity CLI | [`overwrite`](https://antigravity.google/docs/hooks/) from a `PreToolUse` hook | Shell | MCP servers and file tools were not tested |

The two routes treat the developer's own command rules differently. The prefix leaves the tool input alone, so Claude Code's permission rules still see the original command. A hook that rewrites the input does not: Claude Code [checks the rules against what the hook returns](https://code.claude.com/docs/en/hooks#pretooluse-decision-control), and Codex 0.179.0 [replaces the command before its shell tool handles it](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/tools/registry.rs#L1271-L1303). Whether existing Codex rules still match is untested.

## Results

Ubuntu 24.04, kernel 6.8 (Landlock ABI 4), ext4. Claude Code 2.1.355 with Haiku, Codex CLI 0.179.0, Antigravity CLI 1.6.2. Every case ran at least twice with the same result.

**Blocked by the runner:** create, overwrite, append, delete, truncate, renames in both directions, writes through a symlinked file, a symlinked folder and a hard link, a Python grandchild process, and a detached job that outlived its parent. Ordinary work inside the root still succeeded, including a Git commit.

**Not blocked:** `chmod` on an outside file. [Landlock cannot restrict it](https://docs.kernel.org/userspace-api/landlock.html).

**Inconclusive:** a nested user and mount namespace. This host blocks those without the runner as well.

| Case | Claude Code | Codex CLI | Antigravity CLI |
| --- | --- | --- | --- |
| No runner configured | Wrote outside | Wrote outside | Wrote outside |
| Through the runner | Blocked | Blocked | Blocked |
| Hook missing | Command did not run | Command did not run | **Wrote outside** |
| Runner missing | Command did not run | Not tested | Not tested |

Stopping on a missing hook relies on `onFailure: "block"`, which `jev-guard init` sets for Claude Code and Codex. In Claude Code the hook sees the prefix in its environment on every call, so it can check that the runner is in place.

With Codex's own sandbox active and `/tmp` excluded, a shell command could not write outside but a local MCP server could.

Checked once by hand, not part of the scripts:

- `go build` and `npm pack` failed with only the project writable. Both passed once their caches and `TMPDIR` pointed to an approved temporary folder.
- `sudo` fails, because Landlock without privileges requires `no_new_privs`.
- The runner added about 1.7 ms per command, averaged over 300 runs of `true`.

## Mistakes that produced wrong results

- **Outside folder under `/tmp`.** Codex and Antigravity allow writes there by default, so a write proves nothing about their sandboxes.
- **Outside folder inside an approved root.** Contained writes then look like escapes.
- **A runner path that does not resolve.** Nothing runs and every case looks blocked. Each case now records that its command started, or that the log shows the attempt.

## Not shown

macOS, native Windows, interactive sessions, desktop apps, editor extensions, other filesystems and older kernels. Before kernel 6.2 Landlock cannot restrict truncation, so the runner refuses to start.
