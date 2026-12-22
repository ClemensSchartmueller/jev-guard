# Is containment on native Windows affordable?

[Check whether containment on native Windows is affordable](https://github.com/ClemensSchartmueller/jev-guard/issues/233) · 2026-12-22 · Throwaway prototype, tested in CI only. No client or platform certified.

**Yes, with the process isolation in Windows 11 24H2 and later. It cannot be claimed yet.** A runner of about 165 lines of Go, started without administrator rights, blocked every escape route we could test and changed no permissions on the developer's folders. Commands from Claude Code (Bash and PowerShell) and Codex (PowerShell) reached it.

Windows should stay Guarded until two things change:

1. **Git Bash needs Git for Windows 2.98.** The current release, 2.56.1, cannot start inside the isolation, and Claude Code uses it for Bash. [The fix](https://github.com/git-for-windows/msys2-runtime/pull/148) is only in [release candidates](https://github.com/git-for-windows/git/releases) so far.
2. **Someone has to test it on x64.** GitHub's only free Windows 11 machine is [Arm](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), and its x64 Windows servers lack the feature.

The older technique, restricted tokens with folder permissions, is not worth building. One form lets commands delete outside files. The other breaks Git Bash whenever a normal one is open. Both rewrite the permissions of every file in the repository.

## The options

| | A1: restricted token and a folder permission | A2: low-integrity token and a folder label | B: Windows 11 process isolation |
| --- | --- | --- | --- |
| Tested on | Server 2022, Server 2025, Windows 11 25H2 Arm | Same | Windows 11 25H2 Arm only (26200.10251) |
| Escape routes | **Delete and move out get through** | All blocked | All blocked |
| Outside folders it can still write | Those open to Everyone | Those labelled low, including every other approved root | Those open to all app packages |
| Git Bash | Fails | Works only while no other Git Bash is open | Fails with 2.56.1, works with 2.98.0-rc1 |
| PowerShell, cmd, Go, Node, Python, Cargo | Work | Work | Work |
| .NET build | Fails | Works | Works |
| Files changed on install | All | All | None |
| Install, then uninstall, 100,000 files | 14 to 26 s, 11 to 18 s | 18 to 24 s, 16 to 17 s | Nothing to do |
| Added time per command (median) | 11 to 28 ms | 10 to 40 ms | 40 to 77 ms |

- **A1** is a [write-restricted token](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken).
- **B** is the layer under the "process container" in Microsoft's [MXC](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/), called directly. Microsoft lists [24H2 from build 26100.9278 and 25H2 from 26200.9278](https://github.com/microsoft/mxc/blob/v1.3.0/docs/backends/process-container/os-version-support.md). It is missing on Server 2022 and 2025. There the runner refused and the command did not start.

## Escape routes under B

Each of these changed an outside file without the runner and did not with it:

- create, overwrite, append, truncate, delete, new folder, and renames in both directions
- writes through a symlink to a file, a symlink to a folder, and a junction
- a new hard link, an alternate data stream, file attributes and file permissions
- a grandchild process, and a detached process that outlived the command
- starting a process under an uncontained parent, or through WMI
- asking a .NET compiler server that was already running uncontained

Two gaps remain:

- **A hard link that already exists inside the root** still leads to its outside file. No option blocks this.
- **Outside folders that let all app packages write** stay writable. The runner would have to find them, or [deny them explicitly](https://github.com/microsoft/mxc/blob/v1.3.0/docs/schema.md#overlapping-paths-for-windows-basecontainer).

Scheduled tasks are inconclusive. The contained command could not create one, but the task never ran without the runner either.

## What developers would notice under B

- **Links inside the repository fail.** Commands cannot create symlinks, junctions or hard links, even inside the root. `npm install ./dep` failed for this reason, and npm workspaces and pnpm probably would too. Installing a package from the npm registry worked. Microsoft tracks [the hard link case](https://github.com/microsoft/mxc/issues/1949).
- **Caches start empty.** Windows gives each command its own `TEMP` and `LOCALAPPDATA` and deletes them afterwards. A small Go build took 21 s every time. With `GOCACHE` inside the root, the second build took 0.7 s. The runner would have to set such paths for each tool.
- **A rare failed start.** When a new user's first commands started four at a time, one of eight users saw one failure (`0x8007000A`). It also happened once in the main tests. Trying again worked, and 3,000 later starts had no failure. The command does not run when this happens.
- **A small kernel memory leak.** Each command left about 10 to 15 KB behind, or roughly 12 MB per 1,000 commands. [Others report](https://github.com/microsoft/mxc/issues/1487) that it grows with the number of folders granted, and this runner grants only two or three. Microsoft plans a fix in a later Windows release.

Microsoft also has open reports of [refused deletes and renames](https://github.com/microsoft/mxc/issues/1676) and of [failures on folder-mounted volumes](https://github.com/microsoft/mxc/issues/1548). Neither came up here.

## How commands reach the runner

CI ran the real Claude Code 2.1.355 and Codex CLI 0.179.0 against a stand-in for the model, so no account was needed.

| Route | Result under B |
| --- | --- |
| Claude Code Bash through [`CLAUDE_CODE_SHELL_PREFIX`](https://code.claude.com/docs/en/env-vars) | Contained with Git 2.98.0-rc1. With 2.56.1 the command does not start |
| Claude Code PowerShell through the same prefix | **Not contained.** The prefix is ignored |
| Claude Code PowerShell, rewritten by a [hook](https://code.claude.com/docs/en/hooks) | Contained |
| Codex PowerShell, rewritten by a [hook](https://learn.chatgpt.com/docs/hooks) | Contained |

Claude Code offers [PowerShell next to Bash](https://code.claude.com/docs/en/tools-reference) by default for many accounts. The prefix alone would therefore leave a hole.

## Folder permissions under A1 and A2

B left all 102,047 files and folders in the test repository unchanged. A1 and A2 changed every one, and uninstalling did not fully undo it:

- Our own entry was gone, but nearly every file kept a rewritten permission list. Under A1, a folder that had been moved in lost a permission it brought along.
- When the install was killed partway, 42 to 68% of the files had already changed while the root folder still looked untouched. A check of the root alone would say "not installed". Running the uninstall cleaned up.

## What it would cost to keep

The isolation takes 81 lines and starting the process 83, plus one small dependency (FlatBuffers). Rewriting hook input adds about 60. A real version also needs setup, a Windows and Git version check, cache paths, a retry and tests. None of that is counted.

| Recheck after | Why |
| --- | --- |
| Windows updates | The call is in the [Windows reference](https://learn.microsoft.com/en-us/windows/win32/api/processmodel/nf-processmodel-createprocesssecurityenvironment), but the page has no description or minimum version. Its input format is published only in [Microsoft's MXC repository](https://github.com/microsoft/mxc/blob/v1.3.0/external/windows-sdk/ProcessSecurityEnvironment.fbs) |
| Git for Windows updates | Working inside the isolation is new |
| Claude Code and Codex updates | The prefix, hook rewriting and the set of shell tools can change |

The tests on this branch cover all three and take about four minutes.

Shipping Microsoft's own MXC program instead would avoid handling the input format. It adds 8 to 13 MB and [sends usage data to Microsoft that a caller cannot switch off](https://github.com/microsoft/mxc/blob/v1.3.0/docs/telemetry.md).

## Where the predictions were wrong

Predictions were committed before each run, in the [`expected*.tsv` files](windows-containment-prototype/).

- **A1:** we expected it to block deleting and moving outside files. It does not.
- **A2:** we expected Git Bash to work. It fails while another Git Bash from the same installation is open, which is always the case when Claude Code starts it. An early test of the "no other Git Bash" case was invalid because one was still running. The repeat ran on a fresh machine.
- **B:** we expected Cargo, .NET, and Node and Python child processes to fail. They work. We expected `TEMP` to be kept. It is replaced.
- **.NET without a runner** failed in many runs. The likely cause is our test: parallel builds share one compiler server. The .NET results with a runner were the same in the last three runs.

## Not tested

- x64 Windows 11, 24H2, and any build other than 26200.10251
- Interactive use, desktop apps, editor extensions, Antigravity and company-managed machines
- Claude Code's Monitor tool, subagents, background commands and MCP servers on Windows
- Drives other than `C:`, network drives, Dev Drive and exFAT
- Escapes through COM, the clipboard or simulated typing
- Local services that accept network requests, such as Docker. The network stays open, so a command can still ask them to write

## Runs

Pushing to `prototype/windows-containment` starts [the workflow](../../.github/workflows/windows-containment-prototype.yml). Everything runs as a standard user, not elevated, at medium integrity, and each run prints that along with the Windows build.

| Run | What it shows |
| --- | --- |
| [51080783332](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51080783332) | Full tests, clients, folder permissions, and Git Bash with no other one open |
| [51080614160](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51080614160), [51080414290](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51080414290) | The same tests with the same results, apart from the failed start and .NET without a runner |
| [51082295777](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51082295777) | Compiler server, `TEMP` and caches |
| [51083197962](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51083197962) | Failed starts |
| [51078777209](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51078777209) | First run, where most predictions were tested |
