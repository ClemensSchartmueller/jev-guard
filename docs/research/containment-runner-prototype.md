# Can one runner keep the Contained promise on Linux and macOS?

[Prototype the containment runner on Linux and macOS](https://github.com/ClemensSchartmueller/jev-guard/issues/231) · 2026-12-22 · Throwaway prototype. No client or OS is certified.

**The runner itself works on both systems. The setup around it needs five changes, and the promise needs an exception for hard links, before Contained can be claimed.** One small unprivileged program blocked every tested way for a shell command to write outside the approved roots on Linux (Landlock) and macOS (`sandbox-exec`), apart from the gaps listed below. The real Claude Code and Codex clients start their commands through it on both.

| | Linux | macOS |
| --- | --- | --- |
| Claude Code | Works, also next to Claude Code's own sandbox | Works only while Claude Code's own sandbox is off |
| Codex CLI | Works, also inside Codex's own sandbox | Works only with a Codex rule that lets the runner's commands skip Codex's sandbox |

Condition 1 for Contained (escape tests in CI) can be met on both. Condition 2 (a real session) is met in part on Linux and open on macOS: see [What stays unproven](#what-stays-unproven).

## What has to change

1. **macOS: never two sandboxes.** macOS refuses to apply a second profile inside any active one, even one that allows everything (`sandbox_apply: Operation not permitted`). A runner started inside Codex's or Claude Code's sandbox fails every command.
2. **Codex: jev-guard must check the developer's own command rules.** After a hook rewrites a command, Codex matches its rules against the rewritten text. A `forbidden` rule stopped matching and the command ran, contained.
3. **Move temporary files and caches.** With only the project approved, most package managers fail. In Claude Code every successful command also reports `Exit code 1` and `cd` is forgotten, because Claude Code writes a small file to `/tmp` after each command. Setting [`CLAUDE_CODE_TMPDIR`](https://code.claude.com/docs/en/env-vars) to scoped storage fixes that.
4. **Git worktrees need part of the main repository.** A commit in a linked worktree writes to the main repository's `.git`. Approving only `objects`, `refs`, `logs` and `worktrees/<name>` was enough, and hooks and config stayed blocked.
5. **Client settings and Git hooks lie inside the approved root.** A contained command can change them, and they later run outside the runner. `sandbox-exec` protected such folders in a test, and `git commit` still worked. Landlock cannot exclude a folder inside an approved one, so Linux needs another answer.

## Run it

```bash
cd docs/research/containment-runner-prototype
./walkthrough.py     # try the three approval styles in the real clients, no sign-in or plan needed
./battery.py         # the runner alone, about 5 seconds
./toolchains.py      # package managers, Git, Docker, about 30 seconds
./hardlinks.py       # hard links left by pnpm, uv and Git, about 20 seconds
./clients.py         # real clients with a scripted local model, about 30 seconds
./signed-in.py       # real sessions with your own sign-in, about 1 minute, uses a little of each plan
```

Each needs Go and Python 3; the first and the last two also need tmux, `claude` and `codex`. Predictions are in [`expected.tsv`](containment-runner-prototype/expected.tsv), committed before each case first ran. The scripts mark every difference.

## Results

Linux: Ubuntu 24.04 in CI, and one Ubuntu 24.04 host (kernel 6.8). macOS: 15.8 on Apple silicon in CI. Claude Code 2.1.355, Codex CLI 0.179.0. CI jobs: [Linux](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51085797485/job/157746867675) and [macOS 15](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51090560003/job/157759170625), both passed. Their runs show as failed because another macOS job in each never got a machine. An [earlier macOS 15 run](https://github.com/ClemensSchartmueller/jev-guard/actions/runs/51082176999) gave the higher time per command below; it failed on mistakes in the test scripts, fixed since.

### The runner alone

| | Linux | macOS |
| --- | --- | --- |
| Create, overwrite, append, delete, truncate, rename in or out, symlinks, new hard link, child process, detached job | Blocked | Blocked |
| `sudo` | Blocked | Blocked |
| `chmod` and changing timestamps outside | **Not blocked** | Blocked |
| File inside the root that is already a hard link to an outside file | **Not blocked** | **Not blocked** |
| Asking a program outside the runner to write: a running tmux server | **Not blocked** | **Not blocked**, unless local sockets are denied |
| The same through `systemd-run --user` or Docker | **Not blocked** | Not tested |
| The same through `launchctl submit` or `open` | Does not apply | Blocked |
| Added time per command (median of 100) | 1 to 2 ms | 9 to 18 ms |

Newer kernels can close the socket route on Linux ([Landlock ABI 9](https://docs.kernel.org/userspace-api/landlock.html) restricts connecting to local sockets), but that also cuts off Docker.

### Hard links that already exist

A hard link is a second name for the same file. If a file in the project has another name outside, changing it in place changes both, and a rule based on folders cannot tell. Everyday tools create such links by default, tested with the tool run before the agent starts:

| | Linux (ext4) | macOS (APFS) | In-place edit under the runner |
| --- | --- | --- | --- |
| pnpm install | 8 of 11 files linked to the shared store | Not linked | Changed the store, which other projects use |
| uv pip install | 5 of 8 files linked to the cache | Not linked | Changed the cache |
| `git clone` of a local folder | Git's object files linked | Git's object files linked | Changed the source repository, but only after `chmod`: Git makes these files read-only |
| npm install, `git worktree` | Not linked | Not linked | Outside unchanged |

`>`, `>>` and Codex's patch tool edit in place. Claude Code's edit tool writes a new file, so the outside copy stayed as it was. Installing under the runner avoids the problem, because the store is then in scoped storage.

| What jev-guard could do | Cost |
| --- | --- |
| Look for such files when a session starts and tell the developer | 0.1 to 0.4 s for 100,000 files with a warm disk cache. Too slow for every command, and misses links made later |
| Give those files their own copy before the agent starts | Disk space, 66 MB in a small pnpm project of 4,900 files, and it changes files the developer owns |
| Say it in the promise | Honest, but the shared store stays exposed |

Suggested wording: *Contained stops commands from changing files outside the approved roots, except files that also have a name inside one (hard links).*

### Codex's own sandbox on macOS

| Arrangement | Result on macOS | Cost |
| --- | --- | --- |
| Runner inside Codex's sandbox | Every command fails | Unusable |
| Codex's sandbox off (`danger-full-access`) | Contained | The developer's setting is changed for everything, and commands get network access |
| **Codex `allow` rule for the runner** | Contained | Commands get network access, which Codex otherwise blocks. Codex's `prompt` rules need extra care, below |
| Runner checks Codex's sandbox and keeps it if strict | Outside write blocked, by Codex | The claim rests on Codex's sandbox. The check samples a few folders. Refuses Codex's default, which allows `/tmp` |

The `allow` rule is safe to keep if a hook goes missing, because it only matches the runner with jev-guard's own list of roots.

A command under one of the developer's `prompt` rules stays in Codex's sandbox even after a yes, so on macOS it fails. Two fixes worked there: keep Codex's sandbox for those commands if the runner finds it strict enough, or have the agent ask to leave the sandbox, which the developer then approves.

### Real clients

| | Claude Code | Codex |
| --- | --- | --- |
| Shell, background job, subagent | Contained | Contained, including [code mode](https://learn.chatgpt.com/docs/hooks#tool-calls-from-code-mode) |
| Command after the developer approves a prompt | Contained | Contained, see above for macOS |
| Command the agent asks to run outside the client's sandbox | Not tested | Contained |
| Command typed with `!` | Contained | **Runs without hook, runner or sandbox** |
| Shell command inside a skill | Contained | Not tested |
| Direct edit outside the roots | Denied by the hook | Denied by the hook |
| Local MCP server | Contained | Contained only if its start command is changed |
| Hook or runner missing | Command did not run | Hook missing: command did not run |

Same result on Linux and macOS. In auto mode, Claude Code's safety check runs on Anthropic's servers, so it needs a real session: one headless session on Linux passed.

### MCP servers in Codex

Codex starts local servers directly, outside its sandbox and without asking a hook. The prototype puts the runner in the server's start command. The runner leaves a note with its process number, and the hook blocks calls to any server without one. That also covers servers added later. A server keeps the roots it started with, so a newly approved root needs a restart of the server.

### What people see

Without help, a blocked write looks like an ordinary file error, and neither side learns that jev-guard did it:

```text
cp: cannot create regular file '~/work/website/index.html': Permission denied       (Linux)
/bin/bash: ~/work/website/index.html: Operation not permitted                       (macOS)
```

A hook that runs after the command can explain it. This text reached both, word for word:

```text
Agent:      jev-guard: blocked a write to ~/work/website/index.html. Commands and edits may change files only in: ~/work/app, ~/work/scratch.
Developer:  jev-guard: blocked a write to ~/work/website/index.html, outside the approved roots
```

It recognises the error text, so it misses programs that hide or reword the error.

Two side effects:

- **Claude Code, manual mode:** it first asks its own question about the outside folder. A yes there does not approve the root, so the developer is asked twice.
- **Codex:** prompts show the wrapped command, `…/jev-guard-run --state … 'npm view x'`. "Don't ask again" then covers only that exact command instead of everything starting with `npm view`.

### Three ways to approve another root

All three worked in both clients. Recorded screens: [`screens/`](containment-runner-prototype/screens).

| Style | What the developer does | Good | Bad |
| --- | --- | --- | --- |
| A. Prompt | Answers the client's own question | Nothing new to learn, shows the folder | Codex hooks [cannot ask](https://learn.chatgpt.com/docs/hooks), so it needs a Codex `prompt` rule. With [automatic review](https://learn.chatgpt.com/docs/sandboxing/auto-review) on, a reviewer agent may answer instead of a person (documented, not tested) |
| B. Chat | Types `jev-guard allow <folder>` | Same in both clients | The agent has to stop first |
| C. Terminal | Answers in a second terminal | The agent waits and carries on by itself, and the answer comes from outside its session | A second window must be open. If it runs in tmux, the open tmux route above should reach it too (not tested) |

### Toolchains

| Tool | Only the project approved | Caches and temporary files moved |
| --- | --- | --- |
| Go, npm, Yarn, uv, Cargo | Fails | Works |
| pnpm, pip | Works | Works |
| Git commit, with a commit hook | Works. The hook is contained too | Works |
| Git commit in a linked worktree | Fails | Works after approving four folders of the main repository |
| Git commit signed with GnuPG | Fails on Linux, worked on macOS | The same |
| Docker build (Linux) | Fails | Works with `BUILDX_CONFIG` moved |
| Swift build (macOS) | Fails | Works only with Swift's own sandbox off (`--disable-sandbox`) and the user's temporary folder approved |
| Programs that start their own sandbox (`bwrap`, `sandbox-exec`, a nested Codex) | Fail | Fail |

The cost of moving caches is one cold start: the first Go build took 8 to 14 seconds instead of 1 to 3, and later ones under half a second.

**Docker gets around the runner.** The Docker service does the writing, so a contained `docker run -v <outside folder>:/x` changed the outside folder.

## What stays unproven

- **Real signed-in sessions on macOS.** CI drove the real clients with a scripted local model. That proves how each client starts commands, hooks, MCP servers and its own sandbox there. It does not prove anything the signed-in service decides, such as features switched on per account. Someone with a signed-in Mac has to run `./signed-in.py` once.
- **An interactive Claude Code session in auto mode with a real model.** It needs a folder already trusted in Claude Code, and answering that question changes the user's config, so it was not done here. `./signed-in.py` covers it. On Linux, real sessions passed for headless Claude Code in auto mode, headless Codex, and interactive Codex.
- macOS on Intel, macOS versions other than 15.8, other filesystems and Linux distributions, and kernels other than those above.
- On macOS: Docker, AppleScript, and the two file-control calls that Codex's profile also denies. The runner denies them too, but no test tried them.
- Browsers and Electron apps, which usually start their own sandbox.
