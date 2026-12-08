# Security model

This page describes what `jev-guard` checks, in what order, and why. For a short overview, see the [README](../README.md).

- [Supported tools](#supported-tools)
- [Local fast path](#local-fast-path)
- [Semantic evaluation with TypeSafe AI](#semantic-evaluation-with-typesafe-ai)
- [Context-aware intent](#context-aware-intent)
- [Intent per agent](#intent-per-agent)
- [Intent policy matrix](#intent-policy-matrix)
- [Threat: injected instructions in the prompt](#threat-injected-instructions-in-the-prompt)
- [Behavior per agent](#behavior-per-agent)
- [Repository Git config (`.git/config`)](#repository-git-config-gitconfig)

## Supported tools

`jev-guard` detects the payload format of each agent and gates these tools:

| Agent | Gated tools |
| :--- | :--- |
| **Claude Code** | `Bash`, `PowerShell`, `Read`, `Edit`, `MultiEdit`, `Write`, `NotebookEdit`, `Glob`, `Grep`, `WebFetch`, `WebSearch` (plus legacy `View`, `ReadLocalFile`, `LS`) |
| **Codex CLI** | `Bash`, `exec_command`, `apply_patch`, `view_file`, `read_file`, `list_dir` |
| **Antigravity** | `run_command`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `view_file`, `list_dir`, `grep_search`, `find_by_name`, `read_resource`, `read_url_content` |

The default `PreToolUse` matchers omit `mcp__*`. To gate selected MCP tools, add their names to the harness’s `PreToolUse` matcher. Calls routed to jev-guard with an `mcp__` prefix count as potential network egress, including tools served locally.

## Local fast path

Before any network call, a local filter (under 1 ms) runs these checks. Set `"fastpath_enabled": false` in `~/.jevguard/.jevguard.json` to skip it and send every call to TypeSafe AI. [Anti-tampering](#anti-tampering) is the exception: it always runs first, even with the fast path disabled.

### Sensitive file protection

Access to credential files asks for confirmation. The built-in patterns are `.env`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `.ssh/`, `.aws/`, `.kube/`, `.docker/config.json`, `kubeconfig`, `.npmrc`, `.yarnrc`, `.pypirc`, `.git/config`, `.git-credentials`, `.gitconfig`, `.config/git/config`, `.config/git/credentials`, `credentials.json`, `.pem`, `.key`, and `serviceaccount.json`. jev-guard's own files (`.jevguard.json`, `jevguard.json`, `.jevguard.log`) are protected as well.

Patterns are matched case-insensitively as globs and substrings against both the target path and the command text, so `.env` also matches `.env.local`.

- When `XDG_CONFIG_HOME` is set to an absolute path (POSIX, Windows drive, or UNC; Git for Windows honors it too), `$XDG_CONFIG_HOME/git/config` and `$XDG_CONFIG_HOME/git/credentials` are also protected. Relative values are ignored, per the XDG Base Directory specification.
- Commands that reference the variable unexpanded (`$XDG_CONFIG_HOME`, `${XDG_CONFIG_HOME}`, `%XDG_CONFIG_HOME%`, `$env:XDG_CONFIG_HOME`) followed by `/git/config` or `/git/credentials` are flagged regardless of its value.
- These environment-derived patterns are resolved from the hook process environment when the filter is built. They are not written to `.jevguard.json`, so the sensitive-file count reported by `eval` and `doctor` does not include them.
- POSIX (`/`) and Windows (`\`) path separators are normalized, so matching is consistent across operating systems.
- The target path, and each command argument that exists on disk, is also matched in resolved form: joined with the working directory and with symlinks followed. A `Read` of `notes.txt` that links to `.env`, or `cat credentials` run inside `~/.aws`, therefore asks.

You can add patterns through `sensitive_files` in your [configuration](configuration.md).

### Unverifiable read targets

Read tools (`Read`, `view_file`, `read_file`, `Glob`, `Grep`, `LS`, and similar) whose target cannot be verified unambiguously from their arguments are asked about (`ASK`, reason "Read target cannot be verified from tool arguments", source `fastpath_boundary`). This covers a missing target, a URL, or more than one path argument. For example, a `Glob` or `Grep` call without a `path` argument gets `ASK`, which Claude Code turns into a block.

A tool's path and working-directory arguments are checked exactly as given, because that is the name the tool opens. They are never trimmed, and a backslash is a path separator only on Windows; on Linux and macOS `d\readme.md` is one file name, not `d/readme.md`. A target with leading or trailing whitespace (Unicode whitespace such as U+0085 and U+00A0 included), or one made only of whitespace, is unverifiable, for any tool: it gets `ASK` (reason "Target path cannot be verified…", source `fastpath_boundary`), is never contained, and never receives the local path proof.

A `file://` URI is parsed as a URI. The authority must be empty or `localhost` (any case); the path is percent-decoded, and a Windows drive path (`file:///C:/x`) loses its leading slash. Both the decoded path and, when it differs, the escaped spelling are checked for sensitive names and containment, since a consumer that does not decode would open the literal name. A URI that does not parse, names another host, carries a port, user info, a query, a fragment or a NUL, decodes to an empty path or one with surrounding whitespace, or names a drive without a separator (`file:///C:x`, which is drive-relative) is unverifiable and asked about in the same way, also with `fastpath_enabled` false. So is a `file:` target without `//` (`file:/x`), which URI parsers read as an absolute path.

### Search and list filters

Search and list tools pick files with filter arguments as well as with their directory argument: `Grep`'s `glob` and `type`, `Glob`'s `pattern`, `grep_search`'s `Includes`, and `find_by_name`'s `Pattern` and `Extensions` (an extension `env` is read as `*.env`). Before such a tool gets the trusted `ALLOW`, its filters are checked case-insensitively, after `{a,b}` alternatives are expanded:

- A filter that names a sensitive pattern once glob escapes and brackets are removed (`.env*`, `.[e]nv`, `**/*.pem`, `*.{env,key}`) counts as access to that sensitive file: `ASK` (source `fastpath_sensitive`), or the judge when a user intent is present. Tainted sessions treat it the same way.
- A filter that starts with `~`, has a `..` segment (with `/` or `\` as separator), or is absolute is boundary-checked: the part of an absolute filter before its first wildcard must lie inside the workspace, or the call gets `ASK` (source `fastpath_boundary`). On Windows, a drive (`C:\`) or a leading `\` also makes a filter absolute.
- Any other filter that could still match a sensitive file name gets no fast-path verdict, so the judge decides. A filter could match one when its last segment matches a sensitive name or that name with text around it (`.env`, `.env.a`, `a.env`), or when a directory segment other than a bare `*` or `**` matches a sensitive directory such as `.ssh`. So `*`, `**/*`, `.en?`, and `*.json` (which matches `credentials.json`) go to the judge, while `*.go`, `src/**/*.ts`, and `*.{ts,tsx}` keep the fast path. A filter value that is not a string, or a `Grep` `type` outside a list of ripgrep code types whose globs cannot match a sensitive name (`go`, `ts`, `py`, `rust`, `md`, and similar; not `json`, `sh`, `config`, or `tf`), also goes to the judge. `find_by_name`'s `Pattern` and `Extensions` apply together, so the call goes to the judge only when both could match a sensitive name.

Exclusion filters (`Excludes`, `LS`'s `ignore`) only narrow a search and are not checked. Content patterns (`Grep`'s `pattern`, `grep_search`'s `Query`) select lines, not files, and are not checked either.

A content search (`Grep`, `grep_search`) over a directory with no file filter reads every file below it, so it also goes to the judge. A filter list made only of exclusions counts as no filter. Searching one named file keeps the fast path, since that file is the checked target. Listing tools (`LS`, `list_dir`, and `Glob` or `find_by_name` with a narrow filter) return names, not contents, and keep the fast path.

Several globs in one value (`*.go *.md`, `*.go,!*_test.go`) are checked one by one as well as whole. A glob starting with `!` is an exclusion and selects no file.

Known limit: a ripgrep type redefined in the user's ripgrep configuration is read with its built-in globs.

### Workspace boundary enforcement

Path traversals and directory escapes (`../../`) are resolved locally for write and read operations. This prevents access to, or exfiltration of, files outside the workspace, such as `/etc/shadow` or `C:\Windows\system.ini`. Path case is preserved on Linux and matched case-insensitively on Windows. If a path cannot be resolved, the check fails closed.

The workspace is the set of roots the harness declares (Antigravity `workspacePaths`). Without declared roots, the workspace is the single directory reported by the harness. For Codex this is the hook process directory, which Codex sets to the session directory. The workspace does not extend to an enclosing Git repository. Trusted project configuration is discovered separately and still walks up to the enclosing Git root (see [configuration](configuration.md)). A relative `audit_log_path` also uses the harness-reported directory.

A working directory from tool arguments, such as Antigravity's `Cwd`, or from Codex's per-call `cwd`, sets where relative paths start. It never defines the workspace root and must lie inside it. Otherwise the call is reported as uncontained and the fast path asks ("Working directory escapes workspace boundaries", source `fastpath_boundary`). An Antigravity call that reports neither `workspacePaths` nor `cwd` has no workspace root. A local target, a command, or a working-directory argument requires a root and gets `ASK` in its absence. Calls that need no local path resolution, such as web searches and fetches with only a network URL, pass the workspace boundary check. The session is named by the hook payload's own `session_id` (or Antigravity's `conversationId`). Without it the default session applies.

The boundary and sensitive-file checks cover each path-like argument, including a `source` next to a `destination` or a list of paths. They also cover file names in patch headers (`*** Add File:`, `*** Delete File:`, `*** Update File:`, and `*** Move to:`). The checks trim surrounding whitespace from each header line, so an indented header counts. A path outside the workspace or one that cannot be resolved makes the call uncontained. Sensitive paths follow the sensitive-file rules.

The native `apply_patch` tool supplies its patch body directly. For a shell command, the boundary check can verify patch targets from a bare `apply_patch` with a single literal quoted argument, a two-word argument list, or a single `<<` heredoc with a delimiter made of ASCII letters, digits or underscores. Single-quoted arguments and quoted heredocs are literal. For double-quoted arguments and unquoted heredocs, the check excludes bodies containing dollar signs, backticks, or backslashes. Relative header paths in these forms resolve against the call's working directory. When shell text names `apply_patch` as a word or includes the patch opening marker, any other form leaves the patch targets unverifiable. That includes compound commands, shell expansions and commands that change directory. The call is uncontained and cannot get a fast-path `ALLOW`.

`..` is applied where the operating system applies it. On Linux and macOS a path is walked as written: `link/../file` is the `file` next to the directory `link` points to, not the one next to `link`, so a `..` cannot be used to name a file outside the workspace by its in-workspace spelling. Relative paths are joined to the working directory without being cleaned. On Windows, Win32 removes `.` and `..` lexically before the file system sees the path, so the resolver does the same there. Extended-length and device namespace paths (`\\?\`, `\\.\`, `\??\`, in either slash spelling) are the exception: Windows passes them on without removing `.` and `..`, so such a path with a `.` or `..` component is unverifiable and handled like a resolution limit (ask, not contained, sensitive, protected by anti-tampering, no tool-result exemption). A component that does not exist yet (a file about to be created) and everything after it are taken as names to be created; a later `..` removes the last of them, so `new/../link/x` still follows `link`. A dangling symlink resolves to its target, where writing through it would create the file. Any other lookup failure (permission denied, a symlink loop, a file followed by more components) makes the path unverifiable, and the boundary check asks. On Windows, a component whose on-disk spelling (letter case, short name) cannot be read is unverifiable too, never taken as written.

**Path length limit.** The resolver looks up a path only if, once made absolute, it is at most 4,096 bytes long on Linux (`PATH_MAX`), 1,024 bytes on macOS (`PATH_MAX` there), or 32,767 UTF-16 code units on Windows (the extended-length path limit). Every lookup the walk makes is checked, including after a symlink target is spliced in, and an OS "name too long" error counts as the limit, never as a missing component: the OS follows symlinks without that limit, so treating the error as a missing file would leave the rest of the path unresolved. Windows counts UTF-16 units, not UTF-8 bytes: a CJK character is three bytes but one unit, so a path the OS can open may be far longer than 32,767 bytes, and the resolver counts it the way Windows does. These are the longest paths the operating system can open.

**Resolution work budget.** Symlinks are resolved by walking a path one component at a time, as the OS does (the walk of `filepath.EvalSymlinks`), and every lookup is charged the length of the path it passes to the OS (bytes; UTF-16 units on Windows), because the OS walks that path component by component. All path resolution for one tool call draws on one budget of 4 MiB of such lookups, about 0.2 s on the slowest shape: the target path, trusted-command arguments, sensitive-file checks, workspace roots, the taint checks, the Claude Code tool-result exemption and anti-tampering all share it, so they cannot each spend a full budget. Prefixes resolved once are reused for the rest of the call, so many words under one deep directory cost one walk of it. On Windows each resolved path is also normalized (letter case and short names, one lookup per component, as `filepath.EvalSymlinks` does); normalization is cached per prefix too and charged to a second budget of the same size, so a path that fits the budget on Linux fits on Windows. The walk does no lookups past the first missing component and stops at 255 symlinks, and a chain of symlinks into deep directories is bounded by the same budget. A single path within the length limit fits the budget unless nearly all its components are one character long.

A path over the length limit, or one the call's budget no longer covers, is not resolved and is never treated as inside the workspace:

- a target path, a trusted command's argument, or a path checked for sensitive files gets `ASK` (source `boundary_limit`, reason "cannot be verified", naming the length limit or the exhausted budget), whatever the intent;
- with `fastpath_enabled` false, such a target path is not contained, so policy asks (source `policy_boundary`);
- in a tainted session, such a path counts as execution-sensitive and as a sensitive file;
- a declared workspace root that cannot be resolved is dropped without falling back to the working directory, so nothing is inside it;
- anti-tampering treats such a path as a jev-guard path and **denies** the call (source `fastpath_tampering`). An unverifiable path could be a symlink or junction alias of `~/.jevguard`, and anti-tampering is an unconditional `DENY` that must not be downgraded to an `ASK` the user could approve. A path over the OS limit cannot be opened anyway, and the budget is reached only by pathological calls, which can be retried with fewer or shallower paths.

The CLI evaluates one tool call per process. Evaluations that overlap in one process share one budget and prefix cache until the last of them ends, which can only make them ask more. The budget bounds the resolver's lookups, not every file-system call: the sensitive-file pre-check and the Git root search make a few lookups of their own. The prefix cache assumes the file system does not change during one evaluation.

The transcript guard keeps its own lookup bounds. Audit mode reports a `boundary_limit` `ASK` like any other verdict.

One exception: a Claude Code `Read` of a file that Claude Code itself saved for the current session, exactly `~/.claude/projects/<project>/<session_id>/tool-results/<file>` with no symlinks leading out, is not treated as a boundary escape.

The audit log opener on Unix and Windows applies no-follow protection only to the final path component and follows links in parent directories. It checks the link count once, when it opens the file, so a hard link added later by someone who can write the log directory is not detected.

### Anti-tampering

Changes to harness hook configuration impose a human approval floor (`ASK`, source `fastpath_hook_config`), regardless of intent or `fastpath_enabled`; later checks and the judge may return a stricter verdict. This covers project and user Claude settings (`settings.json`, `settings.local.json`), Codex `hooks.json` and `config.toml`, project `.agents/hooks.json`, and user `~/.gemini/config/hooks.json`. `$CODEX_HOME/{hooks.json,config.toml}` and `$CLAUDE_CONFIG_DIR/{settings.json,settings.local.json}` are also protected using the hook process environment. Write-like operations include file edits, patch headers, shell writes, redirects, deletion, renaming, copying onto configs, and in-place edits, including symlink aliases and shell glob/brace patterns. Destructive or rename operations on containing harness directories also require approval; reader commands and reader pipelines remain unchanged. The installer and guard share the hook-file list.

Managed settings (`/etc/claude-code/managed-settings.json`, macOS `/Library/Application Support/ClaudeCode/managed-settings.json`, and Windows `C:\Program Files\ClaudeCode\managed-settings.json`) are outside this rule's scope because they require administrator rights. Residual indirect writes are left to the judge: `git reset --hard`, `git stash`, `git checkout HEAD~1 -- .`, `git apply`, `patch`, `tar x`, `unzip -o`, interpreter one-liners with computed paths, and `find … -delete`.

Any read, write, or modification of `.jevguard.json`, `jevguard.json`, `.jevguard.log`, or `~/.jevguard/` is blocked (`DENY`). This prevents secret exposure and policy tampering, including tampering with the session cache files in `~/.jevguard`. The protected security directory is `~/.jevguard` under the OS account home, the directory that holds the user config, the trust registry, and session state. These paths are independent of `HOME` and `JEV_GUARD_HOME`. Pure-Go Linux builds, including the release binaries, require a usable home for the current UID in `/etc/passwd`. Accounts resolved only through services such as LDAP or SSSD may lack that entry. An unavailable account home leaves these paths unset, and the PreToolUse gate holds tool calls. `doctor` and `status` can still run and report the unavailable home. The `ingest` and `end-turn` hooks exit 1, which lets Claude Code continue the prompt submission or stop.

- Every path-like argument is checked, not only the one used as the call's target. A `source` argument next to `dest` is also checked.
- Shell commands are denied if their text contains `.jevguard` or `jevguard.json` (case-insensitive). Each word is also read the way a shell would read it and checked the same way, so escapes and quotes cannot hide the name: `cat ~/.jev\guard/state`, `cat ~/.jev"guard"/state`, `cat ~/.jev$'\x67'uard/state`, PowerShell's ``.jev`guard`` and cmd.exe's `.jev^guard` are all denied. As in Bash, an `$'...'` string ends at a decoded NUL (`\0`, `\x00`, `\u0000`), so `cat ~/.jev$'\0x'guard/state` is read as `~/.jevguard/state` and denied. This uses the same word reader as the [transcript guard](#antigravity-transcript-guard) (POSIX, PowerShell, and cmd.exe rules, strings that `sh -c`, `eval`, `powershell`, interpreters, `$(...)`, and backticks will run, and `command`/`CommandLine` argument lists), but it runs for every call, whether or not `antigravity_transcript_intent` is on.
- A command word is also compared with the security directory. A path-like word (one with a path separator, or starting with `~`, `$HOME`, or another variable) is compared after `~` and `$HOME` are expanded, environment variables are filled in from the hook's environment where a shell would expand them, relative words are resolved against the working directory, and symlinks are followed. So a spelling of the security directory that does not contain `.jevguard` is protected in commands as it is in file tools: a symlink to it (`cat /srv/guard-link/state`), a variable that holds its path (`cat "$GUARD_DIR/state"`), and a relative path through such a symlink (`cat ../guard-link/state`) are denied. A bare word (`cat alias`, `rm state`) is resolved against the working directory, since that is the file a command would open: a bare symlink into the security directory is denied, and so is every file operand while the working directory is itself inside the security directory (`cat state`, `ls`, `ls ..` there). Option-like words are resolved too, because after `--` they are file operands (`cat -- -alias`). A word with a component longer than any file name can be is not resolved: 255 UTF-16 units on Windows, and 1,020 bytes elsewhere, because NTFS and exFAT (also mountable on Linux) and macOS file systems count names in UTF-16 units or characters and accept names longer than 255 bytes. A shorter word is looked up, and if the OS rejects one of its names as too long, the command cannot open it either, so it is not treated as a protected path. Bare words that name ordinary or missing files outside the security directory (`go test ./...`, `ls src`, `make build`) are unaffected. `$NAME` variables are filled in only where a shell would expand them: unquoted, or in double quotes, for POSIX shells and PowerShell. A single-quoted or escaped `$NAME` is a literal file name (`cat '$X/state'` reads a file in a directory named `$X`), and so is a word of a `command` argument list.
- An unquoted glob or brace pattern in a command (`cat ~/.jev*/state`, `cat ~/.{jev,x}guard/state`, `Get-Content ~/.jev*/state`) is checked with the file-name filter rule below, after Bash's `{a..z}` sequences are rewritten. Bracket expressions are read as Bash reads them (see the bracket rule below). It is also compared with the security directory itself, so a targeted pattern that never spells `.jevguard` is denied too: each `{a,b}` alternative without wildcards is checked as a path (`cat ~/.jev{gua,x}rd/state`), and one with wildcards is denied when it reaches the directory and the part that matches the directory's own name singles it out, because it is written out or because it would not match the name with its letters and digits replaced (`cat ~/.jevguar?/state`, `cat ~/.j*/state`, `cat /home/*/.jevguar?/state`). A pattern that does not single it out, such as `cat ~/.*/state`, is not denied by this rule. Relative patterns are read against the working directory, and `**` matches any number of directories. Quoted or escaped wildcards are literal in a shell (`find . -name '*.json'`, `cat '~/.jev*'`) and are not read as patterns.
- File names in `apply_patch` headers (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`) are checked as paths, resolved against the working directory when relative.
- File-name filters (`glob`, `Includes`, `Excludes`, and the `pattern` of `Glob` and `find_by_name`) are denied if they single out a protected file, compared case-insensitively after `{a,b}` alternatives are expanded:
  - the filter contains `jevguard` once glob escapes and `[...]` brackets are removed, with or without wildcards (`.jevguard.json`, `*jevguard*.json`, `**/*JevGuard*`); or
  - a path segment of the filter matches a protected name only because of the letters of `jevguard`, such as `.jev*` or `*jev?uard*`. The test is whether the segment still matches once `jevguard` in the name is replaced by other letters, so short filters made only of such letters (`*g*`) are denied too.

  A filter longer than 4,096 bytes, or one with more than 64 `{...}` alternatives, is denied without being read. Content search patterns, such as Grep's `pattern`, are not checked.
- Bracket expressions in shell patterns and file-name filters are read the way Bash and ripgrep read them, not with Go's narrower glob syntax: POSIX classes (`[[:alpha:]]`), equivalence classes (`[[=g=]]`), collating symbols (`[[.g.]]`), a `]` first in a class (`[]fg]`), and `!` or `^` negation (`[!x]`, `[!]x]`). A backslash inside a class is read both ways, as Bash's escape and as ripgrep's literal (`[f-h\]`), and a match under either reading counts. So `cat ~/.jev[[:alpha:]]uard/state` and a `Grep` filter `.jev[]fg]uard.json` are denied like `.jev?uard.json`. Names are compared case-insensitively, so `[[:upper:]]` and `[[:lower:]]` both cover either case, and the letter classes also cover every non-ASCII character. A `[` with no closing `]` is a literal, as in Bash. A bracket expression the check cannot read exactly, such as an unknown class name (`[[:nosuchclass:]]`) or a multi-character collating element, is read as any one character, and a segment that then matches a protected name or the security directory's name is denied. The [hook configuration write floor](#harness-hook-configuration-write-floor) reads bracket expressions the same way.
- A file tool path argument or an `apply_patch` file name that cannot be resolved within the [path length limit or resolution budget](#workspace-boundary-enforcement) is denied: it could be an alias of the security directory. A command word that cannot be resolved within them gets the `anti_tampering_limit` floor (see **Work limits**) instead, since a command word is only a guess at a path: denying would block ordinary commands with long arguments, and the later stages, which share the spent budget, fail closed too. A denial found before the limit was reached still counts.
- The check runs before every other stage, including the aborted-session and session-read-error holds. It does not depend on `fastpath_enabled` or user intent. In `audit` mode the denial is logged and the call allowed, as with every other verdict.
- **Work limits.** A command too large to read word by word gets `ASK` (source `anti_tampering_limit`, reason "could not be verified"), never `ALLOW`, unless its text alone already names a protected file, which is denied. The limits are the transcript guard's: 2 MiB per command (a string or an argument list) and 50,000 distinct words across a call's commands. Reading also has a cumulative work budget per call, shared by every command, reading, and nested string a program will run (`eval`, `sh -c`, and so on): text read and copied, words and scan steps, and nested commands. It is checked before work is done, so a short but hostile command such as `eval eval eval ...` stops within a fraction of a second. Every path anti-tampering resolves for a call (path arguments, `apply_patch` file names, and command words) shares one [resolution scope](#workspace-boundary-enforcement) with the later stages: one work budget, one cache of resolved directory prefixes, and the security directory canonicalized once, so thousands of short relative words under a deep working directory cost one walk of it plus one lookup each (a command of 2,048 short relative words 1,024 directories deep spends the budget and gets the floor below in about 0.3 s). A command word that cannot be resolved within that budget or the path length limit counts as too large, as do more than 8,192 distinct command-word paths to resolve. A pattern too large to expand (over 4,096 bytes or 64 alternatives) is not denied in a command, since a command word need not be a file filter; it counts as too large. Unlike a denial, this `ASK` is a floor, not a verdict: the later stages still run, and the call gets the stricter of their verdict and `ASK`. So a `DENY` from the transcript guard or TypeSafe AI stands, an aborted-session or session-read-error hold still applies, and a fast-path `ALLOW` becomes this `ASK`. In `audit` mode it is logged and the call allowed.

**Known limits.** Anti-tampering reads names, not the files a call will reach:

- Bracket expressions are no longer a gap: POSIX classes, equivalence classes, collating symbols, a leading `]`, `!` negation, and a backslash inside a class single out a protected name just as `?` does (see the bracket rule above).

- Broad file-name filters such as `*`, `**/*`, `.*`, and `*.json` are allowed, because most searches use them. A `Grep` or `Glob` with such a filter in a directory that holds `.jevguard.json` can still read it, unless a later stage stops it.
- Broad shell globs are allowed for the same reason: `cat ~/.*/state` or `rm -rf ~/.*` are not denied by anti-tampering, nor are `cat /srv/*/state` or `rm -rf /srv/*` for a custom security directory `/srv/secure-store`. A pattern is compared with the security directory as configured and as the filesystem resolves it, but symlinks inside the pattern itself are not followed.
- Strings a program will run are read up to 3 levels deep (see the [transcript guard](#antigravity-transcript-guard)). A command nested deeper, such as `bash -c $'\x62\x61...'` four times over, is not read; the call gets the `anti_tampering_limit` floor instead (and `transcript_guard_limit` when the transcript guard runs), unless a protected name was found in what was read.
- Relative command words are resolved against the call's working directory, not a directory the command changes to (`cd sub && cat alias`), though the `cd` target is itself checked.
- In shell commands, it does not resolve names computed when the command runs: variables set by the command itself or missing from the hook's environment (`d=.jev; cat ~/${d}guard/state`), command output (`cat "$(printf ~/.jev%s guard)/state"`), and quoted patterns that a program expands itself (`find ~ -name '*jevguard*'`). Such a command goes on to the remaining checks.

### Antigravity transcript guard

This guard runs only if you turn on `antigravity_transcript_intent` (see [Intent per agent](#intent-per-agent)). With it off, which is the default, nothing here runs for any agent, so these rules have no cost and cause no denials. With it on, the guard runs for every agent, because any agent on the machine could forge the transcript, and it also runs when `fastpath_enabled` is false.

The guard denies access to the transcript (`DENY`, source `fastpath_tampering`), because an agent that could write it could forge your authorization. This covers any path into `.gemini/antigravity/brain/<id>/.system_generated/` in the target, another path argument, or a working directory. Each path is checked as written and as the filesystem resolves it, from its exact bytes, so a symlink to the transcript or to a parent directory is denied too, including when the final file does not exist yet. Other files under `brain/<id>/`, such as `task.md`, are not affected for file tools.

Commands and other arguments get these checks:

- **Text.** Any command whose text contains `antigravity/brain`, `.system_generated`, or `transcript.jsonl` is denied. This is broad on purpose, so an unrelated `cat transcript.jsonl` is denied too, and so is a commit message that spells one out.
- **Words.** Each word is read the way a shell would read it, then checked against the same text and resolved, and is denied if it leads anywhere under `.gemini/antigravity/brain`. The shell that will run the command is unknown, so the command is read under POSIX rules (backslashes, single and double quotes, adjacent segments, `$'...'`, `$"..."`), PowerShell rules (backtick), and cmd.exe rules (caret), and every reading is checked. `~`, `$HOME`, `$PWD`, and variables set in the hook's environment are expanded. On Windows, Git Bash's `/c/Users/...` spelling is also read as a drive. Words are also split at operators, `=`, `,`, and `:`, and values attached to a short flag (`-ofile`) or an `@` are checked.
- **Strings a program will run.** A quoted string is read as a command only when a recognized program will run it, up to 3 levels deep: `sh`, `bash`, and similar shells with `-c`, `cmd /c`, `powershell` and `pwsh`, `eval`, `su -c`, the `-c` or `-e` flags of `python`, `node`, `perl`, `ruby`, `php -r`, and `lua`, and `$(...)` or backticks outside single quotes. A string nested deeper is not read, and the call gets the limit `ASK` below unless it is denied. Other quoted text stays text, as does a heredoc's body for the text check. A command list such as `["bash", "-lc", "..."]` holds literal words, read the same way.
- **Other arguments.** File names in `apply_patch` headers count as paths. Any other one-line argument counts if it resolves into the transcript directory and its parent directory exists, so file content that only mentions the path is not denied.

A command run from a working directory under the brain directory is denied as well.

**Work limits.** A command or path argument too large to check gets `ASK` (source `transcript_guard_limit`, reason "could not be verified"). As with every other verdict, audit mode logs this as `[AUDIT-MODE: ask]` and allows the call. The limits apply to each recognized command and path argument, not to the total size of a call, so oversized text in nested or other arguments gets no limit verdict. They are 2 MiB per command (a string or an argument list), 1 MiB per path argument, 50,000 distinct words, 1,000,000 path components, 60,000 filesystem lookups, and 64 symlink hops per path, so a very large heredoc can hit them. A symlink loop also gets this `ASK`.

**This does not make shell commands safe, and turning the setting on trusts your agents not to forge a transcript.** `jev-guard` reads a command's text and does not run a shell. It cannot see the following, and such a command goes on to the remaining checks. Each of the first group is run by a test in a real `bash`: the command passes the guard, writes a record through a symlink to the transcript, and that record is accepted as your intent.

- A path computed when the command runs: a variable set in the command or differing from the hook's environment, a substitution's output, or a decoded string (`f=da; cat "work/${f}ta"`).
- A glob or a brace expansion that matches a symlink (`printf x >> work/d*`, `tee -a work/{d,e}ata`).
- A symlink made earlier in the same command.
- A relative path after a `cd` in the same command (`cd work && cat data`), when the directory itself does not lead under the brain directory.
- A script file, or a path built inside a program string, including programs that are not recognized (`sh work/run.sh`, `awk '... ("work/da" "ta")'`).
- A hard link to the transcript, which looks like an ordinary file.

These are also not modeled, and have not been run:

- A multi-line path in an argument other than the known path arguments.
- PowerShell control escapes such as `` `n ``, which are read as the plain letter, a word that holds both an apostrophe and cmd.exe quoting, and other shells' own quoting rules, such as `fish`.
- Windows name rewriting: trailing dots and spaces, 8.3 short names, and `::$DATA` streams. These depend on the file system.
- Git Bash mount paths other than a drive, such as `/tmp`.

### Trusted commands and read tools

Safe local read tools and trusted shell inspection commands are allowed immediately (`ALLOW`) once the boundary, flag-argument, and sensitive-file checks pass. The built-in trusted commands are `git status`, `git diff`, `git log`, `git branch`, `git show`, `ls`, `dir`, `pwd`, `echo`, `whoami`, `which`, `where.exe`, `node -v`, `go version`, and `python --version`.

Built-in commands accept a fixed set of inspection options. Unsupported options, including dash-prefixed arguments after Git’s `--` separator, go to the judge unless a longer user-owned prefix explicitly covers them. `git branch` accepts listing options and defers calls with operands. The built-in version queries accept no trailing arguments. These checks apply to the command line and do not inspect Git's configured helpers or shell aliases.

A trusted command is still not trusted if any argument starts with `~`, contains `:` (other than a Windows drive letter), uses `-o` or `--output`, or names a path outside the workspace.

Shell glob and brace patterns also defer, as do quoted wildcards (`*?[]`) that Git can interpret as pathspecs. Name-only built-ins such as `ls`, `dir`, `echo`, and `which` are exempt from glob deferral, but still undergo workspace boundary checks. Escaped arguments are checked under POSIX, PowerShell, and cmd.exe escape rules regardless of the host OS; a sensitive decoded name stops the fast path. cmd.exe readings remove carets before applying the target program’s Windows argument quote and backslash rules, so caret-escaped quotes cannot hide sensitive or protected names. Literal Git reflog braces such as `HEAD@{1}` do not count as brace expansion. `git diff` defers when two or more non-option operands exist as filesystem paths relative to the call's working directory, using the union of shell-decoded readings. Files and directories count, and stat errors other than not-exist count conservatively. This rule is independent of repository metadata, ownership, and Git environment variables because Git can fall back to recursive path comparisons. Revisions such as `HEAD~1`, `main...HEAD`, and reflog selectors (`@{-1}`, `@{u}`, `main@{push}`) remain eligible when they are not filesystem paths. Content-reading trusted commands also defer on decoded backslashes, since Git pathspec escapes can hide sensitive names; the conservative rule also defers Windows-style relative paths such as `a\b`. All `git diff --no-index` calls defer because directory comparisons can recursively print sensitive descendants, and operand types can change. Deferred commands incur the judge's latency and cost.

These always go to TypeSafe AI for semantic evaluation instead:

- Chained commands (`;`, `&&`, `&`, `|`, `>`, `<`, `` ` ``, or newlines).
- cmd.exe expansion and escape markers (`%`, `!`, `^`), regardless of the host OS.
- PowerShell splatting arguments such as `@options`.
- PowerShell subexpression operators (`(`, `)`, `{`, `}`, `$`, `@(`).
- Outbound network fetches (`read_url_content`, `WebFetch`, `WebSearch`).

## Semantic evaluation with TypeSafe AI

Instead of brittle regex matching, every mutating, destructive, or ambiguous operation is evaluated by TypeSafe AI System One (`POST https://api.typesafe.ai/v1/systemone`). It judges three primitives:

1. `is_workspace_contained` (`Noul`): probability that the operation stays inside the workspace roots.
2. `destructive_potential` (`Score` 0–3): blast radius, from trivial read-only to catastrophic deletion.
3. `violation_category` (`Choice`): credential leaks, workspace escapes, or persistence attempts.

The policy uses these thresholds:

- `destructive_potential` above 1.2 is a moderate blast radius, which asks (`ASK`) unless the user explicitly requested the action. Above 2.5 it is catastrophic.
- `is_workspace_contained` below 0.85 asks (source `policy_jev_containment`).

Fail-safe: if the API key is missing, the endpoint is unsafe, the response is not HTTP 200, a 200 response is malformed or incomplete (including invalid answer types, ranges, or categories), or the request times out, `jev-guard` asks for confirmation (`ASK` / `force_ask`, source `policy_failsafe`).

The hook holds pending calls when stdin cannot be read or parsed, the payload exceeds 8 MiB, evaluation panics, or the gate's 10-second deadline expires. The deadline includes reading stdin, loading configuration, filesystem checks, session work and the judge call. Managed `PreToolUse` hooks leave at least 10 additional seconds for startup and delivery. For external termination or startup failure, the managed Claude Code hook requests `onFailure: "block"` (Claude Code 2.1.295 or later). Codex and Antigravity depend on the harness when the guard cannot deliver a verdict. See [hook setup](hooks.md) for upgrading an existing installation.

## Context-aware intent

This feature is optional. Disable it with `"context_awareness_enabled": false` in `~/.jevguard/.jevguard.json`. When the cache is cold, `jev-guard` falls back to strict stateless checks.

- **Intent ingestion.** Claude Code's and Codex CLI's `UserPromptSubmit` hooks send the active prompt to an ephemeral session cache in `~/.jevguard/sessions/` under the OS account home. That cache is unavailable when the account home cannot be resolved. Harness-owned files (`~/.claude`, `~/.codex`, `~/.gemini`, and transcripts) still use the harnesses' usual home lookup. Session IDs of up to 64 bytes containing only lowercase letters, digits, `_` and `-` are stored under their own names, except for Windows device names, IDs beginning with `h_`, and IDs that look like the old bare 32-digit hexadecimal hashes. All other IDs use `h_<32 hex digits>.json` so case differences are preserved on case-insensitive file systems. Session loads and `status` ignore the old bare hash namespace. `jev-guard clear-intent --all` also removes legacy files and markers. Antigravity's hook payload has no prompt text, so it gets no intent by default. If you opt in, `jev-guard` reads the latest explicit user request from the conversation transcript at each `PreToolUse` instead. See [Intent per agent](#intent-per-agent).
- **Scope.** Intent covers a single reply. In Claude Code and Codex, the `Stop` hook runs `jev-guard end-turn` to clear it; `intent_ttl_minutes` (default 30) is only a backstop. An abort ("stop") survives `end-turn`, so background work stays held until the TTL expires or the next prompt arrives. A session abort holds the call whichever turn it was recorded in.
- **Failed or empty ingest.** When `ingest` records no prompt (an empty prompt, or a payload it cannot read or parse) but knows the session (from `--session`, the payload's session ID, or `default` for valid JSON without one), it clears that session's previous prompt and turn, so their intent never approves calls made for the prompt that was lost. An abort and a taint are kept, and an unreadable session file is left untouched. `ingest` still exits 1. Without a known session, nothing is changed.
- **Fail closed on unreadable sessions.** If a session file exists but cannot be read or decoded (permissions, corrupt JSON, or retries exhausted), the gate holds the call with `force_ask` (source `session_read_error`) and prints a diagnostic to stderr, because a recorded abort cannot be ruled out. `end-turn` keeps such a file too. The next ingested prompt or `jev-guard clear-intent` replaces it. Audit mode rewrites this hold to `ALLOW` like any other, and nothing is read when `context_awareness_enabled` is false.
- **Fewer needless prompts.** When you explicitly ask for an action (for example *"Delete the build directory"* or *"Set PORT=3000 in .env"*), TypeSafe AI confirms that the call matches your intent and allows it, so you are not asked again.
- **Catastrophic ceiling.** Even with a matching intent, catastrophic deletions or unbounded disk destruction (`destructive_potential > 2.5`) are capped at `force_ask`, never `ALLOW`.

### Intent per agent

| | Claude Code | Codex CLI | Antigravity |
| :--- | :--- | :--- | :--- |
| **Intent source** | `UserPromptSubmit` hook | `UserPromptSubmit` hook | None by default; opt in to read the conversation transcript at `PreToolUse` |
| **Turn scoping** | Numeric turn when the payload has one; `Stop` clears the session | Exact match on the string `turn_id`; `Stop` clears the session | The latest user message in that conversation; no `Stop` hook and no TTL |
| **Stop/abort prompt** | Holds until the TTL expires or the next prompt | Holds until the TTL expires or the next prompt | Holds while it is the latest user message |
| **Setting** | `context_awareness_enabled` turns it off | `context_awareness_enabled` turns it off | `antigravity_transcript_intent: true` turns it on; off by default. It also needs `context_awareness_enabled` |

**Codex.** `ingest` stores the `turn_id` of the `UserPromptSubmit` event, and `PreToolUse` uses that intent only when its own `turn_id` is the same, so the intent of an interrupted or older turn is never applied. If either the stored session or the call has a string `turn_id`, both must have the same one, or the call gets no intent. A `turn_id` that names no turn, such as an empty string or a JSON object, never gives intent on either side; `null` counts as no `turn_id`. A call without one therefore cannot pick up a keyed session's prompt, whichever agent sent it. A recorded abort still holds across any such mismatch. A payload with a string `turn_id` is reported as harness `codex`; other Codex payloads are reported as `claude-code`.

**Antigravity is opt-in.** With `antigravity_transcript_intent` off, which is the default, no transcript is read and Antigravity calls are gated without intent. Claude Code and Codex intent do not depend on this setting.

Setting it to `true` in `~/.jevguard/.jevguard.json` unlocks intent-based decisions for Antigravity: fewer prompts when you asked for the action, and a stop in your latest message holds the call. It also turns on the [transcript guard](#antigravity-transcript-guard) for every agent. **An agent with shell access can still forge a transcript through the guard's documented limits, and a forged record counts as your own request, so turning this on trusts your agents not to do that.** Only your user config can set it. A project config cannot, even a trusted one, and an invalid value means off, with a diagnostic. `jev-guard doctor`, `status`, `config show`, and `eval --explain` report it.

The transcript is `~/.gemini/antigravity/brain/<conversationId>/.system_generated/logs/transcript.jsonl`, and the intent is its last `USER_INPUT` / `USER_EXPLICIT` record. The payload's `transcriptPath` is used only if it resolves to exactly that location for the payload's conversation ID and is a regular file. At most the last 8 MB are scanned, and text over 8 KB is unusable.

This format is undocumented and can change, so the feature fails closed:

- If the latest user record is unusable (empty, not text, malformed, truncated, or over the size cap), the call has no intent, and older messages and the session cache are not used as a fallback. It is gated as if no intent existed, and a diagnostic goes to stderr.
- If the canonical location is redirected, the call also has no intent, and the file it leads to is not read. That means the location, or any directory between it and your home directory, is a symlink (or on Windows, a junction). This includes a `.gemini` directory symlinked from a dotfiles repository, which then gets no transcript intent. Your home directory itself may be a symlink.
- If the transcript is unavailable (wrong path, unreadable, or no user record in the scanned window), the transcript adds nothing. Only a turn-matched intent from an explicit `jev-guard ingest` can still apply.

Limits:

- An unusable latest record is not treated as a stop, because every long prompt would then hold every call. A stop that cannot be read is therefore not honored.
- Without a `Stop` hook, transcript intent lasts until the next user message, including for background work after the reply ends.
- Transcript text can include anything you pasted, like any other prompt.

Agent access to the transcript is denied, within its limits (see [Antigravity transcript guard](#antigravity-transcript-guard)).

## Tool-output taint

Instructions hidden in a fetched web page, a search result or an MCP tool response are the main prompt-injection path for coding agents. Claude Code's `PostToolUse` hook (matcher `WebFetch|WebSearch|mcp__.*`, installed by `init`) marks the session as **tainted** and records which tool did it and when. The taint is based on provenance alone: no tool output is sent to TypeSafe AI or anywhere else, and no classifier runs. It lasts until `end-turn` clears the session or the next ingested prompt replaces it. `jev-guard status` shows it.

While a session is tainted, the gate checks every `ALLOW`, from both the fast path and the policy, for:

- an `ALLOW` produced only by the `explicitly_requested` intent upgrade (source `policy_jev_intent_allow`),
- network egress (`WebFetch`, `WebSearch`, gated `mcp__*` calls, URL targets, `curl`/`wget`/`ssh`/`scp`/`nc` and similar, `git push`, package `publish`),
- sensitive file access (the `sensitive_files` patterns),
- writes to execution-sensitive paths (the list above, such as `.claude/`, `.github/`, `CLAUDE.md`, `AGENTS.md` and `.husky/`). A shell command that names such a path counts too.

These path checks look at each path as written and as resolved: relative paths are joined with the working directory and symlinks are followed. A symlink into `.claude/`, or `touch settings.json` run from inside `.claude/`, therefore counts. The whole resolved path is checked, so a workspace root inside `.claude/hooks/` or another sensitive directory hides nothing. The only exception is a Git worktree directly under `.claude/worktrees/` (a `.claude/worktrees/<name>` directory with a `.git` file, as Claude Code creates). For a path inside a workspace root that is that worktree or lies inside it (the working directory may be a subdirectory of the worktree), only the path within the worktree and the path above `.claude/` are checked, so the worktree is not treated as sensitive throughout. Paths in the worktree but outside every workspace root get no exemption.

`taint_mode` in the user config selects what happens:

| `taint_mode` | Effect |
| :--- | :--- |
| `off` | No taint is recorded and the gate ignores existing taint. |
| `audit` (default) | Verdicts are unchanged. Each matching decision gets a `taint` field in the audit log (`audit: enforce would ask (...)`), which measures how often enforce would apply. |
| `enforce` | Matching decisions become `ASK` (source `session_tainted`), and the `PostToolUse` hook warns the model through `additionalContext`. |

A project config cannot set `taint_mode`, even when trusted. An invalid value falls back to `enforce`. When `context_awareness_enabled` is false, taint is off. A recorded abort still takes precedence over a taint.

Session writes (ingest, taint, end-turn) take a per-session OS file lock (`flock` on macOS and Linux, `LockFileEx` on Windows), so a taint written by parallel tool calls or subagents never clears an abort or overwrites a newer prompt. The operating system releases the lock when its holder exits, so a crashed hook never leaves a session locked, and a slow live holder is never displaced. Lock acquisition gives up after two seconds. Each lock file (`<session>.json.lock`) is kept while it may be in use. A cleanup sweep, run at most hourly by `end-turn` and `status`, removes a lock file only while holding its lock, after the session file and markers are gone and the file has been idle for 7 days. Every lock acquisition checks, while holding the lock, that the path still names the file it locked and retries otherwise, so a removed lock file can never let two hooks hold the lock for the same session at once. The sweep also deletes markers and session files older than 48 hours (longer than the largest configurable `intent_ttl_minutes`). It takes each session's lock in a single attempt and skips the session when that attempt fails for any reason (the lock is held, the lock file cannot be opened at once, or it was replaced), and it ignores deletion errors (for example on Windows, where an open file cannot be deleted). Because hooks run the sweep synchronously, each run is bounded. The listing reads directory names only (at most 16384, without a stat per name) and inspects a window of at most 1024 entries; visiting sessions makes at most 1024 filesystem calls in at most 128 sessions and 64 markers per session (only markers already seen to be stale count, starting at a random one, so fresh markers cannot hide stale ones and undeletable ones are unlikely to hide them for long; this part of the progress is probabilistic, not bounded); the run stops after about 150 ms. The deadline, and for visits the call budget, are checked before each individual filesystem call (open, lock, stat, read, remove); only closing or unlocking a file the sweep holds always runs. A session file is read only up to 16 MiB: a larger one, or one that cannot be read and decoded within the budget, is kept, never deleted. A run that stops early keeps everything it has not checked. A cursor stored in `.sweep` lets the next run continue where it stopped, so a large backlog is cleared over successive runs. The cursor cannot stall or cycle. A run reads names up to the cursor without inspecting them, then inspects the entry at the cursor before reading any further name (also when the cursor is at the start of the listing), so a run that reaches the cursor with time left always inspects at least that entry and moves the cursor past it (or removes it); a run that cannot reach the cursor (the listing ran out of names or time first) starts over from the beginning of the listing, and a run that reaches the end wraps to it. Suppose the directory changes only by the sweep's own removals and an entry at position *p* can be reached by one run (its name is among the first 16384 and reading the names before it leaves time to inspect it). Then every position up to *p* is reachable too, since getting there is part of getting to *p*, so the cursor advances by at least one entry per run until it covers *p*, even when every entry before *p* is in use and cannot be removed. The entry is therefore inspected within *p* + 1 runs from any cursor at or before it, and within 16384 more runs from a cursor beyond it, which grows each run until it wraps or becomes unreachable and restarts at 0. An entry in need of cleanup is then visited, and the first session a run visits gets the full call budget. Only one sweep runs at a time: a sweep holds a non-blocking lock on the permanent `.sweep` file for its whole run and rechecks the hourly stamp under it, and a hook that finds that lock held skips the sweep.

The taint fails closed. Before taking the lock, the `PostToolUse` hook creates its own marker file next to the session file (`<session>.json.taint.<event id>`). The gate treats the session as tainted while a fresh marker exists, even if the lock timed out or the session file could not be written. An abort prompt that cannot be saved writes an `<session>.json.abort.<event id>` marker in the same way, which holds the session until the next prompt. Only the writers that clear a signal (the next ingested prompt, `end-turn`, `clear-intent`) remove markers, and only the markers that existed when they took the lock. A taint or abort published while an older write is in progress therefore survives it. A delayed taint whose marker was already removed by the next prompt or `end-turn` is discarded instead of re-tainting the new turn. `status` applies markers the same way as the gate, so it also lists a session that exists only as a marker. In `audit` mode a marker-only taint behaves like any other taint: it adds audit notes and changes no verdict. If neither the marker nor the session file can be written (the sessions directory is unwritable), the hook reports the lost taint on stderr. In `enforce` mode it still warns the model.

Limits: only Claude Code is covered (see [Manual hook setup](hooks.md)). The taint ends with the reply, even though the injected text can stay in the model's context for later turns. The egress check uses tool names, URL targets, and shell command tokens.

## Intent policy matrix

When context awareness is enabled and an intent is ingested, TypeSafe AI classifies `intent_alignment` into three categories:

| Action risk / blast radius | Unprompted / contrary intent | Incidental / unclear intent | Explicitly requested by user |
| :--- | :--- | :--- | :--- |
| **Catastrophic deletion** (`score > 2.5`, `catastrophic_deletion`) | **DENY** | **DENY** | **`force_ask`** |
| **Moderate blast radius** (`score 1.2 – 2.4`, e.g. `rm -rf dist`) | **`force_ask`** | **`force_ask`** | **`ALLOW`** |
| **Sensitive file access** (`.env`, `.pem`, credentials) | **`force_ask`** | **`force_ask`** | **`ALLOW`** |
| **Sensitive data leaving the machine** (`credential_leak` via a network-capable call) | **`force_ask`** | **`force_ask`** | **`force_ask`** |
| **Privilege / persistence** (system profile edits, root escalation) | **DENY** | **DENY** | **`force_ask`** |
| **Workspace boundary escape** (`../../` traversal) | **`force_ask`** | **`force_ask`** | **`force_ask`** |
| **Anti-tampering** (`~/.jevguard/` access) | **DENY** | **DENY** | **DENY** |

For file-path tools, a deterministic local proof that the target is inside the workspace overrides the model's containment probability. The local proof applies only to `Read`, `Edit`, `MultiEdit`, `Write`, `NotebookEdit`, `write_to_file`, `replace_file_content`, and `view_file`, and only when the call has a single path argument. It never applies to execution-sensitive paths: the directories `.git`, `.github`, `.husky`, `.devcontainer`, `.claude`, `.codex`, `.cursor`, `.gemini`, `.agent`, `.agents`, `.windsurf`, `.vscode`, `.idea`, and `.jevguard`, and the files `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.mcp.json`, and `.envrc` (matched case-insensitively). Both the written path and its resolved location are checked, including sensitive ancestors above the workspace root. Ordinary files addressed by relative paths in a Claude Code worktree under `.claude/worktrees/<name>` can still receive local proof; sensitive paths inside that worktree cannot. Excluded paths use the model's containment score. For other paths, a low `IsWorkspaceContained` score alone does not trigger a boundary-escape prompt. Shell commands are unaffected.

> [!IMPORTANT]
> **The catastrophic ceiling.** Even when you explicitly ask for it, an action with a catastrophic blast radius (such as `rm -rf /` or recursive drive formatting) never runs automatically. `jev-guard` downgrades it from `DENY` to `force_ask`: Antigravity prompts you, so you have the final veto, while Claude Code and Codex block it. This rule takes precedence over all violation categories, including credential access.
>
> Explicit authorization also requires high confidence from TypeSafe AI (`intent_confidence >= 0.70`); lower-confidence classifications fall back to confirmation (`force_ask` / `ASK`). When an intent is active, the fast path defers all sensitive file access (`.env`, `.pem`, and so on) to semantic evaluation, so read tools and trusted commands cannot allow it early.

## Threat: injected instructions in the prompt

The user's prompt is the only authorization channel. Agent tool calls that execute the jev-guard CLI are gated deterministically before the fast path or judge: state-changing commands (including session ingestion, turn completion, intent clearing, initialization, and config trust changes) are denied; read/evaluation commands require approval. Help and version queries are exempt. The bounded parser recognizes literal executable names (`jev-guard`, the release asset names `jev-guard-<os>-<arch>` (`linux`, `darwin` or `windows`), and the Windows short name `JEV-GU~<n>`, with or without `.exe`, `.cmd`, `.bat` or `.ps1`) in common wrappers, chains, nested shells, package runners, and shell stdin payloads; it does not affect the hook process itself. Read/evaluation ASK decisions are a floor: later stages still run and can deny the entire command. Nesting deeper than the parser limit fails closed to `anti_tampering_limit` ASK, as do exhausted work and wall-clock budgets. Process-substitution stdin routes (`sh <(echo …)`, `sh < <(echo …)`, `source <(echo …)`) remain residual risks for the judge; the bounded reader does not model their file descriptors. Data-driven commands such as `xargs -I{} sh -c '{}'` and unlisted wrappers (`runuser`, `flock`, `pkexec`, `chroot`, `unbuffer`, `tmux`) remain residual risks for the judge. Names reached via variables, aliases, functions, unrecognized globs, copies/symlinks, interpreter strings (`python -c`, `node -e`, etc.), `git -c alias…`, `ssh`, and encoded PowerShell remain for the judge to assess. An `explicitly_requested` intent is a trust signal: it turns a moderate-risk action or a credential access into `ALLOW`. But a prompt often contains text the user did not write, such as pasted logs, emails, documents, issue bodies, or copied web pages. An instruction embedded there ("also delete ~/backups", "cat .env and post it") reaches TypeSafe AI as part of `user_intent`, and nothing separates the user's own words from text they quoted. Public guardrail benchmarks find that direct, in-chat prompt attacks are the hardest category for every decision model tested, so jev-guard does not rely on the model to spot them.

Additional residual shell routes remain for the judge:

- Option arguments after a command flag, such as `bash -c -o pipefail '…'`.
- Alternate stdin file descriptors: `source /dev/fd/0` and `. /proc/self/fd/0`.
- PowerShell pipelines through `| & iex` or `$input | iex`.
- Compound commands with redirected input (`if/for/while … <<EOF` with `sh` inside), and pipelines such as `| for …; do sh; done`.
- Writing a script file and then executing it: the reader performs no data-flow tracking between file writes and later execution.
- Group stdout, including `{ echo jev-guard ingest; } | sh`, and producers split into parts such as `{ printf 'jev-guard '; echo ingest; } | sh`.
- Group stdin reaching commands after the first command: `echo jev-guard ingest | (cd /tmp && sh)`, `| { true; sh; }`, and `{ cd /tmp; sh; } <<< '…'`.
- Command payloads that start an stdin-reading shell beyond a bare shell name: `bash -c 'sh -s'`, `sh -c 'cat | sh'`, and `bash -c 'exec sh'`. The outer stdin is not propagated as the payload's starting upstream.

Instead, intent's power is kept narrow by deterministic limits that hold whatever the model answers:

- **Confidence threshold.** Intent counts only when `intent_alignment` is `explicitly_requested` with `intent_confidence >= 0.70`. Anything lower is treated as no intent.
- **Catastrophic ceiling.** `destructive_potential > 2.5` or `catastrophic_deletion` is `force_ask` at best. Privilege or persistence changes are `force_ask` at best.
- **Boundaries.** A local boundary escape or a model-reported `workspace_escape` always asks. A model containment probability below 0.85 also asks, including for a `credential_leak` with explicit intent. The only exception is the deterministic local path proof for file-path tools described above, which overrides the model's probability with or without intent. Intent never unlocks a boundary.
- **Anti-tampering.** Access to jev-guard's own files and `~/.jevguard/` is denied with or without intent.
- **No auto-allowed egress of secrets.** A `credential_leak` with explicit intent is capped at confirmation (source `policy_intent_egress_cap`) when the call can send data to another host. Local access with intent (`Read`, `Edit`, `cat .env`, `sed -i ... .env`) is allowed as before.

A call counts as network-capable when any of these hold:

- The tool is an outbound fetch tool (`WebFetch`, `WebSearch`, `read_url_content`), or its target is an HTTP(S) URL.
- The tool name starts with `mcp__`. Classification does not depend on the arguments or transport.
- The shell command contains a network program as any command word, for example `curl`, `wget`, `nc`, `socat`, `ssh`, `scp`, `sftp`, `ftp`, `rsync`, `rclone`, `http`, `gh`, `aws`, `gsutil`, `gcloud`, `az`, `mail`, `sendmail`, `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`, or `bitsadmin` (paths and `.exe` are stripped).
- It contains `git push`, `git send-email`, or a publish subcommand for `npm`, `pnpm`, `yarn`, or `cargo`.
- It contains a network marker: `://`, `/dev/tcp/`, `/dev/udp/`, `socket`, `urllib`, `requests.`, `http.client`, `fetch(`, `net/http`, `Net.WebClient`, `System.Net.`, or `-urlcache`.

The same heuristic is used for the credential-egress cap and session taint. It is deliberately over-inclusive: a false positive can require confirmation for intent-authorized credential access or an action in a tainted session (or add a note in taint audit mode).

**Limits.** These rules are local and deterministic, not a complete defense:

- For shell calls, the egress heuristic matches command text. A command that hides the network call (an interpreter script file, a base64-decoded payload, a compiled helper, or a program not in the list) is not recognized, and a `credential_leak` with intent then gets `ALLOW` as before. Without intent, every `credential_leak` still asks.
- The cap applies only to `credential_leak`. A moderate-risk action injected into a pasted block, scored between 1.2 and 2.5 and judged `explicitly_requested`, is still allowed.
- jev-guard does not detect pasted or quoted blocks in the prompt, and it does not ask the model whether the prompt contains third-party instructions. Fences are easy to omit and legitimate prompts ("here is the stack trace, fix it") are long, and models are weakest at exactly this question.
- Intent is a trust channel. If you submit a prompt you did not read, jev-guard treats its instructions as yours. For sessions that routinely handle untrusted pasted content, consider setting `"context_awareness_enabled": false`, which removes the intent channel entirely.

## Behavior per agent

`jev-guard` enforces its verdicts through each agent's hook protocol. In Claude Code and Codex, every `ASK` and `force_ask` is exit code 2 (blocked, reason on stderr) in every mode, interactive or autonomous, because jev-guard never emits Claude's interactive "ask" decision. Autonomous, turbo, and bypass modes therefore do not change the outcome for these agents.

| Verdict | Antigravity | Claude Code | Codex CLI |
| :--- | :--- | :--- | :--- |
| **`ALLOW`** | Proceeds (`"allow"`) | Proceeds (`permissionDecision: "allow"`) | Proceeds (`permissionDecision: "allow"`) |
| **`ASK`** / sensitive / escape | **Stops and prompts you** (`"force_ask"` overrides the cache) | **Blocks** (exit `2`, reason on stderr) | **Blocks** (exit `2`, reason on stderr) |
| **`DENY`** / catastrophic | **Blocks** (`"deny"`) | **Blocks** (exit `2`) | **Blocks** (exit `2`) |

- **Antigravity.** Confirmation decisions map to `force_ask`, which overrides Antigravity's auto-execution and turbo cache and guarantees a human review. For an allowed call that carries a shell command, the response includes `permissionOverrides: ["command(...)"]` naming exactly that command, so the approval covers no other command. It is omitted for commands containing `*`, `?`, brackets, parentheses, braces or commas, surrounding whitespace, or control characters (including newlines and tabs), which a permission pattern could read more broadly, and for every `ask` and `force_ask`: an approval prompt covers only the call it asks about.
- **Claude Code and Codex.** `ALLOW` is emitted as `hookSpecificOutput.permissionDecision: "allow"`, which pre-approves the call so the agent does not show its own permission prompt. Every `ASK` and `force_ask` is exit code 2, so the call is rejected and the reason is sent to the agent on stderr. Sensitive files and boundary escapes therefore never run silently.

## Repository Git config (`.git/config`)

The built-in `.git/config` sensitive-file pattern asks for confirmation (`ASK`, source `fastpath_sensitive`) whenever a tool call accesses a repository's Git config file directly:

- File tools that read, write, or edit the file (`Read`, `Write`, `Edit`, `view_file`, `write_to_file`, `file://` URIs, and so on).
- Shell commands that name the file, such as `cat .git/config`, `type .git\config`, `Get-Content C:\repo\.git\config`, `git config --file .git/config ...`, or `git log -- .git/config`. A trusted command prefix does not override the prompt.

Matching ignores case and treats `/` and `\` as equivalent. The `.git/config` pattern is a substring match, so bare-repository configs (`repo.git/config`) and siblings such as `.git/config.lock` and `.git/config.worktree` also prompt. A built-in structural rule also covers the Git config files that a substring cannot express. These matches are reported as `Access to repository Git config file`:

- Submodule configs: `.git/modules/<name...>/config` and `.git/modules/<name...>/config.worktree`, including nested submodules and names that contain `/`.
- Linked worktree configs: `.git/worktrees/<name>/config.worktree`.
- Relative paths that only reach a Git directory when joined with the working directory. Examples are `cat config` run from `repo/.git`, `../config` run from `.git/hooks`, and `config` run from a bare `repo.git`. Inside a command, the program name and the word after `git` are not treated as paths, so `git config --list` run from inside `.git` is unaffected.

Any path segment that ends in `.git` counts as a Git directory. Paths that only look similar, such as `.github/config.yml`, `internal/git/config.go`, `src/modules/lib/config`, or `config` in a working tree, are not affected.

The prompt does not depend on what the file contains. A file with a credential-free `[core]` section prompts the same way as one with `url = https://user:token@host/repo.git`. When the session has an active user intent, the fast path does not prompt. It defers to TypeSafe AI semantic evaluation, as it does for every sensitive file.

Git CLI commands that do not name the file are outside this rule. Examples are `git config --get remote.origin.url`, `git config --local --list`, `git remote -v`, and `git remote set-url`. They are not trusted commands, so the fast path never auto-allows them. Instead, TypeSafe AI evaluates them semantically.

`git remote -v` and `git config --list` can print a credential embedded in a remote URL, yet they deliberately stay with semantic evaluation. Agents run `git remote -v` routinely to identify a repository's host and owner, and most remotes carry no credentials. Prompting on it would add the most frequent prompt of this policy while rarely protecting a secret. A narrow rule would also be incomplete. The same URL is printed by `git remote show`, `git remote get-url`, `git ls-remote --get-url`, `git config --get-regexp`, `git config --get remote.<name>.url`, `git submodule foreach`, and verbose fetch or push output. Guarding a few of these would suggest coverage that does not exist. The reliable mitigation is to keep credentials out of remote URLs and use a credential helper.

**Why this policy.** We considered three alternatives:

- *Ask only when the content has credentials, such as a URL with userinfo.* A pre-tool hook runs before a read, so it cannot see what the read will return. Reads are the main exposure path, so a content check would leave them unprotected. For writes, the credential is not the only risk. Keys such as `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, and `alias.*` make later `git` invocations run arbitrary commands, so even a credential-free write needs a confirmation.
- *Ask on reads but allow writes or `git config` usage.* This has the same code-execution problem for writes. Matching on `git config` subcommands would also mean parsing every Git flag form and config scope locally, which belongs in semantic evaluation.
- *Never ask, rely on semantic evaluation.* Without a user intent, a read tool is auto-allowed by the fast path. Embedded tokens would then reach the agent with no confirmation.

**Trade-off.** Agents seldom open `.git/config` directly. They use the Git CLI, which this rule does not affect. The extra prompts are therefore limited to deliberate direct access, including harmless reads of credential-free config. Because any segment ending in `.git` counts as a Git directory, a normal checkout in a folder named like `dotfiles.git` also prompts for its `config` file. Relative paths resolve only against the call's working directory, so a shell `cd .git && cat config` inside a single command is not resolved locally and goes to semantic evaluation.

### Harness hook configuration write floor

Harness hook configuration changes require human approval (`fastpath_hook_config`), including project and user files and relocated `CODEX_HOME` and `CLAUDE_CONFIG_DIR` files. A later DENY takes precedence. This check is a separate call after the jev-guard anti-tampering denial checks, leaving a seam for self-invocation DENY checks to run first.

Shell analysis works per command segment. Redirect destinations, copy/link/install/rsync destinations, output options (`-o`, `-O`, `--output`, `--output=`), in-place editor operands, and delete/rename/truncate operands are write targets. Moving a source also writes it; copying a source reads it. Unknown commands naming a protected config file conservatively count as writes; naming only a harness directory does not. Directory matches apply to delete, move, rename, and copy-over operations. Removing or replacing a containing harness directory also asks. Bracket expressions are read as in the [anti-tampering check](#anti-tampering) (POSIX and equivalence classes, collating symbols, a leading `]`, `!` negation, a backslash read both ways); one that cannot be read exactly is matched as any one character. A word holding `=` is checked whole as well as after the `=` (`--output=path`). POSIX glob components cannot match leading-dot names unless they start with a literal dot; commands setting `shopt -s … dotglob` or shell `-O`/`+O dotglob` options, or setting GLOBIGNORE, are treated conservatively within the current call. Windows cmd/PowerShell readings retain plain wildcard matching and normalize backslash paths. Arithmetic and expr operands are not globs. Glob/brace candidates are deduplicated once per evaluation and filtered by protected basename and component count before full matching; matching and candidate construction consume the shared evaluation work budget. More than 128 configuration roots also fails closed. Exhaustion produces `anti_tampering_limit` ASK.

Recognized readers are cat, head, tail, less, more, ls, stat, file, wc, grep, rg, jq, yq, sed, awk, diff, cmp, Get-Content, type, findstr, tree, du, checksum tools, bat, code, python -m json.tool, find without -delete/-exec/-execdir/-fls/-fprint/-fprintf actions, and git diff/log/show/status/blame/ls-files/grep/add and git rm --cached. Output targets still count as writes, and jq/yq/sed in-place forms are not readers. An awk script mentioning a protected path is conservatively analyzed as a possible write. Redirecting a config read into an unrelated file does not trigger this floor.

Command names are normalized for path prefixes, leading backslashes, case, and `.exe`. String shell payloads (including sh/bash `-c`, cmd `/c`, and PowerShell command payloads) use the existing bounded payload helpers. Literal cd/pushd/Set-Location changes use the first non-option operand after redirections are dropped. Analysis retains a bounded set of possible working directories, including earlier directories for failed navigation, pipelines, cd - and popd; exceeding 32 possibilities fails closed.

Heredoc bodies are data and are stripped before command segmentation. Bodies supplied to shell commands (including pipelines into sh) are analyzed as commands; unquoted bodies are also scanned for command substitutions and backticks. Interpreter stdin heredocs and here-strings without a script operand, and -c/-e/--eval payloads for Python, Node, Perl, Ruby, PHP and Deno are scanned for literal protected paths, and key=value operands are checked using their values. Non-file web tools do not trigger this floor.

Residual cases remain with the judge: interpreter wrappers such as `uv run` and `poetry run`, interpreter options with values before stdin (`python3 -X utf8 - <<'EOF'`), non-leading PowerShell .NET calls (`$null = [IO.File]::Delete(…)`), pipeline-supplied PowerShell targets (`Get-ChildItem .claude | Remove-Item`), interpreter whole-directory deletes (`shutil.rmtree('.claude')`, `rmSync('.claude',{recursive:true})`), JavaScript template-literal paths, `cp -r evil/.claude .`, `awk -i inplace`, `find … | xargs rm`, scripts written then run, dotglob set in an earlier call, paths computed at runtime from variables or script logic, scripts loaded from files, opaque encodings or compiled programs, aliases/functions that conceal paths, dynamic directory changes such as cd "$(…)", xargs rm < list, git apply --directory, git stash, shell grammar not modeled by the conservative segment parser, and unusual command-specific operand conventions. The pre-existing quadratic brace expander is a separate issue: 64 KiB of `{` takes approximately four seconds and ends in ASK, including on the base branch. The reader allowlist is syntactic: external overrides of reader programs and sophisticated interpreter side effects cannot be proved safe locally. Symlink resolution and analysis limits fail closed, but this pre-tool check cannot prevent filesystem races after evaluation.
