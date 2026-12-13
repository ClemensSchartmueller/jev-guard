# Configuration

- [Where settings live](#where-settings-live)
- [Example config](#example-config)
- [Settings reference](#settings-reference)
- [Operating modes](#operating-modes)
- [Precedence](#precedence)
- [Project configs and trust](#project-configs-and-trust)
- [Audit log](#audit-log)
- [Recommended `.gitignore` entries](#recommended-gitignore-entries)

## Where settings live

Security settings are read only from `~/.jevguard/.jevguard.json` (on Windows, `%USERPROFILE%\.jevguard\.jevguard.json`). The executable creates this file with enforcing defaults when it is missing and never overwrites an existing file. If creation fails, it reports the error and exits without evaluating the tool call.

The generated file contains `mode`, `timeout_ms`, `fastpath_enabled`, `context_awareness_enabled`, `intent_ttl_minutes`, `antigravity_transcript_intent`, and the full built-in `sensitive_files` and `trusted_commands` lists. Entries in `sensitive_files` and `trusted_commands` are always merged with the built-in defaults, so defaults cannot be removed.

The same directory holds the binary, trust registry, and session data:

```text
~/
└── .jevguard/
    ├── .jevguard.json                    # User-owned security settings
    ├── bin/
    │   └── jev-guard (or jev-guard.exe)  # Executable binary (install.ps1 adds this to User PATH)
    ├── cache/
    │   └── judgments/
    │       ├── <hmac[:2]>/<hmac>.json     # Semantic judgment cache, HMAC-keyed by API key
    │       ├── .invalidated               # Generation and time of the last auth-failure invalidation
    │       ├── .invalidated.lock          # Lock serializing .invalidated updates
    │       ├── .invalidated.fence         # Pre-allocated lock-free fail-closed fence armed in place if .invalidated cannot advance
    │       ├── .commit.lock               # Lock coordinating entry commits with sweep deletions
    │       ├── .sweep                     # Judgment cache sweep coordination lock/stamp
    │       └── .sweep.state               # Multi-pass sweep resume position and live entries counted by expiry
    ├── sessions/
    │   ├── <session-key>/
    │   │   ├── state.json                # Ephemeral, atomic session intent cache
    │   │   ├── session.lock              # Per-session write lock
    │   │   ├── taint.<event-id>          # Taint and abort markers (see security model)
    │   │   └── abort.<event-id>
    │   └── .sweep                        # Cleanup sweep coordination: last run time and resume position
    └── trusted-project-configs.json      # Approved project config digests, if configured
```

`end-turn` and `status` run a cleanup sweep at most once an hour. It removes files left by abandoned sessions: markers and session files older than 48 hours, and lock files idle for 7 days whose session has no file or markers left. It never waits for a lock held by an active session and never fails a hook. Each run is bounded (it reads at most 16384 directory names and inspects at most 1024 entries, makes at most 1024 filesystem calls on at most 128 sessions, reads at most 16 MiB of a session file, keeping larger ones, and stops after about 150 ms, checked before each filesystem call) and resumes where the previous run stopped, starting over from the beginning when that position is out of reach, so a large backlog is cleared over several runs. Only one sweep runs at a time; `.sweep` is never deleted.

Run `jev-guard config show` to see the effective values and where each comes from. Secrets are never printed.

The TypeSafe client connects directly: proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`) are ignored, and no proxy setting is supported. TLS requires version 1.2 or later. On Linux, Android and BSD, trust roots come from fixed system certificate bundle and directory paths (the Go platform defaults), ignoring `SSL_CERT_FILE` and `SSL_CERT_DIR`. On macOS, iOS and Windows, the native platform verifier supplies trust roots. Corporate CAs must be installed in the system trust store; process-local CA overrides are not supported. Other platforms use an empty trust pool and fail TLS verification. Behind a mandatory proxy, evaluations fail safe to `ASK`. `doctor` checks the same direct network path. HTTP/2 is disabled so `GODEBUG=http2debug` cannot log API credentials.

## Example config

```json
{
  "mode": "enforcing",
  "base_url": "https://api.typesafe.ai/v1/systemone",
  "api_key": "your-typesafe-api-key",
  "timeout_ms": 1500,
  "model": "jev-latest",
  "fastpath_enabled": true,
  "context_awareness_enabled": true,
  "intent_ttl_minutes": 30,
  "antigravity_transcript_intent": false,
  "audit_log_path": ".jevguard.log",
  "audit_log_max_bytes": 26214400,
  "sensitive_files": [
    ".env",
    "*.pem",
    "id_rsa"
  ],
  "trusted_commands": [
    "git status",
    "git log"
  ]
}
```

The example explicitly enables rotation at 25 MiB. On Windows, check the folder’s inherited permissions first. Use `-1` for a log that is never rotated, or `0` to turn audit logging off (see [Size limit and rotation](#size-limit-and-rotation)).

Instead of `api_key`, you can supply the key through the environment:

```bash
export TYPESAFE_API_KEY="your-typesafe-api-key"
```

`TYPESAFE_API_KEY` supplies credentials only; environment variables cannot change the mode, endpoint, model, timeout, or any other policy setting.

The endpoint must use HTTPS. HTTP is accepted only for localhost or loopback IPs. The URL must not contain credentials, a query string, or a fragment. API requests do not follow redirects.

## Settings reference

| Setting | Key | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Mode** | `mode` | — | `"enforcing"` | `"enforcing"` or `"audit"` (see [Operating modes](#operating-modes)) |
| **API key** | `api_key` / `typesafe_api_key` | `TYPESAFE_API_KEY` | `""` | TypeSafe AI API key |
| **Base URL** | `base_url` | — | TypeSafe API default | HTTPS endpoint, or loopback HTTP endpoint |
| **Model** | `model` | — | `"jev-latest"` | System One evaluation model: a floating alias or a pinned version (see [Model pinning](#model-pinning)). User config only |
| **Timeout** | `timeout_ms` | — | `1500` | Evaluation HTTP timeout in milliseconds |
| **Fast path** | `fastpath_enabled` | — | `true` | Enable the local sub-millisecond filter |
| **Context awareness** | `context_awareness_enabled` | — | `true` | Enable session intent caching and intent-aware evaluation |
| **Taint mode** | `taint_mode` | — | `audit` | `off`, `audit` or `enforce`: what a session tainted by `WebFetch`, `WebSearch` or MCP output changes (see [Tool-output taint](security-model.md#tool-output-taint)). User config only; an invalid value uses `enforce` |
| **Intent TTL** | `intent_ttl_minutes` | — | `30` | Backstop lifetime of a stored prompt intent in minutes (1–1440); the Claude Code or Codex `Stop` hook normally ends it sooner. Does not apply to Antigravity transcript intent. User config only |
| **Judgment cache** | `judgment_cache_enabled` | — | `true` | Enable the cross-session content-addressed disk cache for validated TypeSafe semantic judgments (`~/.jevguard/cache/judgments/`). Entries are keyed per API key, unused without one, and cleared when TypeSafe rejects the key (HTTP 401/403), even while the cache is disabled, so older entries are not served again on re-enable. User config only |
| **Judgment cache TTL** | `judgment_cache_ttl_seconds` | — | `300` | Lifetime of cached semantic judgments in seconds (1–86400). Lowering this value also caps already-written entries at read time. User config only |
| **Judgment cache max entries** | `judgment_cache_max_entries` | — | `512` | Maximum number of cached judgment files retained by the bounded cache sweep (1–100000). User config only |
| **Judgment cache max bytes** | `judgment_cache_max_bytes` | — | `4194304` | Maximum total disk usage in bytes for cached judgment files (4096–536870912; default 4 MiB). User config only |
| **Antigravity transcript intent** | `antigravity_transcript_intent` | — | `false` | Opt-in. Read Antigravity prompt intent from the conversation transcript at `PreToolUse`, and run the transcript guard for every agent. An agent with shell access can still forge a transcript, so turning this on trusts your agents not to. See [Intent per agent](security-model.md#intent-per-agent). Codex and Claude Code intent do not depend on it. User config only |
| **Audit log** | `audit_log_path` | — | `""` | Destination path for JSONL audit logging. User config only. A relative path is anchored to the user config directory (`~/.jevguard`) when the config loads, never to a workspace or working directory. If that directory is not an absolute path, audit logging is off and `jev-guard doctor` says why |
| **Audit log size limit** | `audit_log_max_bytes` | — | Windows `-1`, otherwise `26214400` (25 MiB) | Size in bytes at which the audit log is rotated to `<log>.1`, replacing the older rotated file, so the log is a rolling window of recent entries. Large or concurrent writes can exceed the threshold (see [Size limit and rotation](#size-limit-and-rotation)). Windows requires a positive value to opt in. A positive value: rotate at that size. A negative value, such as `-1`: no limit, never rotate. `0`: no audit log at all, even when `audit_log_path` is set; `0` is not "no limit". User config only; a value that is not a whole number is a config error and the default applies |
| **Sensitive files** | `sensitive_files` | — | *(built-in defaults)* | User config adds patterns; a trusted project config can only add more |
| **Trusted commands** | `trusted_commands` | — | *(built-in defaults)* | User-owned command prefixes eligible for the fast path. Built-in prefixes accept supported inspection options. User entries merge with the built-in defaults. |
| **MCP policy** | `mcp` | — | *(every MCP call is evaluated)* | Per-server and per-tool rules for MCP calls (see [MCP policy](#mcp-policy)). User config only |

**Invalid values.** If the user config is not valid JSON, it is ignored entirely and the enforcing built-in defaults apply. An invalid `mode` or `base_url` is ignored and also forces `mode` to `enforcing` as a safe fallback. An out-of-range `intent_ttl_minutes` (must be 1–1440) is ignored and the default `30` is used. Out-of-range `judgment_cache_ttl_seconds` (1–86400), `judgment_cache_max_entries` (1–100000), or `judgment_cache_max_bytes` (4096–536870912) values are ignored and fall back to their defaults (`300`, `512`, and `4194304`). An `antigravity_transcript_intent` that is not `true` or `false` means off. An invalid `mcp` value never loosens MCP policy (see [MCP policy](#mcp-policy)). Problems are printed to stderr as `jev-guard: ...` diagnostics and reported by `jev-guard doctor`.

### Model pinning

The default `model` is `jev-latest`, a floating alias: TypeSafe moves it to newer Jev versions, so a jev-guard install that is rarely upgraded keeps working when an older version is retired. `jev-preview` is also a floating alias. Any other name, such as `jev-1.14.0`, pins that version:

```json
{
  "model": "jev-1.14.0"
}
```

A pinned version tells you which model version was asked to evaluate each call (provenance). TypeSafe retires old versions after a deprecation window. Once a pinned version is retired, every call the fast path cannot decide fails safe to confirmation until you change `model`. Run `jev-guard doctor` after pinning and from time to time: it labels the model as floating or pinned and checks it against TypeSafe's model listing. That listing currently names aliases only, so a pinned version it does not list is reported as `[WARN]` (not verified) rather than `[FAIL]` (see [Setup and diagnostics](cli.md#setup-and-diagnostics)).

`model` can be set only in the user config. No environment variable sets it, and project configs, trusted or not, cannot change it.

### MCP policy

The `mcp` object sets what happens to MCP tool and resource calls from Claude Code, Codex and Antigravity:

```json
{
  "mcp": {
    "default": "evaluate",
    "servers": {
      "github": {
        "default": "ask",
        "tools": {
          "list_issues": "allow",
          "get_issue": "allow",
          "delete_repository": "deny"
        }
      },
      "docs": {
        "tools": { "list_resources": "allow", "read_resource": "evaluate" }
      }
    },
    "raw_tools": {
      "mcp_github_delete_repository": "deny"
    }
  }
}
```

| Key | Accepted values | Meaning |
| :--- | :--- | :--- |
| `mcp.default` | `evaluate` (default), `ask`, `deny` | Any MCP call no other rule covers. `allow` is rejected. |
| `mcp.servers.<server>.default` | `evaluate`, `allow`, `ask`, `deny` | Calls to that server without a matching tool or resource rule. If omitted, `mcp.default` applies. |
| `mcp.servers.<server>.tools.<tool>` | `evaluate`, `allow`, `ask`, `deny` | One callable tool or Antigravity resource operation of that server. `list_resources` and `read_resource` select resource operations. On a callable tool with either name, the rule applies only if it tightens the server or global fallback. |
| `mcp.raw_tools.<raw_tool_name>` | `ask`, `deny` | A tool name exactly as the harness sends it, such as `mcp__github__delete_repository` or Antigravity's `mcp_github_delete_repository`. `allow` is rejected. |

- `evaluate` sends the call through the usual checks and the judge. `ask` requires your confirmation, and `deny` blocks the call. Both are decided without the judge. `allow` lets the call proceed without the judge, with the limits described below.
- Server, tool and raw tool names match case-insensitively and exactly. Globs and prefixes are not supported, so `list_issues` does not cover `list_issues_all`.
- The matching tool or resource rule takes precedence over the server's `default`, followed by `mcp.default`.
- A call matches `mcp.servers` only when the harness verified which server and tool it is (see [MCP calls](security-model.md#mcp-calls)). A call whose identity is not verified gets `mcp.default` and any matching `mcp.raw_tools` rule, never a server or tool rule, so it is never allowed by a rule.
- An `mcp.raw_tools` rule applies to every MCP call with that raw name. It can only make the result stricter: it replaces the server rule when it is stricter.
- Repeated keys and names that differ only in letter case are merged with a diagnostic. When the same rule is specified more than once, the strictest action applies in the order `deny`, `ask`, `evaluate`, `allow`.

**What `allow` does.** `allow` is for MCP servers you trust. Do not put untrusted or arbitrary servers on `allow`; leave them on `evaluate` so the judge sees each call. An `allow` rule never overrides jev-guard's own checks. Anti-tampering, sensitive files, workspace boundary and argument-limit checks run first, and an `allow` rule cannot weaken their `ASK` or `DENY`. A `deny` rule still overrides their `ASK`. After those checks pass, `allow` skips the judge only if the call's arguments pass a strict check for plain text and plain `https` URLs (see [MCP calls](security-model.md#mcp-calls)). That check is a best-effort syntactic guard, not a proof that the call is safe. Other calls under an `allow` rule go to the judge, as under `evaluate`. In `taint_mode: enforce`, a call allowed by a rule still asks while the session is tainted, because every MCP call counts as network egress. For Claude Code and Codex, an allowed MCP call gets no output from jev-guard, so the harness's own permission rules still apply.

Eligibility also depends on the harness.

- **Claude Code.** The hook must report an exact `mcp_server.source` of `"user"` for the verified server. Claude Code v2.1.274 and later reports this field. `claude mcp add` defaults to local scope, so add trusted servers with `claude mcp add --scope user` for a matching `allow` rule to skip the judge. Calls from other scopes, including the default local scope, go to the judge when they match an `allow` rule and pass the floor checks. [Claude Code PreToolUse input](https://code.claude.com/docs/en/hooks#pretooluse-input), [Claude Code MCP scopes](https://code.claude.com/docs/en/mcp#local-scope)
- **Codex.** MCP hooks identify the server by name and provide no configuration provenance. Trusted projects can define servers in `.codex/config.toml`. To skip the judge, Jev Guard checks those files from the call's working directory to the enclosing Git root, or to the session workspace outside Git. A definition of `mcp_servers`, an unreadable file or TOML outside the supported simple subset sends the call to the judge. Use `allow` only when you trust the server registered under that name and the configuration that selects it. [Codex hooks](https://learn.chatgpt.com/docs/hooks#pretooluse), [Codex MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli#configure-with-configtoml), [Codex project configuration](https://learn.chatgpt.com/docs/config-file/config-advanced#project-config-files-codexconfigtoml)
- **Antigravity CLI.** Its MCP hooks identify the server by name and provide no configuration provenance. Servers can come from `~/.gemini/config/mcp_config.json`, `<workspace>/.agents/mcp_config.json` or enabled plugins. Jev Guard checks each workspace root and the directories between the call's working directory and its workspace roots. Any `.agents/mcp_config.json` in that range sends the call to the judge, regardless of its contents. The same applies if Jev Guard cannot confirm the file is absent, including when `.agents` is a symlink. Use `allow` only when you trust the server registered under that name and the configuration that selects it. [Antigravity MCP configuration](https://antigravity.google/docs/mcp/#global-and-workspace-server-configs)

Claude Code and Codex calls with absent or null `tool_input` go to the judge under an `allow` rule. An empty object is valid for tools that take no arguments. Run `jev-guard eval --explain` with the hook payload or check the `mcp_policy` field in the audit log to see why a matching `allow` rule did not skip the judge.

**Invalid values.** An explicit empty string, `null`, or unsupported action is treated as `ask`. Omit a default field to inherit the next applicable default. An unreadable policy, including `mcp: null`, an unknown key, or a value with the wrong JSON type, sets the MCP policy to `ask` for all calls. Each problem is printed as a `jev-guard: ...` diagnostic. The rest of the user config still applies.

`mcp` can be set only in the user config. Project configs, trusted or not, cannot set or change it.

## Operating modes

- **`enforcing`** (default) actively gates tool calls.
  - Catastrophic operations or security violations are blocked (`DENY`; exit code 2 in Claude Code, a JSON deny with exit code 0 in Codex).
  - Sensitive file access, boundary escapes, and moderate-risk operations are escalated:
    - **Antigravity**: emits `"force_ask"`, which guarantees an approval prompt even in Turbo mode.
    - **Claude Code**: exit with **code 2** (blocked, reason on stderr). **Codex**: a JSON `permissionDecision: "deny"` reply with exit code 0. Both block, so bypass flags (`--dangerously-skip-permissions`, `--yolo`, headless `-p`) cannot run unconfirmed actions.
  - Safe, contained operations are allowed (`ALLOW` / exit code 0).
- Per-agent responses to each verdict are listed in the [behavior per agent table](security-model.md#behavior-per-agent).
- **`audit`** is a dry run for trying `jev-guard` without interrupting your agents.
  - Every call goes through the fast path and TypeSafe AI as usual. Results are written to the audit log only if `audit_log_path` is set.
  - Every `DENY`, `ASK`, and `force_ask` is converted to `ALLOW`, including session holds and anti-tampering denials. The log keeps the original verdict in `decision`, records `"applied_decision": "allow"` and prefixes the reason with `[AUDIT-MODE: <decision>]`.

Set `mode` to `audit` only when you intend blocking results to become `ALLOW`.

## Precedence

1. **User config** (`~/.jevguard/.jevguard.json`) owns policy and endpoint settings.
2. **Credential environment variable** (`TYPESAFE_API_KEY`) supplies the API key and, when set, overrides `api_key` in the user config.
3. **Trusted project config** can add `sensitive_files`, only when its path and exact SHA-256 digest match a record in the user trust registry (see [Project configs and trust](#project-configs-and-trust)).
4. **Built-in defaults** include `mode: "enforcing"`, `timeout_ms: 1500`, `fastpath_enabled: true`, `context_awareness_enabled: true`, `intent_ttl_minutes: 30`, `judgment_cache_enabled: true`, `judgment_cache_ttl_seconds: 300`, `judgment_cache_max_entries: 512`, `judgment_cache_max_bytes: 4194304`, `antigravity_transcript_intent: false`, standard sensitive file patterns, and read commands.

## Project configs and trust

Repository files named `.jevguard.json` or `jevguard.json` are ignored until you explicitly trust their exact contents. Even then, only additive `sensitive_files` entries are applied. Project values for `mode`, `base_url`, API keys, `model`, `fastpath_enabled`, `context_awareness_enabled`, `taint_mode`, `judgment_cache_enabled`, `judgment_cache_ttl_seconds`, `judgment_cache_max_entries`, `judgment_cache_max_bytes`, `trusted_commands`, and `mcp` are ignored. See [`.jevguard.json.example`](../.jevguard.json.example).

**Discovery.** Discovery checks the tool call's working directory and walks up to the nearest declared workspace root, inclusive. It also checks declared workspace roots directly. If no workspace root contains the working directory, discovery is bounded by the nearest `.git` directory or file; without one, it checks only the candidate directory. When a hook payload has neither a working directory nor workspace roots, the process working directory is the fallback and uses the same bounds. Target file directories are never used for config discovery.

**Trusting a file.**

```text
jev-guard config show
jev-guard config trust .jevguard.json
jev-guard config untrust .jevguard.json
```

`config trust` prints the file's path, root, SHA-256 digest, supported settings, and the registry entry to review. It does not grant trust. To approve it, add that entry to `~/.jevguard/trusted-project-configs.json` yourself:

```json
{
  "version": 1,
  "entries": [
    {
      "project_root": "/path/to/project",
      "config_path": "/path/to/project/.jevguard.json",
      "sha256": "digest-printed-by-config-trust",
      "canonical": true
    }
  ]
}
```

The digest is checked on every invocation, so editing or replacing the config requires a new reviewed record. `config untrust` identifies the registry entry to remove.

**Canonical records.** `config trust` proposes the config under its symlink-resolved directory and marks the record `"canonical": true`. A canonical record applies to a config file only when, at the time of the check:

- its `config_path` and `project_root` are reached from the filesystem root without any symlink or Windows junction (or other reparse point), and
- the file and directory reached that way are the same file and directory (by file identity) as the config being checked, and the digest matches. The config being checked is read and hashed from a file opened relative to the checked directory's handle (see below), so its directory identity is the one the hashed bytes were actually found in, and the checked spelling must still name that directory after the read. That last check runs only when a canonical record is looked up, under the same deadline as the other lookups (see **Unreachable entries**).

This holds whether or not the checked spelling is the recorded one. So a project approved once is trusted whether it is reached through a symlinked checkout, macOS `/var` or `/private/var`, a case variant, or a Windows 8.3 short name such as `RUNNER~1`. If a directory on the recorded path is later replaced by a symlink or junction, even one pointing at byte-identical config, the record stops applying everywhere. A hard link to the config in another directory is not trusted either. Renaming a real directory into the recorded path is not detected: the record names a location, and whatever real directory is at that location with the approved digest is trusted.

`config trust` checks its proposal the same way before printing it. If it cannot, it prints a record without `canonical` for the exact path given, and says why. This happens on platforms without pinned lookups (see below), when the real directory cannot be resolved or opened, for example on a Windows `subst` or mapped drive, or when the check does not finish in time.

**Pinned lookups.** The checks open each path step by step and compare identities read from the open handles, so a path swapped for a link between two steps cannot redirect a check. The checked spelling may go through links, so its directory is opened following them; what matters is that the config file whose bytes are hashed is bound to that directory handle:

- **Linux and FreeBSD** open the recorded path one component at a time from `/`, each relative to the handle of its parent with `O_NOFOLLOW`, then open the config file relative to the final directory handle. The checked config is read from a file opened relative to the checked directory's handle (`openat`, `O_NOFOLLOW`).
- **macOS** opens the recorded directory with `O_NOFOLLOW_ANY`, which fails if any component of the path is a symlink, and opens the config file relative to that directory handle with `openat` and `O_NOFOLLOW`. The checked config is likewise read from a file opened relative to the checked directory's handle. Go 1.23 does not export `openat` on macOS; jev-guard uses the standard library's own `openat` wrapper, which the `syscall` package exposes for linking, without cgo or extra modules. Directories are opened for reading because macOS has no `O_PATH`, so a directory on either path without read permission makes canonical records fail closed.
- **Windows** opens the recorded directory with `FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse points, and requires the final path that Windows reports for the open handle to equal the recorded `project_root` exactly, including case. A junction, symlink, `subst` drive, mapped drive, or 8.3 short name in a canonical record therefore never matches. Case is not ignored because directories can be case-sensitive (per directory, as used by WSL), where names that differ only in case are different directories; `config trust` proposes the directory exactly as Windows reports its final path, so the records it prints match. The config file is then opened relative to the held directory handle (`NtCreateFile` with a root directory handle, loaded from `ntdll.dll` without cgo or extra modules) with `FILE_OPEN_REPARSE_POINT`, and reparse points are rejected. The checked config is likewise read from a file opened relative to the checked directory's handle. Handles are held without delete sharing, so they cannot be renamed while held.
- **Other platforms** cannot pin lookups. Canonical records never apply there, and `config trust` proposes records without `canonical`.

**Records without `canonical`.** Records written by earlier versions, and records that `config trust` proposes when it cannot verify a canonical one, apply only to the exact path they name, with no filesystem checks. This keeps existing approvals working instantly, but it is a compatibility exception with a weaker binding: such a record is bound to a path string, not to a directory. If a directory on that path is renamed away and replaced by a symlink or junction to another directory with byte-identical config, the record still applies there, as it did in earlier versions. Run `config trust` again and replace such records with the canonical record it prints; `doctor` notes when a config is trusted only through a record without `canonical`. A record without `canonical` never extends to other spellings, even if its path contains no link.

A registry with canonical records stays readable by earlier versions, which ignore the `canonical` field and honor the record for its exact path only.

**Revoking.** `config untrust` lists every registry entry that applies to the config file under any spelling and digest, marking canonical ones; remove all of them to revoke trust. `config untrust` and `doctor` also name entries for another spelling of the same file that do not apply to the current one, and why.

**Unreachable entries.** Canonical records and the check for other spellings open the paths in registry entries, and canonical records also check the checked spelling again after the config was read. If an entry or the checked spelling is unreachable, for example on a stale network mount, the lookup gives up after a short deadline. Records without `canonical` that name the checked path exactly are still honored, but canonical records are treated as not applying, so the config stays untrusted rather than blocking the hook. `config untrust` and `doctor` say when the check was incomplete. The hook path never resolves symlinks to build a proposal; only `config trust` does, under the same deadline.

**Why the CLI does not write approvals.** A confirmation typed into an agent-controlled shell would not prove that you reviewed it. This design assumes the agent process cannot write the user config or `~/.jevguard/trusted-project-configs.json`. If an agent can run arbitrary commands with the same filesystem access as you, approval text and file ownership alone cannot enforce that boundary; protect those files with an OS or product-level permission boundary outside the agent's writable paths.

## Audit log

When `audit_log_path` is set, every tool evaluation produces a JSONL entry:

```json
{
  "timestamp": "2026-09-18T12:00:00Z",
  "tool_name": "run_command",
  "command": "git diff .env",
  "target_path": "",
  "decision": "force_ask",
  "reason": "Access to sensitive file or credential pattern: .env",
  "source": "fastpath_sensitive",
  "confidence": 1.0,
  "harness": "antigravity",
  "session_id": "ed0c3df8-228b-4f75-b2e0-a5fedf68db62",
  "turn_id": "3",
  "hook_event": "PreToolUse",
  "cwd": "/home/user/work",
  "mode": "enforcing",
  "duration_ms": 0.412
}
```

| Field | Meaning |
|---|---|
| `timestamp` | When the entry was written, UTC, RFC 3339. |
| `tool_name` | The tool the agent called. |
| `command` | The shell command, when the call has one. |
| `target_path` | The file or URL the call acts on, when it has one. |
| `decision` | The verdict before audit mode is applied (`allow`, `ask`, `force_ask` or `deny`). |
| `reason` | Why. In `audit` mode a converted verdict's reason starts with `[AUDIT-MODE: <original decision>]`. |
| `source` | The stage that decided, for example `fastpath_sensitive`, `fastpath_tampering`, `session_aborted` or a `policy_jev_*` source. |
| `confidence` | The confidence of the deciding stage, from 0 to 1. |
| `taint` | What a tainted session changed or would change; see below. |
| `model` | The TypeSafe model that answered; see below. |
| `mcp_server`, `mcp_tool` | The verified MCP server and tool; see below. |
| `mcp_policy` | An MCP policy rule that matched without deciding the call; see below. |
| `harness` | The agent that sent the call: `claude-code`, `codex` or `antigravity`. |
| `session_id` | The session (Claude Code, Codex) or conversation (Antigravity) id from the hook payload. |
| `turn_id` | The turn within the session: Codex's `turn_id` or Antigravity's `invocationNum`. Claude Code sends no turn, so its entries have none. |
| `hook_event` | The hook event that ran, such as `PreToolUse`. Two identical entries with the same `hook_event` usually mean the hook is registered twice, for example at user and project scope. |
| `cwd` | The directory the call runs in, as the payload or the tool's own `Cwd`/`workdir` argument gives it. |
| `mode` | The operating mode: `enforcing` or `audit`. |
| `applied_decision` | The reply prepared for the harness when it differs from the evaluator verdict in `decision`. Only audit-mode conversions add this field, with the value `allow`. |
| `duration_ms` | Milliseconds from the moment the hook payload has been read and parsed to the verdict, with microsecond precision. It includes loading the user and project config and the TypeSafe round trip, and excludes process start-up and reading the payload. |

The fields from `timestamp` to `mcp_policy` keep their names and order. The newer fields follow them. `command`, `target_path` and every field after `confidence` are omitted when they have no value.

If the deadline expires during configuration loading or anti-tampering checks, Antigravity receives a denial even if the call would otherwise be allowed. A completed denial also survives a timeout during audit logging. The worker writes the audit entry before the supervisor checks the deadline and sends the reply. A timeout can therefore produce a fallback even when the log records an intended `allow`. The log cannot confirm delivery.

A session hold (an abort/stop signal, or session state that cannot be read) and an anti-tampering denial stop the call before the other stages run. In audit mode a hold can log `"decision": "force_ask"` and a denial can log `"decision": "deny"`. Both include `"applied_decision": "allow"`.

`session_id` and `cwd` identify your sessions and projects. Each is written when available and omitted otherwise.

While a session is tainted by untrusted tool output, entries for decisions that `taint_mode` checks also carry a `taint` field, for example `"taint": "audit: enforce would ask (network egress); session tainted by WebFetch at 2026-09-18T11:59:30Z"`. In `audit` taint mode this field is the only record, so set `audit_log_path` if you want to measure the effect. See [Tool-output taint](security-model.md#tool-output-taint).

On Unix, the log is created with mode `0600`, and missing parent directories with mode `0700`; directories that already exist keep their permissions. On Linux and macOS the writer tries to remove permissions wider than `0600` before appending. If the mode change fails, the entry is not written. Read-only `doctor` cannot verify that this repair will succeed. The log path itself is never followed: if it is a symbolic link, a Windows junction or other reparse point, a directory, or any other non-regular file, nothing is written and the hook prints a warning. `jev-guard doctor` checks the log against the same rules without opening it for writing or changing it and reports such a target as `[FAIL]`. On Unix it warns about permissions wider than `0600` and reports a failure if the caller lacks ownership needed to restrict them. On Windows it checks the read-only attribute and does not check ACLs.

Entries for MCP calls whose server and tool identity is verified also have `"mcp_server"` and `"mcp_tool"` (see [MCP calls](security-model.md#mcp-calls)); unverified MCP calls are recorded by `tool_name` only. A call decided by an [MCP policy](#mcp-policy) rule has the source `mcp_policy_allow`, `mcp_policy_ask` or `mcp_policy_deny`, and its reason names the rule. When an `allow` rule matched but the call went to the judge, the entry has an `mcp_policy` field with the rule and the reason, for example `"mcp_policy": "allow rule mcp.servers.github.default matched; not eligible to skip the judge: ..."`.

When TypeSafe answered the call, the entry also has `"model"`: the model id exactly as TypeSafe reported it (an id outside letters, digits and `._:/-`, or longer than 64 characters, is recorded as `invalid`). TypeSafe documents this as the versioned id that answered, for example a specific Jev version behind `jev-latest`, so comparing entries shows when the version behind a floating alias changed. jev-guard records the reported value as is and does not verify it; pin a version (see [Model pinning](#model-pinning)) to fix which version is requested. Fast-path and fail-safe entries have no `model`.

If the log or a required rotation sibling resolves to the active user configuration or project trust registry, logging is disabled. Choose a dedicated destination before running the first upgraded hook.

### Size limit and rotation

Windows leaves rotation off until you set a positive limit. This prevents an upgrade from replacing a private file with one that inherits broader folder permissions. Other platforms default to 25 MiB. When rotation is enabled and a write finds the log at or over `audit_log_max_bytes`, the log is renamed to `<log>.1` and a fresh log is started. An older `<log>.1` is replaced. There is one rotated file, no compression and no age-based trimming.

`audit_log_max_bytes` takes a whole number of bytes:

| Value | Effect |
| :--- | :--- |
| unset | Windows keeps appending without a limit. Other platforms use 25 MiB (`26214400`). |
| positive, such as `10485760` | The log is rotated at that size. |
| negative, such as `-1` | No limit: the log is never rotated and grows without bound. |
| `0` | No audit log at all. Nothing is written, even when `audit_log_path` is set, and `jev-guard doctor` reports `Audit log: off (user config sets audit_log_max_bytes to 0)`. |

Anything else, such as `1.5` or `"10MB"`, is a user config error: `jev-guard doctor` reports it and the default limit applies.

**Disk use depends on write size and rotation success.** When rotation succeeds and entries are small compared with the threshold, the live log and `<log>.1` together can use about twice the threshold just before rotation (about 50 MiB at 25 MiB). Large entries or concurrent writes can push usage higher. If rotation keeps failing, the log can grow without bound.

**With a limit, the log is a rolling window, not a complete record.** The log and `<log>.1` together hold roughly the most recent one to two limits of entries (25 to 50 MiB with a 25 MiB limit), and a burst of tool calls can push older entries out. If you need every entry, for example as evidence, set `"audit_log_max_bytes": -1`: the log is then never rotated and grows without bound, so trim or archive it yourself. Do not use `0` for this: `0` turns the audit log off.

The limit is read from the user config only. A project config cannot change or lift the limit on your log, or turn the log off, just as it cannot set `audit_log_path`; the key is ignored there.

Rotation keeps whole entries and never rewrites a file in place:

- Several hook processes can write at once. A rotation is serialised by a lock on the sibling file `<log>.lock` (`flock` on Linux and macOS, `LockFileEx` on Windows). A process that finds the lock held skips rotation rather than waiting, and the process holding it checks the size again before renaming, so a log is never rotated twice. A process that opened the log just before a rotation may still write its entry into `<log>.1`.
- If a concurrent rotation removes the file during an append, the writer retries in the live log. A collector following both an open, unlinked file and the live path can see the same entry twice. Readers reopening the files by name see only the retry.
- If rotation fails, for example because another program holds the log open on Windows without sharing delete access, the hook warns and attempts to write through the original handle. If that write also fails, the entry is lost and the hook reports the write failure. The next write tries again. Rotation does not change the evaluator’s verdict, but time spent rotating counts toward the hook deadline and can trigger a fallback.
- On Unix and Windows, rotation uses one directory handle for the lock, file checks, rename and fresh log. Unix rotation requires read access to that directory, which `doctor` checks when a positive limit applies. Use a trusted directory because other writers can still change its entries.
- On Windows, ordinary filenames that differ only by trailing dots or spaces share the same live log, rotation lock and backup. Extended paths keep their literal names.
- Anti-tampering checks cover the configured live path, its backup and lock, including resolved aliases. Keep the directory private even when the log is outside the account state directory.
- Reserve `<log>.1` and `<log>.lock` exclusively for this log. Stop hooks using the old path before reassigning these names. An old hook can overwrite a new log at `<log>.1`.
- On Windows, restrict the folder’s inherited permissions before enabling rotation. A fresh log inherits the folder’s ACL and can be readable by users who could not read the previous log.
- If the write completes but its final check or close fails, the hook warns that delivery is unconfirmed. The entry may already be readable, so retrying can duplicate it.
- Rotation checks for cancellation just before the rename. If the hook process exits after that check, it can replace the prior generation and stop before writing the current entry or restoring the live path. The next hook can recreate the live file, but cannot recover expired history or an unwritten entry.
- The rename replaces any previous `<log>.1` before the fresh log opens. If that open fails, the warning reports any discarded generation. The hook attempts to write through the original handle. Linux, macOS and Windows attempt to restore the live name without overwriting a concurrent writer. On the BSDs the entry stays in `<log>.1`. If the live path stays absent, later entries can be lost until creation succeeds.
- On Windows, an ACL can allow appending to the log but deny the delete or rename that rotation needs. Every hook then warns `audit log <log> not rotated: ...` and the log grows past `audit_log_max_bytes`. `jev-guard doctor` is read-only and checks only the read-only attribute, so it cannot detect such an ACL. It warns that directory creation permissions, append access to an existing log and rotation lock write access are unverified. To fix it, grant delete rights on the log's folder, or set `"audit_log_max_bytes": -1` (no limit).
- `<log>.1` and `<log>.lock` get the same protections as the log: mode `0600` on Unix and never followed if they are a link. If anything but a regular file sits at `<log>.1` (a symbolic link, a junction, a directory) or at `<log>.lock`, rotation is refused and `jev-guard doctor` reports it as `[FAIL]`. `<log>.lock` is empty and stays in place.

`jev-guard doctor` shows the limit in effect, where it comes from (built-in default or user config), and the current size of an existing log. It reports the size of an existing regular `<log>.1` only when the limit is positive and the platform supports rotation. Read-only checks cannot confirm rename or retention. For example, an append-only file on Linux can accept entries while refusing rotation. With a negative value it says there is no limit and the log is never rotated, and it does not check `<log>.1` or `<log>.lock`, since nothing uses them. On a platform other than Linux, macOS, the BSDs or Windows, where rotation is not supported, it warns that the limit does not apply and the log grows without bound.

## Recommended `.gitignore` entries

Keep local audit logs out of your repository:

```gitignore
.jevguard.log
.jevguard.log.*
*.jevguard.log
*.jevguard.log.*
```
