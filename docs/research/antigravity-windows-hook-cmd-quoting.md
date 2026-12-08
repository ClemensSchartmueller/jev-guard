# Antigravity on Windows: `cmd.exe` Hook Command Quoting

**Date:** 2026-12-08
**Issue:** [#143](https://github.com/ClemensSchartmueller/jev-guard/issues/143)
**Prior research:** [`docs/research/codex-antigravity-hook-exec-form.md`](https://github.com/ClemensSchartmueller/jev-guard/blob/research/codex-antigravity-hook-exec-form/docs/research/codex-antigravity-hook-exec-form.md) (checked `agy` 1.5.14 on Linux; left Windows `cmd /c` quoting unverified)

## Short Answer

**Yes — Antigravity on Windows passes a quoted hook command path to `cmd.exe` intact.**

Disassembly of the official Windows Antigravity CLI binary (`cli_windows_x64.exe`, version `1.5.26`, downloaded via the official `antigravity.google/cli/install.ps1` manifest) shows that Antigravity does **not** use Go's default `exec.Command("cmd", "/c", command)` argument escaping. Instead, `google3/devtools/oneharness/hooks/hookexec/hookexec.newShellCommand` sets `cmd.SysProcAttr.CmdLine` directly to:

```go
cmd := exec.CommandContext(ctx, "cmd")
cmd.SysProcAttr = &syscall.SysProcAttr{
    CmdLine: `cmd /s /c "` + command + `"`,
}
cmd.WaitDelay = time.Second
```

Because Go's `syscall.StartProcess` passes a non-empty `SysProcAttr.CmdLine` verbatim to Windows `CreateProcessW` (bypassing `syscall.EscapeArg`) and `cmd.exe /s /c` unconditionally strips only the single outer pair of quotes added by `newShellCommand`, the hook command string — including a double-quoted executable path with spaces such as `"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" --antigravity-hook` — reaches `cmd.exe`'s command parser unchanged.

**Recommendation:**
- **`jev-guard init` (`pkg/cli/init.go`):** No functional change needed. Its current Windows strategy (plain unquoted path -> 8.3 short directory path -> double-quoted path) already produces commands that start reliably under `cmd /s /c "<command>"`. Only the comment in `pkg/cli/init.go` and the note in `docs/hooks.md` need updating.
- **`jev-guard doctor` (`pkg/cli/doctor.go`):** Remove the `[WARN]` case for double-quoted Antigravity commands on Windows (`pkg/cli/doctor.go:300-301`) and update its test (`pkg/cli/hook_shell_test.go:114-115`).
- **Launch test (`pkg/cli/hook_launch_test.go`):** Update `harnessLaunches` for `antigravity` on Windows to launch via `SysProcAttr.CmdLine = "cmd /s /c \"" + command + "\""` (matching Antigravity's actual binary) rather than `exec.Command("cmd", "/c", command)`, and cover the quoted-path fallback in Windows CI.

---

## 1. Current `jev-guard` Behavior on `main`

Inspected at `main` (`e0e8ed3`), following PR #139 (`7ac29ff`, `e1905d7`):

- **`pkg/cli/init.go:191-220` (`quoteHookExecutableForOS`)**: On Windows for `antigravity`, `init` formats the executable as:
  1. Unquoted if it matches `^[A-Za-z]:\\[A-Za-z0-9._~\\-]+$` (`plainWindowsPath`).
  2. Unquoted with the directory replaced by its 8.3 short name (`GetShortPathNameW`) if the volume has one and the resulting path is plain.
  3. Otherwise double-quoted (`"` + exe + `"`), rejecting any path containing `%`, `!`, `$`, `` ` ``, `^`, or `"`.
  The PreToolUse hook written for Antigravity is `<quoted-exe> --antigravity-hook` (`pkg/cli/init.go:317-320`).
- **`pkg/cli/hook_shell.go:52-83,144-169`**: `hookShellFor` maps `antigravity` on Windows to `shellCmd` (`cmd.exe`), and `cmdExecutable` parses the first word with `%VAR%` expansion and double-quote grouping.
- **`pkg/cli/doctor.go:300-301`**: `checkHookLaunch` emits a warning whenever an Antigravity hook on Windows starts with `"`:
  ```go
  case agent == "antigravity" && sh == shellCmd && strings.HasPrefix(strings.TrimSpace(command), `"`):
      return doctorWarn, fmt.Sprintf("command %s is quoted, and it is unverified that Antigravity passes a quoted path to cmd.exe intact; install jev-guard in a path without spaces", resolved)
  ```
- **`pkg/cli/hook_launch_test.go:258-261`**: `harnessLaunches` currently simulates Antigravity on Windows with `exec.Command("cmd", "/c", command)`, noting *"How it quotes the command there is unknown, so this uses Go's default argument quoting, the stricter case."*
- **`docs/hooks.md:178`**: Documents that Antigravity's Windows quoting is unknown and that `doctor` warns about the double-quoted fallback.

---

## 2. Primary Source Evidence

### 2.1 Official Antigravity Documentation

- **Public docs** (`https://antigravity.google/docs/hooks.md`, fetched 2026-12-08): Lists `type` (only `"command"`), `command` ("Required. The shell command to execute."), and `timeout`. Does not mention Windows, `cmd.exe`, or quoting rules.
- **Bundled CLI docs** (`agy-customizations/docs/hooks.md`, lines 129–131, shipped with local `agy` `1.5.25`):
  > **`command`** (string, required): The shell command to execute (run via `sh -c` on Unix, `cmd /c` on Windows). `~` is expanded to the home directory. The working directory is set to the directory containing `hooks.json`.

Neither document specifies whether Antigravity uses `SysProcAttr.CmdLine` or `/s`.

### 2.2 Official Windows Antigravity Binary (`cli_windows_x64.exe` v1.5.26)

#### Provenance and Integrity

1. Official Windows installer script: `https://antigravity.google/cli/install.ps1` (fetched 2026-12-08), which fetches the release manifest from:
   `https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/windows_amd64.json`
2. Manifest response (2026-12-08):
   - `version`: `"1.5.26"`
   - `url`: `https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.26-5842117080252416/windows-x64/cli_windows_x64.exe`
   - `sha512`: `9cfbf2253b0f7dd4d9bf8b9e8cef9f7d3b62726a567bc7af151baa85616130b8c8673dbe8a3e45119eecd69978ba2ef98a4bec84d1286b088b9ac3f72cc99745`
3. Downloaded binary: PE32+ x86-64 Windows executable (270 MiB), verified SHA-512 matches the manifest. Embedded Go toolchain string: `go1.28-20261102-RC01`.

#### Call Chain Verified via `.gopclntab` and `objdump -d`

In `cli_windows_x64.exe` (PE ImageBase `0x140000000`, `.text` VA `0x140001000`):

1. `google3/third_party/jetski/cortex/customization/hooks/jsonhook/jsonhook.runCommandHook` (`0x141bfa820`, 2656 B) resolves the command runner (`resolveCommandRunner`) and invokes `jsonhook.(*LocalCommandRunner).Run`.
2. `google3/third_party/jetski/cortex/customization/hooks/jsonhook/jsonhook.(*LocalCommandRunner).Run` (`0x141bfb300`, 1792 B) builds plugin env vars (`PLUGIN_ROOT`, `PLUGIN_DATA`) and calls (`0x141bfb490`) `google3/devtools/oneharness/hooks/hookexec/hookexec.(*LocalCommandRunner).Run` (`0x141bc8d60`, 5440 B).
3. `hookexec.(*LocalCommandRunner).Run` executes in order:
   - `strings.TrimSpace` (`0x141bc8de0`)
   - `hookexec.ExpandLeadingTilde` (`0x141bc8e00`, `0x141bc8e25`) — verified at `0x141bca2a0..0x141bca320` to only expand strings equal to `"~"` or starting with `"~/"` or `"~\\"` (leaving any string starting with `"` or a drive letter untouched)
   - `internal/filepathlite.replaceStringByte` (`0x141bc8e35`, `filepath.FromSlash` on working dir)
   - `context.WithTimeout` (`0x141bc8e8a`)
   - `hookexec.newShellCommand` (`0x141bc8ec8`)
   - `os/exec.(*Cmd).Run` (`0x141bc9145`)
   *(Note: Both `jetski/cortex` — the shared Antigravity agent engine — and `oneharness` delegate to `hookexec.newShellCommand`.)*

#### Exact Disassembly of `hookexec.newShellCommand` (`0x141bcaac0..0x141bcabe0`, 288 B)

| Virtual Address | Instruction(s) | Meaning |
|---|---|---|
| `0x141bcaae6..0x141bcaafa` | `lea "cmd"(%rip), %rcx`; `mov $0x3, %edi`; `xor %esi, %esi`; `xor %r8d, %r8d`; `mov %r8d, %r9d`; `call os/exec.CommandContext` | `cmd := exec.CommandContext(ctx, "cmd")` (no `args`) |
| `0x141bcab04..0x141bcab0b` | `lea 0x14e348cb8(%rip), %rax`; `call runtime.newobject` | Allocates `&syscall.SysProcAttr{}` (verified via Go `abi.Type` / `structType` at `0x14e348cb8`: size `0x60`, 9 fields: `HideWindow` at `0x00`, `CmdLine` at `0x08`, `CreationFlags` at `0x18`, …, `ParentProcess` at `0x58`) |
| `0x141bcab17..0x141bcab3a` | `lea "cmd /s /c \""(%rip), %rbx`; `mov $0xb, %ecx`; load `command` (`%rdi`, `%rsi`); `lea "\""(%rip), %r8`; `mov $0x1, %r9d`; `call runtime.concatstring3` | Builds `` `cmd /s /c "` + command + `"` `` |
| `0x141bcab44..0x141bcab61` | `mov %rbx, 0x10(%rdx)`; `mov %rax, 0x8(%rdx)` | Stores string header into `sysProcAttr.CmdLine` (offset `0x08`) |
| `0x141bcab8c` | `mov %rdx, 0x98(%rax)` | Sets `cmd.SysProcAttr = sysProcAttr` |
| `0x141bcab93` | `movq $0x3b9aca00, 0xd8(%rax)` | Sets `cmd.WaitDelay = 1 * time.Second` (`1_000_000_000` ns) |

No other quoting, escaping, or argument manipulation occurs.

### 2.3 Go Standard Library `syscall/exec_windows.go`

From Go stdlib `src/syscall/exec_windows.go` (inspected in Go `1.24.0`, `/usr/local/go/src/syscall/exec_windows.go`):

- **Lines 242–245 (`SysProcAttr`):**
  ```go
  CmdLine string // used if non-empty, else the windows command line is built by escaping the arguments passed to StartProcess
  ```
- **Lines 298–302 (`StartProcess`):**
  ```go
  if sys.CmdLine != "" {
      cmdline = sys.CmdLine
  } else {
      cmdline = makeCmdLine(argv)
  }
  ```
- **Lines 20–114 (`EscapeArg` / `appendEscapeArg` / `makeCmdLine`):** Used **only** when `sys.CmdLine == ""`. When used, `appendEscapeArg` prefixes every `"` with `\"` (and doubles any immediately preceding backslashes) and wraps the whole argument in `"` if it contains space or tab — following MSVC `CommandLineToArgvW` rules, which `cmd.exe` does **not** use.
- **Lines 305–310, 390:** `cmdline` is converted to UTF-16 (`UTF16PtrFromString`) and passed verbatim as `lpCommandLine` to Windows `CreateProcessW`.

### 2.4 Microsoft `cmd.exe` `/s /c` Specification

From Microsoft Learn's [`cmd` reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd):

- **`/s`:** *"When used with `/c` or `/k`, triggers special non-parsing rules that strip the first and last quotes (`"`) around the `<string>` but leaves the rest of the command unchanged."*
- **Quotation-mark processing with `/c` or `/k`:**
  Quote characters are preserved **only** if all of these hold:
  1. `/s` is **not** used;
  2. there is exactly one set of quotation marks;
  3. no special characters (`& < > ( ) @ ^ |`) appear within the quotes;
  4. one or more whitespace characters appear within the quotes;
  5. the quoted string is the name of an executable file.

  Otherwise, *"if the first character is an opening quotation mark, it's stripped along with the closing quotation mark [the last `"` on the command line]. Any text following the closing quotation marks is preserved."*

Because Antigravity always passes `/s` **and** always wraps `command` in an outer `"..."` pair (`cmd /s /c "` + `command` + `"`), condition 1 is always false, the first character after `/s /c ` is always `"`, and the last character on the command line is always `"`. `cmd.exe` therefore always strips exactly that one outer pair and hands `command` verbatim to its parser.

---

## 3. Exact Mechanics for Each Command Form

The table below compares **what Antigravity actually does** (`SysProcAttr.CmdLine = cmd /s /c "<command>"`) against **naive `exec.Command("cmd", "/c", command)`** (Go's `syscall.EscapeArg`, which is what would break quoted paths).

| Hook `command` in `hooks.json` | Antigravity (`SysProcAttr.CmdLine`: `cmd /s /c "<command>"`) | After `cmd.exe /s /c` strips outer `"`…`"` | Result in Antigravity | Naive `exec.Command("cmd", "/c", command)` (`syscall.EscapeArg`) |
|---|---|---|---|---|
| **1. Quoted exe path + unquoted args**<br>`"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" ingest --antigravity-hook` | `cmd /s /c ""C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" ingest --antigravity-hook"` | `"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" ingest --antigravity-hook` | **Works intact.** `cmd.exe` runs the quoted executable with args `ingest`, `--antigravity-hook`. | `cmd /c "\"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe\" ingest --antigravity-hook"` -> **Fails.** `cmd.exe` strips outer quotes and sees literal `\"C:\Users\Alice` (backslash is not a quote escape in `cmd.exe`). |
| **2. Already outer-quoted**<br>`""C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" ingest --antigravity-hook"` | `cmd /s /c """C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" ingest --antigravity-hook""` | `""C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" ingest --antigravity-hook"` | **Fails.** Stripping one outer pair leaves `""` followed by unquoted `C:\Users\Alice`, splitting at the space. **Do not** outer-quote commands in `hooks.json`. | **Fails** (double-escaped `\"\"...\"\"`). |
| **3. Unquoted path without spaces**<br>`C:\Users\Alice\.jevguard\bin\jev-guard.exe ingest --antigravity-hook` | `cmd /s /c "C:\Users\Alice\.jevguard\bin\jev-guard.exe ingest --antigravity-hook"` | `C:\Users\Alice\.jevguard\bin\jev-guard.exe ingest --antigravity-hook` | **Works intact.** | `cmd /c "C:\Users\Alice\.jevguard\bin\jev-guard.exe ingest --antigravity-hook"` -> **Works** (no embedded `"` to escape). |
| **4. Quoted path with spaces + quoted args**<br>`"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" "arg with space" --antigravity-hook` | `cmd /s /c ""C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" "arg with space" --antigravity-hook"` | `"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe" "arg with space" --antigravity-hook` | **Works intact.** Only the outermost pair added by `newShellCommand` is stripped; both inner quote pairs survive. | `cmd /c "\"C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe\" \"arg with space\" --antigravity-hook"` -> **Fails** (embedded quotes become `\"`). |

### Remaining `cmd.exe` Caveats (Already Handled by `init`)

Even with `cmd /s /c "<command>"` preserving quotes intact, `cmd.exe` still performs its normal parsing on the inner string:
- `%VAR%` is expanded even inside double quotes.
- `!VAR!` is expanded inside double quotes if delayed expansion is enabled (`cmd /v:on` or registry `DelayedExpansion`).
- `"` closes the quoted path (also illegal in Windows filenames).
- `& | < > ( ) ^` are literal inside double quotes in `cmd.exe`, so paths containing them (e.g., `C:\Program Files (x86)\...` or `C:\Users\A & B\...`) are safe when double-quoted.

`pkg/cli/init.go:216` already rejects `%!$`^"` before double-quoting, which covers every `cmd.exe` expansion hazard inside quotes.

---

## 4. Verification Scope & Limitations

- **Verified directly from primary sources:**
  - Exact machine code of `hookexec.newShellCommand`, `hookexec.(*LocalCommandRunner).Run`, `hookexec.ExpandLeadingTilde`, and `jsonhook.(*LocalCommandRunner).Run` in the official Windows `cli_windows_x64.exe` (`1.5.26`, SHA-512 verified against `antigravity.google/cli/install.ps1`'s manifest).
  - Exact `syscall.SysProcAttr` struct layout in that binary (`CmdLine` at offset `0x08`).
  - Go stdlib `syscall/exec_windows.go` (`SysProcAttr.CmdLine` bypasses `makeCmdLine`/`EscapeArg` and goes directly to `CreateProcessW`).
  - Microsoft Learn `cmd.exe` `/s /c` specification.
- **Not executed live in this research session:** This investigation ran on Linux, so neither `cli_windows_x64.exe` nor Windows `cmd.exe` was executed live. The `cmd.exe /s /c` half can be exercised live on the existing Windows CI runner by updating `harnessLaunches` in `pkg/cli/hook_launch_test.go` to use `SysProcAttr.CmdLine = "cmd /s /c \"" + command + "\""` and testing a double-quoted path with spaces.

---

## 5. Concrete Recommendations for `jev-guard`

1. **`pkg/cli/init.go` — Keep current generation logic, update comment only:**
   - Do **not** change what `quoteHookExecutableForOS` writes for `antigravity` on Windows. Plain unquoted -> 8.3 short directory -> double-quoted `"C:\...\jev-guard.exe"` all work intact under `cmd /s /c "<command>"`. Keeping plain/8.3 first remains good defense-in-depth (and avoids quotes altogether on default NTFS volumes), while the double-quoted fallback is now proven safe on volumes where 8.3 names are disabled.
   - Do **not** add extra outer quotes (`""...""`), which would break under Antigravity's own outer quoting.
   - Update the comment on `quoteHookExecutableForOS` (`pkg/cli/init.go:188-190`) to note that Antigravity runs Windows hooks via `SysProcAttr.CmdLine = cmd /s /c "<command>"`, which passes a double-quoted path intact.

2. **`pkg/cli/doctor.go` — Remove the obsolete warning:**
   - Remove lines 300–301 (`case agent == "antigravity" && sh == shellCmd && strings.HasPrefix(strings.TrimSpace(command), "\""):`). A double-quoted Antigravity command whose executable resolves should report `[OK]`.
   - Update `pkg/cli/hook_shell_test.go:114-115` (`"antigravity cmd expands %VAR%"`) to expect `doctorOK` instead of `doctorWarn` / `"unverified"`.

3. **`pkg/cli/hook_launch_test.go` & `docs/hooks.md` — Align tests and docs with real Antigravity:**
   - Update `harnessLaunches` (`pkg/cli/hook_launch_test.go:258-261`) via a small `_windows.go` helper so the `antigravity` launch sets `cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: "cmd /s /c \"" + command + "\""}` — matching `agy.exe` instead of Go's `EscapeArg`.
   - Add a Windows launch test case for a double-quoted path with spaces (bypassing 8.3 shortening) so Windows CI verifies `cmd /s /c` live.
   - Update `docs/hooks.md:178` to state that Antigravity invokes `cmd /s /c "<command>"` on Windows, so double-quoted paths work intact when 8.3 short names are unavailable.
