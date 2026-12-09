package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// hookShell names the shell a harness uses to run a hook command string. doctor
// reads the command the way that shell would, so it reports what will actually
// start.
type hookShell string

const (
	shellPOSIX      hookShell = "sh"
	shellGitBash    hookShell = "Git Bash"
	shellCmd        hookShell = "cmd.exe"
	shellPowerShell hookShell = "PowerShell"
	// shellNone is an exec-form hook: the harness starts the binary directly.
	shellNone hookShell = "no shell"
)

// Seams for tests, so the Windows readings can be checked on any platform.
var (
	doctorGOOS    = runtime.GOOS
	doctorGetenv  = os.Getenv
	doctorGitBash = findGitBash
)

// hookEntry is one jev-guard hook handler from a harness settings file.
type hookEntry struct {
	command        string
	shell          string // Claude Code's per-hook "shell" field
	commandWindows string // Codex's Windows-only command override
	execForm       bool   // exec form: command is the executable, started without a shell
	matcher        string // the tool matcher of the group the handler is in
	// malformedMatcher is the JSON text of the group's matcher field when it
	// is present but not a string (see readMatcher).
	malformedMatcher string
}

// hookShellFor returns the shell the harness runs the hook in, and the command
// string it runs. ok is false when that shell is missing, such as a Claude Code
// hook that asks for Git Bash where none is installed.
//
//   - An exec-form hook runs in no shell: command is the executable itself.
//   - Claude Code runs hooks in sh on macOS and Linux. On Windows it uses Git Bash,
//     or PowerShell when Git Bash isn't installed, unless the hook's "shell" field
//     picks one.
//   - Codex runs hooks in its session shell, which on Windows is PowerShell
//     (cmd.exe only when no PowerShell is installed). It runs commandWindows
//     there when it is set.
//   - Antigravity runs hooks on Windows as cmd /s /c "<command>".
func hookShellFor(agent string, entry hookEntry) (sh hookShell, command string, ok bool) {
	command = entry.command
	if entry.execForm {
		return shellNone, command, true
	}
	if doctorGOOS != "windows" {
		if agent == "claude" && entry.shell == "powershell" {
			return shellPowerShell, command, true
		}
		return shellPOSIX, command, true
	}
	switch agent {
	case "claude":
		switch entry.shell {
		case "powershell":
			return shellPowerShell, command, true
		case "bash":
			return shellGitBash, command, doctorGitBash()
		default:
			if doctorGitBash() {
				return shellGitBash, command, true
			}
			return shellPowerShell, command, true
		}
	case "codex":
		if entry.commandWindows != "" {
			command = entry.commandWindows
		}
		return shellPowerShell, command, true
	}
	return shellCmd, command, true
}

// findGitBash reports whether Claude Code can find Git Bash: through
// CLAUDE_CODE_GIT_BASH_PATH, or next to git on PATH.
func findGitBash() bool {
	if p := doctorGetenv("CLAUDE_CODE_GIT_BASH_PATH"); p != "" {
		info, err := os.Stat(p)
		return err == nil && info.Mode().IsRegular()
	}
	git, err := exec.LookPath("git")
	if err != nil {
		return false
	}
	dir := filepath.Dir(git)
	for _, rel := range []string{`..\bin\bash.exe`, `..\..\bin\bash.exe`} {
		if info, err := os.Stat(filepath.Join(dir, rel)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// hookExecutableFor returns the executable the shell would start for command,
// or "" when it can't be determined or the shell would start nothing. hint
// explains a known reason for "".
func hookExecutableFor(command string, sh hookShell, home string) (exe, hint string) {
	switch sh {
	case shellNone:
		return command, ""
	case shellCmd:
		return cmdExecutable(command), ""
	case shellPowerShell:
		return powerShellExecutable(command, home)
	case shellGitBash:
		// Git Bash takes HOME from the environment and falls back to USERPROFILE.
		bashHome := doctorGetenv("HOME")
		if bashHome == "" {
			bashHome = home
		}
		return msysToWindowsPath(hookExecutable(command, msysToWindowsPath(bashHome))), ""
	default:
		return hookExecutable(command, home), ""
	}
}

// msysToWindowsPath turns Git Bash's /c/Users/x spelling into C:/Users/x.
func msysToWindowsPath(p string) string {
	if len(p) >= 2 && p[0] == '/' && isASCIILetter(p[1]) && (len(p) == 2 || p[2] == '/') {
		return strings.ToUpper(p[1:2]) + ":" + p[2:]
	}
	return p
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || isASCIILetter(c)
}

// cmdExecutable reads the first word of a command the way cmd.exe /c does:
// %NAME% is expanded first, everywhere, including inside quotes (an undefined
// variable stays literal). Then double quotes group, a caret outside quotes
// escapes the next character, and whitespace or an operator ends the word.
func cmdExecutable(command string) string {
	command = strings.TrimSpace(expandCmdVars(command))
	var b strings.Builder
	quoted := false
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case c == '"':
			quoted = !quoted
		case quoted:
			b.WriteByte(c)
		case c == '^' && i+1 < len(command):
			i++
			b.WriteByte(command[i])
		case c == ' ' || c == '\t' || strings.IndexByte("&|<>()", c) >= 0:
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func expandCmdVars(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		end := strings.IndexByte(s[i+1:], '%')
		if end <= 0 {
			b.WriteByte('%')
			continue
		}
		name := s[i+1 : i+1+end]
		if v := doctorGetenv(name); v != "" && !strings.ContainsAny(name, " \t") {
			b.WriteString(v)
			i += end + 1
			continue
		}
		// Undefined: cmd /c keeps the text, and the closing % may open another name.
		b.WriteByte('%')
	}
	return b.String()
}

// powerShellExecutable reads the command that PowerShell -Command would invoke.
// A leading bare word is a command. A quoted string or a variable is only a
// value unless it follows the call operator & (or dot-sourcing .), so PowerShell
// prints it rather than running it. Double-quoted and bare words expand $HOME,
// $env:NAME and their ${...} forms; any other variable makes the result unknown.
func powerShellExecutable(command, home string) (string, string) {
	command = strings.TrimSpace(command)
	invoked := false
	if strings.HasPrefix(command, "&") || strings.HasPrefix(command, ". ") || strings.HasPrefix(command, ".\t") {
		invoked = true
		command = strings.TrimSpace(command[1:])
	}
	if command == "" {
		return "", ""
	}
	if !invoked && (command[0] == '\'' || command[0] == '"' || command[0] == '$') {
		return "", "PowerShell runs a quoted path or a variable only after the call operator `&`"
	}
	switch command[0] {
	case '\'':
		var b strings.Builder
		for i := 1; i < len(command); i++ {
			if command[i] == '\'' {
				if i+1 < len(command) && command[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), ""
			}
			b.WriteByte(command[i])
		}
		return "", ""
	case '"':
		word, end, ok := powerShellExpand(command[1:], home, true)
		if !ok || end < 0 {
			return "", ""
		}
		return word, ""
	}
	word, _, ok := powerShellExpand(command, home, false)
	if !ok {
		return "", ""
	}
	if word == "~" || strings.HasPrefix(word, `~\`) || strings.HasPrefix(word, "~/") {
		word = home + word[1:]
	}
	return word, ""
}

// powerShellExpand reads a double-quoted string body (quoted) or a bare word,
// expanding variables. It returns the text, the index of the closing quote (-1
// when unterminated), and ok=false when a variable it can't resolve appears.
func powerShellExpand(s, home string, quoted bool) (string, int, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '`' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case quoted && c == '"':
			if i+1 < len(s) && s[i+1] == '"' {
				b.WriteByte('"')
				i++
				continue
			}
			return b.String(), i, true
		case !quoted && (c == ' ' || c == '\t' || strings.IndexByte(";|&(){}", c) >= 0):
			return b.String(), i, true
		case c == '$':
			value, n, ok := powerShellVar(s[i:], home)
			if n == 0 {
				b.WriteByte(c)
				continue
			}
			if !ok {
				return "", -1, false
			}
			b.WriteString(value)
			i += n - 1
		default:
			b.WriteByte(c)
		}
	}
	if quoted {
		return b.String(), -1, true
	}
	return b.String(), len(s), true
}

// powerShellVar resolves a variable reference at the start of s. n is its length,
// 0 when s is not a variable reference ("$" alone, "$ "). ok is false for a
// variable doctor can't resolve, or an unset environment variable, which
// PowerShell would expand to nothing.
func powerShellVar(s, home string) (value string, n int, ok bool) {
	var name string
	if strings.HasPrefix(s, "${") {
		end := strings.IndexByte(s, '}')
		if end < 0 {
			return "", len(s), false
		}
		name, n = s[2:end], end+1
	} else {
		start := 1
		if strings.HasPrefix(strings.ToLower(s), "$env:") {
			start = len("$env:")
		}
		j := start
		for j < len(s) && isIdentByte(s[j]) {
			j++
		}
		if j == start {
			return "", 0, false
		}
		name, n = s[1:j], j
	}
	lower := strings.ToLower(name)
	switch {
	case lower == "home":
		return home, n, home != ""
	case strings.HasPrefix(lower, "env:"):
		v := doctorGetenv(name[len("env:"):])
		return v, n, v != ""
	}
	return "", n, false
}

// resolveHookExecutable resolves exe for the given shell. On Windows, shells also
// find an absolute path without an extension through its .exe file.
func resolveHookExecutable(exe string, sh hookShell) (string, bool) {
	if resolved, ok := resolveExecutable(exe); ok {
		return resolved, true
	}
	if sh != shellPOSIX && sh != shellNone && exe != "" && filepath.Ext(exe) == "" && filepath.IsAbs(exe) {
		return resolveExecutable(exe + ".exe")
	}
	return "", false
}
