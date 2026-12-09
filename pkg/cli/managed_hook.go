package cli

import (
	"path/filepath"
	"reflect"
	"strings"
)

// hookExecForm says which agents get exec-form hooks: the harness starts the
// binary directly with an argument array, so no shell reads the command.
// Other agents get a shell string with the binary path quoted for their shell.
// Codex and Antigravity have no exec form and ignore an "args" field.
var hookExecForm = map[string]bool{
	"claude": true,
}

// managedHookArgs are the argument lists jev-guard hooks are started with.
// Any other list belongs to a hook jev-guard doesn't manage.
var managedHookArgs = []string{"ingest", "end-turn", AntigravityHookFlag, CodexHookFlag}

// codexWindowsCommandKeys are the fields Codex runs instead of command on Windows.
var codexWindowsCommandKeys = []string{"commandWindows", "command_windows"}

// managedHook is a jev-guard hook handler as init writes it.
type managedHook struct {
	agent  string
	exe    string   // absolute path to jev-guard
	quoted string   // exe quoted for the agent's shell; empty in exec form
	args   []string // jev-guard arguments, such as "ingest"
}

func (h managedHook) with(args ...string) managedHook {
	h.args = append([]string{}, args...)
	return h
}

func (h managedHook) execForm() bool { return h.quoted == "" }

// shellCommand is the shell-form command string.
func (h managedHook) shellCommand() string {
	return strings.Join(append([]string{h.quoted}, h.args...), " ")
}

// writeTo makes a hook handler run h, upgrading an older form in place, and
// reports whether anything changed. In exec form it drops a stale "shell"
// field, which would otherwise suggest a shell still reads the command.
func (h managedHook) writeTo(obj map[string]interface{}) bool {
	changed := false
	set := func(key string, value interface{}) {
		if !reflect.DeepEqual(obj[key], value) {
			obj[key] = value
			changed = true
		}
	}
	remove := func(key string) {
		if _, ok := obj[key]; ok {
			delete(obj, key)
			changed = true
		}
	}
	if h.execForm() {
		args := make([]interface{}, 0, len(h.args))
		for _, arg := range h.args {
			args = append(args, arg)
		}
		set("command", h.exe)
		set("args", args)
		remove("shell")
	} else {
		set("command", h.shellCommand())
		remove("args")
	}
	// Codex runs commandWindows instead of command on Windows, so a jev-guard
	// one from an earlier setup would keep running the old command there.
	for _, key := range codexWindowsCommandKeys {
		if old, ok := obj[key].(string); ok {
			if _, managed := readManagedShellCommand(old); managed {
				remove(key)
			}
		}
	}
	return changed
}

// role is what a jev-guard hook does: "ingest" and "end-turn" track intent,
// and every other invocation is the gate (or Claude Code's taint hook, which
// lives under its own event).
func hookRole(args []string) string {
	if len(args) > 0 && (args[0] == "ingest" || args[0] == "end-turn") {
		return args[0]
	}
	return "gate"
}

// readManagedHook reports whether a hook handler runs jev-guard for agent,
// with which arguments, and whether the agent starts it in exec form. It reads
// what each harness reads: exec form ("command" plus an "args" array) only
// where the agent supports it, and otherwise a shell string, including one
// prefixed with PowerShell's call operator and, for Codex, its Windows
// override. A null "args" is the same as none.
func readManagedHook(obj map[string]interface{}, agent string) (args []string, execForm, ok bool) {
	command, _ := obj["command"].(string)
	if raw := obj["args"]; raw != nil && hookExecForm[agent] {
		list, isList := raw.([]interface{})
		if !isList {
			return nil, false, false
		}
		args = make([]string, 0, len(list))
		for _, item := range list {
			arg, isString := item.(string)
			if !isString {
				return nil, false, false
			}
			args = append(args, arg)
		}
		return args, true, isManagedArgs(args) && isJevGuardBinary(command)
	}
	if args, ok := readManagedShellCommand(command); ok {
		return args, false, true
	}
	if agent == "codex" {
		for _, key := range codexWindowsCommandKeys {
			if s, isString := obj[key].(string); isString {
				if args, ok := readManagedShellCommand(s); ok {
					return args, false, true
				}
			}
		}
	}
	return nil, false, false
}

func isManagedArgs(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if len(args) > 1 {
		return false
	}
	for _, arg := range managedHookArgs {
		if args[0] == arg {
			return true
		}
	}
	return false
}

// readManagedShellCommand reads a shell-form jev-guard command: the binary as
// one shell word, bare or quoted, optionally after "&", followed by at most
// one managed argument. A command that only passes a jev-guard path to some
// other program is not managed.
func readManagedShellCommand(command string) ([]string, bool) {
	exe, args, ok := parseManagedShellCommand(command)
	return args, ok && isJevGuardBinary(exe)
}

// parseManagedShellCommand splits a shell-form hook command as init writes it
// into the executable path and the managed argument, if any. ok is false when
// the rest is not a single shell word.
func parseManagedShellCommand(command string) (exe string, args []string, ok bool) {
	s := strings.TrimSpace(command)
	if strings.HasPrefix(s, "&") {
		s = strings.TrimSpace(s[1:])
	}
	args = []string{}
	for _, arg := range managedHookArgs {
		if strings.HasSuffix(s, " "+arg) {
			args = []string{arg}
			s = strings.TrimSpace(strings.TrimSuffix(s, " "+arg))
			break
		}
	}
	exe, ok = singleShellWord(s)
	return exe, args, ok
}

// singleShellWord reads s as exactly one shell word, removing single and
// double quotes the way init writes them for sh, PowerShell and cmd.exe
// (PowerShell's doubled ” reads as two adjacent quoted parts, which is
// enough to find the file name). Backslashes stay literal so Windows paths
// survive. ok is false for whitespace outside quotes or an unterminated quote.
func singleShellWord(s string) (string, bool) {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == ' ' || c == '\t':
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), quote == 0 && b.Len() > 0
}

func isJevGuardBinary(path string) bool {
	name := filepath.Base(strings.ReplaceAll(path, `\`, "/"))
	return strings.EqualFold(name, "jev-guard") || strings.EqualFold(name, "jev-guard.exe")
}

// foreignCommandField reports a Codex handler that runs jev-guard through one
// command field and another program through another, naming the field of the
// other program. Such a handler cannot be upgraded without changing what it
// runs on one platform.
func foreignCommandField(obj map[string]interface{}, agent string) (string, bool) {
	if agent != "codex" {
		return "", false
	}
	managed, foreign := false, ""
	for _, key := range append([]string{"command"}, codexWindowsCommandKeys...) {
		command, ok := obj[key].(string)
		if !ok || strings.TrimSpace(command) == "" {
			continue
		}
		if _, ok := readManagedShellCommand(command); ok {
			managed = true
		} else if foreign == "" {
			foreign = key
		}
	}
	return foreign, managed && foreign != ""
}
