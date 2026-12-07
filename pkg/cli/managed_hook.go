package cli

import (
	"path/filepath"
	"reflect"
	"strings"
)

// hookExecForm says which agents get exec-form hooks: the harness starts the
// binary directly with an argument array, so no shell reads the command.
// Other agents get a shell string with the binary path quoted for their shell.
var hookExecForm = map[string]bool{
	"claude": true,
}

// managedHook is a jev-guard hook handler as init writes it.
type managedHook struct {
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
	for _, key := range []string{"commandWindows", "command_windows"} {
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

// readManagedHook reports whether a hook handler runs jev-guard, with which
// arguments, and whether it is in exec form. It reads both forms init has
// written: exec form ("command" plus an "args" array) and a shell string,
// including one prefixed with PowerShell's call operator.
func readManagedHook(obj map[string]interface{}) (args []string, execForm, ok bool) {
	command, isString := obj["command"].(string)
	if !isString {
		return nil, false, false
	}
	if raw, present := obj["args"]; present {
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
		return args, true, isJevGuardBinary(command)
	}
	args, ok = readManagedShellCommand(command)
	return args, false, ok
}

// readManagedShellCommand reads a shell-form jev-guard command: a binary path,
// bare or quoted, optionally after "&", followed by at most one managed argument.
func readManagedShellCommand(command string) ([]string, bool) {
	s := strings.TrimSpace(command)
	if strings.HasPrefix(s, "&") {
		s = strings.TrimSpace(s[1:])
	}
	args := []string{}
	for _, arg := range []string{"ingest", "end-turn", AntigravityHookFlag} {
		if strings.HasSuffix(s, " "+arg) {
			args = []string{arg}
			s = strings.TrimSpace(strings.TrimSuffix(s, " "+arg))
			break
		}
	}
	return args, isJevGuardBinary(s)
}

func isJevGuardBinary(path string) bool {
	path = strings.Trim(path, `"'`)
	path = strings.ReplaceAll(path, `\`, "/")
	name := filepath.Base(path)
	return name == "jev-guard" || name == "jev-guard.exe"
}
