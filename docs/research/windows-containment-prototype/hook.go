//go:build windows

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

// How commands reach the runner. WC_MODE and WC_ROOTS (separated by ;) say what to enforce.

func envRoots() (args []string) {
	for _, r := range strings.Split(os.Getenv("WC_ROOTS"), ";") {
		args = append(args, "-root", r)
	}
	return
}

// prefixMain is the target of CLAUDE_CODE_SHELL_PREFIX: one argument, a complete bash command.
func prefixMain(command string) int {
	bash := os.Getenv("WC_BASH")
	if bash == "" {
		bash = gitBash
	}
	a := append([]string{"-mode", os.Getenv("WC_MODE")}, envRoots()...)
	return runMain(append(a, "--", bash, "-c", command))
}

// hookMain rewrites the shell command in a PreToolUse call: hook <claude|codex>
func hookMain(client string) int {
	var in struct {
		Tool  string         `json:"tool_name"`
		Input map[string]any `json:"tool_input"`
	}
	check(json.NewDecoder(os.Stdin).Decode(&in))
	cmd, _ := in.Input["command"].(string)
	if cmd == "" || (in.Tool != "Bash" && in.Tool != "PowerShell") {
		return 0
	}
	self, _ := os.Executable()
	args := append([]string{"run", "-mode", os.Getenv("WC_MODE")}, envRoots()...)
	if in.Tool == "PowerShell" || client == "codex" { // Codex calls every shell "Bash"; on Windows it is PowerShell
		var u []byte
		for _, c := range utf16.Encode([]rune(cmd)) {
			u = append(u, byte(c), byte(c>>8))
		}
		args = append(args, "--", "powershell.exe", "-NoProfile", "-EncodedCommand", base64.StdEncoding.EncodeToString(u))
		q := []string{}
		for _, a := range append([]string{self}, args...) {
			q = append(q, "'"+strings.ReplaceAll(a, "'", "''")+"'")
		}
		in.Input["command"] = "& " + strings.Join(q, " ")
	} else {
		args = append(args, "--", gitBash, "-c", cmd)
		q := []string{}
		for _, a := range append([]string{self}, args...) {
			q = append(q, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
		}
		in.Input["command"] = strings.Join(q, " ")
	}
	out := map[string]any{"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": in.Input}
	b, _ := json.Marshal(map[string]any{"hookSpecificOutput": out})
	fmt.Println(string(b))
	return 0
}
