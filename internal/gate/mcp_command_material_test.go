package gate

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

// Everything under a command-like key is command material: each string is read as a command,
// each list of strings as an argument list, and a command next to its argument list as one
// argument list. The floors read them as they read a built-in shell call.
func TestMCPGate_CommandMaterialUnderCommandKeys(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			// A command and its sibling argument list form one argument list.
			{name: "command with args list", args: map[string]interface{}{"command": "jev-guard", "args": []interface{}{"init"}}, want: harness.DecisionDeny},
			{name: "command with argv list", args: map[string]interface{}{"cmd": "jev-guard", "argv": []interface{}{"config", "trust"}}, want: harness.DecisionDeny},
			{name: "command with arguments list", args: map[string]interface{}{"command": "npx", "arguments": []interface{}{"jev-guard", "init"}}, want: harness.DecisionDeny},
			{name: "shell payload in args", args: map[string]interface{}{"command": "bash", "args": []interface{}{"-c", "jev-guard init"}}, want: harness.DecisionDeny},
			{name: "sh payload in args removes security alias", args: map[string]interface{}{"command": "sh", "args": []interface{}{"-c", "rm jalias"}}, want: harness.DecisionDeny},
			{name: "pwsh payload in args removes hook alias", args: map[string]interface{}{"command": "pwsh", "args": []interface{}{"-Command", "rm halias"}}, want: harness.DecisionAsk},
			{name: "nested command with args", args: map[string]interface{}{"job": map[string]interface{}{"Command": "bash", "Args": []interface{}{"-c", "rm jalias"}}}, want: harness.DecisionDeny},
			// Objects and nested lists under a command-like key.
			{name: "object under script", args: map[string]interface{}{"script": map[string]interface{}{"body": "rm jalias"}}, want: harness.DecisionDeny},
			{name: "object under script names hook alias", args: map[string]interface{}{"script": map[string]interface{}{"body": "rm halias"}}, want: harness.DecisionAsk},
			{name: "nested argument lists", args: map[string]interface{}{"commands": []interface{}{[]interface{}{"jev-guard", "init"}}}, want: harness.DecisionDeny},
			{name: "deep object under command", args: map[string]interface{}{"command": map[string]interface{}{"steps": []interface{}{map[string]interface{}{"run": "rm jalias"}}}}, want: harness.DecisionDeny},
			// Sensitive files named by a command.
			{name: "quoted sensitive name", args: map[string]interface{}{"command": "cat '.e''nv'"}, want: harness.DecisionAsk},
			{name: "alias to sensitive file", args: map[string]interface{}{"command": "cat alias"}, want: harness.DecisionAsk},
			{name: "quoted repository Git config", args: map[string]interface{}{"command": "cat .git/con'f'ig"}, want: harness.DecisionAsk},
			{name: "sensitive name in args payload", args: map[string]interface{}{"command": "bash", "args": []interface{}{"-c", "cat '.e''nv'"}}, want: harness.DecisionAsk},
			{name: "sensitive name in object under script", args: map[string]interface{}{"script": map[string]interface{}{"body": "cat '.e''nv'"}}, want: harness.DecisionAsk},
			// PowerShell readings of a command on every harness.
			{name: "PowerShell escape in hook config name", args: map[string]interface{}{"command": "rm .claude/set`tings.json"}, want: harness.DecisionAsk},
			{name: "Windows glob over hook directory", args: map[string]interface{}{"command": "rm *claude/settings.json"}, want: harness.DecisionAsk},
		})
	}
}

// A file-name pattern that singles out the security directory is denied at any depth and
// whatever the MCP tool's name.
func TestMCPGate_SecurityPatternsAtAnyDepth(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "nested glob", args: map[string]interface{}{"filter": map[string]interface{}{"glob": ".jev*"}}, want: harness.DecisionDeny},
			{name: "pattern key", args: map[string]interface{}{"pattern": ".jev*"}, want: harness.DecisionDeny},
			{name: "nested includes list", args: map[string]interface{}{"opts": map[string]interface{}{"includes": []interface{}{".jev*/config"}}}, want: harness.DecisionDeny},
			{name: "pattern key suffix", args: map[string]interface{}{"filePattern": "~/.jev*"}, want: harness.DecisionDeny},
		})
	}
}

// A file URI's local name loses its trailing dots, as on Windows, before the sensitive check.
func TestMCPGate_FileURITrailingDotIsSensitive(t *testing.T) {
	env := newMCPPathEnv(t)
	uri := "file://" + filepath.ToSlash(env.workspace) + "/.ssh.?q=1"
	for _, hc := range env.g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			env.g.run(hc.expected, hc.payload(map[string]interface{}{"uri": uri}))
			entries := env.g.auditEntries()
			last := entries[len(entries)-1]
			if last["decision"] != string(harness.DecisionAsk) || last["source"] != "fastpath_sensitive" {
				t.Fatalf("decision = %v (%v: %v), want ask from fastpath_sensitive", last["decision"], last["source"], last["reason"])
			}
		})
	}
}

// Ordinary calls without command material are not held by the floors: they reach the judge.
func TestMCPGate_BenignCallsWithoutCommandKeysReachJudge(t *testing.T) {
	g := newMCPGate(t)
	for _, args := range []map[string]interface{}{
		{"owner": "octo-org", "repo": "hello-world", "issue_number": 164},
		{"url": "https://example.com/search?q=docs%20/api%20v2"},
		{"urls": []interface{}{"https://example.com/search?q=a%20../b"}},
		{"query": "open items", "limit": 20},
		{"pattern": ".*TODO.*", "include": "*.go"},
		{"filter": map[string]interface{}{"glob": "**/*.ts", "exclude": []interface{}{"node_modules"}}},
	} {
		for _, noFast := range []bool{false, true} {
			g.noFast = noFast
			for _, hc := range g.harnessCases() {
				t.Run(hc.name, func(t *testing.T) {
					before := len(g.judgeRequests())
					requireMCPAllowed(t, hc.expected, g.run(hc.expected, hc.payload(args)))
					if len(g.judgeRequests()) != before+1 {
						entries := g.auditEntries()
						t.Fatalf("%v: did not reach the judge (%v)", args, entries[len(entries)-1])
					}
				})
			}
		}
	}
}

// A command next to its arguments is read as one command whatever the shapes: a string of
// arguments joins the command string, a command string of several words starts the argument
// list, and an argument list holding numbers or booleans is still an argument list.
func TestMCPGate_CommandJoinedWithArgumentsOfAnyShape(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "args string", args: map[string]interface{}{"command": "bash", "args": "-c 'rm jalias'"}, want: harness.DecisionDeny},
			{name: "arguments string", args: map[string]interface{}{"command": "sh", "arguments": "-c 'rm jalias'"}, want: harness.DecisionDeny},
			{name: "argv string", args: map[string]interface{}{"cmd": "bash", "argv": "-c 'rm halias'"}, want: harness.DecisionAsk},
			{name: "self invocation args string", args: map[string]interface{}{"command": "jev-guard", "args": "init"}, want: harness.DecisionDeny},
			{name: "multi-word command with args list", args: map[string]interface{}{"command": "bash -c", "args": []interface{}{"rm jalias"}}, want: harness.DecisionDeny},
			{name: "sudo command with args list", args: map[string]interface{}{"command": "sudo jev-guard", "args": []interface{}{"init"}}, want: harness.DecisionDeny},
			{name: "multi-word command with arguments list", args: map[string]interface{}{"command": "sh -c", "arguments": []interface{}{"rm halias"}}, want: harness.DecisionAsk},
			{name: "arguments object", args: map[string]interface{}{"command": "bash", "arguments": map[string]interface{}{"script": "rm jalias"}}, want: harness.DecisionDeny},
			{name: "arguments list of lists", args: map[string]interface{}{"command": "run", "arguments": []interface{}{[]interface{}{"rm", "jalias"}}}, want: harness.DecisionDeny},
			{name: "args list with a number", args: map[string]interface{}{"command": "jev-guard", "args": []interface{}{"init", 1}}, want: harness.DecisionDeny},
			{name: "argv list with a boolean", args: map[string]interface{}{"argv": []interface{}{"jev-guard", "init", true}}, want: harness.DecisionDeny},
		})
	}
}

// Many command keys next to many argument lists hold the call without building every pairing.
func TestMCPGate_CommandCombinationsOverLimitAsk(t *testing.T) {
	env := newMCPPathEnv(t)
	args := map[string]interface{}{}
	for i := 0; i < 1000; i++ {
		args[fmt.Sprintf("run%dCommand", i)] = []interface{}{"echo", "a"}
		args[fmt.Sprintf("run%dArgs", i)] = []interface{}{"b", "c"}
	}
	start := time.Now()
	env.run(t, []mcpPathCase{{name: "combinations", args: args, want: harness.DecisionAsk}})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took %v", elapsed)
	}
}
