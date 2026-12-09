package gate

import (
	"testing"

	"jev-guard/pkg/harness"
)

// An MCP server may run a command found under any command-like key, at any depth and in any
// letter case: the floors read it as a command on every harness.
func TestMCPGate_CommandLikeKeysAtAnyDepth(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "nested command", args: map[string]interface{}{"nested": map[string]interface{}{"command": "rm halias"}}, want: harness.DecisionAsk},
			{name: "command in a list", args: map[string]interface{}{"steps": []interface{}{map[string]interface{}{"cmd": "rm halias"}}}, want: harness.DecisionAsk},
			{name: "capitalized command", args: map[string]interface{}{"Command": "rm halias"}, want: harness.DecisionAsk},
			{name: "command suffix word", args: map[string]interface{}{"run_command": "rm jalias"}, want: harness.DecisionDeny},
			{name: "upper-case script", args: map[string]interface{}{"SCRIPT": "rm jalias"}, want: harness.DecisionDeny},
			{name: "argument list", args: map[string]interface{}{"argv": []interface{}{"rm", "jalias"}}, want: harness.DecisionDeny},
			{name: "self invocation", args: map[string]interface{}{"command": "jev-guard init"}, want: harness.DecisionDeny},
			{name: "nested self invocation", args: map[string]interface{}{"job": map[string]interface{}{"Shell": "jev-guard config trust"}}, want: harness.DecisionDeny},
			{name: "security glob", args: map[string]interface{}{"glob": "~/.jev*/config"}, want: harness.DecisionDeny},
		})
	}
}

// With the Antigravity transcript opt-in on, the transcript guard reads an MCP server's
// command arguments on every harness, Antigravity's envelope included.
func TestMCPGate_TranscriptGuardReadsServerArguments(t *testing.T) {
	env := newMCPPathEnv(t)
	env.g.transcript = true
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "transcript command", args: map[string]interface{}{"command": "cat ~/.gemini/antigravity/brain/x/.system_generated/logs/t*"}, want: harness.DecisionDeny},
			{name: "nested transcript command", args: map[string]interface{}{"opts": map[string]interface{}{"Cmd": "cat ~/.gemini/antigravity/brain/x/.system_generated/logs/t*"}}, want: harness.DecisionDeny},
		})
	}
}
