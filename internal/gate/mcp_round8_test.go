package gate

import (
	"testing"

	"jev-guard/pkg/harness"
)

// Regressions from reading regexes and joined commands: empty quantifier branches still expand,
// a command path with spaces is also read as one word, a rooted backslash path under a pattern
// key is still a path, numbers in a direct argument list keep their place, and a top-level
// pattern is still checked when the walk stops early.
func TestMCPGate_RegexAndJoinRegressions(t *testing.T) {
	env := newMCPPathEnv(t)
	big := make([]interface{}, 4097)
	for i := range big {
		big[i] = "x"
	}
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "empty lower quantifier", args: map[string]interface{}{"pattern": ".jev{,1}guard"}, want: harness.DecisionDeny},
			{name: "empty upper quantifier", args: map[string]interface{}{"pattern": ".jev{1,}guard"}, want: harness.DecisionDeny},
			{name: "empty quantifier", args: map[string]interface{}{"pattern": ".jev{,}guard"}, want: harness.DecisionDeny},
			{name: "empty quantifier glob", args: map[string]interface{}{"patterns": []interface{}{".jev{1,}*"}}, want: harness.DecisionDeny},
			{name: "command path with spaces", args: map[string]interface{}{"command": "./my tools/jev-guard", "args": []interface{}{"init"}}, want: harness.DecisionDeny},
			{name: "windows command path with spaces", args: map[string]interface{}{"command": `C:\Program Files\jev-guard\jev-guard.exe`, "args": []interface{}{"init"}}, want: harness.DecisionDeny},
			{name: "NT namespace under pattern", args: map[string]interface{}{"pattern": `\??\C:\secret`}, want: harness.DecisionAsk},
			{name: "rooted path under pattern", args: map[string]interface{}{"pattern": `\Users\alice\secret.txt`}, want: harness.DecisionAsk},
			{name: "rooted path under patterns", args: map[string]interface{}{"patterns": []interface{}{`\Windows\System32\cmd.exe`}}, want: harness.DecisionAsk},
			{name: "number before wrapped command", args: map[string]interface{}{"argv": []interface{}{"timeout", 5, "jev-guard", "init"}}, want: harness.DecisionDeny},
			{name: "number in wrapper options", args: map[string]interface{}{"command": []interface{}{"nice", "-n", 5, "jev-guard", "init"}}, want: harness.DecisionDeny},
			{name: "top-level glob after node budget", args: map[string]interface{}{"aaa": big, "glob": ".jev*"}, want: harness.DecisionDeny},
		})
	}
}
