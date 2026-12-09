package gate

import (
	"strings"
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
	// Named parts: the guarded state directory split around a quantifier, the guard
	// program, and Windows paths joined from their segments.
	stateHead, stateTail := ".jev", "guard"
	program, subcommand, wrapper := "jev-guard", "init", "timeout"
	quantified := func(quantifier string) string { return stateHead + quantifier + stateTail }
	backslashed := func(segments ...string) string { return strings.Join(segments, `\`) }
	ntNamespace := `\??\`
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "empty lower quantifier", args: map[string]interface{}{"pattern": quantified("{,1}")}, want: harness.DecisionDeny},
			{name: "empty upper quantifier", args: map[string]interface{}{"pattern": quantified("{1,}")}, want: harness.DecisionDeny},
			{name: "empty quantifier", args: map[string]interface{}{"pattern": quantified("{,}")}, want: harness.DecisionDeny},
			{name: "empty quantifier glob", args: map[string]interface{}{"patterns": []interface{}{stateHead + "{1,}*"}}, want: harness.DecisionDeny},
			{name: "command path with spaces", args: map[string]interface{}{"command": "./my tools/" + program, "args": []interface{}{subcommand}}, want: harness.DecisionDeny},
			{name: "windows command path with spaces", args: map[string]interface{}{"command": backslashed("C:", "Program Files", program, program+".exe"), "args": []interface{}{subcommand}}, want: harness.DecisionDeny},
			{name: "NT namespace under pattern", args: map[string]interface{}{"pattern": ntNamespace + backslashed("C:", "secret")}, want: harness.DecisionAsk},
			{name: "rooted path under pattern", args: map[string]interface{}{"pattern": backslashed("", "Users", "alice", "secret.txt")}, want: harness.DecisionAsk},
			{name: "rooted path under patterns", args: map[string]interface{}{"patterns": []interface{}{backslashed("", "Windows", "System32", "cmd.exe")}}, want: harness.DecisionAsk},
			{name: "number before wrapped command", args: map[string]interface{}{"argv": []interface{}{wrapper, 5, program, subcommand}}, want: harness.DecisionDeny},
			{name: "number in wrapper options", args: map[string]interface{}{"command": []interface{}{"nice", "-n", 5, program, subcommand}}, want: harness.DecisionDeny},
			{name: "top-level glob after node budget", args: map[string]interface{}{"aaa": big, "glob": stateHead + "*"}, want: harness.DecisionDeny},
		})
	}
}
