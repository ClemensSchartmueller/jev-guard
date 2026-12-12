package gate

import (
	"testing"

	"jev-guard/pkg/harness"
)

// Windows drops trailing dots and spaces from each path component, so "settings.json." is
// "settings.json" there. The floors match protected names in that form on every OS.
func TestMCPGate_TrailingDotNamesAreProtected(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "hook config with trailing dot", args: map[string]interface{}{"path": ".claude/settings.json."}, want: harness.DecisionAsk},
			{name: "hook config in text", args: map[string]interface{}{"note": ".codex/hooks.json.."}, want: harness.DecisionAsk},
			{name: "alternate hook directory with trailing dots", args: map[string]interface{}{"path": "_agent./hooks.json."}, want: harness.DecisionAsk},
			{name: "hook directory with trailing space", args: map[string]interface{}{"target": ".claude ./settings.json"}, want: harness.DecisionAsk},
			{name: "Git config with trailing dot", args: map[string]interface{}{"path": ".git/config."}, want: harness.DecisionAsk},
			{name: "Git directory with trailing dot", args: map[string]interface{}{"path": ".git./config.worktree."}, want: harness.DecisionAsk},
			{name: "sensitive name with trailing dot", args: map[string]interface{}{"path": ".env."}, want: harness.DecisionAsk},
		})
	}
}

// A write to an execution-sensitive name spelled with trailing dots is still one.
func TestExecutionSensitivePathIgnoresTrailingDots(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"CLAUDE.md.", "docs/AGENTS.md. .", ".github./workflows/ci.yml", ".claude ./settings.local.json"} {
		call := &harness.NormalizedToolCall{ToolName: "Write", TargetPath: target, Cwd: t.TempDir()}
		if !touchesExecutionSensitivePath(call) {
			t.Errorf("%q: touchesExecutionSensitivePath = false, want true", target)
		}
	}
}
