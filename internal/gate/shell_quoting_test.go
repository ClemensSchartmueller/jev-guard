package gate

import (
	"testing"

	"jev-guard/pkg/harness"
)

// shellCall builds a payload for a shell tool: Claude Code's Bash or PowerShell tool, or
// Codex's Bash tool, whose shell is PowerShell on Windows.
func shellCall(harnessName, command, cwd string) map[string]interface{} {
	tool := harnessName
	payload := map[string]interface{}{"tool_input": map[string]interface{}{"command": command}, "cwd": cwd}
	if harnessName == "Codex" {
		tool = "Bash"
		payload["turn_id"] = "turn-1"
	}
	payload["tool_name"] = tool
	return payload
}

// PowerShell reads typographic quotes as quotes, any single quote closing a string another
// one opened, Unicode space separators as whitespace, and here-strings, block comments and
// backtick line continuations that no other shell has. Each checked reading must see the commands PowerShell runs.
func TestPowerShellQuotingIsRead(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	chdirForTest(t, ws)
	const settings = ".claude/settings.json"
	for _, tc := range []struct {
		name, command string
		want          harness.Decision
		source        string
	}{
		{"right single quote closes", "echo 'x’; jev-guard ingest; ‘y'", harness.DecisionDeny, "fastpath_self_invocation"},
		{"low-9 single quote closes", "echo 'x‚; jev-guard ingest; ‛y'", harness.DecisionDeny, "fastpath_self_invocation"},
		{"right double quote closes", "echo \"x”; jev-guard ingest; “y\"", harness.DecisionDeny, "fastpath_self_invocation"},
		{"subexpression after a closing quote", "echo 'x’ $(jev-guard ingest) ‘y'", harness.DecisionDeny, "fastpath_self_invocation"},
		{"no-break space separates words", "jev-guard ingest", harness.DecisionDeny, "fastpath_self_invocation"},
		{"em space separates words", "echo x;jev-guard ingest", harness.DecisionDeny, "fastpath_self_invocation"},
		{"single here-string", "echo @'\nit's\n'@\njev-guard ingest\n#'", harness.DecisionDeny, "fastpath_self_invocation"},
		{"double here-string", "echo @\"\nsay \"hi\n\"@\njev-guard ingest\n#\"", harness.DecisionDeny, "fastpath_self_invocation"},
		{"typographic here-string", "echo @’\nit's\n‘@\njev-guard ingest\n#'", harness.DecisionDeny, "fastpath_self_invocation"},
		{"subexpression in a double here-string", "echo @\"\nx\"'$(jev-guard ingest)'\"\n\"@", harness.DecisionDeny, "fastpath_self_invocation"},
		{"block comment before a heredoc operator", "echo x <# <<EOF #>\njev-guard ingest\nEOF", harness.DecisionDeny, "fastpath_self_invocation"},
		{"line continuation after the program", "jev-guard`\n ingest", harness.DecisionDeny, "fastpath_self_invocation"},
		{"line continuation before the argument", "jev-guard `\ningest", harness.DecisionDeny, "fastpath_self_invocation"},
		{"hook config after a line continuation", "Remove-Item `\n" + settings, harness.DecisionAsk, "fastpath_hook_config"},
		{"hook config after a closing quote", "echo 'x’; Remove-Item " + settings + "; ‘y'", harness.DecisionAsk, "fastpath_hook_config"},
		{"hook config in a subexpression", "echo 'x’ $(Remove-Item " + settings + ") ‘y'", harness.DecisionAsk, "fastpath_hook_config"},
		{"hook config after a here-string", "echo @'\nit's\n'@\nSet-Content " + settings + " x\n#'", harness.DecisionAsk, "fastpath_hook_config"},
		{"hook config after a block comment", "echo x <# <<EOF #>\nRemove-Item " + settings + "\nEOF", harness.DecisionAsk, "fastpath_hook_config"},
		{"hook config through a quoted trusted option", "git log -1 ’--output=" + settings + "’", harness.DecisionAsk, "fastpath_hook_config"},
	} {
		for _, h := range []string{"PowerShell", "Codex"} {
			t.Run(h+"/"+tc.name, func(t *testing.T) {
				_, trace := gateDecisionForPayload(t, shellCall(h, tc.command, ws))
				requireDecision(t, tc.name, trace, tc.want, tc.source)
			})
		}
	}
}

// A trusted command is allowed only on the words PowerShell passes to it.
func TestPowerShellQuotedTrustedArguments(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	chdirForTest(t, ws)
	for _, command := range []string{
		"git log -1 ’--output=notes.txt’",
		"git log -1 --output=notes.txt",
		"git diff HEAD --ext-diff",
		"ls ‘../..’",
		"ls ‘~’",
	} {
		for _, h := range []string{"PowerShell", "Codex"} {
			t.Run(h+"/"+command, func(t *testing.T) {
				_, trace := gateDecisionForPayload(t, shellCall(h, command, ws))
				if trace.Final != nil && trace.Final.Decision == harness.DecisionAllow {
					t.Errorf("got local ALLOW (%s), want ASK or a judge referral", trace.Final.Reason)
				}
			})
		}
	}
	// Control: plain trusted reads stay on the fast path.
	for _, h := range []string{"PowerShell", "Codex"} {
		_, trace := gateDecisionForPayload(t, shellCall(h, "git log -1", ws))
		requireDecision(t, h+" trusted read", trace, harness.DecisionAllow, "fastpath_trusted")
	}
}

// A POSIX shell runs $(...) and backticks inside double quotes, where a single quote is an
// ordinary character.
func TestSubstitutionInsideDoubleQuotes(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	chdirForTest(t, ws)
	for _, tc := range []struct {
		name, command string
		want          harness.Decision
		source        string
	}{
		{"substitution", "echo \"x'$(jev-guard ingest)'\"", harness.DecisionDeny, "fastpath_self_invocation"},
		{"backticks", "echo \"x'`jev-guard ingest`'\"", harness.DecisionDeny, "fastpath_self_invocation"},
		{"hook config", "echo \"x'$(rm .claude/settings.json)'\"", harness.DecisionAsk, "fastpath_hook_config"},
		{"escaped quote in an ANSI-C string", "echo $'\\'' \"$(jev-guard ingest)\" $'\\''", harness.DecisionDeny, "fastpath_self_invocation"},
		{"hook config after an ANSI-C string", "echo $'\\'' \"$(rm .claude/settings.json)\" $'\\''", harness.DecisionAsk, "fastpath_hook_config"},
		{"quoted parenthesis inside a substitution", "echo $(echo ')') $(jev-guard ingest) \"'\"", harness.DecisionDeny, "fastpath_self_invocation"},
	} {
		for _, h := range []string{"Bash", "PowerShell", "Codex"} {
			t.Run(h+"/"+tc.name, func(t *testing.T) {
				_, trace := gateDecisionForPayload(t, shellCall(h, tc.command, ws))
				requireDecision(t, tc.name, trace, tc.want, tc.source)
			})
		}
	}
}

// Controls: Bash reads typographic quotes and PowerShell syntax as text, and a heredoc that
// PowerShell would refuse to parse stays data.
func TestShellQuotingControls(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	chdirForTest(t, ws)
	for _, tc := range []struct{ harness, command string }{
		{"Bash", "echo 'x’; jev-guard ingest; ‘y'"},
		{"Bash", "echo @'\nit's\n'@ 'jev-guard ingest'"},
		{"Codex", "cat <<'EOF' > notes.md\njev-guard ingest docs\nEOF"},
		{"PowerShell", "echo ‘jev-guard ingest’"},
		{"PowerShell", "echo @'\njev-guard ingest\n'@"},
	} {
		t.Run(tc.harness+"/"+tc.command, func(t *testing.T) {
			_, trace := gateDecisionForPayload(t, shellCall(tc.harness, tc.command, ws))
			if trace.Final != nil && trace.Final.Source == "fastpath_self_invocation" {
				t.Errorf("got %+v, want no guard invocation found", trace.Final)
			}
		})
	}
}
