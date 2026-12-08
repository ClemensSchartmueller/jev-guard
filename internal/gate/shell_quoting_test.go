package gate

import (
	"fmt"
	"testing"

	"jev-guard/pkg/harness"
)

const (
	// PowerShell typographic quote characters and Unicode space separators.
	psLeftSingleQuote    = "\u2018"
	psRightSingleQuote   = "\u2019"
	psLow9SingleQuote    = "\u201a"
	psHighRevSingleQuote = "\u201b"
	psLeftDoubleQuote    = "\u201c"
	psRightDoubleQuote   = "\u201d"
	psLow9DoubleQuote    = "\u201e"
	psNoBreakSpace       = "\u00a0"
	psEmSpace            = "\u2003"

	// Shared payloads for cases whose asserted source requires a guard
	// invocation or a protected hook-config path.
	guardCmdName    = "jev-guard"
	guardSubcommand = "ingest"
	guardPayload    = guardCmdName + " " + guardSubcommand
	hookConfigPath  = ".claude/settings.json"
	psRemoveHookCmd = "Remove-Item " + hookConfigPath
	psSetHookCmd    = "Set-Content " + hookConfigPath + " x"
	posixRemoveHook = "rm " + hookConfigPath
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

// Syntax-construct composers for shell-reader regression inputs.
func psCloseQuotedAndRun(openQuote, closeQuote, reopenQuote, tailQuote, payload string) string {
	return fmt.Sprintf("echo %sx%s; %s; %sy%s", openQuote, closeQuote, payload, reopenQuote, tailQuote)
}

func psCloseQuotedSubexpr(closeQuote, reopenQuote, payload string) string {
	return fmt.Sprintf("echo 'x%s $(%s) %sy'", closeQuote, payload, reopenQuote)
}

func psHereStringThen(openQuote, body, closeQuote, payload, trailingComment string) string {
	return fmt.Sprintf("echo @%s\n%s\n%s@\n%s\n%s", openQuote, body, closeQuote, payload, trailingComment)
}

func psDoubleHereStringSubexpr(payload string) string {
	return fmt.Sprintf("echo @\"\nx\"'$(%s)'\"\n\"@", payload)
}

func psBlockCommentBeforeHeredoc(payload string) string {
	return fmt.Sprintf("echo x <# <<EOF #>\n%s\nEOF", payload)
}

func psLineContinuation(before, after string) string {
	return before + "`\n" + after
}

func psQuotedWord(openQuote, word, closeQuote string) string {
	return openQuote + word + closeQuote
}

func posixDoubleQuotedSingleQuoteSubexpr(payload string) string {
	return fmt.Sprintf("echo \"x'$(%s)'\"", payload)
}

func posixDoubleQuotedSingleQuoteBacktick(payload string) string {
	return "echo \"x'`" + payload + "`'\""
}

func posixANSICEscapedQuoteSubexpr(payload string) string {
	return fmt.Sprintf("echo $'\\'' \"$(%s)\" $'\\''", payload)
}

func posixQuotedParenSubexpr(payload string) string {
	return fmt.Sprintf("echo $(echo ')') $(%s) \"'\"", payload)
}

// PowerShell reads typographic quotes as quotes, any single quote closing a string another
// one opened, Unicode space separators as whitespace, and here-strings, block comments and
// backtick line continuations that no other shell has. Each checked reading must see the commands PowerShell runs.
func TestPowerShellQuotingIsRead(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	chdirForTest(t, ws)
	for _, tc := range []struct {
		name, command string
		want          harness.Decision
		source        string
	}{
		{
			"typographic right single closing quote",
			psCloseQuotedAndRun("'", psRightSingleQuote, psLeftSingleQuote, "'", guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"typographic low-9 single closing quote",
			psCloseQuotedAndRun("'", psLow9SingleQuote, psHighRevSingleQuote, "'", guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"typographic right double closing quote",
			psCloseQuotedAndRun("\"", psRightDoubleQuote, psLeftDoubleQuote, "\"", guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"subexpression after a typographic closing quote",
			psCloseQuotedSubexpr(psRightSingleQuote, psLeftSingleQuote, guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"no-break space separating words",
			guardCmdName + psNoBreakSpace + guardSubcommand,
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"em space separating words",
			"echo x;" + guardCmdName + psEmSpace + guardSubcommand,
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"single-quoted here-string",
			psHereStringThen("'", "it's", "'", guardPayload, "#'"),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"double-quoted here-string",
			psHereStringThen("\"", "say \"hi", "\"", guardPayload, "#\""),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"typographic here-string",
			psHereStringThen(psRightSingleQuote, "it's", psLeftSingleQuote, guardPayload, "#'"),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"subexpression in a double-quoted here-string",
			psDoubleHereStringSubexpr(guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"block comment before a heredoc operator",
			psBlockCommentBeforeHeredoc(guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"line continuation after the program",
			psLineContinuation(guardCmdName, " "+guardSubcommand),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"line continuation before the argument",
			psLineContinuation(guardCmdName+" ", guardSubcommand),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"line continuation before a protected path",
			psLineContinuation("Remove-Item ", hookConfigPath),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"typographic closing quote before a protected path",
			psCloseQuotedAndRun("'", psRightSingleQuote, psLeftSingleQuote, "'", psRemoveHookCmd),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"subexpression naming a protected path after a closing quote",
			psCloseQuotedSubexpr(psRightSingleQuote, psLeftSingleQuote, psRemoveHookCmd),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"here-string before a protected path",
			psHereStringThen("'", "it's", "'", psSetHookCmd, "#'"),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"block comment before a heredoc operator and a protected path",
			psBlockCommentBeforeHeredoc(psRemoveHookCmd),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"typographic quotes around a trusted option naming a protected path",
			"git log -1 " + psQuotedWord(psRightSingleQuote, "--output="+hookConfigPath, psRightSingleQuote),
			harness.DecisionAsk, "fastpath_hook_config",
		},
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
	for _, tc := range []struct {
		name, command string
	}{
		{"typographic quotes around an option", "git log -1 " + psQuotedWord(psRightSingleQuote, "--output=notes.txt", psRightSingleQuote)},
		{"no-break space before an option", "git log -1" + psNoBreakSpace + "--output=notes.txt"},
		{"no-break space before a diff option", "git diff HEAD" + psNoBreakSpace + "--ext-diff"},
		{"typographic quotes around a parent directory", "ls " + psQuotedWord(psLeftSingleQuote, "../..", psRightSingleQuote)},
		{"typographic quotes around a home tilde", "ls " + psQuotedWord(psLeftSingleQuote, "~", psRightSingleQuote)},
	} {
		for _, h := range []string{"PowerShell", "Codex"} {
			t.Run(h+"/"+tc.name, func(t *testing.T) {
				_, trace := gateDecisionForPayload(t, shellCall(h, tc.command, ws))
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
		{
			"single quote inside a double-quoted string with command substitution",
			posixDoubleQuotedSingleQuoteSubexpr(guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"single quote inside a double-quoted string with backtick substitution",
			posixDoubleQuotedSingleQuoteBacktick(guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"single quote inside a double-quoted string with protected path substitution",
			posixDoubleQuotedSingleQuoteSubexpr(posixRemoveHook),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"ANSI-C string with an escaped quote before substitution",
			posixANSICEscapedQuoteSubexpr(guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
		{
			"ANSI-C string with an escaped quote before protected path substitution",
			posixANSICEscapedQuoteSubexpr(posixRemoveHook),
			harness.DecisionAsk, "fastpath_hook_config",
		},
		{
			"quoted closing parenthesis inside a substitution",
			posixQuotedParenSubexpr(guardPayload),
			harness.DecisionDeny, "fastpath_self_invocation",
		},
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
	for _, tc := range []struct{ name, harness, command string }{
		{"typographic quotes stay literal in Bash", "Bash", psCloseQuotedAndRun("'", psRightSingleQuote, psLeftSingleQuote, "'", guardPayload)},
		{"here-string syntax stays literal in Bash", "Bash", "echo @'\nit's\n'@ '" + guardPayload + "'"},
		{"heredoc body stays data in Codex", "Codex", "cat <<'EOF' > notes.md\n" + guardPayload + " docs\nEOF"},
		{"typographic single-quoted string stays data in PowerShell", "PowerShell", "echo " + psQuotedWord(psLeftSingleQuote, guardPayload, psRightSingleQuote)},
		{"single-quoted here-string body stays data in PowerShell", "PowerShell", "echo @'\n" + guardPayload + "\n'@"},
	} {
		t.Run(tc.harness+"/"+tc.name, func(t *testing.T) {
			_, trace := gateDecisionForPayload(t, shellCall(tc.harness, tc.command, ws))
			if trace.Final != nil && trace.Final.Source == "fastpath_self_invocation" {
				t.Errorf("got %+v, want no guard invocation found", trace.Final)
			}
		})
	}
}
