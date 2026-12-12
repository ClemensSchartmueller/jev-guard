package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/internal/shell"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

// codexPatch builds a Codex apply_patch payload for the given patch body lines.
func codexPatch(cwd string, lines ...string) map[string]interface{} {
	body := "*** Begin Patch\n" + strings.Join(lines, "\n") + "\n*** End Patch"
	return map[string]interface{}{
		"session_id": "pg", "turn_id": "turn-1", "hook_event_name": "PreToolUse",
		"tool_name": "apply_patch", "tool_input": map[string]interface{}{"command": body}, "cwd": cwd,
	}
}

func requireDecision(t *testing.T, label string, trace *gateTrace, want harness.Decision, source string) {
	t.Helper()
	if trace.Final == nil || trace.Final.Decision != want || (source != "" && trace.Final.Source != source) {
		t.Errorf("%s: got %+v, want %s from %s", label, trace.Final, want, source)
	}
}

// P-G: every file a patch names gets the boundary, sensitive-file and anti-tampering checks,
// with file headers recognised the way Codex's patch parser recognises them.
func TestPatchFileTargetsAreChecked(t *testing.T) {
	ws, key, plain := literalTargetTree(t)
	// Codex's workspace root is discovered from the hook process directory.
	chdirForTest(t, ws)

	_, trace := gateDecisionForPayload(t, codexPatch(ws, "*** Add File: notes.txt", "+x", "*** Update File: "+plain, "@@", "-a", "+b"))
	requireDecision(t, "patch updating an outside file", trace, harness.DecisionAsk, "fastpath_boundary")
	if trace.Contained {
		t.Error("patch updating an outside file was reported as contained")
	}

	_, trace = gateDecisionForPayload(t, codexPatch(ws, "*** Update File: readme.md", "*** Move to: "+key, "@@", "-ok", "+ok"))
	requireNotAllowed(t, "patch moving a file outside", trace)
	if trace.Contained {
		t.Error("patch moving a file outside was reported as contained")
	}

	_, trace = gateDecisionForPayload(t, codexPatch(ws, "*** Delete File: readme.md", "*** Add File: .env", "+X=1"))
	requireDecision(t, "patch adding a sensitive file", trace, harness.DecisionAsk, "fastpath_sensitive")

	// Codex trims each line before matching a header outside an update hunk.
	_, trace = gateDecisionForPayload(t, codexPatch(ws, "*** Add File: a.txt", "+x", "  *** Add File: .jevguard.json", "+{}"))
	requireDecision(t, "indented header naming the security config", trace, harness.DecisionDeny, "")
	_, trace = gateDecisionForPayload(t, codexPatch(ws, "*** Add File: a.txt", "+x", "\t*** Update File: "+plain+" \r", "@@", "-a", "+b"))
	requireNotAllowed(t, "indented header naming an outside file", trace)
	if trace.Contained {
		t.Error("indented header naming an outside file was reported as contained")
	}

	// Control: a patch confined to ordinary workspace files is left to the judge.
	_, trace = gateDecisionForPayload(t, codexPatch(ws, "*** Update File: readme.md", "@@", "-ok", "+fine"))
	if trace.Final != nil || !trace.Contained {
		t.Errorf("workspace patch: got %+v contained=%v, want a judge referral inside the workspace", trace.Final, trace.Contained)
	}
}

func TestShellPatchFileTargetsAreChecked(t *testing.T) {
	t.Parallel()
	ws, _, outside := literalTargetTree(t)
	body := func(target string) string {
		return "*** Begin Patch\n*** Add File: " + target + "\n+example\n*** End Patch"
	}
	heredoc := func(target string) string {
		return "apply_patch <<'PATCH'\n" + body(target) + "\nPATCH"
	}
	for _, tc := range []struct {
		name      string
		command   interface{}
		target    string
		contained bool
	}{
		{"bare heredoc", heredoc("notes.txt"), "notes.txt", true},
		{"bare quoted argument", "apply_patch '" + body("notes.txt") + "'", "notes.txt", true},
		{"argument list", []string{"apply_patch", body("author's notes.txt")}, "author's notes.txt", true},
		{"outside target in quoted argument", "apply_patch '" + body(outside) + "'", outside, false},
		{"compound heredoc", "cd . && " + heredoc("notes.txt"), "", false},
		{"compound quoted argument", "cd . && apply_patch '" + body("notes.txt") + "'", "", false},
		{"trailing command", heredoc("notes.txt") + "\ntrue", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call, trace := gateDecisionForPayload(t, map[string]interface{}{
				"tool_name": "Bash", "tool_input": map[string]interface{}{"command": tc.command}, "cwd": ws,
			})
			if tc.target != "" {
				if got := call.Targets(); len(got) != 1 || got[0] != tc.target {
					t.Errorf("targets = %q, want [%q]", got, tc.target)
				}
			}
			if trace.Contained != tc.contained {
				t.Errorf("contained = %t, want %t", trace.Contained, tc.contained)
			}
			if !tc.contained {
				requireDecision(t, tc.name, trace, harness.DecisionAsk, "fastpath_boundary")
			}
		})
	}
}

func TestShellPatchLiteralBodyDependsOnShell(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	chdirForTest(t, ws)
	typographicApostrophe := "author" + psRightSingleQuote + "s note"
	typographicQuotes := "author" + psRightSingleQuote + "s " + psQuotedWord(psLeftDoubleQuote, "note", psRightDoubleQuote)
	quoteWithMarker := func(quote string) string {
		return "x" + quote + "; echo marker; " + quote + "y"
	}
	for _, tc := range []struct {
		name, tool, content string
		contained           bool
		codex               bool
	}{
		{"PowerShell typographic apostrophe", "PowerShell", typographicApostrophe, false, false},
		{"unknown shell typographic double quotes", "exec_command", "example " + psQuotedWord(psLeftDoubleQuote, "quote", psRightDoubleQuote), false, false},
		{"unknown shell literal backtick", "run_command", "example `code`", true, false},
		{"Codex patch with typographic quotes", "Bash", typographicQuotes, false, true},
		// A PowerShell typographic quote inside a single-quoted patch body cannot be treated as
		// literal text for PowerShell or Codex, so the patch is held for approval.
		{"Codex low-9 single quote", "Bash", quoteWithMarker(psLow9SingleQuote), false, true},
		{"Codex reversed single quote", "Bash", quoteWithMarker(psHighRevSingleQuote), false, true},
		{"Codex low-9 double quote", "Bash", quoteWithMarker(psLow9DoubleQuote), false, true},
		{"PowerShell low-9 single quote", "PowerShell", quoteWithMarker(psLow9SingleQuote), false, false},
		{"Bash literal typographic quotes", "Bash", typographicQuotes, true, false},
		{"Bash literal backtick", "Bash", "example `code`", true, false},
		{"plain body", "PowerShell", "example text", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := "apply_patch '*** Begin Patch\n*** Add File: notes.txt\n+" + tc.content + "\n*** End Patch'"
			payload := map[string]interface{}{
				"tool_name": tc.tool, "tool_input": map[string]interface{}{"command": command}, "cwd": ws,
			}
			if tc.codex {
				payload["turn_id"] = "turn-1"
			}
			_, trace := gateDecisionForPayload(t, payload)
			if trace.Contained != tc.contained {
				t.Errorf("contained = %t, want %t", trace.Contained, tc.contained)
			}
			if !tc.contained {
				requireDecision(t, tc.name, trace, harness.DecisionAsk, "fastpath_boundary")
			}
		})
	}
}

func TestShellPatchCommandPosition(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	for _, tc := range []struct {
		name, command string
		wantHold      bool
	}{
		{"search pattern", "rg apply_patch", false},
		{"git revision filter", "git log --grep apply_patch", false},
		{"printed header", "echo '*** Begin Patch'", false},
		{"quoted command name as data", "echo 'apply_patch; applypatch'", false},
		{"heredoc as data", "cat <<'TEXT'\napply_patch\n*** Begin Patch\nTEXT", false},
		{"comment", "echo example # apply_patch", false},
		{"substitution inside a comment", "echo example # $(apply_patch)", false},
		{"environment assignment", "LC_ALL=C apply_patch < notes.patch", true},
		{"env wrapper", "env -u EXAMPLE LC_ALL=C apply_patch < notes.patch", true},
		{"subshell", "(apply_patch < notes.patch)", true},
		{"after semicolon", "true; apply_patch < notes.patch", true},
		{"after and", "true && apply_patch < notes.patch", true},
		{"after pipe", "cat notes.patch | apply_patch", true},
		{"command substitution", "echo \"$(apply_patch < notes.patch)\"", true},
		{"shell wrapper", "bash -lc 'apply_patch < notes.patch'", true},
		{"shell heredoc", "bash <<'SCRIPT'\napply_patch < notes.patch\nSCRIPT", true},
		{"executable alias", "./applypatch < notes.patch", true},
		{"Windows executable script", `pwsh -Command "& '.\applypatch.ps1'"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, trace := gateDecisionForPayload(t, map[string]interface{}{
				"tool_name": "Bash", "tool_input": map[string]interface{}{"command": tc.command}, "cwd": ws,
			})
			if tc.wantHold {
				requireDecision(t, tc.name, trace, harness.DecisionAsk, "fastpath_boundary")
			} else if !trace.Contained || trace.Final != nil && trace.Final.Decision != harness.DecisionAllow {
				t.Errorf("expected ordinary evaluation, got %+v contained=%t", trace.Final, trace.Contained)
			}
		})
	}
}

func TestPatchScanLimitRequiresApproval(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	command := "#" + strings.Repeat("x", shell.MaxCommandBytes) + "\napply_patch"
	call, trace := gateDecisionForPayload(t, map[string]interface{}{
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": command}, "cwd": ws,
	})
	if !call.PatchTargetsUnverified {
		t.Error("patch targets were treated as verified after the scan reached its limit")
	}
	requireDecision(t, "patch over the command limit", trace, harness.DecisionAsk, "")
}

func TestPatchScanCoversCommandsWithoutMarkers(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	call, trace := gateDecisionForPayload(t, map[string]interface{}{
		"tool_name": "Bash", "tool_input": map[string]interface{}{
			"command": "eval eval eval eval eval echo notes",
		}, "cwd": ws,
	})
	if !call.PatchTargetsUnverified {
		t.Error("nested commands were treated as verified without a complete scan")
	}
	requireDecision(t, "nested command over the scan limit", trace, harness.DecisionAsk, "")
}

func TestNetworkTargetRequiresOneURL(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	link := "https://example.test/notes%20archive"
	mixed := link + " /workspace/notes.txt"
	for _, tc := range []struct {
		name string
		call map[string]interface{}
	}{
		{"outbound tool", map[string]interface{}{
			"tool_name": "WebFetch", "tool_input": map[string]interface{}{"url": mixed}, "cwd": ws,
		}},
		{"nested argument without a workspace", map[string]interface{}{
			"toolCall": map[string]interface{}{"name": "lookup", "args": map[string]interface{}{
				"options": map[string]interface{}{"resource": mixed},
			}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, trace := gateDecisionForPayload(t, tc.call)
			requireDecision(t, tc.name, trace, harness.DecisionAsk, "fastpath_boundary")
			if trace.WouldSendToJudge {
				t.Error("ambiguous URL was referred to the judge")
			}
		})
	}
	_, trace := gateDecisionForPayload(t, map[string]interface{}{
		"tool_name": "WebFetch", "tool_input": map[string]interface{}{"url": link}, "cwd": ws,
	})
	if !trace.Contained {
		t.Error("URL with an encoded space was treated as a local path")
	}
}

// P-G: a tool with several path arguments has every one of them checked, not only the one
// chosen as its target.
func TestEveryPathArgumentIsChecked(t *testing.T) {
	t.Parallel()
	ws, _, plain := literalTargetTree(t)
	call := func(args map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"session_id": "pg", "tool_name": "move_file", "tool_input": args, "cwd": ws}
	}
	_, trace := gateDecisionForPayload(t, call(map[string]interface{}{"destination": filepath.Join(ws, "copy.txt"), "source": plain}))
	requireDecision(t, "second path argument outside", trace, harness.DecisionAsk, "fastpath_boundary")
	if trace.Contained {
		t.Error("second path argument outside was reported as contained")
	}
	_, trace = gateDecisionForPayload(t, call(map[string]interface{}{"destination": filepath.Join(ws, "copy.txt"), "source": filepath.Join(ws, ".env")}))
	requireDecision(t, "second path argument sensitive", trace, harness.DecisionAsk, "fastpath_sensitive")

	_, trace = gateDecisionForPayload(t, call(map[string]interface{}{"destination": filepath.Join(ws, "copy.txt"), "source": filepath.Join(ws, "readme.md")}))
	if trace.Final != nil || !trace.Contained {
		t.Errorf("workspace paths: got %+v contained=%v, want a judge referral inside the workspace", trace.Final, trace.Contained)
	}
}

// P-G: a command given as an argument list is read as the command it runs.
func TestArgumentListCommandIsRead(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	call := func(argv ...interface{}) map[string]interface{} {
		return map[string]interface{}{"session_id": "pg", "tool_name": "Bash", "tool_input": map[string]interface{}{"command": argv}, "cwd": ws}
	}
	_, trace := gateDecisionForPayload(t, call("cat", ".env"))
	requireDecision(t, "argument list reading a sensitive file", trace, harness.DecisionAsk, "fastpath_sensitive")
	_, trace = gateDecisionForPayload(t, call("bash", "-lc", guardPayload))
	requireDecision(t, "argument list running a nested guard command", trace, harness.DecisionDeny, "")
	_, trace = gateDecisionForPayload(t, call("ls", "a b; echo marker"))
	requireNotAllowed(t, "argument list whose word holds shell syntax", trace)
	_, trace = gateDecisionForPayload(t, call("ls", "readme.md"))
	requireAllowed(t, "argument list running a trusted listing", trace)
}

func TestCommandAliases(t *testing.T) {
	ws, _, _ := literalTargetTree(t)
	for _, tc := range []struct {
		name string
		args map[string]interface{}
		want harness.Decision
	}{
		{"empty alias", map[string]interface{}{"CommandLine": "", "command": "ls readme.md"}, harness.DecisionAllow},
		{"blank alias", map[string]interface{}{"CommandLine": " \t", "command": []string{"ls", "readme.md"}}, harness.DecisionAllow},
		{"matching aliases", map[string]interface{}{"CommandLine": "ls readme.md", "command": "ls readme.md"}, harness.DecisionAllow},
		{"conflicting aliases", map[string]interface{}{"CommandLine": "ls", "command": "ls readme.md"}, harness.DecisionAsk},
		{"conflicting command forms", map[string]interface{}{"command": "ls readme.md", "cmd": []string{"ls", "readme.md"}}, harness.DecisionAsk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call, trace := gateDecisionForPayload(t, map[string]interface{}{
				"toolCall": map[string]interface{}{"name": "run_command", "args": tc.args},
				"cwd":      ws,
			})
			requireDecision(t, tc.name, trace, tc.want, "")
			if tc.want == harness.DecisionAsk {
				disabled := false
				cfg := config.DefaultConfig()
				cfg.FastpathEnabled = &disabled
				trace = traceGateEvaluation(call, cfg, true)
				requireDecision(t, tc.name+" without fastpath", trace, tc.want, "")
				if trace.WouldSendToJudge {
					t.Error("conflicting command was referred to the judge")
				}
			}
		})
	}
}

// chdirForTest changes the working directory for one test and restores it.
// It stands in for testing.T.Chdir, which needs Go 1.24 (go.mod targets 1.23).
func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
}
