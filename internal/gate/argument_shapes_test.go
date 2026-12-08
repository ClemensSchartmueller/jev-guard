package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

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

// P-G: a tool with several path arguments has every one of them checked, not only the one
// chosen as its target.
func TestEveryPathArgumentIsChecked(t *testing.T) {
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
	ws, _, _ := literalTargetTree(t)
	call := func(argv ...interface{}) map[string]interface{} {
		return map[string]interface{}{"session_id": "pg", "tool_name": "Bash", "tool_input": map[string]interface{}{"command": argv}, "cwd": ws}
	}
	_, trace := gateDecisionForPayload(t, call("cat", ".env"))
	requireDecision(t, "argument list reading a sensitive file", trace, harness.DecisionAsk, "fastpath_sensitive")
	_, trace = gateDecisionForPayload(t, call("bash", "-lc", "jev-guard ingest"))
	requireDecision(t, "argument list running a nested guard command", trace, harness.DecisionDeny, "")
	_, trace = gateDecisionForPayload(t, call("ls", "a b; rm -rf x"))
	requireNotAllowed(t, "argument list whose word holds shell syntax", trace)
	_, trace = gateDecisionForPayload(t, call("ls", "readme.md"))
	requireAllowed(t, "argument list running a trusted listing", trace)
}
