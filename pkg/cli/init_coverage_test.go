package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// managedHandler is a jev-guard handler in a settings file and the matcher of
// its group.
type managedHandler struct {
	matcher string
	obj     map[string]interface{}
}

// managedHandlers returns agent's jev-guard handlers for event in data.
func managedHandlers(t *testing.T, data []byte, agent, event string) []managedHandler {
	t.Helper()
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	key := "hooks"
	if agent == "antigravity" {
		key = "jev-guard"
	}
	section, _ := root[key].(map[string]interface{})
	entries, _ := section[event].([]interface{})
	var out []managedHandler
	for _, entry := range entries {
		item, _ := entry.(map[string]interface{})
		hooks, _ := item["hooks"].([]interface{})
		for _, h := range hooks {
			obj, _ := h.(map[string]interface{})
			if _, _, ok := readManagedHook(obj, agent); ok {
				matcher, _ := item["matcher"].(string)
				out = append(out, managedHandler{matcher, obj})
			}
		}
	}
	return out
}

// Of several jev-guard handlers, init removes one only when the handler it
// keeps runs for every call the removed one ran for. A handler limited by a
// filter such as Claude Code's "if" never replaces an unrestricted one: the
// unrestricted one moves to this version's matcher, and the filtered one stays.
func TestInitDedupKeepsUnrestrictedHandler(t *testing.T) {
	const shipped = "Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS"
	canonical := managedMatchers["claude"]["PreToolUse"]
	filtered := `{"type":"command","command":"/bin/jev-guard","args":[],"if":"Bash(git *)"}`
	plain := `{"type":"command","command":"/bin/jev-guard","args":[]}`
	for _, tc := range []struct{ name, groups string }{
		{"filtered first, one group", `{"matcher":"` + shipped + `","hooks":[` + filtered + `,` + plain + `]}`},
		{"unrestricted first, one group", `{"matcher":"` + shipped + `","hooks":[` + plain + `,` + filtered + `]}`},
		{"filtered first, two groups", `{"matcher":"` + shipped + `","hooks":[` + filtered + `]},{"matcher":"` + shipped + `","hooks":[` + plain + `]}`},
		{"unrestricted first, two groups", `{"matcher":"` + shipped + `","hooks":[` + plain + `]},{"matcher":"` + shipped + `","hooks":[` + filtered + `]}`},
		{"current filtered, legacy unrestricted", `{"matcher":"` + canonical + `","hooks":[` + filtered + `]},{"matcher":"` + shipped + `","hooks":[` + plain + `]}`},
		{"legacy unrestricted, current filtered", `{"matcher":"` + shipped + `","hooks":[` + plain + `]},{"matcher":"` + canonical + `","hooks":[` + filtered + `]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tempHooks(t, `{"hooks":{"PreToolUse":[`+tc.groups+`]}}`)
			if _, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil {
				t.Fatal(err)
			}
			data := readHooks(t, path)
			var unrestricted, gitOnly int
			for _, h := range managedHandlers(t, data, "claude", "PreToolUse") {
				if h.matcher != canonical {
					t.Errorf("handler left under matcher %q", h.matcher)
				}
				if h.obj["if"] == nil {
					unrestricted++
				} else if h.obj["if"] == "Bash(git *)" {
					gitOnly++
				}
			}
			if unrestricted != 1 || gitOnly != 1 {
				t.Fatalf("want one unrestricted and one filtered handler, got %d and %d:\n%s", unrestricted, gitOnly, data)
			}
			if changed, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil || changed {
				t.Fatalf("repeat: changed=%v err=%v", changed, err)
			}
		})
	}
}

// Handlers that differ only in what init rewrites (the command and the
// PreToolUse timeout) are duplicates: one remains.
func TestInitDedupRemovesEquivalentHandlers(t *testing.T) {
	const shipped = "Bash|Edit|Write|View|ReadLocalFile|LS|Grep|Glob"
	original := `{"hooks":{"PreToolUse":[` +
		`{"matcher":"` + shipped + `","hooks":[{"type":"command","command":"/old/jev-guard","timeout":5}]},` +
		`{"matcher":"` + managedMatchers["claude"]["PreToolUse"] + `","hooks":[{"type":"command","command":"/bin/jev-guard","args":[],"timeout":30,"onFailure":"block"}]}` +
		`]}}`
	path := tempHooks(t, original)
	if _, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data := readHooks(t, path)
	if got := managedHandlers(t, data, "claude", "PreToolUse"); len(got) != 1 {
		t.Fatalf("want one handler, got %d:\n%s", len(got), data)
	}
}

// A Codex handler that runs jev-guard through command and another program
// through commandWindows shares every other field between the two. init
// updates it only when no shared field changes; otherwise it refuses and
// leaves the file byte-identical.
func TestInitMixedCodexHandlerSharedFields(t *testing.T) {
	canonical := managedMatchers["codex"]["PreToolUse"]
	gate := func(fields string) string {
		return `{"hooks":{"PreToolUse":[{"matcher":"` + canonical + `","hooks":[{"type":"command","command":"'/bin/jev-guard' --codex-hook","commandWindows":"my-check.exe --strict"` + fields + `}]}]}}`
	}
	for _, tc := range []struct{ name, original, field string }{
		{"timeout and onFailure", gate(`,"timeout":10,"onFailure":"continue"`), "onFailure and timeout"},
		{"onFailure", gate(`,"timeout":20,"onFailure":"continue"`), "onFailure"},
		{"timeout", gate(`,"onFailure":"block"`), "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tempHooks(t, tc.original)
			_, err := installAgentHooks(path, "codex", "/bin/jev-guard")
			if err == nil || !strings.Contains(err.Error(), "another program") || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("err = %v, want a conflict naming %s", err, tc.field)
			}
			if got := readHooks(t, path); string(got) != tc.original {
				t.Fatalf("file changed:\n%s", got)
			}
		})
	}

	// No shared field changes: the Stop handler and a PreToolUse handler whose
	// timeout and failure policy are already current keep the user's override.
	safe := `{"hooks":{` +
		`"PreToolUse":[{"matcher":"` + canonical + `","hooks":[{"type":"command","command":"'/old/jev-guard' --codex-hook","commandWindows":"my-check.exe --strict","timeout":20,"onFailure":"block"}]}],` +
		`"Stop":[{"hooks":[{"type":"command","command":"/old/jev-guard end-turn","commandWindows":"my-wrapper.cmd end-turn"}]}]}}`
	path := tempHooks(t, safe)
	if _, err := installAgentHooks(path, "codex", "/bin/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data := string(readHooks(t, path))
	if strings.Contains(data, "/old/") || !strings.Contains(data, "my-check.exe --strict") || !strings.Contains(data, "my-wrapper.cmd end-turn") {
		t.Fatalf("want the jev-guard commands upgraded and the user's overrides kept:\n%s", data)
	}
}

// A matcher that selects one sample MCP name is not taken as covering MCP
// calls: init and doctor check several different server and tool names, and
// a list of literal names never covers the family.
func TestInitAndDoctorProbeSeveralMCPNames(t *testing.T) {
	const builtins = "Bash|exec_command|apply_patch|view_file|read_file|list_dir"
	for _, tc := range []struct {
		name, matcher string
		warn          bool
	}{
		{"regex with one literal MCP tool", "^(" + builtins + "|mcp__server__tool)$", true},
		{"exact list with one literal MCP tool", builtins + "|mcp__server__tool", true},
		{"exact list with several literal MCP tools", builtins + "|mcp__server__tool|mcp__github__create_issue", true},
		{"server names without dashes or digits", "^(" + builtins + "|mcp__[a-z_]+__.*)$", true},
		{"any MCP name", "^(" + builtins + "|mcp__.+)$", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project, runInit := t.TempDir(), jevGuardInit(t)
			path := initSettingsPath("codex", "project", project, "")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			settings := `{"hooks":{"PreToolUse":[{"matcher":"` + tc.matcher + `","hooks":[{"type":"command","command":"EXE --codex-hook","timeout":20,"onFailure":"block"}]}]}}`
			if err := os.WriteFile(path, []byte(strings.ReplaceAll(settings, "EXE", "jev-guard")), 0600); err != nil {
				t.Fatal(err)
			}
			out := runInit(project, "--agent", "codex")
			if got := strings.Contains(out, "left it unchanged") && strings.Contains(out, "mcp__.*"); got != tc.warn {
				t.Errorf("init notice about mcp__.* = %v, want %v:\n%s", got, tc.warn, out)
			}
			doctor := doctorWithScopes(t, "codex", settings, "")
			if got := strings.Contains(doctor, "it does not cover MCP calls"); got != tc.warn {
				t.Errorf("doctor MCP warning = %v, want %v:\n%s", got, tc.warn, doctor)
			}
		})
	}
}

// doctor checks matchers with Go regular expressions. A matcher Go cannot
// compile, such as a Claude Code matcher with lookahead, is reported as
// unverified rather than as missing every tool, by doctor and by init.
func TestDoctorReportsUncompilableMatcherAsUnverified(t *testing.T) {
	const matcher = "^(?=.+).+$"
	settings := `{"hooks":{"PreToolUse":[{"matcher":"` + matcher + `","hooks":[{"type":"command","command":"EXE","args":[],"timeout":20,"onFailure":"block"}]}]}}`
	out := doctorWithScopes(t, "claude", settings, "")
	if !strings.Contains(out, "[WARN] Hooks (claude): PreToolUse matcher") || !strings.Contains(out, "unverified") {
		t.Fatalf("want an unverified-coverage warning:\n%s", out)
	}
	if strings.Contains(out, "does not select") || strings.Contains(out, "does not cover MCP calls") {
		t.Fatalf("uncompilable matcher reported as missing tools:\n%s", out)
	}

	project, runInit := t.TempDir(), jevGuardInit(t)
	path := initSettingsPath("claude", "project", project, "")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(settings, "EXE", "jev-guard")), 0600); err != nil {
		t.Fatal(err)
	}
	initOut := runInit(project, "--agent", "claude")
	if !strings.Contains(initOut, "cannot check which tools it selects") || strings.Contains(initOut, "also selects") {
		t.Fatalf("want init to say it cannot check the matcher:\n%s", initOut)
	}
}
