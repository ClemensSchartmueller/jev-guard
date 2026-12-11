package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestInstallClaudeHooksWritesExecForm checks that Claude Code hooks start
// jev-guard directly, so no shell (Git Bash or PowerShell) reads the path.
func TestInstallClaudeHooksWritesExecForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	exe := `C:\Users\Jane Doe\.jevguard\bin\jev-guard.exe`
	if changed, err := installAgentHooks(path, "claude", exe); err != nil || !changed {
		t.Fatalf("install: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// An empty argument list must be written as [], which selects exec form;
	// null or a missing field would make Claude Code run the path in a shell.
	if strings.Contains(string(data), "null") || strings.Count(string(data), `"args": []`) != 3 {
		t.Fatalf("PreToolUse, PostToolUse and PostToolUseFailure need \"args\": []:\n%s", data)
	}
	var root map[string]map[string][]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	for event, want := range map[string][]interface{}{
		"UserPromptSubmit":   {"ingest"},
		"Stop":               {"end-turn"},
		"PreToolUse":         {},
		"PostToolUse":        {},
		"PostToolUseFailure": {},
	} {
		entries := root["hooks"][event]
		if len(entries) != 1 {
			t.Fatalf("%s: got %d entries, want 1", event, len(entries))
		}
		handler := firstHandler(entries[0])
		if handler["command"] != exe || !reflect.DeepEqual(handler["args"], want) {
			t.Fatalf("%s handler = %v, want command %q and args %v", event, handler, exe, want)
		}
		if _, ok := handler["shell"]; ok {
			t.Fatalf("%s handler names a shell: %v", event, handler)
		}
	}
}

// TestInstallClaudeHooksUpgradesShellFormInPlace checks that every shell-form
// spelling an earlier init (or a manual workaround) wrote becomes exec form in
// place, without a duplicate, and that a second run changes nothing.
func TestInstallClaudeHooksUpgradesShellFormInPlace(t *testing.T) {
	t.Parallel()
	exe := `C:\jg\jev-guard.exe`
	legacy := map[string]string{
		"double-quoted Windows path": `"C:\\old\\jev-guard.exe"`,
		"PowerShell call operator":   `& \"C:\\old\\jev-guard.exe\"`,
		"single-quoted POSIX path":   `'/old/jev-guard'`,
		"bare name":                  `jev-guard`,
	}
	for name, base := range legacy {
		t.Run(name, func(t *testing.T) {
			if strings.HasPrefix(base, `"`) {
				base = `\"` + strings.Trim(base, `"`) + `\"`
			}
			path := filepath.Join(t.TempDir(), "settings.json")
			original := `{"hooks":{` +
				`"UserPromptSubmit":[{"matcher":".*","hooks":[{"type":"command","command":"` + base + ` ingest"}]}],` +
				`"Stop":[{"hooks":[{"type":"command","command":"` + base + ` end-turn","shell":"powershell"}]}],` +
				`"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"` + base + `","shell":"bash"},{"type":"command","command":"other-hook"}]}]}}`
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if changed, err := installAgentHooks(path, "claude", exe); err != nil || !changed {
				t.Fatalf("upgrade: changed=%v err=%v", changed, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), `"shell"`) || strings.Contains(string(data), "old") {
				t.Fatalf("legacy shell-form entry left behind:\n%s", data)
			}
			if strings.Count(string(data), `"ingest"`) != 1 || strings.Count(string(data), `"end-turn"`) != 1 || !strings.Contains(string(data), "other-hook") {
				t.Fatalf("expected one handler per role and the user's hook kept:\n%s", data)
			}
			if changed, err := installAgentHooks(path, "claude", exe); err != nil || changed {
				t.Fatalf("second init: changed=%v err=%v", changed, err)
			}
		})
	}
}

func TestReadManagedHook(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		agent    string
		handler  string
		args     []string
		execForm bool
		ok       bool
	}{
		{"exec form", "claude", `{"command":"C:\\jg\\jev-guard.exe","args":["ingest"]}`, []string{"ingest"}, true, true},
		{"exec form without arguments", "claude", `{"command":"/jg/jev-guard","args":[]}`, []string{}, true, true},
		{"null args is shell form", "claude", `{"command":"/jg/jev-guard","args":null}`, []string{}, false, true},
		{"shell form", "claude", `{"command":"'/jg/jev-guard' end-turn"}`, []string{"end-turn"}, false, true},
		{"PowerShell call operator", "codex", `{"command":"& 'C:\\O''Brien\\jev-guard.exe' ingest"}`, []string{"ingest"}, false, true},
		{"upper-case Windows name", "codex", `{"command":"C:\\JG\\JEV-GUARD.EXE"}`, []string{}, false, true},
		{"Antigravity flag", "antigravity", `{"command":"jev-guard --antigravity-hook"}`, []string{AntigravityHookFlag}, false, true},
		{"Codex flag", "codex", `{"command":"& 'C:\\jg\\jev-guard.exe' --codex-hook"}`, []string{CodexHookFlag}, false, true},
		// Codex and Antigravity ignore args, so they run command as a shell string.
		{"Codex ignores args", "codex", `{"command":"/jg/jev-guard","args":["ingest"]}`, []string{}, false, true},
		{"Codex Windows override", "codex", `{"command":"my-unix-wrapper","commandWindows":"C:\\jg\\jev-guard.exe ingest"}`, []string{"ingest"}, false, true},
		// Hooks jev-guard doesn't manage.
		{"wrapper given a jev-guard path", "claude", `{"command":"/usr/bin/wrap /opt/jev-guard"}`, nil, false, false},
		{"other jev-guard arguments, exec form", "claude", `{"command":"/jg/jev-guard","args":["--help"]}`, nil, true, false},
		{"other jev-guard arguments, shell form", "codex", `{"command":"/jg/jev-guard status"}`, nil, false, false},
		{"other binary", "claude", `{"command":"/jg/other","args":[]}`, nil, true, false},
		{"args not a list", "claude", `{"command":"/jg/jev-guard","args":"ingest"}`, nil, false, false},
		{"args not strings", "claude", `{"command":"/jg/jev-guard","args":[1]}`, nil, false, false},
		{"unterminated quote", "codex", `{"command":"'/jg/jev-guard"}`, nil, false, false},
		{"no command", "claude", `{"args":[]}`, nil, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var handler map[string]interface{}
			if err := json.Unmarshal([]byte(c.handler), &handler); err != nil {
				t.Fatal(err)
			}
			args, execForm, ok := readManagedHook(handler, c.agent)
			if ok != c.ok || (ok && (execForm != c.execForm || !reflect.DeepEqual(args, c.args))) {
				t.Fatalf("readManagedHook(%s, %s) = %v, %v, %v; want %v, %v, %v", c.handler, c.agent, args, execForm, ok, c.args, c.execForm, c.ok)
			}
		})
	}
}

// TestInstallClaudeHooksUpgradesEveryDuplicate checks that every managed
// handler for a hook is upgraded, not only the first one found.
func TestInstallClaudeHooksUpgradesEveryDuplicate(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{"hooks":{"Stop":[` +
		`{"hooks":[{"type":"command","command":"/a/jev-guard end-turn"}]},` +
		`{"hooks":[{"type":"command","command":"/b/jev-guard end-turn","shell":"bash"},{"type":"command","command":"user-stop"}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentHooks(path, "claude", "/new/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "/a/") || strings.Contains(string(data), "/b/") || strings.Contains(string(data), `"shell"`) || !strings.Contains(string(data), "user-stop") {
		t.Fatalf("every managed Stop handler should be upgraded, and the user's kept:\n%s", data)
	}
	if changed, err := installAgentHooks(path, "claude", "/new/jev-guard"); err != nil || changed {
		t.Fatalf("second init: changed=%v err=%v", changed, err)
	}
}

// TestInstallClaudeHooksKeepsLookalikeUserHooks checks that hooks which only
// mention jev-guard are left alone, and jev-guard's own hook is still added.
func TestInstallClaudeHooksKeepsLookalikeUserHooks(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[` +
		`{"type":"command","command":"/usr/bin/wrap /opt/jev-guard"},` +
		`{"type":"command","command":"/opt/jev-guard","args":["--help"]}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentHooks(path, "claude", "/new/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "/usr/bin/wrap /opt/jev-guard") || !strings.Contains(string(data), `"--help"`) || !strings.Contains(string(data), "/new/jev-guard") {
		t.Fatalf("user hooks must stay and jev-guard's be added:\n%s", data)
	}
}

// TestInstallClaudeHooksRepairsNullArgs checks that an entry with "args": null,
// which Claude Code reads as a shell command, is upgraded instead of duplicated.
func TestInstallClaudeHooksRepairsNullArgs(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/old/jev-guard end-turn","args":null}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentHooks(path, "claude", "/new/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Count(string(data), `"end-turn"`) != 1 || strings.Contains(string(data), "/old/") {
		t.Fatalf("want one upgraded Stop handler:\n%s", data)
	}
}

// TestInstallCodexHooksDropsManagedCommandWindows checks that an older
// jev-guard commandWindows, which Codex would run instead of command on
// Windows, is removed, while a user's own one is kept.
func TestInstallCodexHooksDropsManagedCommandWindows(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hooks.json")
	original := `{"hooks":{` +
		`"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/jev-guard","commandWindows":"\"C:\\old\\jev-guard.exe\""}]}],` +
		`"Stop":[{"hooks":[{"type":"command","command":"/old/jev-guard end-turn","commandWindows":"my-wrapper.cmd end-turn"}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentHooks(path, "codex", "/new/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// One Stop handler: the managed command plus the user's own override.
	if strings.Contains(string(data), "old") || !strings.Contains(string(data), "my-wrapper.cmd") || strings.Count(string(data), "end-turn") != 2 {
		t.Fatalf("want the managed commandWindows removed and the user's kept:\n%s", data)
	}
}
