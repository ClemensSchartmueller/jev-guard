package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallAgentHooksPreservesSettingsAndIsIdempotent(t *testing.T) {
	t.Parallel()
	for _, agent := range initAgents {
		t.Run(agent, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			original := `{"unrelated":{"keep":true},"hooks":{"PreToolUse":[{"matcher":"Other","hooks":[{"type":"command","command":"other-hook"}]}]},"jev-guard":{"Stop":[{"command":"other-stop"}]}}`
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			changed, err := installAgentHooks(path, agent, "/some path/jev-guard")
			if err != nil || !changed {
				t.Fatalf("first install: changed=%v err=%v", changed, err)
			}
			first, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			changed, err = installAgentHooks(path, agent, "/some path/jev-guard")
			if err != nil || changed {
				t.Fatalf("second install: changed=%v err=%v", changed, err)
			}
			second, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, second) {
				t.Fatal("idempotent run modified settings")
			}
			var root map[string]interface{}
			if err := json.Unmarshal(second, &root); err != nil {
				t.Fatal(err)
			}
			if !root["unrelated"].(map[string]interface{})["keep"].(bool) {
				t.Fatal("unrelated key lost")
			}
			if !bytes.Contains(second, []byte("other-hook")) || !bytes.Contains(second, []byte("other-stop")) {
				t.Fatal("existing hooks lost")
			}
			if agent == "antigravity" {
				section := root["jev-guard"].(map[string]interface{})
				if _, ok := section["PreInvocation"]; ok {
					t.Fatal("unexpected Antigravity PreInvocation hook without prompt data")
				}
				if _, ok := section["PreToolUse"]; !ok {
					t.Fatal("missing Antigravity gate hook")
				}
			} else {
				section := root["hooks"].(map[string]interface{})
				if _, ok := section["PreToolUse"]; !ok {
					t.Fatal("missing gate hook")
				}
				if agent == "claude" {
					if _, ok := section["UserPromptSubmit"]; !ok {
						t.Fatal("missing Claude intent hook")
					}
				}
			}
		})
	}
}

func TestInstallAgentHooksRejectsMalformedSettingsWithoutEditing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hooks.json")
	original := []byte(`{"hooks":{"PreToolUse":{}}}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentHooks(path, "codex", "/bin/jev-guard"); err == nil {
		t.Fatal("expected schema error")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("malformed settings were modified")
	}
}

func TestInstallAgentHooksMigratesLegacyCommandWithoutDuplicate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	legacy := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"jev-guard"}]}],"UserPromptSubmit":[{"matcher":".*","hooks":[{"type":"command","command":"jev-guard ingest"}]}]}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := installAgentHooks(path, "claude", "/new path/jev-guard")
	if err != nil || !changed {
		t.Fatalf("migration: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	hooks := root["hooks"].(map[string]interface{})
	for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
		entries := hooks[event].([]interface{})
		if len(entries) != 1 {
			t.Fatalf("%s has %d entries after migration", event, len(entries))
		}
		if exe, _ := handlerRuns(t, firstHandler(entries[0])); exe != "/new path/jev-guard" {
			t.Fatalf("%s command not migrated: %q", event, exe)
		}
	}
}

func TestInstallAgentHooksWidensDedicatedMatcher(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hooks.json")
	command := "/new path/jev-guard"
	original := `{"hooks":{"PreToolUse":[{"matcher":"Bash|exec_command|apply_patch|view_file|read_file|list_dir","hooks":[{"type":"command","command":"\"/new path/jev-guard\""}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := installAgentHooks(path, "codex", command)
	if err != nil || !changed {
		t.Fatalf("install: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	entries := root["hooks"].(map[string]interface{})["PreToolUse"].([]interface{})
	if len(entries) != 1 {
		t.Fatalf("got %d hook entries, want one", len(entries))
	}
	if got := entries[0].(map[string]interface{})["matcher"]; got != "^(Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*)$" {
		t.Fatalf("matcher remains too narrow: %v", got)
	}
}

func TestInstallAgentHooksPreservesSharedMatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	command := "/new path/jev-guard"
	original := `{"hooks":{"PreToolUse":[{"matcher":"Bash|exec_command|apply_patch|view_file|read_file|list_dir","hooks":[{"type":"command","command":"jev-guard"},{"type":"command","command":"other-hook"}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := installAgentHooks(path, "codex", command)
	if err != nil || !changed {
		t.Fatalf("install: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	entries := root["hooks"].(map[string]interface{})["PreToolUse"].([]interface{})
	if len(entries) != 2 {
		t.Fatalf("got %d hook entries, want two", len(entries))
	}
	shared := entries[0].(map[string]interface{})
	if shared["matcher"] != "Bash|exec_command|apply_patch|view_file|read_file|list_dir" {
		t.Fatal("shared matcher changed")
	}
	remaining := shared["hooks"].([]interface{})
	if len(remaining) != 1 || remaining[0].(map[string]interface{})["command"] != "other-hook" {
		t.Fatal("other hook changed")
	}
	dedicated := entries[1].(map[string]interface{})
	if dedicated["matcher"] != "^(Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*)$" {
		t.Fatal("new jev-guard matcher is too narrow")
	}
	if exe, _ := handlerRuns(t, firstHandler(dedicated)); exe != command {
		t.Fatal("new command missing")
	}
	changed, err = installAgentHooks(path, "codex", command)
	if err != nil || changed {
		t.Fatalf("repeat install: changed=%v err=%v", changed, err)
	}
}

func TestInstallAgentHooksEnablesAntigravityGroup(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hooks.json")
	original := `{"jev-guard":{"enabled":false,"PreInvocation":[{"type":"command","command":"jev-guard ingest"},{"type":"command","command":"custom-hook"}],"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"jev-guard"}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := installAgentHooks(path, "antigravity", "/bin/jev-guard")
	if err != nil || !changed {
		t.Fatalf("install: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	section := root["jev-guard"].(map[string]interface{})
	if section["enabled"] != true {
		t.Fatal("Antigravity group remains disabled")
	}
	preInvocation := section["PreInvocation"].([]interface{})
	if len(preInvocation) != 1 || preInvocation[0].(map[string]interface{})["command"] != "custom-hook" {
		t.Fatalf("managed PreInvocation ingest hook was not removed while preserving other hooks: %#v", preInvocation)
	}
	changed, err = installAgentHooks(path, "antigravity", "/bin/jev-guard")
	if err != nil || changed {
		t.Fatalf("repeat install: changed=%v err=%v", changed, err)
	}
}

func TestInitAutoDetectsPresentAgents(t *testing.T) {
	t.Parallel()
	cwd := t.TempDir()
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(cwd, ".codex"), 0700); err != nil {
		t.Fatal(err)
	}
	got := selectInitAgents("", "project", cwd, home)
	if len(got) != 1 || got[0] != "codex" {
		t.Fatalf("detected %v, want codex", got)
	}
	got = selectInitAgents("", "project", t.TempDir(), home)
	if len(got) != 3 {
		t.Fatalf("no detection returned %v, want all three", got)
	}
}

func TestInitCommandRejectsInvalidOptions(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"init", "--scope", "bad"}, {"init", "--agent", "bad"}, {"init", "--agent"}, {"init", "--mystery"}} {
		var stdout, stderr bytes.Buffer
		runner := NewRunner(&stdout, &stderr, func() bool { return false })
		action, code := runner.EvaluateArgs(args)
		if action != ActionHandled || code != 1 || !strings.Contains(stderr.String(), "Error:") {
			t.Fatalf("args %v: action=%v code=%d stderr=%q", args, action, code, stderr.String())
		}
	}
}

func TestInitFromNPMLaunchRegistersInstalledBinary(t *testing.T) {
	const childEnv = "JEV_GUARD_TEST_NPM_INIT"
	if os.Getenv(childEnv) == "1" {
		runner := NewRunner(os.Stdout, os.Stderr, func() bool { return false })
		action, code := runner.EvaluateArgs([]string{"init", "--agent", "claude"})
		if action != ActionHandled || code != 0 {
			t.Fatalf("init: action=%v code=%d", action, code)
		}
		return
	}

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(root, ".jevguard", "bin")
	launchDir := filepath.Join(binDir, ".npm-launch-test")
	if err := os.MkdirAll(launchDir, 0700); err != nil {
		t.Fatal(err)
	}
	name := "jev-guard"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(launchDir, name)
	if err := os.WriteFile(exe, binary, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestInitFromNPMLaunchRegistersInstalledBinary$")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), childEnv+"=1", "JEV_GUARD_NPM_INIT=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}

	handlers := generatedHandlers(t, initSettingsPath("claude", "project", root, root), "claude")
	preToolUse := handlers["PreToolUse"]
	if len(preToolUse) != 1 {
		t.Fatalf("got %d pre-tool hooks, want one", len(preToolUse))
	}
	if got, _ := handlerRuns(t, preToolUse[0]); got != filepath.Join(binDir, name) {
		t.Fatalf("configured executable = %q, want installed binary", got)
	}
}

func TestInitCommandWarnsCodexGateIsOffAfterMigration(t *testing.T) {
	home := t.TempDir()
	originalHome := userHomeDir
	userHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { userHomeDir = originalHome })
	path := initSettingsPath("codex", "user", "", home)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"jev-guard"}]}]}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	action, code := runner.EvaluateArgs([]string{"init", "--agent", "codex", "--scope", "user"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("action=%v code=%d stderr=%q", action, code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "re-approve them in `/hooks`") {
		t.Fatalf("expected a gate re-approval warning, got %q", stdout.String())
	}
}

func TestQuoteHookExecutableForOS(t *testing.T) {
	t.Parallel()
	noShort := func(string) string { return "" }
	short := func(dir string) string {
		if dir == `C:\Users\Alice Smith\.jevguard\bin` {
			return `C:\Users\ALICES~1\JEVGUA~1\bin`
		}
		return ""
	}
	spaced := `C:\Users\Alice Smith\.jevguard\bin\jev-guard.exe`
	cases := []struct {
		name, agent, exe, goos string
		short                  func(string) string
		want                   string
	}{
		{"POSIX single quotes", "codex", `/tmp/a' b$HOME;$(touch bad)/jev-guard`, "linux", noShort, `'/tmp/a'"'"' b$HOME;$(touch bad)/jev-guard'`},
		{"plain Windows path unquoted for Codex", "codex", `C:\Users\alice\.jevguard\bin\jev-guard.exe`, "windows", noShort, `C:\Users\alice\.jevguard\bin\jev-guard.exe`},
		{"plain Windows path unquoted for Antigravity", "antigravity", `C:\jg\jev-guard.exe`, "windows", noShort, `C:\jg\jev-guard.exe`},
		{"Codex prefers the short directory", "codex", spaced, "windows", short, `C:\Users\ALICES~1\JEVGUA~1\bin\jev-guard.exe`},
		{"Codex uses the PowerShell call operator", "codex", spaced, "windows", noShort, `& '` + spaced + `'`},
		{"Codex doubles single quotes", "codex", `C:\O'Brien\jev-guard.exe`, "windows", noShort, `& 'C:\O''Brien\jev-guard.exe'`},
		{"Codex keeps $ and % literal", "codex", `C:\a$b%c%\jev-guard.exe`, "windows", noShort, `& 'C:\a$b%c%\jev-guard.exe'`},
		{"Antigravity prefers the short directory", "antigravity", spaced, "windows", short, `C:\Users\ALICES~1\JEVGUA~1\bin\jev-guard.exe`},
		{"Antigravity falls back to double quotes", "antigravity", spaced, "windows", noShort, `"` + spaced + `"`},
	}
	for _, c := range cases {
		got, err := quoteHookExecutableForOS(c.agent, c.exe, c.goos, c.short)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	rejected := []struct{ agent, exe string }{
		{"antigravity", `C:\Users\%USERNAME% x\jev-guard.exe`},
		{"antigravity", `C:\Users\A!B x\jev-guard.exe`},
		{"codex", "C:\\Users\\\u2019x\\jev-guard.exe"},
		{"codex", "C:\\line\nbreak\\jev-guard.exe"},
	}
	for _, c := range rejected {
		if got, err := quoteHookExecutableForOS(c.agent, c.exe, "windows", noShort); err == nil {
			t.Errorf("%s: accepted unsafe path %q as %q", c.agent, c.exe, got)
		}
	}
}

func TestInstallAgentHooksUpgradesOldClaudeMatcher(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "settings.json")
	command := "/new path/jev-guard"
	original := `{"hooks":{"PreToolUse":[{"matcher":"Bash|Edit|Write|View|ReadLocalFile|LS|Grep|Glob","hooks":[{"type":"command","command":"\"/new path/jev-guard\""}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := installAgentHooks(path, "claude", command)
	if err != nil || !changed {
		t.Fatalf("install: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	entries := root["hooks"].(map[string]interface{})["PreToolUse"].([]interface{})
	if len(entries) != 1 {
		t.Fatalf("got %d PreToolUse entries, want one", len(entries))
	}
	matcher, _ := entries[0].(map[string]interface{})["matcher"].(string)
	for _, tool := range []string{"Read", "PowerShell", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch"} {
		if !strings.Contains("|"+matcher+"|", "|"+tool+"|") {
			t.Errorf("matcher %q missing %s", matcher, tool)
		}
	}
}

func TestInstallClaudeHooksAddsStopHookOnce(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"user-stop"}]}],"SubagentStop":[{"hooks":[{"type":"command","command":"user-sub"}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	hooks := root["hooks"].(map[string]interface{})
	if got := strings.Count(string(data), `"end-turn"`); got != 1 || !strings.Contains(string(data), `"/bin/jev-guard"`) {
		t.Fatalf("expected one end-turn hook, got %d: %s", got, data)
	}
	if !strings.Contains(string(data), "user-stop") || !strings.Contains(string(data), "user-sub") {
		t.Fatal("user hooks lost")
	}
	if len(hooks["SubagentStop"].([]interface{})) != 1 {
		t.Fatal("SubagentStop must be untouched")
	}

	// A fresh install must not create SubagentStop at all.
	fresh := filepath.Join(t.TempDir(), "settings.json")
	if _, err := installAgentHooks(fresh, "claude", "/bin/jev-guard"); err != nil {
		t.Fatal(err)
	}
	freshData, _ := os.ReadFile(fresh)
	if strings.Contains(string(freshData), "SubagentStop") {
		t.Fatal("unexpected SubagentStop hook")
	}
	if strings.Contains(string(freshData), `"matcher": ""`) {
		t.Fatal("Stop hook must not carry an empty matcher")
	}
}

func TestInstallClaudeHooksUpgradesStopHookPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	old := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"jev-guard end-turn"}]}]}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentHooks(path, "claude", "/abs/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var root map[string]map[string][]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	stop := root["hooks"]["Stop"]
	if exe, args := handlerRuns(t, firstHandler(stop[0])); len(stop) != 1 || exe != "/abs/jev-guard" || len(args) != 1 || args[0] != "end-turn" {
		t.Fatalf("expected in-place upgrade, got %s", data)
	}
}

func TestInstallAgentHooksCodexIntentHooksIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	command := "/bin/jev-guard"
	if changed, err := installAgentHooks(path, "codex", command); err != nil || !changed {
		t.Fatalf("first install: changed=%v err=%v", changed, err)
	}
	if changed, err := installAgentHooks(path, "codex", command); err != nil || changed {
		t.Fatalf("second install: changed=%v err=%v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	hooks := root["hooks"].(map[string]interface{})
	for event, want := range map[string]string{"UserPromptSubmit": "ingest", "Stop": "end-turn", "PreToolUse": CodexHookFlag} {
		entries := hooks[event].([]interface{})
		if len(entries) != 1 {
			t.Fatalf("%s: got %d entries, want 1", event, len(entries))
		}
		exe, args := handlerRuns(t, firstHandler(entries[0]))
		if exe != command || strings.Join(args, " ") != want {
			t.Fatalf("%s runs %s %v, want %s %s", event, exe, args, command, want)
		}
	}
	if _, ok := hooks["Interrupt"]; ok {
		t.Fatal("Interrupt hook must not be installed")
	}
}

func TestInstallAgentHooksCodexUpgradesIntentHooksInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	original := `{"hooks":{"UserPromptSubmit":[{"matcher":".*","hooks":[{"type":"command","command":"/old/jev-guard ingest"}]}],"Stop":[{"hooks":[{"type":"command","command":"/old/jev-guard end-turn"}]}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	command := "/new/jev-guard"
	if _, err := installAgentHooks(path, "codex", command); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	hooks := root["hooks"].(map[string]interface{})
	for _, event := range []string{"UserPromptSubmit", "Stop"} {
		if n := len(hooks[event].([]interface{})); n != 1 {
			t.Fatalf("%s: got %d entries, want 1", event, n)
		}
	}
	for event, want := range map[string]string{"UserPromptSubmit": "ingest", "Stop": "end-turn"} {
		exe, args := handlerRuns(t, firstHandler(hooks[event].([]interface{})[0]))
		if exe != command || strings.Join(args, " ") != want {
			t.Fatalf("hooks not upgraded: %s", data)
		}
	}
}

func TestInstallAgentHooksConfiguresPreToolUseDeadline(t *testing.T) {
	for _, agent := range initAgents {
		t.Run(agent, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			key, wantArgs := "hooks", ""
			switch agent {
			case "antigravity":
				key = "jev-guard"
				wantArgs = AntigravityHookFlag
			case "codex":
				wantArgs = CodexHookFlag
			}
			original := `{"` + key + `":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"jev-guard","timeout":2}]}]}}`
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if changed, err := installAgentHooks(path, agent, "jev-guard"); err != nil || !changed {
				t.Fatalf("migration: changed=%v err=%v", changed, err)
			}
			if changed, err := installAgentHooks(path, agent, "jev-guard"); err != nil || changed {
				t.Fatalf("second init: changed=%v err=%v", changed, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var root map[string]map[string][]interface{}
			if err := json.Unmarshal(data, &root); err != nil {
				t.Fatal(err)
			}
			entries := root[key]["PreToolUse"]
			if len(entries) != 1 || len(entries[0].(map[string]interface{})["hooks"].([]interface{})) != 1 {
				t.Fatalf("expected one managed hook, got %+v", entries)
			}
			hook := firstHandler(entries[0])
			exe, args := handlerRuns(t, hook)
			if exe != "jev-guard" || strings.Join(args, " ") != wantArgs || hook["timeout"] != float64(20) {
				t.Fatalf("hook = %+v, want jev-guard %q with timeout 20", hook, wantArgs)
			}
			wantOnFailure := "block"
			if agent == "antigravity" {
				wantOnFailure = "" // Antigravity has no fail-closed setting.
			}
			if got, _ := hook["onFailure"].(string); got != wantOnFailure {
				t.Fatalf("onFailure = %q, want %q", got, wantOnFailure)
			}
		})
	}
}

// A v0.5.0 Codex gate hook runs bare jev-guard, which answers a block with
// exit code 2. init rewrites it in place to run with --codex-hook, on every
// platform's shell quoting, and leaves the user's own hooks alone.
func TestInstallAgentHooksMigratesLegacyCodexGate(t *testing.T) {
	for name, tc := range map[string]struct{ exe, legacy string }{
		"posix":              {"/opt/jg/jev-guard", `'/opt/jg/jev-guard'`},
		"windows powershell": {`C:\Program Files\jg\jev-guard.exe`, `& 'C:\Program Files\jg\jev-guard.exe'`},
	} {
		t.Run(name, func(t *testing.T) {
			legacy, _ := json.Marshal(tc.legacy)
			var root map[string]map[string]interface{}
			original := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[` +
				`{"type":"command","command":"my-linter"},` +
				`{"type":"command","command":` + string(legacy) + `,"timeout":20,"onFailure":"block"}]}]}}`
			if err := json.Unmarshal([]byte(original), &root); err != nil {
				t.Fatal(err)
			}
			section := root["hooks"]
			hook := managedHook{agent: "codex", exe: tc.exe, quoted: tc.legacy}
			if changed, _, err := ensureHook(section, "PreToolUse", "Bash", hook.with(CodexHookFlag), nil); err != nil || !changed {
				t.Fatalf("migration: changed=%v err=%v", changed, err)
			}
			if changed, _, err := ensureHook(section, "PreToolUse", "Bash", hook.with(CodexHookFlag), nil); err != nil || changed {
				t.Fatalf("second init: changed=%v err=%v, want the migrated hook recognised", changed, err)
			}
			entries := section["PreToolUse"].([]interface{})
			if len(entries) != 1 {
				t.Fatalf("entries = %+v, want the legacy group upgraded in place", entries)
			}
			handlers := entries[0].(map[string]interface{})["hooks"].([]interface{})
			if len(handlers) != 2 || handlers[0].(map[string]interface{})["command"] != "my-linter" {
				t.Fatalf("handlers = %+v, want the user's hook kept and one jev-guard hook", handlers)
			}
			if got := handlers[1].(map[string]interface{})["command"]; got != tc.legacy+" "+CodexHookFlag {
				t.Fatalf("command = %q, want %q", got, tc.legacy+" "+CodexHookFlag)
			}
		})
	}
}

// firstHandler returns the first handler of a hook group.
func firstHandler(group interface{}) map[string]interface{} {
	return group.(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
}

// handlerRuns returns the executable and arguments a managed hook handler
// starts, whichever form it is written in.
func handlerRuns(t *testing.T, handler map[string]interface{}) (string, []string) {
	t.Helper()
	agent := "codex" // shell form
	if _, ok := handler["args"]; ok {
		agent = "claude"
	}
	args, execForm, ok := readManagedHook(handler, agent)
	if !ok {
		t.Fatalf("not a jev-guard handler: %v", handler)
	}
	command := handler["command"].(string)
	if execForm {
		return command, args
	}
	exe, _, _ := parseManagedShellCommand(command)
	return exe, args
}

// runInitIn runs `jev-guard init args...` with cwd as the working directory
// and home as the user's home directory.
func runInitIn(t *testing.T, cwd, home string, args ...string) (int, string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Fatal(err)
		}
	})
	origHome := userHomeDir
	userHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { userHomeDir = origHome })
	var stdout, stderr bytes.Buffer
	_, code := NewRunner(&stdout, &stderr, func() bool { return false }).EvaluateArgs(append([]string{"init"}, args...))
	return code, stderr.String()
}

// In project scope, init writes hook files only into real .claude, .codex and
// .agents directories inside the project, never through a symlink.
func TestInitProjectScopeRejectsSymlinkedHarnessDirectory(t *testing.T) {
	for _, tc := range []struct{ agent, dir, file string }{
		{"claude", ".claude", "settings.json"},
		{"codex", ".codex", "hooks.json"},
		{"antigravity", ".agents", "hooks.json"},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			project, elsewhere := t.TempDir(), t.TempDir()
			if err := os.Symlink(elsewhere, filepath.Join(project, tc.dir)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			code, stderr := runInitIn(t, project, t.TempDir(), "--agent", tc.agent)
			if code != 1 || !strings.Contains(stderr, tc.dir) {
				t.Fatalf("exit %d, stderr %q; want a refusal naming %s", code, stderr, tc.dir)
			}
			if _, err := os.Lstat(filepath.Join(elsewhere, tc.file)); !os.IsNotExist(err) {
				t.Fatalf("init wrote through the symlink (err=%v)", err)
			}
		})
	}
	t.Run("regular file", func(t *testing.T) {
		project := t.TempDir()
		if err := os.WriteFile(filepath.Join(project, ".claude"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if code, stderr := runInitIn(t, project, t.TempDir(), "--agent", "claude"); code != 1 || !strings.Contains(stderr, ".claude") {
			t.Fatalf("exit %d, stderr %q; want a refusal naming .claude", code, stderr)
		}
	})
	t.Run("missing directory is created", func(t *testing.T) {
		project := t.TempDir()
		if code, stderr := runInitIn(t, project, t.TempDir(), "--agent", "claude"); code != 0 {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if info, err := os.Lstat(filepath.Join(project, ".claude")); err != nil || !info.IsDir() {
			t.Fatalf(".claude not created as a directory: %v", err)
		}
	})
}

// In user scope, dotfile managers may symlink the harness directory; init
// still writes through it.
func TestInitUserScopeAllowsSymlinkedHarnessDirectory(t *testing.T) {
	home, dotfiles := t.TempDir(), t.TempDir()
	if err := os.Symlink(dotfiles, filepath.Join(home, ".claude")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if code, stderr := runInitIn(t, t.TempDir(), home, "--agent", "claude", "--scope", "user"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dotfiles, "settings.json")); err != nil {
		t.Fatalf("user-scope settings not written through the symlink: %v", err)
	}
}

// Rewriting a settings file keeps at most owner read/write plus group and
// other read, and always owner read/write; a new file is 0600.
func TestInstallAgentHooksClampsSettingsPermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	for _, tc := range []struct {
		existing, want os.FileMode
	}{{0666, 0644}, {0777, 0644}, {0660, 0640}, {0400, 0600}, {0600, 0600}, {0644, 0644}} {
		t.Run(tc.existing.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.existing); err != nil {
				t.Fatal(err)
			}
			if changed, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil || !changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != tc.want {
				t.Fatalf("mode = %v (err %v), want %#o", info.Mode().Perm(), err, tc.want)
			}
		})
	}
	t.Run("new file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "new", "settings.json")
		if _, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("mode = %v (err %v), want 0600", info.Mode().Perm(), err)
		}
	})
}
