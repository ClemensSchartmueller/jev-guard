package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withDoctorPlatform makes doctor read hook commands as on goos, with Git Bash
// present or not and the given environment.
func withDoctorPlatform(t *testing.T, goos string, gitBash bool, env map[string]string) {
	t.Helper()
	oldGOOS, oldGetenv, oldGitBash := doctorGOOS, doctorGetenv, doctorGitBash
	t.Cleanup(func() { doctorGOOS, doctorGetenv, doctorGitBash = oldGOOS, oldGetenv, oldGitBash })
	doctorGOOS = goos
	doctorGetenv = func(name string) string { return env[name] }
	doctorGitBash = func() bool { return gitBash }
}

// writeHookSettings writes one PreToolUse hook object for agent.
func writeHookSettings(t *testing.T, dir, agent string, hook map[string]interface{}) {
	t.Helper()
	obj := map[string]interface{}{"type": "command"}
	for k, v := range hook {
		obj[k] = v
	}
	key := "hooks"
	if agent == "antigravity" {
		key = "jev-guard"
	}
	data, err := json.Marshal(map[string]interface{}{key: map[string]interface{}{
		"PreToolUse": []interface{}{map[string]interface{}{"matcher": "Bash", "hooks": []interface{}{obj}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := initSettingsPath(agent, "project", dir, "")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// guardInHome installs a fake jev-guard at <home>/bin/jev-guard.
func guardInHome(t *testing.T) (home, exe string) {
	t.Helper()
	home = t.TempDir()
	exe = filepath.Join(home, "bin", "jev-guard")
	if err := os.MkdirAll(filepath.Dir(exe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	return home, exe
}

// cmd.exe rewrites !NAME! when delayed expansion is on, so doctor warns about
// an Antigravity command with "!" even when the literal path exists.
func TestDoctorWarnsAntigravityDelayedExpansion(t *testing.T) {
	home, _ := guardInHome(t)
	dir := filepath.Join(home, "a!b")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "jev-guard")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	withDoctorPlatform(t, "windows", false, nil)
	cwd := t.TempDir()
	writeHookSettings(t, cwd, "antigravity", map[string]interface{}{"command": `"` + exe + `" --antigravity-hook`})
	out, _ := doctorRun(t, &Runner{}, doctorConfig(t), cwd, home, true)
	want := doctorWarn + " Hooks (antigravity): PreToolUse registered in project scope"
	if !strings.Contains(out, want) || !strings.Contains(out, "delayed expansion") {
		t.Fatalf("want %q and %q in:\n%s", want, "delayed expansion", out)
	}
}

func TestDoctorReadsWindowsHookCommandsPerShell(t *testing.T) {
	home, exe := guardInHome(t)
	bin := filepath.Dir(exe)
	env := map[string]string{"JG_DIR": bin}
	cases := []struct {
		name    string
		agent   string
		gitBash bool
		hook    map[string]interface{}
		level   string
		want    string
	}{
		// Exec form starts the binary with no shell, so Git Bash doesn't matter.
		{"claude exec form with Git Bash", "claude", true,
			map[string]interface{}{"command": exe, "args": []interface{}{}}, doctorOK, exe},
		{"claude exec form without Git Bash", "claude", false,
			map[string]interface{}{"command": exe, "args": []interface{}{}}, doctorOK, exe},
		{"claude exec form ignores a stale shell field", "claude", false,
			map[string]interface{}{"command": exe, "args": []interface{}{}, "shell": "bash"}, doctorOK, exe},
		{"claude exec form is not expanded", "claude", false,
			map[string]interface{}{"command": `$HOME/bin/jev-guard`, "args": []interface{}{}}, doctorFail, "not found"},
		// Shell strings that start still warn: they depend on which shell runs them.
		{"claude Git Bash expands $HOME", "claude", true,
			map[string]interface{}{"command": `"$HOME/bin/jev-guard"`}, doctorWarn, ""},
		{"claude Git Bash quoted path", "claude", true,
			map[string]interface{}{"command": `"` + exe + `"`}, doctorWarn, ""},
		{"claude PowerShell fallback needs the call operator", "claude", false,
			map[string]interface{}{"command": `"` + exe + `"`}, doctorFail, "call operator"},
		{"claude PowerShell with call operator", "claude", false,
			map[string]interface{}{"command": `& "` + exe + `"`}, doctorWarn, ""},
		{"claude PowerShell expands $HOME", "claude", false,
			map[string]interface{}{"command": `& "$HOME/bin/jev-guard"`}, doctorWarn, ""},
		{"claude PowerShell expands $env:", "claude", false,
			map[string]interface{}{"command": `& "$env:JG_DIR/jev-guard"`}, doctorWarn, ""},
		{"claude PowerShell single quotes stay literal", "claude", false,
			map[string]interface{}{"command": `& '$HOME/bin/jev-guard'`}, doctorFail, ""},
		{"claude shell powershell even with Git Bash", "claude", true,
			map[string]interface{}{"command": `"` + exe + `"`, "shell": "powershell"}, doctorFail, "call operator"},
		{"claude shell bash without Git Bash", "claude", false,
			map[string]interface{}{"command": `"` + exe + `"`, "shell": "bash"}, doctorFail, "Git Bash, which was not found"},
		// Codex runs hooks, and commandWindows, in PowerShell.
		{"codex plain path in PowerShell", "codex", false,
			map[string]interface{}{"command": exe}, doctorOK, ""},
		{"codex PowerShell with call operator", "codex", false,
			map[string]interface{}{"command": `& '` + exe + `'`}, doctorOK, ""},
		{"codex PowerShell needs the call operator", "codex", false,
			map[string]interface{}{"command": `"` + exe + `"`}, doctorFail, "call operator"},
		{"codex PowerShell expands $env:", "codex", false,
			map[string]interface{}{"command": `& "$env:JG_DIR/jev-guard"`}, doctorOK, ""},
		{"codex runs commandWindows", "codex", false,
			map[string]interface{}{"command": `jev-guard-missing/jev-guard`, "commandWindows": `& "$env:JG_DIR/jev-guard"`}, doctorOK, ""},
		// Antigravity runs hooks as cmd /s /c "<command>", which keeps a
		// quoted path intact.
		{"antigravity cmd expands %VAR%", "antigravity", false,
			map[string]interface{}{"command": `"%JG_DIR%/jev-guard" --antigravity-hook`}, doctorOK, ""},
		{"antigravity quoted path", "antigravity", false,
			map[string]interface{}{"command": `"` + exe + `" --antigravity-hook`}, doctorOK, exe},
		{"antigravity plain path", "antigravity", false,
			map[string]interface{}{"command": exe + ` --antigravity-hook`}, doctorOK, ""},
		{"antigravity cmd leaves $HOME literal", "antigravity", false,
			map[string]interface{}{"command": `"$HOME/bin/jev-guard" --antigravity-hook`}, doctorFail, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withDoctorPlatform(t, "windows", c.gitBash, env)
			cwd := t.TempDir()
			writeHookSettings(t, cwd, c.agent, c.hook)
			out, _ := doctorRun(t, &Runner{}, doctorConfig(t), cwd, home, true)
			prefix := c.level + " Hooks (" + c.agent + "): PreToolUse registered in project scope"
			if !strings.Contains(out, prefix) || !strings.Contains(out, c.want) {
				t.Fatalf("want %q and %q in:\n%s", prefix, c.want, out)
			}
		})
	}
}

func TestCmdExecutable(t *testing.T) {
	withDoctorPlatform(t, "windows", false, map[string]string{"USERPROFILE": `C:\Users\Jane Doe`})
	cases := []struct{ in, want string }{
		{`"C:\Program Files\jg\jev-guard.exe" ingest`, `C:\Program Files\jg\jev-guard.exe`},
		{`"%USERPROFILE%\.jevguard\bin\jev-guard.exe"`, `C:\Users\Jane Doe\.jevguard\bin\jev-guard.exe`},
		// Unquoted, the expanded value is split like any other text.
		{`%USERPROFILE%\.jevguard\bin\jev-guard.exe`, `C:\Users\Jane`},
		{`%UNSET%\jev-guard.exe`, `%UNSET%\jev-guard.exe`},
		{`C:\jg^ dir\jev-guard.exe end-turn`, `C:\jg dir\jev-guard.exe`},
		{`jev-guard&echo x`, `jev-guard`},
		{`'C:\jg\jev-guard.exe'`, `'C:\jg\jev-guard.exe'`},
	}
	for _, c := range cases {
		if got := cmdExecutable(c.in); got != c.want {
			t.Errorf("cmdExecutable(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPowerShellExecutable(t *testing.T) {
	withDoctorPlatform(t, "windows", false, map[string]string{"LOCALAPPDATA": `C:\Users\x\AppData\Local`})
	home := `C:\Users\x`
	cases := []struct{ in, want string }{
		{`C:\jg\jev-guard.exe ingest`, `C:\jg\jev-guard.exe`},
		{`& "C:\Program Files\jg\jev-guard.exe" end-turn`, `C:\Program Files\jg\jev-guard.exe`},
		{`&'C:\it''s\jev-guard.exe'`, `C:\it's\jev-guard.exe`},
		{`& "$HOME\.jevguard\bin\jev-guard.exe"`, `C:\Users\x\.jevguard\bin\jev-guard.exe`},
		{`& "${env:LOCALAPPDATA}\jg\jev-guard.exe"`, `C:\Users\x\AppData\Local\jg\jev-guard.exe`},
		{`& $env:LOCALAPPDATA\jg\jev-guard.exe`, `C:\Users\x\AppData\Local\jg\jev-guard.exe`},
		{`~\.jevguard\bin\jev-guard.exe`, `C:\Users\x\.jevguard\bin\jev-guard.exe`},
		{"& \"C:\\jg\\`\"q\\jev-guard.exe\"", `C:\jg\"q\jev-guard.exe`},
		// Not run, or not resolvable.
		{`"C:\jg\jev-guard.exe"`, ``},
		{`$HOME\jev-guard.exe`, ``},
		{`& "$env:UNSET\jev-guard.exe"`, ``},
		{`& "$other\jev-guard.exe"`, ``},
		{`& "C:\jg\jev-guard.exe`, ``},
	}
	for _, c := range cases {
		if got, _ := powerShellExecutable(c.in, home); got != c.want {
			t.Errorf("powerShellExecutable(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMsysToWindowsPath(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/c/Users/x": "C:/Users/x",
		"/d":         "D:",
		"/cd/x":      "/cd/x",
		"C:/Users/x": "C:/Users/x",
		"/home/u":    "/home/u",
	}
	for in, want := range cases {
		if got := msysToWindowsPath(in); got != want {
			t.Errorf("msysToWindowsPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDoctorGitBashHomeFromEnvironment(t *testing.T) {
	home, _ := guardInHome(t)
	other := t.TempDir()
	cwd := t.TempDir()
	writeHookSettings(t, cwd, "claude", map[string]interface{}{"command": `"$HOME/bin/jev-guard"`})
	// Git Bash prefers HOME over USERPROFILE: here HOME has no jev-guard.
	withDoctorPlatform(t, "windows", true, map[string]string{"HOME": other})
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), cwd, home, true)
	if code != 1 || !strings.Contains(out, "[FAIL] Hooks (claude)") {
		t.Fatalf("Git Bash HOME should win over USERPROFILE, exit %d:\n%s", code, out)
	}
}
