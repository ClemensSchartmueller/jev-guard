package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// hookStub stands in for jev-guard when a test starts generated hooks: it
// prints a marker and the exact arguments it got. Starting the real binary
// would make it resolve the account profile, which tests must not touch.
const hookStub = `package main

import (
	"fmt"
	"os"
)

func main() { fmt.Printf("jev-guard stub args=%q\n", os.Args[1:]) }
`

// buildHookStub compiles hookStub to <dir>/jev-guard(.exe).
func buildHookStub(t *testing.T, dir string) string {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(hookStub), 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "jev-guard")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command("go", "build", "-o", exe, "main.go")
	build.Dir = src
	build.Env = append(os.Environ(), "GO111MODULE=on", "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build stub: %v\n%s", err, out)
	}
	return exe
}

// TestHookLaunch installs a stand-in jev-guard in a path with a space, runs
// init for every agent, and starts each hook handler init wrote the way that
// agent's harness would. It is the check CI runs on a Windows runner, where a
// handler that the shell only prints, instead of running, used to pass for a
// working hook.
func TestHookLaunch(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a stub binary")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	project := filepath.Join(root, "project")
	binDir := filepath.Join(root, "bin dir")
	for _, dir := range []string{home, project, binDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	exe := buildHookStub(t, binDir)
	env := isolatedEnv(home, os.Getenv("PATH"))

	wantEvents := map[string][]string{
		"claude":      {"PostToolUse", "PostToolUseFailure", "PreToolUse", "Stop", "UserPromptSubmit"},
		"codex":       {"PreToolUse", "Stop", "UserPromptSubmit"},
		"antigravity": {"PostToolUse", "PreToolUse"},
	}
	t.Run("launch", func(t *testing.T) {
		for _, agent := range initAgents {
			path := initSettingsPath(agent, "project", project, home)
			if _, err := installAgentHooks(path, agent, exe); err != nil {
				t.Fatalf("%s: %v", agent, err)
			}
			handlers := generatedHandlers(t, path, agent)
			var events []string
			for event, list := range handlers {
				events = append(events, event)
				if len(list) != 1 {
					t.Fatalf("%s %s: init wrote %d handlers, want 1", agent, event, len(list))
				}
			}
			sort.Strings(events)
			if !reflect.DeepEqual(events, wantEvents[agent]) {
				t.Fatalf("%s: init wrote hooks for %v, want %v", agent, events, wantEvents[agent])
			}
			for event, list := range handlers {
				handler := list[0]
				// A generated handler that init itself can't recognise would be
				// duplicated by the next init and missed by doctor.
				args, _, ok := readManagedHook(handler, agent)
				if !ok {
					t.Fatalf("%s %s: generated handler %v is not recognised as jev-guard", agent, event, handler)
				}
				want := fmt.Sprintf("jev-guard stub args=%q", args)
				for _, launch := range harnessLaunches(t, agent, handler) {
					t.Run(agent+"/"+event+"/"+launch.name, func(t *testing.T) {
						t.Parallel()
						cmd := launch.cmd
						cmd.Dir, cmd.Env = project, env
						var out bytes.Buffer
						cmd.Stdout, cmd.Stderr = &out, &out
						if err := cmd.Run(); err != nil {
							t.Fatalf("%s: %v\n%s", launch.name, err, out.String())
						}
						// A shell that prints the path instead of running it, or
						// mangles the arguments, does not produce this line.
						if strings.TrimSpace(out.String()) != want {
							t.Fatalf("%s did not start jev-guard with %v; output:\n%s", launch.name, args, out.String())
						}
					})
				}
			}
		}
	})

	// doctor must find every hook, with and without Git Bash reachable.
	pathVariants := map[string]string{"git on PATH": os.Getenv("PATH")}
	if runtime.GOOS == "windows" {
		if !pathHasGit(os.Getenv("PATH")) {
			t.Fatal("expected git (and so Git Bash) on the Windows runner's PATH")
		}
		pathVariants["git removed from PATH"] = withoutGit(os.Getenv("PATH"))
		if pathHasGit(pathVariants["git removed from PATH"]) {
			t.Fatal("git is still on PATH")
		}
	}
	for name, path := range pathVariants {
		t.Run("doctor "+name, func(t *testing.T) {
			t.Setenv("PATH", path)
			out, _ := doctorRun(t, &Runner{}, doctorConfig(t), project, home, true)
			for _, agent := range initAgents {
				if !strings.Contains(out, "[OK]   Hooks ("+agent+"): PreToolUse registered") {
					t.Errorf("doctor did not report %s hooks as OK:\n%s", agent, out)
				}
			}
			if strings.Contains(out, "[FAIL] Hooks") || strings.Contains(out, "[WARN] Hooks") {
				t.Errorf("doctor flagged a hook init wrote:\n%s", out)
			}
		})
	}
}

// isolatedEnv keeps the shells away from the real user profile.
func isolatedEnv(home, path string) []string {
	env := []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=" + path}
	for _, name := range []string{"SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "PATHEXT"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// pathHasGit reports whether a PATH lists a directory with git.exe, which is
// how Claude Code and doctor find Git Bash.
func pathHasGit(path string) bool {
	for _, dir := range filepath.SplitList(path) {
		if _, err := os.Stat(filepath.Join(dir, "git.exe")); err == nil {
			return true
		}
	}
	return false
}

// withoutGit drops PATH entries that hold git, so Claude Code (and doctor)
// can't find Git Bash.
func withoutGit(path string) string {
	var kept []string
	for _, dir := range filepath.SplitList(path) {
		if _, err := os.Stat(filepath.Join(dir, "git.exe")); err == nil {
			continue
		}
		if strings.Contains(strings.ToLower(dir), `\git\`) {
			continue
		}
		kept = append(kept, dir)
	}
	return strings.Join(kept, string(os.PathListSeparator))
}

// generatedHandlers returns every hook handler in a settings file written by
// a fresh init, keyed by event.
func generatedHandlers(t *testing.T, path, agent string) map[string][]map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	key := "hooks"
	if agent == "antigravity" {
		key = "jev-guard"
	}
	section, _ := root[key].(map[string]interface{})
	found := map[string][]map[string]interface{}{}
	for event, value := range section {
		entries, ok := value.([]interface{})
		if !ok {
			continue // Antigravity's "enabled" flag.
		}
		for _, entry := range entries {
			group, _ := entry.(map[string]interface{})
			handlers, _ := group["hooks"].([]interface{})
			for _, h := range handlers {
				handler, _ := h.(map[string]interface{})
				found[event] = append(found[event], handler)
			}
		}
	}
	return found
}

type hookLaunch struct {
	name string
	cmd  *exec.Cmd
}

// harnessLaunches starts a handler the way the agent's harness does: an
// exec-form handler directly, and a shell string in each shell the harness may
// pick on this platform.
func harnessLaunches(t *testing.T, agent string, handler map[string]interface{}) []hookLaunch {
	t.Helper()
	args, execForm, _ := readManagedHook(handler, agent)
	command := handler["command"].(string)
	if execForm {
		return []hookLaunch{{"exec", exec.Command(command, args...)}}
	}
	if runtime.GOOS != "windows" {
		return []hookLaunch{{"sh", exec.Command("sh", "-c", command)}}
	}
	switch agent {
	case "codex":
		// Codex runs hooks as <pwsh> -NoProfile -Command <command>, with
		// pwsh preferred and Windows PowerShell as the fallback.
		var launches []hookLaunch
		for _, shell := range []string{"pwsh", "powershell"} {
			if path, err := exec.LookPath(shell); err == nil {
				launches = append(launches, hookLaunch{shell, exec.Command(path, "-NoProfile", "-Command", command)})
			}
		}
		if len(launches) == 0 {
			t.Fatal("no PowerShell found")
		}
		// Without PowerShell, Codex falls back to cmd.exe. init writes a form
		// cmd.exe runs too unless the path needs PowerShell's call operator.
		if !strings.HasPrefix(command, "&") {
			launches = append(launches, hookLaunch{"cmd", exec.Command("cmd", "/c", command)})
		}
		return launches
	case "antigravity":
		// Antigravity runs hooks as cmd /s /c "<command>".
		return []hookLaunch{{"cmd", antigravityLaunch(command)}}
	}
	t.Fatalf("%s: no Windows launcher for shell-form handler %q", agent, command)
	return nil
}
