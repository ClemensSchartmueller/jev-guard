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

// TestHookLaunch builds jev-guard into a path with a space, runs init for every
// agent, and starts each hook handler init wrote the way that agent's harness
// would. It is the check CI runs on a Windows runner, where a handler that the
// shell only prints, instead of running, used to pass for a working hook.
func TestHookLaunch(t *testing.T) {
	if testing.Short() {
		t.Skip("builds jev-guard")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	project := filepath.Join(root, "project")
	exe := filepath.Join(root, "bin dir", "jev-guard")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	for _, dir := range []string{home, project, filepath.Dir(exe)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	build := exec.Command("go", "build", "-o", exe, "jev-guard")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	env := isolatedEnv(home, os.Getenv("PATH"))
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(exe, args...)
		cmd.Dir, cmd.Env = project, env
		out, err := cmd.CombinedOutput()
		if err != nil && args[0] != "doctor" {
			t.Fatalf("jev-guard %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("init", "--agent", "all", "--scope", "project")

	for _, agent := range initAgents {
		path := initSettingsPath(agent, "project", project, home)
		handlers := managedHandlers(t, path, agent)
		if len(handlers) == 0 {
			t.Fatalf("%s: init wrote no jev-guard handlers in %s", agent, path)
		}
		for event, handler := range handlers {
			for _, launch := range harnessLaunches(t, agent, handler) {
				t.Run(agent+"/"+event+"/"+launch.name, func(t *testing.T) {
					cmd := launch.cmd
					cmd.Dir, cmd.Env = project, env
					cmd.Stdin = strings.NewReader("not json")
					var out bytes.Buffer
					cmd.Stdout, cmd.Stderr = &out, &out
					_ = cmd.Run() // Exit codes differ by hook; the output shows jev-guard ran.
					// Only jev-guard reports on the hook payload. A shell that
					// prints the path instead of running it says nothing of the kind.
					if !strings.Contains(strings.ToLower(out.String()), "payload") {
						t.Fatalf("%s did not start jev-guard; output:\n%s", launch.name, out.String())
					}
				})
			}
		}
	}

	// doctor must find every hook, with and without Git Bash reachable.
	pathVariants := map[string]string{"with Git Bash": os.Getenv("PATH")}
	if runtime.GOOS == "windows" {
		pathVariants["without Git Bash"] = withoutGit(os.Getenv("PATH"))
	}
	for name, path := range pathVariants {
		t.Run("doctor "+name, func(t *testing.T) {
			cmd := exec.Command(exe, "doctor", "--offline")
			cmd.Dir, cmd.Env = project, isolatedEnv(home, path)
			out, _ := cmd.CombinedOutput()
			for _, agent := range initAgents {
				if !strings.Contains(string(out), "[OK]   Hooks ("+agent+"): PreToolUse registered") {
					t.Errorf("doctor did not report %s hooks as OK:\n%s", agent, out)
				}
			}
			if strings.Contains(string(out), "[FAIL] Hooks") || strings.Contains(string(out), "[WARN] Hooks") {
				t.Errorf("doctor flagged a hook init wrote:\n%s", out)
			}
		})
	}
}

// isolatedEnv keeps jev-guard and the shells away from the real user profile.
func isolatedEnv(home, path string) []string {
	env := []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=" + path}
	for _, name := range []string{"SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "PATHEXT"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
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

// managedHandlers returns the jev-guard handler of each hook event in a
// settings file, keyed by event.
func managedHandlers(t *testing.T, path, agent string) map[string]map[string]interface{} {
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
	found := map[string]map[string]interface{}{}
	for event, value := range section {
		entries, _ := value.([]interface{})
		for _, entry := range entries {
			group, _ := entry.(map[string]interface{})
			handlers, _ := group["hooks"].([]interface{})
			for _, h := range handlers {
				handler, _ := h.(map[string]interface{})
				if _, _, ok := readManagedHook(handler); ok {
					found[event] = handler
				}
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
	args, execForm, _ := readManagedHook(handler)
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
		return launches
	case "antigravity":
		// Antigravity documents cmd /c. How it quotes the command there is
		// unknown, so this uses Go's default argument quoting, the stricter case.
		return []hookLaunch{{"cmd", exec.Command("cmd", "/c", command)}}
	}
	t.Fatalf("%s: no Windows launcher for shell-form handler %q", agent, command)
	return nil
}
