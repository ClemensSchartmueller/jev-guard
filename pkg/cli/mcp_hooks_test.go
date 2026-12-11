package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// managedGroups returns, per event, the matchers of the groups whose handlers
// run jev-guard, plus the total number of groups for that event.
func managedGroups(t *testing.T, data []byte, agent string) map[string][]string {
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
	out := map[string][]string{}
	for event, value := range section {
		entries, ok := value.([]interface{})
		if !ok {
			continue
		}
		for _, entry := range entries {
			item, _ := entry.(map[string]interface{})
			hooks, _ := item["hooks"].([]interface{})
			for _, h := range hooks {
				obj, _ := h.(map[string]interface{})
				if _, _, ok := readManagedHook(obj, agent); ok {
					matcher, _ := item["matcher"].(string)
					out[event] = append(out[event], matcher)
				}
			}
		}
	}
	return out
}

// init rewrites the matchers an older init wrote, in place, adds the MCP and
// taint hooks, keeps unrelated hooks and is idempotent.
func TestInstallAgentHooksUpgradesMCPAndTaintMatchers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		agent, original string
		want            map[string]string
	}{
		{
			agent:    "claude",
			original: `{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS","hooks":[{"type":"command","command":"/bin/jev-guard","args":[],"timeout":20,"onFailure":"block"}]},{"matcher":"Bash","hooks":[{"type":"command","command":"my-linter"}]}],"PostToolUse":[{"matcher":"WebFetch|WebSearch|mcp__.*","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]},{"matcher":"Write","hooks":[{"type":"command","command":"my-formatter"}]}]}}`,
			want: map[string]string{
				"PreToolUse":         "^(Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS|mcp__.*)$",
				"PostToolUse":        "^(WebFetch|WebSearch|mcp__.*)$",
				"PostToolUseFailure": "^(WebFetch|WebSearch|mcp__.*)$",
				"UserPromptSubmit":   ".*",
				"Stop":               "",
			},
		},
		{
			agent:    "codex",
			original: `{"hooks":{"PreToolUse":[{"matcher":"Bash|exec_command|apply_patch|view_file|read_file|list_dir","hooks":[{"type":"command","command":"'/bin/jev-guard' --codex-hook","timeout":20,"onFailure":"block"}]},{"matcher":"Bash","hooks":[{"type":"command","command":"my-linter"}]}]}}`,
			want: map[string]string{
				"PreToolUse":       "^(Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*)$",
				"UserPromptSubmit": ".*",
				"Stop":             "",
			},
		},
		{
			agent:    "antigravity",
			original: `{"jev-guard":{"PreToolUse":[{"matcher":"run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file","hooks":[{"type":"command","command":"'/bin/jev-guard' --antigravity-hook","timeout":20}]},{"matcher":"run_command","hooks":[{"type":"command","command":"my-linter"}]}]}}`,
			want: map[string]string{
				"PreToolUse":  "^(run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file|search_web|call_mcp_tool|mcp_.*|list_resources)$",
				"PostToolUse": "^(call_mcp_tool|mcp_.*|list_resources|read_resource|read_url_content|search_web)$",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.agent, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			if err := os.WriteFile(path, []byte(tc.original), 0600); err != nil {
				t.Fatal(err)
			}
			if changed, err := installAgentHooks(path, tc.agent, "/bin/jev-guard"); err != nil || !changed {
				t.Fatalf("upgrade: changed=%v err=%v", changed, err)
			}
			first, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got := managedGroups(t, first, tc.agent)
			if len(got) != len(tc.want) {
				t.Fatalf("managed events = %v, want %v\n%s", got, tc.want, first)
			}
			for event, matcher := range tc.want {
				if len(got[event]) != 1 || got[event][0] != matcher {
					t.Errorf("%s matchers = %q, want [%q]", event, got[event], matcher)
				}
			}
			for _, unrelated := range []string{"my-linter", "my-formatter"} {
				if bytes.Contains([]byte(tc.original), []byte(unrelated)) && !bytes.Contains(first, []byte(unrelated)) {
					t.Errorf("unrelated hook %s lost:\n%s", unrelated, first)
				}
			}
			if changed, err := installAgentHooks(path, tc.agent, "/bin/jev-guard"); err != nil || changed {
				t.Fatalf("repeat: changed=%v err=%v", changed, err)
			}
			second, _ := os.ReadFile(path)
			if !bytes.Equal(first, second) {
				t.Fatal("repeat init modified the file")
			}
		})
	}
}

// initChildArgs carries the init arguments to TestInitChild in a child process.
const initChildArgs = "JEV_GUARD_TEST_INIT_ARGS"

// TestInitChild runs init in a child process started by runInitAsJevGuard.
func TestInitChild(t *testing.T) {
	raw := os.Getenv(initChildArgs)
	if raw == "" {
		t.Skip("runs only as a child of runInitAsJevGuard")
	}
	_, code := NewRunner(os.Stdout, os.Stderr, func() bool { return false }).EvaluateArgs(append([]string{"init"}, strings.Fields(raw)...))
	if code != 0 {
		t.Fatalf("init exit %d", code)
	}
}

// jevGuardInit returns a function that runs `jev-guard init args...` in cwd
// from one copy of the test binary named jev-guard, so the hooks init writes
// are ones a later init and doctor recognise, and returns its output.
func jevGuardInit(t *testing.T) func(cwd string, args ...string) string {
	t.Helper()
	name := "jev-guard"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe := filepath.Join(t.TempDir(), name)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, binary, 0700); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	return func(cwd string, args ...string) string {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^TestInitChild$")
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), initChildArgs+"="+strings.Join(args, " "), "HOME="+home, "USERPROFILE="+home)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("init %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
}

// Codex runs a changed hooks.json only after the user approves it again in
// /hooks, so init says so each time it changes that file, and only then.
func TestInitRemindsCodexReapprovalWhenHooksChange(t *testing.T) {
	t.Parallel()
	const reminder = "re-approve them in `/hooks`"
	project, runInit := t.TempDir(), jevGuardInit(t)
	path := initSettingsPath("codex", "project", project, "")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	old := `{"hooks":{"PreToolUse":[{"matcher":"Bash|exec_command|apply_patch|view_file|read_file|list_dir","hooks":[{"type":"command","command":"jev-guard --codex-hook","timeout":20,"onFailure":"block"}]}]}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if out := runInit(project, "--agent", "codex"); !strings.Contains(out, reminder) {
		t.Fatalf("matcher upgrade: no /hooks reminder in %q", out)
	}
	if out := runInit(project, "--agent", "codex"); strings.Contains(out, reminder) {
		t.Fatalf("unchanged hooks.json: unexpected reminder in %q", out)
	}
	if out := runInit(project, "--agent", "all"); strings.Contains(out, reminder) {
		t.Fatalf("other agents changed, Codex unchanged: unexpected reminder in %q", out)
	}
}

// doctorWithSettings runs doctor in a project whose settings for agent are
// content, and returns its output.
func doctorWithSettings(t *testing.T, agent, content string) string {
	t.Helper()
	project, home := t.TempDir(), t.TempDir()
	name := "jev-guard"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe := filepath.Join(project, name)
	if err := os.WriteFile(exe, []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	path := initSettingsPath(agent, "project", project, home)
	if content == "" {
		if _, err := installAgentHooks(path, agent, exe); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		content = strings.ReplaceAll(content, "EXE", strings.ReplaceAll(exe, `\`, `\\`))
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), project, home, true)
	if code != 0 {
		t.Fatalf("hook warnings must not fail doctor, exit %d:\n%s", code, out)
	}
	return out
}

// Hooks written by this version's init draw no hook or taint warning.
func TestDoctorAcceptsCurrentMCPAndTaintHooks(t *testing.T) {
	t.Parallel()
	for _, agent := range initAgents {
		t.Run(agent, func(t *testing.T) {
			out := doctorWithSettings(t, agent, "")
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "[WARN] Hooks ("+agent+")") || strings.HasPrefix(line, "[WARN] Taint ("+agent+")") {
					t.Errorf("unexpected warning: %s", line)
				}
			}
			if agent == "antigravity" && !strings.Contains(out, "[OK]   Taint (antigravity): PostToolUse registered") {
				t.Errorf("Antigravity PostToolUse not reported:\n%s", out)
			}
			if agent == "claude" && !strings.Contains(out, "[OK]   Taint (claude): PostToolUse and PostToolUseFailure registered") {
				t.Errorf("Claude taint hooks not reported:\n%s", out)
			}
		})
	}
}

// Hooks written by an earlier init warn: the gate matcher is stale and skips
// MCP calls, and the newer taint hooks are missing.
func TestDoctorWarnsOnStaleOrMissingMCPAndTaintHooks(t *testing.T) {
	t.Parallel()
	cases := []struct {
		agent, settings string
		want            []string
	}{
		{
			agent:    "claude",
			settings: `{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS","hooks":[{"type":"command","command":"EXE","args":[],"timeout":20,"onFailure":"block"}]}],"PostToolUse":[{"matcher":"WebFetch|WebSearch|mcp__.*","hooks":[{"type":"command","command":"EXE","args":[]}]}]}}`,
			want: []string{
				"[WARN] Hooks (claude): PreToolUse matcher in ",
				"does not cover MCP calls; run `jev-guard init --agent claude --scope project`",
				"[WARN] Taint (claude): PostToolUse matcher in ",
				"[WARN] Taint (claude): no jev-guard PostToolUseFailure entry in ",
			},
		},
		{
			agent:    "codex",
			settings: `{"hooks":{"PreToolUse":[{"matcher":"Bash|exec_command|apply_patch|view_file|read_file|list_dir","hooks":[{"type":"command","command":"EXE --codex-hook","timeout":20,"onFailure":"block"}]}]}}`,
			want: []string{
				"[WARN] Hooks (codex): PreToolUse matcher in ",
				"does not cover MCP calls; run `jev-guard init --agent codex --scope project`",
			},
		},
		{
			agent:    "antigravity",
			settings: `{"jev-guard":{"PreToolUse":[{"matcher":"run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file","hooks":[{"type":"command","command":"EXE --antigravity-hook","timeout":20}]}]}}`,
			want: []string{
				"[WARN] Hooks (antigravity): PreToolUse matcher in ",
				"does not cover MCP calls; run `jev-guard init --agent antigravity --scope project`",
				"[WARN] Taint (antigravity): no jev-guard PostToolUse entry in ",
			},
		},
		{
			// Set up by hand and MCP-covering: init keeps it, doctor names
			// the tools it skips and makes no MCP claim.
			agent:    "codex",
			settings: `{"hooks":{"PreToolUse":[{"matcher":"Bash|mcp__.*","hooks":[{"type":"command","command":"EXE --codex-hook","timeout":20,"onFailure":"block"}]}]}}`,
			want:     []string{"[WARN] Hooks (codex): PreToolUse matcher \"Bash|mcp__.*\" in project scope", "init leaves it unchanged; it does not select exec_command, apply_patch, view_file, read_file, list_dir, which this version's matcher covers. Add them to the matcher and re-approve the hook in /hooks"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.agent, func(t *testing.T) {
			out := doctorWithSettings(t, tc.agent, tc.settings)
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
			if strings.Contains(tc.settings, "mcp__.*\",\"hooks\":[{\"type\":\"command\",\"command\":\"EXE --codex") && strings.Contains(out, "does not cover MCP") {
				t.Errorf("MCP-covering matcher reported as not covering MCP:\n%s", out)
			}
		})
	}
}

// The examples in docs/hooks.md are exactly what init writes, with the
// binary's absolute path shown as jev-guard.
func TestHooksDocExamplesMatchInit(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "hooks.md"))
	if err != nil {
		t.Fatal(err)
	}
	examples := map[string]interface{}{}
	for _, block := range regexp.MustCompile("(?s)```json\n(\\{\n.*?)\n```").FindAllStringSubmatch(string(doc), -1) {
		var example map[string]interface{}
		if json.Unmarshal([]byte(block[1]), &example) != nil {
			continue
		}
		if _, ok := example["jev-guard"]; ok {
			examples["antigravity"] = example
		} else if hooks, ok := example["hooks"].(map[string]interface{}); ok {
			if _, claude := hooks["PostToolUseFailure"]; claude {
				examples["claude"] = example
			} else {
				examples["codex"] = example
			}
		}
	}
	const exe = "/opt/bin/jev-guard"
	for _, agent := range initAgents {
		path := filepath.Join(t.TempDir(), "hooks.json")
		if _, err := installAgentHooks(path, agent, exe); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var got interface{}
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		normalizeHookExampleCommands(got, exe)
		if !reflect.DeepEqual(got, examples[agent]) {
			t.Errorf("%s: docs/hooks.md example differs from what init writes:\n%s", agent, data)
		}
	}
}

func normalizeHookExampleCommands(obj interface{}, exe string) {
	switch obj := obj.(type) {
	case map[string]interface{}:
		if command, ok := obj["command"].(string); ok {
			if path, args, parsed := parseManagedShellCommand(command); parsed && path == exe {
				obj["command"] = strings.Join(append([]string{"jev-guard"}, args...), " ")
			}
		}
		for _, value := range obj {
			normalizeHookExampleCommands(value, exe)
		}
	case []interface{}:
		for _, value := range obj {
			normalizeHookExampleCommands(value, exe)
		}
	}
}
