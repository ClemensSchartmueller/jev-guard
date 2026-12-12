package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// tempHooks writes content as a settings file in a new
// directory and returns its path.
func tempHooks(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readHooks(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A managed matcher that no jev-guard version installed belongs to the user:
// init upgrades the hook command but leaves the matcher, whether it selects
// more tools than this version's matcher or fewer.
func TestInitKeepsCustomManagedMatchers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, agent, event, matcher string
	}{
		{"codex superset", "codex", "PreToolUse", "^(Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*|read_mcp_resource)$"},
		{"claude superset", "claude", "PreToolUse", "Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS|TodoWrite|mcp__.*"},
		{"claude wildcard", "claude", "PreToolUse", "*"},
		{"claude empty", "claude", "PostToolUse", ""},
		{"antigravity wildcard", "antigravity", "PreToolUse", ".*"},
		{"codex subset", "codex", "PreToolUse", "Bash|mcp__github__.*"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var original string
			switch tc.agent {
			case "claude":
				original = `{"hooks":{"` + tc.event + `":[{"matcher":"` + tc.matcher + `","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]}]}}`
			case "codex":
				original = `{"hooks":{"` + tc.event + `":[{"matcher":"` + tc.matcher + `","hooks":[{"type":"command","command":"'/bin/jev-guard' --codex-hook","timeout":20,"onFailure":"block"}]}]}}`
			case "antigravity":
				original = `{"jev-guard":{"` + tc.event + `":[{"matcher":"` + tc.matcher + `","hooks":[{"type":"command","command":"'/bin/jev-guard' --antigravity-hook","timeout":20}]}]}}`
			}
			path := tempHooks(t, original)
			if _, err := installAgentHooks(path, tc.agent, "/bin/jev-guard"); err != nil {
				t.Fatal(err)
			}
			data := readHooks(t, path)
			if got := managedGroups(t, data, tc.agent)[tc.event]; !slices.Equal(got, []string{tc.matcher}) {
				t.Fatalf("%s matchers = %q, want the custom one only [%q]\n%s", tc.event, got, tc.matcher, data)
			}
			if changed, err := installAgentHooks(path, tc.agent, "/bin/jev-guard"); err != nil || changed {
				t.Fatalf("repeat: changed=%v err=%v", changed, err)
			}
		})
	}
}

// Matchers that earlier versions installed (or documented for manual setup)
// are upgraded in place.
func TestInitUpgradesEveryShippedMatcher(t *testing.T) {
	t.Parallel()
	cases := []struct{ agent, matcher string }{
		{"claude", "Bash|Edit|Write|View|ReadLocalFile|LS|Grep|Glob"},
		{"claude", "Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS"},
		{"codex", "Bash|exec_command|apply_patch|view_file|read_file|list_dir"},
		{"antigravity", "run_command|write_to_file|replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource"},
		{"antigravity", "run_command|write_to_file|replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content"},
		{"antigravity", "run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content"},
		{"antigravity", "run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file"},
	}
	for _, tc := range cases {
		original := map[string]string{
			"claude":      `{"hooks":{"PreToolUse":[{"matcher":"M","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]}]}}`,
			"codex":       `{"hooks":{"PreToolUse":[{"matcher":"M","hooks":[{"type":"command","command":"'/bin/jev-guard' --codex-hook"}]}]}}`,
			"antigravity": `{"jev-guard":{"PreToolUse":[{"matcher":"M","hooks":[{"type":"command","command":"'/bin/jev-guard' --antigravity-hook"}]}]}}`,
		}[tc.agent]
		path := tempHooks(t, strings.Replace(original, "M", tc.matcher, 1))
		if _, err := installAgentHooks(path, tc.agent, "/bin/jev-guard"); err != nil {
			t.Fatal(err)
		}
		want := managedMatchers[tc.agent]["PreToolUse"]
		if got := managedGroups(t, readHooks(t, path), tc.agent)["PreToolUse"]; !slices.Equal(got, []string{want}) {
			t.Errorf("%s %q: matchers = %q, want [%q]", tc.agent, tc.matcher, got, want)
		}
	}
}

// Several jev-guard handlers for one event keep distinct subscriptions: a
// custom one stays as it is, and of the matchers earlier versions installed
// only one becomes this version's matcher, so the gate does not run twice
// for the same call.
func TestInitMigratesMultipleManagedEntriesWithoutDuplicating(t *testing.T) {
	t.Parallel()
	const custom = "Bash|mcp__github__.*"
	original := `{"hooks":{"PreToolUse":[` +
		`{"matcher":"` + custom + `","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]},` +
		`{"matcher":"Bash|Edit|Write|View|ReadLocalFile|LS|Grep|Glob","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]},` +
		`{"matcher":"Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]},{"type":"command","command":"my-linter"}]}` +
		`]}}`
	path := tempHooks(t, original)
	if _, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil {
		t.Fatal(err)
	}
	data := readHooks(t, path)
	got := managedGroups(t, data, "claude")["PreToolUse"]
	slices.Sort(got)
	want := []string{managedMatchers["claude"]["PreToolUse"], custom}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("PreToolUse matchers = %q, want %q\n%s", got, want, data)
	}
	if !bytes.Contains(data, []byte("my-linter")) {
		t.Fatalf("unrelated handler lost:\n%s", data)
	}
	if changed, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil || changed {
		t.Fatalf("repeat: changed=%v err=%v", changed, err)
	}
}

// init names a custom matcher it left unchanged, the file, and the tools the
// matcher this version installs adds; a covering custom matcher draws no notice.
func TestInitReportsCustomMatcherItLeavesUnchanged(t *testing.T) {
	t.Parallel()
	project, runInit := t.TempDir(), jevGuardInit(t)
	path := initSettingsPath("codex", "project", project, "")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash|mcp__github__.*","hooks":[{"type":"command","command":"jev-guard --codex-hook","timeout":20,"onFailure":"block"}]}]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	out := runInit(project, "--agent", "codex")
	for _, want := range []string{"codex: PreToolUse matcher", path, "left it unchanged", "exec_command", "mcp__.*"} {
		if !strings.Contains(out, want) {
			t.Errorf("notice lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Bash,") || strings.Contains(out, "adds Bash") {
		t.Errorf("notice lists a tool the custom matcher already selects:\n%s", out)
	}

	covering := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"jev-guard --codex-hook","timeout":20,"onFailure":"block"}]}]}}`
	if err := os.WriteFile(path, []byte(covering), 0600); err != nil {
		t.Fatal(err)
	}
	if out := runInit(project, "--agent", "codex"); strings.Contains(out, "left it unchanged") {
		t.Errorf("covering custom matcher drew a notice:\n%s", out)
	}
}

// A Codex handler that runs jev-guard on one platform and another program on
// the other cannot be upgraded without changing that program: init refuses
// and leaves the file byte-identical. That covers rewriting the other
// program's command and moving it under a new matcher.
func TestInitRefusesMixedOwnershipCodexHandler(t *testing.T) {
	t.Parallel()
	const shipped = "Bash|exec_command|apply_patch|view_file|read_file|list_dir"
	for _, tc := range []struct{ matcher, handler string }{
		{"Bash", `{"type":"command","command":"my-check --strict","commandWindows":"jev-guard.exe --codex-hook"}`},
		{"Bash", `{"type":"command","command":"my-check --strict","command_windows":"jev-guard.exe"}`},
		{shipped, `{"type":"command","command":"my-check --strict","commandWindows":"jev-guard.exe --codex-hook"}`},
		{shipped, `{"type":"command","command":"'/bin/jev-guard' --codex-hook","commandWindows":"my-check.exe --strict"}`},
	} {
		original := `{"hooks":{"PreToolUse":[{"matcher":"` + tc.matcher + `","hooks":[` + tc.handler + `]}]}}`
		path := tempHooks(t, original)
		_, err := installAgentHooks(path, "codex", "/bin/jev-guard")
		if err == nil || !strings.Contains(err.Error(), "another program") {
			t.Errorf("%s: err = %v, want a conflict error", original, err)
		}
		if got := readHooks(t, path); string(got) != original {
			t.Errorf("%s: file changed:\n%s", original, got)
		}
	}
}

// Values init does not edit survive the rewrite unchanged, including integers
// beyond float64 precision.
func TestInitPreservesLargeIntegers(t *testing.T) {
	t.Parallel()
	original := `{"telemetry":{"budget":9007199254740993,"ratio":0.1,"nested":[12345678901234567890]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-linter","timeout":9007199254740993}]}]}}`
	path := tempHooks(t, original)
	if changed, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	data := readHooks(t, path)
	for _, want := range []string{"9007199254740993", "12345678901234567890", "0.1"} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("value %s lost:\n%s", want, data)
		}
	}
	if bytes.Contains(data, []byte("9007199254740992")) || bytes.Contains(data, []byte("e+")) {
		t.Errorf("number rewritten:\n%s", data)
	}
}

// A jev-guard timeout written as an integer in any JSON spelling is kept.
func TestInitKeepsIntegralTimeoutSpelling(t *testing.T) {
	t.Parallel()
	original := `{"hooks":{"PreToolUse":[{"matcher":"` + managedMatchers["claude"]["PreToolUse"] + `","hooks":[{"type":"command","command":"/bin/jev-guard","args":[],"timeout":30.0,"onFailure":"block"}]}],"UserPromptSubmit":[{"matcher":".*","hooks":[{"type":"command","command":"/bin/jev-guard","args":["ingest"]}]}],"Stop":[{"hooks":[{"type":"command","command":"/bin/jev-guard","args":["end-turn"]}]}],"PostToolUse":[{"matcher":"^(WebFetch|WebSearch|mcp__.*)$","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]}],"PostToolUseFailure":[{"matcher":"^(WebFetch|WebSearch|mcp__.*)$","hooks":[{"type":"command","command":"/bin/jev-guard","args":[]}]}]}}`
	path := tempHooks(t, original)
	if changed, err := installAgentHooks(path, "claude", "/bin/jev-guard"); err != nil || changed {
		t.Fatalf("changed=%v err=%v\n%s", changed, err, readHooks(t, path))
	}
}

// A settings file with a duplicated object key is ambiguous: clients may read
// either value, and a rewrite would keep only one. init refuses it and leaves
// the file byte-identical.
func TestInitRefusesDuplicateKeys(t *testing.T) {
	t.Parallel()
	for _, original := range []string{
		`{"hooks":{},"hooks":{"PreToolUse":[]}}`,
		`{"hooks":{"PreToolUse":[{"matcher":"Bash","matcher":"Read","hooks":[]}]}}`,
		`{"env":{"A":"1","A":"2"}}`,
	} {
		path := tempHooks(t, original)
		_, err := installAgentHooks(path, "claude", "/bin/jev-guard")
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("%s: err = %v, want a duplicate key error", original, err)
		}
		if got := readHooks(t, path); string(got) != original {
			t.Errorf("%s: file changed:\n%s", original, got)
		}
	}
}

// doctorWithScopes runs doctor with agent's project and user settings set to
// project and user ("" leaves a scope without a file; "init" installs this
// version's hooks there) and returns its output.
func doctorWithScopes(t *testing.T, agent, project, user string) string {
	t.Helper()
	dir, home := t.TempDir(), t.TempDir()
	exe := fakeGuardExe(t)
	for scope, content := range map[string]string{"project": project, "user": user} {
		path := initSettingsPath(agent, scope, dir, home)
		switch content {
		case "":
			continue
		case "init":
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := installAgentHooks(path, agent, exe); err != nil {
				t.Fatal(err)
			}
		default:
			writeHooks(t, path, strings.ReplaceAll(content, "EXE", strings.ReplaceAll(exe, `\`, `\\`)))
		}
	}
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), dir, home, true)
	if code != 0 {
		t.Fatalf("hook warnings must not fail doctor, exit %d:\n%s", code, out)
	}
	return out
}

// A stale taint hook in the user scope warns even when the project scope has
// a current one, and the remediation names the user scope.
func TestDoctorChecksTaintHooksInEveryScope(t *testing.T) {
	t.Parallel()
	user := `{"hooks":{"PostToolUse":[{"matcher":"WebFetch|WebSearch|mcp__.*","hooks":[{"type":"command","command":"EXE","args":[]}]}]}}`
	out := doctorWithScopes(t, "claude", "init", user)
	want := "[WARN] Taint (claude): PostToolUse matcher in user scope"
	if !strings.Contains(out, want) || !strings.Contains(out, "run `jev-guard init --agent claude --scope user`") {
		t.Fatalf("missing user-scope stale taint warning %q:\n%s", want, out)
	}
	if strings.Contains(out, "no jev-guard PostToolUse") {
		t.Fatalf("present taint hook reported missing:\n%s", out)
	}
}

// A taint hook present in either scope counts; a missing one is to be
// installed in the scope whose gate is registered.
func TestDoctorTaintHooksUseUnionOfScopes(t *testing.T) {
	t.Parallel()
	gateOnly := `{"hooks":{"PreToolUse":[{"matcher":"` + strings.ReplaceAll(managedMatchers["claude"]["PreToolUse"], `\`, `\\`) + `","hooks":[{"type":"command","command":"EXE","args":[],"timeout":20,"onFailure":"block"}]}],"PostToolUse":[{"matcher":"^(WebFetch|WebSearch|mcp__.*)$","hooks":[{"type":"command","command":"EXE","args":[]}]}]}}`
	failureOnly := `{"hooks":{"PostToolUseFailure":[{"matcher":"^(WebFetch|WebSearch|mcp__.*)$","hooks":[{"type":"command","command":"EXE","args":[]}]}]}}`
	if out := doctorWithScopes(t, "claude", failureOnly, gateOnly); !strings.Contains(out, "[OK]   Taint (claude): PostToolUse and PostToolUseFailure registered") {
		t.Fatalf("taint hooks split across scopes not accepted:\n%s", out)
	}
	out := doctorWithScopes(t, "claude", "", gateOnly)
	if !strings.Contains(out, "[WARN] Taint (claude): no jev-guard PostToolUseFailure entry") || !strings.Contains(out, "run `jev-guard init --agent claude --scope user`") {
		t.Fatalf("missing taint hook should point at the user scope:\n%s", out)
	}
}

// doctor reads a hand-set matcher the way the agent's client does, and does
// not warn when it selects everything this version's matcher selects.
func TestDoctorReadsCustomMatchersPerClient(t *testing.T) {
	t.Parallel()
	claudeGate := func(matcher string) string {
		return `{"hooks":{"PreToolUse":[{"matcher":"` + matcher + `","hooks":[{"type":"command","command":"EXE","args":[],"timeout":20,"onFailure":"block"}]}]}}`
	}
	codexGate := func(matcher string) string {
		return `{"hooks":{"PreToolUse":[{"matcher":"` + matcher + `","hooks":[{"type":"command","command":"EXE --codex-hook","timeout":20,"onFailure":"block"}]}]}}`
	}
	for _, tc := range []struct {
		name, agent, settings string
		warn                  string // "" for no PreToolUse matcher warning
	}{
		{"claude wildcard", "claude", claudeGate("*"), ""},
		{"codex superset", "codex", codexGate("^(Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*|read_mcp_resource)$"), ""},
		// Claude Code reads commas and spaces as part of an exact list.
		{"claude comma list", "claude", claudeGate("Bash, PowerShell, Read, Edit, MultiEdit, Write, NotebookEdit, Glob, Grep, WebFetch, WebSearch, View, ReadLocalFile, LS"), "it does not select mcp__.*, which this version's matcher covers, and it does not cover MCP calls"},
		// Codex reads the same text as a regular expression that no tool name matches.
		{"codex comma list", "codex", codexGate("Bash, exec_command"), "it does not select Bash, exec_command, apply_patch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := doctorWithScopes(t, tc.agent, tc.settings, "")
			prefix := "[WARN] Hooks (" + tc.agent + "): PreToolUse matcher"
			if tc.warn == "" {
				if strings.Contains(out, prefix) {
					t.Fatalf("unexpected matcher warning:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, prefix) || !strings.Contains(out, tc.warn) {
				t.Fatalf("want %q:\n%s", tc.warn, out)
			}
		})
	}
}
