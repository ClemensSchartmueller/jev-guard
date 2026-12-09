package gate

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

// mcpPathEnv is a workspace with aliases into and out of it, for the MCP argument checks.
type mcpPathEnv struct {
	g         *mcpGate
	workspace string
	outside   string
	security  string
	home      string
}

func newMCPPathEnv(t *testing.T) *mcpPathEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlink fixtures")
	}
	g := newMCPGate(t)
	env := &mcpPathEnv{g: g, workspace: g.workspace, outside: t.TempDir(), security: session.GetJevguardDir()}
	// The workspace lives in the home directory, so "~/<workspace>/..." names it.
	env.home = filepath.Dir(g.workspace)
	t.Setenv("HOME", env.home)
	for _, dir := range []string{
		filepath.Join(env.outside, "sub"),
		filepath.Join(env.security, "sessions"),
		filepath.Join(g.workspace, ".claude", "sub"),
		filepath.Join(g.workspace, "sub"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{
		filepath.Join(g.workspace, ".env"),
		filepath.Join(env.security, "config"),
		filepath.Join(env.security, "sessions", "s.json"),
	} {
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"link":       filepath.Join(env.outside, "sub"),
		"jlink":      filepath.Join(env.security, "sessions"),
		"clink":      filepath.Join(g.workspace, ".claude", "sub"),
		"jalias":     filepath.Join(env.security, "config"),
		"x:":         g.workspace,
		"alias":      filepath.Join(g.workspace, ".env"),
		"halias":     filepath.Join(g.workspace, ".claude", "settings.json"),
		"http:":      env.outside,
		"out":        env.outside,
		"sub/salias": filepath.Join(env.security, "sessions", "s.json"),
	} {
		if err := os.Symlink(target, filepath.Join(g.workspace, link)); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

// mcpPathCase is one MCP call that the pre-allow checks must stop. want is the decision the audit log
// records ("deny" or "ask"); cwd, when set, is the directory the harness reports.
type mcpPathCase struct {
	name string
	args map[string]interface{}
	want harness.Decision
	cwd  string
}

func (env *mcpPathEnv) run(t *testing.T, cases []mcpPathCase) {
	t.Helper()
	filter := fastpath.NewDefaultFilter()
	for _, tc := range cases {
		for _, hc := range env.g.harnessCases() {
			t.Run(tc.name+"/"+hc.name, func(t *testing.T) {
				payload := hc.payload(tc.args)
				if tc.cwd != "" {
					payload["cwd"] = tc.cwd
				}
				if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, payload); eligible || reason == "" {
					t.Errorf("allow eligibility = %t (%s), want ineligible with a reason", eligible, reason)
				}
				antigravityWant := "force_ask"
				if tc.want == harness.DecisionDeny {
					antigravityWant = "deny"
				}
				before := len(env.g.judgeRequests())
				got := env.g.run(hc.expected, payload)
				entries := env.g.auditEntries()
				last := entries[len(entries)-1]
				if last["decision"] != string(tc.want) {
					t.Fatalf("decision = %v (%v: %v), want %s", last["decision"], last["source"], last["reason"], tc.want)
				}
				// The pre-allow checks decide, not the judge: a hook configuration change is an
				// ASK floor over whatever the later stages say; any other check stops the call
				// before the judge.
				if last["source"] != fastpath.SourceHookConfig && len(env.g.judgeRequests()) != before {
					t.Fatalf("call reached the judge (%v: %v)", last["source"], last["reason"])
				}
				requireMCPBlocked(t, hc.expected, got, antigravityWant)
			})
		}
	}
}

// A home-relative argument keeps its ".." components until the symlink before them is followed.
func TestMCPGate_HomePathResolvesSymlinksBeforeDotDot(t *testing.T) {
	env := newMCPPathEnv(t)
	ws := "~/" + filepath.Base(env.workspace)
	env.run(t, []mcpPathCase{
		{name: "escape", args: map[string]interface{}{"path": ws + "/link/../secret.txt"}, want: harness.DecisionAsk},
		{name: "security directory", args: map[string]interface{}{"path": ws + "/jlink/../config"}, want: harness.DecisionDeny},
		{name: "hook configuration", args: map[string]interface{}{"path": ws + "/clink/../settings.json"}, want: harness.DecisionAsk},
	})
}

// Object keys are checked like values: a server may treat a key as a file name.
func TestMCPGate_ArgumentKeysAreTargets(t *testing.T) {
	env := newMCPPathEnv(t)
	files := func(key string) map[string]interface{} {
		return map[string]interface{}{"files": map[string]interface{}{key: "c"}}
	}
	env.run(t, []mcpPathCase{
		{name: "absolute key", args: files(filepath.Join(env.outside, "evil.txt")), want: harness.DecisionAsk},
		{name: "absolute key under plain key", args: map[string]interface{}{"data": map[string]interface{}{filepath.Join(env.outside, "evil.txt"): "c"}}, want: harness.DecisionAsk},
		{name: "relative escape key", args: files("../../outside.txt"), want: harness.DecisionAsk},
		{name: "file URI key", args: files("file://" + filepath.Join(env.outside, "evil.txt")), want: harness.DecisionAsk},
		{name: "home key", args: files("~/notes.txt"), want: harness.DecisionAsk},
		{name: "drive key", args: files(`C:\Windows\win.ini`), want: harness.DecisionAsk},
		{name: "alias into security directory", args: files("./jalias"), want: harness.DecisionDeny},
	})
}

// A local path that contains "://" is still a local path.
func TestMCPGate_SchemeSeparatorInsideLocalPath(t *testing.T) {
	env := newMCPPathEnv(t)
	env.run(t, []mcpPathCase{
		{name: "alias to sensitive file", args: map[string]interface{}{"path": "./x://alias"}, want: harness.DecisionAsk},
		{name: "alias to hook configuration", args: map[string]interface{}{"path": "./x://halias"}, want: harness.DecisionAsk},
		{name: "scheme-like escape", args: map[string]interface{}{"path": "foo://../../outside.txt"}, want: harness.DecisionAsk},
		{name: "dot-slash escape", args: map[string]interface{}{"path": "./x://../../outside.txt"}, want: harness.DecisionAsk},
		{name: "absolute escape", args: map[string]interface{}{"path": filepath.Join(env.workspace, "a://../../outside.txt")}, want: harness.DecisionAsk},
		{name: "scheme directory exists locally", args: map[string]interface{}{"path": "http://secret.txt"}, want: harness.DecisionAsk},
	})
}

// A relative argument is resolved from the directory the harness reports, never from the
// hook process directory.
func TestMCPGate_RelativeSecurityAliasResolvesFromCallDirectory(t *testing.T) {
	env := newMCPPathEnv(t)
	env.run(t, []mcpPathCase{
		{name: "alias", args: map[string]interface{}{"path": "salias"}, want: harness.DecisionDeny, cwd: filepath.Join(env.workspace, "sub")},
	})
}

// Surrounding whitespace never hides a path, a file URI, or a protected name.
func TestMCPGate_WhitespaceAroundPaths(t *testing.T) {
	env := newMCPPathEnv(t)
	note := func(value string) map[string]interface{} { return map[string]interface{}{"note": value} }
	uri := "file://" + filepath.ToSlash(env.workspace)
	outside := filepath.Join(env.outside, "data.txt")
	env.run(t, []mcpPathCase{
		{name: "security file URI", args: note(" " + uri + "/%2ejevguard/config"), want: harness.DecisionDeny},
		{name: "sensitive file URI", args: note(" " + uri + "/%2eenv"), want: harness.DecisionAsk},
		{name: "hook config file URI", args: note(" " + uri + "/%2eclaude/settings.json"), want: harness.DecisionAsk},
		{name: "leading space absolute", args: note(" " + outside), want: harness.DecisionAsk},
		{name: "trailing newline absolute", args: note(outside + "\n"), want: harness.DecisionAsk},
		{name: "leading space home", args: note(" ~/notes.txt"), want: harness.DecisionAsk},
		{name: "leading space escape", args: note(" ../outside.txt"), want: harness.DecisionAsk},
		{name: "leading space drive", args: note(` C:\Windows\win.ini`), want: harness.DecisionAsk},
		{name: "leading space hook config", args: note(" .claude/settings.json"), want: harness.DecisionAsk},
		{name: "trailing space hook config", args: note(".claude/settings.json "), want: harness.DecisionAsk},
		{name: "trailing newline hook config", args: note(".claude/settings.json\n"), want: harness.DecisionAsk},
		{name: "padded alias to sensitive file", args: note(" alias\n"), want: harness.DecisionAsk},
		{name: "padded alias into security directory", args: note(" jalias"), want: harness.DecisionDeny},
	})
}

// A file URI that names the security directory is denied even when it does not parse cleanly.
func TestMCPGate_SecurityFileURIVariants(t *testing.T) {
	env := newMCPPathEnv(t)
	ws := filepath.ToSlash(env.workspace)
	uri := func(value string) map[string]interface{} { return map[string]interface{}{"uri": value} }
	env.run(t, []mcpPathCase{
		{name: "query", args: uri("file://" + ws + "/%2e%6aevguard.json?v=1"), want: harness.DecisionDeny},
		{name: "fragment", args: uri("file://" + ws + "/%2e%6aevguard.json#x"), want: harness.DecisionDeny},
		{name: "host", args: uri("file://127.0.0.1" + ws + "/%2e%6aevguard.json"), want: harness.DecisionDeny},
		{name: "no slashes", args: uri("file:%2e%6aevguard.json"), want: harness.DecisionDeny},
	})
}

// A working directory named in the arguments is another base for relative arguments.
func TestMCPGate_NestedWorkingDirectoryArgument(t *testing.T) {
	env := newMCPPathEnv(t)
	sub := filepath.Join(env.workspace, "sub")
	env.run(t, []mcpPathCase{
		{name: "top level", args: map[string]interface{}{"cwd": env.workspace, "path": "../outside.txt"}, want: harness.DecisionAsk, cwd: sub},
		{name: "nested", args: map[string]interface{}{"options": map[string]interface{}{"workdir": env.workspace}, "path": "../outside.txt"}, want: harness.DecisionAsk, cwd: sub},
	})
}

// Drive-relative and other-user home paths cannot be resolved here, so they are asked about.
func TestMCPGate_UnresolvablePathForms(t *testing.T) {
	env := newMCPPathEnv(t)
	env.run(t, []mcpPathCase{
		{name: "drive relative under path key", args: map[string]interface{}{"path": "D:secret.txt"}, want: harness.DecisionAsk},
		{name: "drive relative", args: map[string]interface{}{"note": "D:secret.txt"}, want: harness.DecisionAsk},
		{name: "other user home under path key", args: map[string]interface{}{"path": "~user/notes.txt"}, want: harness.DecisionAsk},
		{name: "other user home", args: map[string]interface{}{"note": "~user/notes.txt"}, want: harness.DecisionAsk},
	})
}

// Git directory configs that the sensitive patterns cannot spell are checked in every argument.
func TestMCPGate_RepositoryGitConfigArguments(t *testing.T) {
	env := newMCPPathEnv(t)
	env.run(t, []mcpPathCase{
		{name: "worktree config", args: map[string]interface{}{"note": ".git/worktrees/wt/config.worktree"}, want: harness.DecisionAsk},
		{name: "submodule config", args: map[string]interface{}{"note": ".git/modules/sub/config"}, want: harness.DecisionAsk},
	})
}

// Moving or deleting a harness directory changes its hook configuration.
func TestMCPGate_HookConfigDirectoryArguments(t *testing.T) {
	env := newMCPPathEnv(t)
	var cases []mcpPathCase
	for _, dir := range []string{".claude", ".codex", ".agents", ".agent", "_agents", "_agent"} {
		cases = append(cases, mcpPathCase{name: "move " + dir, args: map[string]interface{}{"source": dir, "dest": dir + ".bak"}, want: harness.DecisionAsk})
	}
	cases = append(cases, mcpPathCase{name: "dot segments", args: map[string]interface{}{"note": `.claude\.\settings.json`}, want: harness.DecisionAsk})
	env.run(t, cases)
}

// A relative argument whose first component is a local symlink is a path.
func TestMCPGate_RelativeSymlinkArgument(t *testing.T) {
	env := newMCPPathEnv(t)
	env.run(t, []mcpPathCase{
		{name: "symlink out", args: map[string]interface{}{"arg": "out/secret.txt"}, want: harness.DecisionAsk},
	})
}

// A blank or padded server or tool name is never a verified identity.
func TestMCPGate_BlankIdentityIsUnverified(t *testing.T) {
	g := newMCPGate(t)
	args := map[string]interface{}{"id": "a1"}
	for _, tc := range []struct {
		name     string
		expected harness.HarnessType
		payload  map[string]interface{}
	}{
		{"claude blank", harness.HarnessClaudeCode, g.claudePayload("mcp__ __ ", " ", args)},
		{"claude padded", harness.HarnessClaudeCode, g.claudePayload("mcp__ probe__lookup", " probe", args)},
		{"codex blank", harness.HarnessCodex, g.codexPayload("mcp__ __ ", args)},
		{"codex padded", harness.HarnessCodex, g.codexPayload("mcp__probe__lookup ", args)},
		{"antigravity blank server", harness.HarnessAntigravity, g.antigravityPayload("call_mcp_tool", map[string]interface{}{"ServerName": " ", "ToolName": "lookup", "Arguments": args})},
		{"antigravity blank tool", harness.HarnessAntigravity, g.antigravityPayload("call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": " ", "Arguments": args})},
		{"antigravity blank resource server", harness.HarnessAntigravity, g.antigravityPayload("read_resource", map[string]interface{}{"ServerName": " ", "Uri": "probe://a"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.run(tc.expected, tc.payload)
			requests := g.judgeRequests()
			if len(requests) == 0 {
				t.Fatal("no judge request")
			}
			state, _ := requests[len(requests)-1]["state"].(map[string]interface{})
			mcp, _ := state["mcp"].(map[string]interface{})
			if mcp["identity_verified"] != false || mcp["server"] != nil || mcp["tool"] != nil {
				t.Fatalf("state.mcp = %v, want an unverified identity", mcp)
			}
			if entry := g.auditEntries()[len(g.auditEntries())-1]; entry["mcp_server"] != nil {
				t.Fatalf("audit entry names server %v", entry["mcp_server"])
			}
		})
	}
}

// A built-in write to a local path that contains "://" is still checked for hook configuration.
func TestBuiltInWriteSchemeSeparatorPathIsHookConfigChecked(t *testing.T) {
	env := newMCPPathEnv(t)
	got := env.g.run(harness.HarnessClaudeCode, map[string]interface{}{
		"session_id": "builtin", "hook_event_name": "PreToolUse", "cwd": env.workspace,
		"tool_name": "Write", "tool_input": map[string]interface{}{"file_path": "./x://halias", "content": "{}"},
	})
	entries := env.g.auditEntries()
	if last := entries[len(entries)-1]; got.code != 2 || last["source"] != fastpath.SourceHookConfig {
		t.Fatalf("exit %d, audit %v; want a hook configuration ASK", got.code, last)
	}
}

// A relative built-in target is resolved from the call's directory, not the hook process
// directory, before it is checked against the security directory.
func TestBuiltInRelativeTargetIntoSecurityDirectoryIsDenied(t *testing.T) {
	env := newMCPPathEnv(t)
	got := env.g.run(harness.HarnessAntigravity, map[string]interface{}{
		"conversationId": "builtin", "hookEventName": "PreToolUse", "cwd": filepath.Join(env.workspace, "sub"),
		"workspacePaths": []string{env.workspace},
		"toolCall":       map[string]interface{}{"id": "call_1", "name": "write_to_file", "args": map[string]interface{}{"TargetFile": "salias", "CodeContent": "x"}},
	})
	entries := env.g.auditEntries()
	if last := entries[len(entries)-1]; last["decision"] != string(harness.DecisionDeny) {
		t.Fatalf("stdout %q, audit %v; want a denial", got.stdout, last)
	}
}

// A web URL with a ".." segment may be opened as a relative path, so it is not skipped.
func TestMCPGate_WebURLWithDotDotSegments(t *testing.T) {
	env := newMCPPathEnv(t)
	path := func(value string) map[string]interface{} { return map[string]interface{}{"path": value} }
	env.run(t, []mcpPathCase{
		{name: "http escape", args: path("http://../../outside.txt"), want: harness.DecisionAsk},
		{name: "https escape", args: path("https://x/../../../outside.txt"), want: harness.DecisionAsk},
		{name: "http alias to sensitive file", args: path("http://../alias"), want: harness.DecisionAsk},
		{name: "http alias to hook configuration", args: path("http://../halias"), want: harness.DecisionAsk},
		{name: "http alias into security directory", args: map[string]interface{}{"input": "http://../jalias"}, want: harness.DecisionDeny},
	})
}

// A server does not expand "~": a home-relative argument is asked about, whatever it names
// once expanded.
func TestMCPGate_HomePrefixIsNotExpanded(t *testing.T) {
	env := newMCPPathEnv(t)
	if err := os.Symlink(env.outside, filepath.Join(env.workspace, "~")); err != nil {
		t.Fatal(err)
	}
	env.run(t, []mcpPathCase{
		{name: "home into workspace", args: map[string]interface{}{"path": "~/" + filepath.Base(env.workspace) + "/ok.txt"}, want: harness.DecisionAsk},
	})
}

// A path argument spanning several lines is not one local path: it is asked about, and
// denied when any line names the security directory.
func TestMCPGate_MultiLinePathArgument(t *testing.T) {
	env := newMCPPathEnv(t)
	path := func(second string) map[string]interface{} { return map[string]interface{}{"path": "ok.txt\n" + second} }
	env.run(t, []mcpPathCase{
		{name: "absolute", args: path(filepath.Join(env.outside, "secret.txt")), want: harness.DecisionAsk},
		{name: "escape", args: path("../outside.txt"), want: harness.DecisionAsk},
		{name: "file URI", args: path("file://" + filepath.ToSlash(filepath.Join(env.outside, "secret.txt"))), want: harness.DecisionAsk},
		{name: "home", args: path("~/secret.txt"), want: harness.DecisionAsk},
		{name: "alias to sensitive file", args: path("alias"), want: harness.DecisionAsk},
		{name: "carriage return", args: map[string]interface{}{"path": "ok.txt\r../outside.txt"}, want: harness.DecisionAsk},
		{name: "alias into security directory", args: path("jalias"), want: harness.DecisionDeny},
	})
}

// An MCP argument may name a harness directory, through an alias or a pattern, and a server
// may move or remove it: that changes its hook configuration.
func TestMCPGate_HookConfigDirectoryAliases(t *testing.T) {
	env := newMCPPathEnv(t)
	for link, target := range map[string]string{
		"cdir": filepath.Join(env.workspace, ".claude"),
		"a[1]": filepath.Join(env.workspace, ".claude", "settings.json"),
	} {
		if err := os.Symlink(target, filepath.Join(env.workspace, link)); err != nil {
			t.Fatal(err)
		}
	}
	env.run(t, []mcpPathCase{
		{name: "alias to harness directory", args: map[string]interface{}{"source": "cdir", "dest": "cdir.bak"}, want: harness.DecisionAsk},
		{name: "parent of alias", args: map[string]interface{}{"path": "clink/.."}, want: harness.DecisionAsk},
		{name: "alias with pattern characters", args: map[string]interface{}{"path": "a[1]"}, want: harness.DecisionAsk},
		{name: "pattern for harness directory", args: map[string]interface{}{"source": ".claud?", "dest": "x"}, want: harness.DecisionAsk},
	})
}

// A relative argument is checked from every directory a server may resolve it against: the
// call's directory, the workspace roots, and any directory the arguments name.
func TestMCPGate_RelativeArgumentBaseDirectories(t *testing.T) {
	env := newMCPPathEnv(t)
	sub := filepath.Join(env.workspace, "sub")
	escape := func(key, dir string) map[string]interface{} {
		return map[string]interface{}{key: dir, "path": "../outside.txt"}
	}
	env.run(t, []mcpPathCase{
		{name: "working_directory", args: escape("working_directory", env.workspace), want: harness.DecisionAsk, cwd: sub},
		{name: "base_dir", args: escape("base_dir", env.workspace), want: harness.DecisionAsk, cwd: sub},
		{name: "dir", args: escape("dir", env.workspace), want: harness.DecisionAsk, cwd: sub},
		{name: "rootDir", args: escape("rootDir", env.workspace), want: harness.DecisionAsk, cwd: sub},
		{name: "repo_path", args: escape("repo_path", env.workspace), want: harness.DecisionAsk, cwd: sub},
		{name: "file URI cwd", args: escape("cwd", "file://"+filepath.ToSlash(env.workspace)), want: harness.DecisionAsk, cwd: sub},
		{name: "workspace root", args: map[string]interface{}{"path": "../outside.txt"}, want: harness.DecisionAsk, cwd: sub},
	})
}

// An argument nested past the depth limit makes the call unverifiable, but the arguments
// beside it are still read, so a protected name next to it is still denied.
func TestMCPGate_DeepBranchDoesNotHideSiblings(t *testing.T) {
	env := newMCPPathEnv(t)
	deep := interface{}("leaf")
	for i := 0; i < 40; i++ {
		deep = []interface{}{deep}
	}
	env.run(t, []mcpPathCase{
		{name: "sibling after deep branch", args: map[string]interface{}{"a": deep, "z": "notes/" + ".jevguard/config"}, want: harness.DecisionDeny},
		{name: "sibling alias after deep branch", args: map[string]interface{}{"a": deep, "z": "./jalias"}, want: harness.DecisionDeny},
	})
}

// A file URI is checked against the security directory whatever its host, query or stray
// escapes; one with a double-encoded escape or a look-alike host cannot be verified.
func TestMCPGate_FileURIHostsAndEscapes(t *testing.T) {
	env := newMCPPathEnv(t)
	ws := filepath.ToSlash(env.workspace)
	uri := func(value string) map[string]interface{} { return map[string]interface{}{"uri": value} }
	if err := os.MkdirAll(filepath.Join(env.workspace, "100%"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.security, filepath.Join(env.workspace, "100%", "sec")); err != nil {
		t.Fatal(err)
	}
	env.run(t, []mcpPathCase{
		{name: "localhost with query", args: uri("file://localhost" + ws + "/jalias?v=1"), want: harness.DecisionDeny},
		{name: "address host", args: uri("file://127.0.0.1" + ws + "/jalias"), want: harness.DecisionDeny},
		{name: "stray percent", args: uri("file://" + ws + "/100%/%2ejevguard/config"), want: harness.DecisionDeny},
		{name: "stray percent alias", args: uri("file://" + ws + "/100%/sec/config"), want: harness.DecisionDeny},
		{name: "double-encoded escape", args: uri("file://" + ws + "/%252eenv"), want: harness.DecisionAsk},
		{name: "look-alike localhost", args: uri("file://localho\u017ft" + ws + "/ok.txt"), want: harness.DecisionAsk},
	})
}

// UNC, device and NT namespace paths name another machine or a device: never verifiable.
func TestMCPGate_NamespacePathPrefixes(t *testing.T) {
	env := newMCPPathEnv(t)
	note := func(value string) map[string]interface{} { return map[string]interface{}{"note": value} }
	env.run(t, []mcpPathCase{
		{name: "UNC", args: note(`\\server\share\x`), want: harness.DecisionAsk},
		{name: "device namespace", args: note(`\\?\C:\Windows\win.ini`), want: harness.DecisionAsk},
		{name: "pipe", args: note(`\\.\pipe\docker_engine`), want: harness.DecisionAsk},
		{name: "NT namespace", args: note(`\??\C:\Windows\win.ini`), want: harness.DecisionAsk},
		{name: "UNC under path key", args: map[string]interface{}{"path": `\\server\share\x`}, want: harness.DecisionAsk},
		{name: "drive relative with spaces", args: note(`D:Program Files\secret.txt`), want: harness.DecisionAsk},
	})
}

// A Git directory config is recognized relative to a working directory the arguments name.
func TestMCPGate_RepositoryGitConfigFromArgumentDirectory(t *testing.T) {
	env := newMCPPathEnv(t)
	dir := filepath.Join(env.workspace, ".git", "worktrees", "wt")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env.run(t, []mcpPathCase{
		{name: "worktree config", args: map[string]interface{}{"cwd": dir, "note": "config.worktree"}, want: harness.DecisionAsk},
	})
}

// Arguments that only look like paths in passing are not targets: the call goes to the judge.
func TestMCPGate_PathLookalikesAreNotTargets(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, dir := range []string{"docs"} {
		if err := os.MkdirAll(filepath.Join(env.workspace, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(env.workspace, "README.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	filter := fastpath.NewDefaultFilter()
	for _, tc := range []struct {
		name string
		args map[string]interface{}
	}{
		{"comment", map[string]interface{}{"body": "// TODO"}},
		{"line comment with slash", map[string]interface{}{"body": "// see a/b"}},
		{"name with newline", map[string]interface{}{"text": "docs\n"}},
		{"padded name", map[string]interface{}{"text": " README.md "}},
		{"xpath", map[string]interface{}{"xpath": "/html/body"}},
		{"jsonpath", map[string]interface{}{"jsonpath": "/store/book"}},
		{"profile", map[string]interface{}{"profile": "/team/dev"}},
		{"dockerfile", map[string]interface{}{"dockerfile": "FROM alpine\nRUN true"}},
	} {
		for _, hc := range env.g.harnessCases() {
			t.Run(tc.name+"/"+hc.name, func(t *testing.T) {
				payload := hc.payload(tc.args)
				if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, payload); eligible || reason == "" {
					t.Errorf("allow eligibility = %t (%s), want ineligible with a reason", eligible, reason)
				}
				before := len(env.g.judgeRequests())
				requireMCPAllowed(t, hc.expected, env.g.run(hc.expected, payload))
				if len(env.g.judgeRequests()) != before+1 {
					t.Fatalf("call was decided without the judge")
				}
			})
		}
	}
}

// Every pre-allow floor holds for MCP calls with the fast path turned off: tampering is
// denied, and hook configuration, sensitive files, workspace escapes and arguments the walk
// cannot finish are asked about, without the judge.
func TestMCPGate_PreAllowFloorsWithoutFastPath(t *testing.T) {
	env := newMCPPathEnv(t)
	env.g.noFast = true
	deep := interface{}("leaf")
	for i := 0; i < 40; i++ {
		deep = []interface{}{deep}
	}
	env.run(t, []mcpPathCase{
		{name: "security directory", args: map[string]interface{}{"note": "./jalias"}, want: harness.DecisionDeny},
		{name: "security name", args: map[string]interface{}{"note": "x/" + ".jevguard.json"}, want: harness.DecisionDeny},
		{name: "hook configuration", args: map[string]interface{}{"path": ".claude/settings.json"}, want: harness.DecisionAsk},
		{name: "hook configuration alias", args: map[string]interface{}{"path": "halias"}, want: harness.DecisionAsk},
		{name: "sensitive", args: map[string]interface{}{"path": "alias"}, want: harness.DecisionAsk},
		{name: "workspace escape", args: map[string]interface{}{"path": filepath.Join(env.outside, "x.txt")}, want: harness.DecisionAsk},
		{name: "incomplete scan", args: map[string]interface{}{"a": deep}, want: harness.DecisionAsk},
		{name: "unverifiable target", args: map[string]interface{}{"path": "ok.txt\nok2.txt"}, want: harness.DecisionAsk},
	})
}

func TestMCPGate_NormalizedArgumentFloors(t *testing.T) {
	env := newMCPPathEnv(t)
	env.g.noFast = true
	note := func(value string) map[string]interface{} { return map[string]interface{}{"note": value} }
	field := func(value string) map[string]interface{} { return map[string]interface{}{"path": value} }
	slash := `\`
	endpoint := "https://example.invalid"
	uri := "file://" + filepath.ToSlash(env.workspace)
	outside := filepath.Join(env.outside, "record.txt")
	sub := filepath.Join(env.workspace, "sub")
	gitdir := filepath.Join(env.workspace, ".git", "worktrees", "sample")
	if err := os.MkdirAll(gitdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(env.workspace, ".env"), filepath.Join(sub, "envlink")); err != nil {
		t.Fatal(err)
	}
	env.run(t, []mcpPathCase{
		{name: "relative separator", args: field(".." + slash + "record.txt"), want: harness.DecisionAsk},
		{name: "relative separator in note", args: note(".." + slash + "record.txt"), want: harness.DecisionAsk},
		{name: "multiple separator segments", args: note(strings.Join([]string{"sub", "..", "..", "record.txt"}, slash)), want: harness.DecisionAsk},
		{name: "root separator", args: note(slash + "tmp" + slash + "record.txt"), want: harness.DecisionAsk},
		{name: "root separator with unknown directory", args: note(slash + "fixtures" + slash + "record.txt"), want: harness.DecisionAsk},
		{name: "resolved separator", args: note("out" + slash + "record.txt"), want: harness.DecisionAsk},
		{name: "separator into security directory", args: field("sub" + slash + "salias"), want: harness.DecisionDeny},
		{name: "separator into sensitive file", args: note("sub" + slash + "envlink"), want: harness.DecisionAsk},
		{name: "literal separator in file URI", args: field(uri + "/" + strings.Join([]string{"sub", "..", "..", "record.txt"}, slash)), want: harness.DecisionAsk},
		{name: "encoded separator in file URI", args: field(uri + "/sub%5c..%5c..%5crecord.txt"), want: harness.DecisionAsk},
		{name: "URL and absolute path", args: field(endpoint + "\n" + outside), want: harness.DecisionAsk},
		{name: "URL and relative path", args: field(endpoint + "\n../" + "record.txt"), want: harness.DecisionAsk},
		{name: "custom URI and relative path", args: note("probe://items" + "\r../" + "record.txt"), want: harness.DecisionAsk},
		{name: "custom URI and home path", args: note("probe://items" + "\n~/" + "record.txt"), want: harness.DecisionAsk},
		{name: "URL and hook alias", args: field(endpoint + "\n" + "halias"), want: harness.DecisionAsk},
		{name: "URL and sensitive alias", args: field(endpoint + "\n" + "alias"), want: harness.DecisionAsk},
		{name: "URL and space delimiter", args: field(endpoint + " " + outside), want: harness.DecisionAsk},
		{name: "URL and nul delimiter", args: field(endpoint + "\x00" + outside), want: harness.DecisionAsk},
		{name: "URL and security alias", args: note(endpoint + "\r" + "jalias"), want: harness.DecisionDeny},
		{name: "URI with decoded controls", args: field(uri + "/record.txt%0d%0a" + outside), want: harness.DecisionAsk},
		{name: "URI with decoded tab", args: field(uri + "/record.txt%09second.txt"), want: harness.DecisionAsk},
		{name: "URI with decoded security alias", args: field(uri + "/record.txt%0a" + "jalias"), want: harness.DecisionDeny},
		{name: "URI with decoded sensitive alias", args: field(uri + "/record.txt%0a" + "alias"), want: harness.DecisionAsk},
		{name: "URI with decoded hook configuration", args: field(uri + "/record.txt%0a" + ".claude/settings.json"), want: harness.DecisionAsk},
		{name: "URI with decoded hook directory", args: field(uri + "/record.txt%0a" + ".claude"), want: harness.DecisionAsk},
		{name: "nul after hook configuration", args: note(".claude/settings.json" + "\x00"), want: harness.DecisionAsk},
		{name: "nul after hook directory", args: note(".claude" + "\x00"), want: harness.DecisionAsk},
		{name: "nul after security alias", args: note("jalias" + "\x00"), want: harness.DecisionDeny},
		{name: "nul after sensitive alias", args: note("alias" + "\x00"), want: harness.DecisionAsk},
		{name: "nul after hook alias", args: note("halias" + "\x00"), want: harness.DecisionAsk},
		{name: "nul after relative path", args: note("out/record.txt" + "\x00"), want: harness.DecisionAsk},
		{name: "nul after Git config", args: note(".git/worktrees/sample/" + "config.worktree" + "\x00"), want: harness.DecisionAsk},
		{name: "control after relative path", args: note("out/record.txt" + "\x1f" + "label"), want: harness.DecisionAsk},
		{name: "control before file URI", args: note("label\t" + uri + "/jalias"), want: harness.DecisionDeny},
		{name: "multiline note with absolute path", args: note(outside + "\nlabel"), want: harness.DecisionAsk},
		{name: "multiline note with parent path", args: note("../" + "record.txt\nlabel"), want: harness.DecisionAsk},
		{name: "multiline note with sensitive alias", args: note("alias" + "\nlabel"), want: harness.DecisionAsk},
		{name: "multiline note with hook alias", args: note("halias" + "\nlabel"), want: harness.DecisionAsk},
		{name: "multiline note with security alias", args: note("jalias" + "\nlabel"), want: harness.DecisionDeny},
		{name: "multiline note with file URI", args: note("label\nfile://" + filepath.ToSlash(outside)), want: harness.DecisionAsk},
		{name: "multiline note with home path", args: note("label\n~/" + "record.txt"), want: harness.DecisionAsk},
		{name: "working directory under path key", args: map[string]interface{}{"path": sub, "file": "salias"}, want: harness.DecisionDeny},
		{name: "working directory under dir path key", args: map[string]interface{}{"dir_path": sub, "file": "salias"}, want: harness.DecisionDeny},
		{name: "working directory under repo path key", args: map[string]interface{}{"git_repo_path": sub, "file": "salias"}, want: harness.DecisionDeny},
		{name: "relative working directory under plain key", args: map[string]interface{}{"location": "sub", "note": "salias"}, want: harness.DecisionDeny},
		{name: "Git directory under plain key", args: map[string]interface{}{"location": gitdir, "note": "config.worktree"}, want: harness.DecisionAsk},
		{name: "Git directory under camel case key", args: map[string]interface{}{"DirectoryPath": gitdir, "note": "config.worktree"}, want: harness.DecisionAsk},
		{name: "Git directory under path key", args: map[string]interface{}{"path": filepath.Join(env.workspace, ".git"), "file": "config"}, want: harness.DecisionAsk},
		{name: "padded working directory", args: map[string]interface{}{"working_directory": " " + sub + " ", "file": "salias"}, want: harness.DecisionDeny},
		{name: "drive name with spaces", args: note("D:" + "my record.txt"), want: harness.DecisionAsk},
	})
}

// A tool without a target, run from the security directory, is not a security-directory
// access.
func TestBuiltInTargetlessToolInSecurityDirectoryIsNotTampering(t *testing.T) {
	env := newMCPPathEnv(t)
	env.g.run(harness.HarnessClaudeCode, map[string]interface{}{
		"session_id": "builtin", "hook_event_name": "PreToolUse", "cwd": env.security,
		"tool_name": "WebSearch", "tool_input": map[string]interface{}{"query": "go generics"},
	})
	entries := env.g.auditEntries()
	if last := entries[len(entries)-1]; last["decision"] == string(harness.DecisionDeny) {
		t.Fatalf("audit %v; want no denial", last)
	}
}
