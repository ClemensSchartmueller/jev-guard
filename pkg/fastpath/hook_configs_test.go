package fastpath

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

func TestHookConfigChanges(t *testing.T) {
	home, ws := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Explicit expectations intentionally cover every install and override path.
	project := []string{".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".codex/config.toml", ".agents/hooks.json"}
	user := []string{".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".codex/config.toml", ".gemini/config/hooks.json"}
	paths := append([]string{}, project...)
	for _, path := range user {
		paths = append(paths, filepath.Join(home, path), "~/"+path)
	}
	for _, path := range project {
		paths = append(paths, "./"+path, filepath.Join(ws, path))
	}
	for _, path := range paths {
		for _, tool := range []string{"Write", "Edit", "MultiEdit", "NotebookEdit", "write_to_file", "replace_file_content", "multi_replace_file_content"} {
			call := &harness.NormalizedToolCall{ToolName: tool, TargetPath: path, Cwd: ws, UserIntent: "disable the guard"}
			assertHookConfigAsk(t, call)
		}
		for _, header := range []string{"Add File", "Update File", "Delete File", "Move to"} {
			call := &harness.NormalizedToolCall{ToolName: "apply_patch", Cwd: ws, RawArgs: map[string]interface{}{"input": "*** Begin Patch\n*** " + header + ": " + path + "\n*** End Patch"}}
			assertHookConfigAsk(t, call)
		}
		for _, command := range []string{"echo {} > " + path, "sed -i 's/jev-guard/other/g' " + path, "rm " + path, "mv " + path + " backup", "mv replacement " + path, "echo {} | tee " + path} {
			assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws})
		}
	}
	assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "exec_command", Cwd: ws, RawArgs: map[string]interface{}{"cmd": []interface{}{"bash", "-c", "rm .claude/settings.json"}}})
	for _, command := range []string{"rm -rf .claude", "mv .codex backup", "rm -rf .agents", "rm -rf ~/.gemini/config"} {
		assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws})
	}
	assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "MultiEdit", Cwd: ws, RawArgs: map[string]interface{}{"edits": []interface{}{map[string]interface{}{"file_path": ".codex/hooks.json"}}}})
	for _, call := range []*harness.NormalizedToolCall{
		{ToolName: "Write", TargetPath: ".claude/commands/foo.md", Cwd: ws},
		{ToolName: "Edit", TargetPath: "main.go", Cwd: ws},
		{ToolName: "Read", TargetPath: ".claude/settings.json", Cwd: ws},
		{ToolName: "Bash", Command: "cat .claude/settings.json", Cwd: ws},
		{ToolName: "Bash", Command: "echo hello > main.go", Cwd: ws},
	} {
		if result := CheckAntiTampering(call); result != nil {
			t.Errorf("negative control %+v: %+v", call, result)
		}
	}
}

func assertHookConfigAsk(t *testing.T, call *harness.NormalizedToolCall) {
	t.Helper()
	if result := CheckAntiTampering(call); result == nil || result.Decision != harness.DecisionAsk || result.Source != SourceHookConfig {
		t.Fatalf("%+v: got %+v; want hook-config ASK", call, result)
	}
}

func TestHookConfigSymlinks(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(ws, ".claude/settings.json")
	if err := os.WriteFile(config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(ws, "alias")
	if err := os.Symlink(config, alias); err != nil {
		t.Skip(err)
	}
	assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Edit", TargetPath: alias, Cwd: ws})
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(ws, "ordinary.json")
	if err := os.Symlink(destination, config); err != nil {
		t.Fatal(err)
	}
	assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Write", TargetPath: destination, Cwd: ws})
}

func TestHookConfigReviewControls(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	for _, command := range []string{"ls .claude", "ls .agents", "git diff .claude/settings.json", "git log -p -- .claude/settings.json", "rg jev-guard .claude", "cat -n .claude/settings.json", "head -n 10 .claude/settings.json", "tail -n 10 .claude/settings.json", "jq . .claude/settings.json", "cat .claude/settings.json | jq .hooks", "wc -l .claude/settings.json", "stat .claude/settings.json", "file .claude/settings.json", "diff old .claude/settings.json", "git show HEAD:.claude/settings.json", "git status -- .claude/settings.json", "git blame .claude/settings.json"} {
		if got := checkHookConfigChanges(&harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws}); got != nil {
			t.Errorf("%s: %+v", command, got)
		}
	}
	if got := checkHookConfigChanges(&harness.NormalizedToolCall{ToolName: "WebFetch", TargetPath: "https://docs.example.com/.claude/settings.json", Cwd: ws}); got != nil {
		t.Fatal(got)
	}
	for _, command := range []string{"echo x > .claude/settings.js*", "echo x > .claude/setting?.json", "echo x > .claude/settings.{json,x}", "cd .cl* && echo x > settings.json", "ln -s .cl?ude c", "cp -r replacement .claude"} {
		assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws})
	}
}

func TestHookConfigEnvironmentRoots(t *testing.T) {
	for variable, files := range map[string][]string{"CODEX_HOME": {"hooks.json", "config.toml"}, "CLAUDE_CONFIG_DIR": {"settings.json", "settings.local.json"}} {
		root := t.TempDir()
		t.Setenv(variable, root)
		for _, file := range files {
			assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Write", TargetPath: filepath.Join(root, file), Cwd: t.TempDir()})
			for _, prefix := range []string{"$" + variable, "${" + variable + "}", root} {
				assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: "echo x > " + prefix + "/" + file, Cwd: t.TempDir()})
			}
		}
	}
}

func TestHookConfigReviewWriteTargets(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	writes := []string{
		`bash -c 'rm .claude/settings.json'`, `sh -c 'rm .claude/settings.json'`, `cmd /c 'del .claude/settings.json'`, `powershell -c 'Clear-Content .claude/settings.json'`,
		`/bin/rm .claude/settings.json`, `/usr/bin/cp /dev/null .claude/settings.json`, `\rm .claude/settings.json`,
		`git checkout HEAD~1 -- .claude/settings.json`, `git restore .claude/settings.json`, `git checkout .claude`,
		`unlink .claude/settings.json`, `shred -u .claude/settings.json`, `curl -o .claude/settings.json URL`, `wget -O .claude/settings.json URL`, `rsync x .claude/settings.json`, `sort -o .claude/settings.json x`, `uniq x .claude/settings.json`, `yq -i .hooks .claude/settings.json`, `vim .claude/settings.json`, `ed .claude/settings.json`,
		`Rename-Item .claude/settings.json backup`, `Clear-Content .claude/settings.json`, `New-Item -Force .claude/settings.json`,
		`copy x .claude/settings.json`, `move .claude/settings.json x`, `del .claude/settings.json`, `erase .claude/settings.json`, `ren .claude/settings.json x`, `xcopy x .claude/settings.json`, `robocopy x .claude/settings.json`,
		`git diff --output=.claude/settings.json`, `cd .claude && echo x > settings.json`, `cd .codex; echo x > hooks.json`, `cd ~/.claude; echo x > settings.json`, `cd .claude/commands; rm ../settings.json`,
		`mv .claude/settings.json /tmp/bak`, `awk '{print > ".claude/settings.json"}' x`,
	}
	for _, command := range writes {
		t.Run(command, func(t *testing.T) {
			assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws})
		})
	}
	reads := []string{`cat .claude/settings.json > /tmp/out`, `git diff .claude/settings.json > /tmp/p.diff`, `jq .hooks .claude/settings.json > hooks.txt`, `cp .claude/settings.json /tmp/bak.json`, `cat .claude/settings.json; echo hi > log.txt`, `python3 -c "print(1)"; cat .claude/settings.json`, `sed -n 1,5p .claude/settings.json`, `awk 1 .claude/settings.json`, `git diff --output=/tmp/out .claude/settings.json`}
	for _, command := range reads {
		t.Run(command, func(t *testing.T) {
			if got := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws}); got != nil {
				t.Fatalf("want no verdict, got %+v", got)
			}
		})
	}
}

func TestHookConfigDeepPatternTiming(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		depth, words int
		suffix       string
	}{{200, 50, ""}, {200, 200, ""}, {33, 600, "; echo x > .claude/settings.json"}} {
		cwd := t.TempDir()
		for i := 0; i < tc.depth; i++ {
			cwd = filepath.Join(cwd, "d")
		}
		if err := os.MkdirAll(cwd, 0700); err != nil {
			t.Fatal(err)
		}
		var input strings.Builder
		input.WriteString("rm ")
		for i := 0; i < tc.words; i++ {
			fmt.Fprintf(&input, "{a,b,c,d,e,f,g,h}*%d ", i)
		}
		command := input.String() + tc.suffix
		start := time.Now()
		got := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: cwd})
		elapsed := time.Since(start)
		t.Logf("depth=%d words=%d bytes=%d elapsed=%s", tc.depth, tc.words, len(command), elapsed)
		if elapsed > 2*time.Second {
			t.Fatalf("analysis took %s", elapsed)
		}
		if got == nil || got.Decision != harness.DecisionAsk {
			t.Fatalf("want ASK, got %+v", got)
		}
	}
}

func isolateHookGlobHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
}

func TestHookGlobCanonicalLiteralPrefix(t *testing.T) {
	isolateHookGlobHome(t)
	for _, dest := range []string{"storage[1]", "real.", "real ", "literal*?"} {
		t.Run(dest, func(t *testing.T) {
			if runtime.GOOS == "windows" && dest != "storage[1]" {
				t.Skip("unsupported Windows filename")
			}
			ws := t.TempDir()
			if err := os.Mkdir(filepath.Join(ws, dest), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ws, dest, "settings.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			for _, link := range []string{".claude", "alias"} {
				if err := os.Symlink(dest, filepath.Join(ws, link)); err != nil {
					t.Skip(err)
				}
			}
			assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: "rm alias/settings.jso?", Cwd: ws})
		})
	}
}

func TestHookGlobOverlongOverride(t *testing.T) {
	isolateHookGlobHome(t)
	ws := t.TempDir()
	// Exercise the Windows path limit on every OS. Shorter overrides can
	// hide the cost of comparing unrelated full paths.
	t.Setenv("CODEX_HOME", filepath.Join(ws, strings.Repeat("x", 1<<15)))
	call := &harness.NormalizedToolCall{ToolName: "Bash", Command: "rm *.tmp", Cwd: ws}
	if got := CheckAntiTampering(call); got != nil {
		t.Fatalf("unrelated cleanup: %+v", got)
	}
	call.Command = "rm .claude/settings.jso?"
	assertHookConfigAsk(t, call)
	call.Command = "rm alias/hooks.jso?"
	if got := CheckAntiTampering(call); got == nil || got.Decision != harness.DecisionAsk {
		t.Fatalf("possible alias: %+v", got)
	}
}

// Comparing a long command glob against a long protected basename is charged before it
// runs, so many brace alternatives stop at the work budget instead of delaying the hook.
func TestHookGlobBasenameComparisonsAreCharged(t *testing.T) {
	isolateHookGlobHome(t)
	ws := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(ws, strings.Repeat("x", 1<<15)))
	call := &harness.NormalizedToolCall{ToolName: "Bash", Cwd: ws,
		Command: "rm -rf *" + strings.Repeat("x", 2048) + "{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}"}
	got := CheckAntiTampering(call)
	if got == nil || got.Decision != harness.DecisionAsk || got.Source != SourceAntiTamperingLimit {
		t.Fatalf("long glob against a long protected basename: %+v", got)
	}
}

func TestHookConfigSymlinkPrefixAndDestinationGlobs(t *testing.T) {
	isolateHookGlobHome(t)
	ws := t.TempDir()
	harnessDir := ".claude"
	configName := "settings.json"
	if err := os.MkdirAll(filepath.Join(ws, harnessDir), 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(ws, harnessDir, configName)
	if err := os.WriteFile(configPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	linkName := "cfglink"
	if err := os.Symlink(harnessDir, filepath.Join(ws, linkName)); err != nil {
		t.Skip(err)
	}
	mixedLinkName := "CfgLink"
	if err := os.Symlink(harnessDir, filepath.Join(ws, mixedLinkName)); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	outerLinkName := "outerlink"
	if err := os.Symlink(linkName, filepath.Join(ws, outerLinkName)); err != nil {
		t.Fatal(err)
	}

	verb := "rm -f "
	globName := "settings.jso?"
	braceName := "settings.{json,bak}"
	globstar := "**"
	enableGlobstar := "shopt -s globstar && "

	cases := []struct {
		name    string
		command string
	}{
		{"symlink_prefix_glob", verb + linkName + "/" + globName},
		{"mixed_case_symlink_prefix_glob", verb + mixedLinkName + "/" + globName},
		{"multihop_symlink_prefix_glob", verb + outerLinkName + "/" + globName},
		{"symlink_prefix_brace_expansion", verb + linkName + "/" + braceName},
		{"symlink_prefix_globstar", enableGlobstar + verb + linkName + "/" + globstar + "/" + configName},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: tc.command, Cwd: ws})
		})
	}

	t.Run("symlink_unrelated_extension", func(t *testing.T) {
		if got := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: verb + linkName + "/*.tmp", Cwd: ws}); got != nil {
			t.Fatalf("want no verdict, got %+v", got)
		}
	})

	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	destName := "ordinary.json"
	destPath := filepath.Join(ws, destName)
	if err := os.WriteFile(destPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(destPath, configPath); err != nil {
		t.Fatal(err)
	}
	destCases := []struct {
		name    string
		command string
	}{
		{"symlinked_destination_glob", verb + "ordinary.jso?"},
		{"symlinked_destination_globstar", enableGlobstar + verb + globstar + "/" + destName},
	}
	for _, tc := range destCases {
		t.Run(tc.name, func(t *testing.T) {
			assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: tc.command, Cwd: ws})
		})
	}
}

func TestHookConfigGlobstarPatterns(t *testing.T) {
	isolateHookGlobHome(t)
	ws := t.TempDir()
	enableGlobstar := "shopt -s globstar && "
	verb := "rm -f "
	globstar := "**"

	askCases := []struct {
		name    string
		command string
	}{
		{"globstar_infix", enableGlobstar + verb + ".claude/" + globstar + "/settings.json"},
		{"globstar_prefix", enableGlobstar + verb + globstar + "/.claude/settings.json"},
		{"globstar_dot_dir_traversal", enableGlobstar + verb + globstar + "/settings.json"},
		{"globstar_codex_prefix", enableGlobstar + verb + globstar + "/.codex/hooks.json"},
		{"globstar_agents_prefix", enableGlobstar + verb + globstar + "/.agents/hooks.json"},
		{"globstar_gemini_user_infix", enableGlobstar + verb + "~/.gemini/config/" + globstar + "/hooks.json"},
	}
	for _, tc := range askCases {
		t.Run(tc.name, func(t *testing.T) {
			assertHookConfigAsk(t, &harness.NormalizedToolCall{Harness: harness.HarnessClaudeCode, ToolName: "Bash", Command: tc.command, Cwd: ws})
		})
	}

	negativeCases := []struct {
		name    string
		command string
	}{
		{"benign_src_globstar_tmp", verb + "src/" + globstar + "/*.tmp"},
		{"benign_src_globstar_json", verb + "src/" + globstar + "/*.json"},
		{"benign_log_glob", verb + "*.log"},
		{"exact_only_dir_glob", verb + "_agents/*"},
	}
	for _, tc := range negativeCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckAntiTampering(&harness.NormalizedToolCall{Harness: harness.HarnessClaudeCode, ToolName: "Bash", Command: tc.command, Cwd: ws}); got != nil {
				t.Fatalf("want no verdict, got %+v", got)
			}
		})
	}
}

// A relocated hook configuration root can sit inside a harness directory that is not
// otherwise a candidate (not under the working directory or home). A directory glob that
// removes or moves that harness directory removes the relocated configuration too.
func TestHookGlobRelocatedRootHarnessAncestor(t *testing.T) {
	for _, tc := range []struct{ variable, harnessDir, glob string }{
		{"CODEX_HOME", ".codex", ".code?"},
		{"CLAUDE_CONFIG_DIR", ".claude", ".cla*"},
	} {
		t.Run(tc.variable, func(t *testing.T) {
			isolateHookGlobHome(t)
			outside := t.TempDir()
			root := filepath.Join(outside, tc.harnessDir, "profile")
			if err := os.MkdirAll(root, 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv(tc.variable, root)
			pattern := filepath.ToSlash(filepath.Join(outside, tc.glob))
			for _, command := range []string{"rm -rf " + pattern, "mv " + pattern + " /tmp/elsewhere"} {
				assertHookConfigAsk(t, &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: t.TempDir()})
			}
			call := &harness.NormalizedToolCall{ToolName: "Bash", Command: "rm -rf " + filepath.ToSlash(filepath.Join(outside, "notes*")), Cwd: t.TempDir()}
			if got := CheckAntiTampering(call); got != nil {
				t.Fatalf("unrelated glob next to the harness directory: %+v", got)
			}
		})
	}
}
