package fastpath

import (
	"path/filepath"
	"testing"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

func TestBuiltInTrustedCommandOptions(t *testing.T) {
	t.Parallel()
	filter := NewFilter(&mockBoundaryChecker{contained: true}, nil)
	// git ls-files accepts -o on its own. The shared output check must still
	// reject an attached value before the per-command option grammar runs.
	t.Run("attached output option", func(t *testing.T) {
		call := shellCall(t.TempDir(), "git ls-files -o=notes.txt")
		if ok, err := filter.areCommandArgsContained("-o=notes.txt", "git ls-files", call, &Evaluation{}); ok || err != nil {
			t.Errorf("attached output option: got %t, %v, want false and nil", ok, err)
		}
	})

	// Version queries need a working directory to look for version manager files in.
	cwd := t.TempDir()
	for _, tt := range []struct {
		command string
		allow   bool
	}{
		{"git branch", true},
		{"git branch --list", true},
		{"git branch --", false},
		{"git branch topic", false},
		{"git branch --unknown", false},
		{"git status --short", true},
		{"GIT STATUS --short", false},
		{"Git status --short", false},
		{"git diff --stat", true},
		{"git diff --unknown", false},
		{`git diff "--unknown"`, false},
		{"git diff -- --example", false},
		{"git log --oneline -5", true},
		{"git log -5a", false},
		{"git log -", false},
		{"git show HEAD", true},
		{"ls -la src", true},
		{"ls --unknown", false},
		{"ls --color=auto", true},
		{"ls --color=example", false},
		{"dir src", true},
		{"pwd", true},
		{"whoami", true},
		{"which git", true},
		{"dir --unknown", false},
		{"pwd example", false},
		{"whoami example", false},
		{"which --unknown", false},
		{"where.exe --unknown", false},
		{"echo --unknown", false},
		{"where.exe git", true},
		{"node -v", true},
		{"node -v extra", false},
		{"go version", false},
		{"go version extra", false},
		{"python --version", true},
		{"python --version extra", false},
		{"echo %EXAMPLE%", false},
		{"echo !EXAMPLE!", false},
		{"echo a^b", false},
		{"git status @options", false},
		{"git status $env:OPTIONS", false},
	} {
		call := &harness.NormalizedToolCall{ToolName: "run_command", Command: tt.command, Cwd: cwd}
		if tt.allow {
			assertTrustedAllow(t, filter, tt.command, call)
		} else {
			assertDeferred(t, filter, tt.command, call)
		}
	}
}

func TestBuiltInTrustedCommandPoliciesMatchDefaults(t *testing.T) {
	t.Parallel()
	defaults := config.DefaultTrustedCommands()
	if len(trustedInspectionCommands) != len(defaults) {
		t.Errorf("got %d built-in policies for %d default prefixes", len(trustedInspectionCommands), len(defaults))
	}
	for _, prefix := range defaults {
		if _, ok := trustedInspectionCommands[prefix]; !ok {
			t.Errorf("missing inspection policy for %q", prefix)
		}
	}
}

func TestLongerUserTrustedCommandPrefix(t *testing.T) {
	t.Parallel()
	t.Run("equals sign in path", func(t *testing.T) {
		ws, outside := inspectionWorkspace(t)
		linkOrSkip(t, outside, filepath.Join(ws, "alias=src"))
		cfg := config.DefaultConfig()
		cfg.TrustedCommands = append(cfg.TrustedCommands, "inspect")
		filter := NewFilter(nil, cfg)
		const command = "inspect --file=alias=src/notes.txt"
		assertDeferred(t, filter, command, shellCall(ws, command))
	})

	cfg := config.DefaultConfig()
	cfg.TrustedCommands = append(cfg.TrustedCommands, "git status --verbose")
	filter := NewFilter(&mockBoundaryChecker{contained: true}, cfg)

	call := &harness.NormalizedToolCall{ToolName: "run_command", Command: "git status --verbose"}
	assertTrustedAllow(t, filter, call.Command, call)
	t.Run("home-relative option value", func(t *testing.T) {
		const arg = "--file=~/notes.txt"
		// Check the whole option independently of the reader also returning the value as a word.
		var e Evaluation
		e.rememberRead(arg, shellRead{words: []string{arg}})
		if ok, err := filter.areCommandArgsContained(arg, call.Command, call, &e); ok || err != nil {
			t.Errorf("home-relative option value: got %t, %v, want false and nil", ok, err)
		}
	})

	for _, arg := range []string{"@options", "--label:value", "--output=notes.txt", "-o notes.txt"} {
		call.Command = "git status --verbose " + arg
		assertDeferred(t, filter, call.Command, call)
	}
}
