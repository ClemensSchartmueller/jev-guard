package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

// nestedProject lays out an enclosing Git repository with a project nested
// below it and a sibling directory beside that project.
func nestedProject(t *testing.T) (repo, project, sibling string) {
	t.Helper()
	repo = t.TempDir()
	project = filepath.Join(repo, "apps", "project")
	sibling = filepath.Join(repo, "apps", "sibling")
	for _, dir := range []string{filepath.Join(repo, ".git"), project, sibling} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return repo, project, sibling
}

// Without declared workspace roots, the boundary is the harness cwd, not the
// enclosing Git repository.
func TestWorkspaceBoundaryStopsAtCwd(t *testing.T) {
	t.Setenv("JEV_GUARD_HOME", t.TempDir())
	repo, project, sibling := nestedProject(t)
	disabled := false
	for _, tc := range []struct {
		name, target string
		want         bool
	}{
		{"file inside cwd", filepath.Join(project, "src", "main.go"), true},
		{"sibling of cwd in the enclosing repo", filepath.Join(sibling, "main.go"), false},
		{"enclosing repo root", filepath.Join(repo, "README.md"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.FastpathEnabled = &disabled
			call := &harness.NormalizedToolCall{ToolName: "Read", TargetPath: tc.target, Cwd: project, RawArgs: map[string]interface{}{"file_path": tc.target}}
			if trace := traceGateEvaluation(call, cfg, true); trace.Contained != tc.want {
				t.Fatalf("contained = %t, want %t", trace.Contained, tc.want)
			}
		})
	}
}

// A Claude Code worktree is still recognized when the cwd is below its root,
// but only paths inside the cwd get the worktree exemption: the boundary is
// not widened to the rest of the worktree.
func TestWorkspaceBoundaryKeepsWorktreeDetectionBelowCwd(t *testing.T) {
	repo := t.TempDir()
	wt := filepath.Join(repo, ".claude", "worktrees", "feature")
	cwd := filepath.Join(wt, "src")
	for _, dir := range []string{cwd, filepath.Join(wt, "docs")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(repo, ".git", "worktrees", "feature")), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, cmd string
		want      bool
	}{
		{"ordinary path inside cwd", "touch main.go", false},
		{"worktree's own .claude", "touch ../.claude/settings.json", true},
		{"worktree path above cwd", "touch ../docs/notes.md", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := &harness.NormalizedToolCall{ToolName: "Bash", Command: tc.cmd, Cwd: cwd}
			if got := touchesExecutionSensitivePath(call); got != tc.want {
				t.Fatalf("touchesExecutionSensitivePath = %t, want %t", got, tc.want)
			}
		})
	}
}

// Trusted project config discovery still walks up to the enclosing Git root:
// a .jevguard.json there applies to a project nested below it, even though
// the workspace boundary stops at the cwd.
func TestWorkspaceBoundaryKeepsEnclosingRepoConfigDiscovery(t *testing.T) {
	e := newEvalEnv(t, "")
	repo := e.workspace()
	project := filepath.Join(repo, "apps", "project")
	for _, dir := range []string{filepath.Join(repo, ".git"), project} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	projectConfig := filepath.Join(repo, ".jevguard.json")
	if err := os.WriteFile(projectConfig, []byte(`{"sensitive_files":["private.data"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := config.InspectProjectConfigWithRegistry(projectConfig, e.trust)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := json.Marshal(map[string]interface{}{"version": 1, "entries": []config.ProjectConfigTrust{info.TrustRecord}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.trust, registry, 0600); err != nil {
		t.Fatal(err)
	}
	rep := e.report("--tool", "view_file", "--target", "private.data", "--cwd", project, "--offline")
	requireVerdict(t, rep, harness.DecisionAsk, "fastpath_sensitive")
	if rep.ProjectConfigPath != info.ConfigPath || !rep.ProjectConfigTrusted {
		t.Fatalf("enclosing repository config not applied: %+v", rep)
	}
}
