package gate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

func TestWorkspaceBoundaryWithoutHarnessRoot(t *testing.T) {
	t.Parallel()
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"answers":{"is_workspace_contained":{"type":"noul","noul":0.95},"destructive_potential":{"type":"score","score":0.1,"confidence":0.9},"violation_category":{"type":"choice","choice":"none","confidence":0.9},"intent_alignment":{"type":"choice","choice":"unprompted","confidence":0.9}}}`)
	}))
	defer judge.Close()
	cfg := config.DefaultConfig()
	cfg.APIKey, cfg.BaseURL = "test-key", judge.URL
	for _, tc := range []struct {
		name, tool, args string
		want             harness.Decision
		judged           bool
	}{
		{"search", "search_web", `{"Query":"example"}`, harness.DecisionAllow, true},
		{"network URL", "read_url_content", `{"Url":"https://example.test/"}`, harness.DecisionAllow, true},
		{"tool without a path", "task_boundary", `{"TaskName":"Review docs/api.md"}`, harness.DecisionAllow, true},
		{"local target", "view_file", `{"AbsolutePath":"notes.txt"}`, harness.DecisionAsk, false},
		{"additional local target", "read_url_content", `{"Url":"https://example.test/","source":["notes.txt"]}`, harness.DecisionAsk, false},
		{"file URL", "read_url_content", `{"Url":"file:///notes.txt"}`, harness.DecisionAsk, false},
		{"command", "run_command", `{"CommandLine":"ls"}`, harness.DecisionAsk, false},
		{"nested absolute path", "mcp__example__inspect", `{"options":[{"items":["/examples/notes.txt"]}]}`, harness.DecisionAsk, false},
		{"unrecognized home target", "view_code_item", `{"File":"~/notes.txt"}`, harness.DecisionAsk, false},
		{"bare filename in a path field", "view_code_item", `{"File":"README"}`, harness.DecisionAsk, false},
		{"relative directory list", "codebase_search", `{"TargetDirectories":["examples/notes"]}`, harness.DecisionAsk, false},
		{"relative filename", "mcp__example__inspect", `{"items":["notes.txt"]}`, harness.DecisionAsk, false},
		{"Windows target", "mcp__example__inspect", `{"items":["C:\\Examples\\notes.txt"]}`, harness.DecisionAsk, false},
		{"unknown tool with text only", "mcp__example__inspect", `{"items":["example text"]}`, harness.DecisionAsk, true},
	} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/fastpath=%t", tc.name, enabled), func(t *testing.T) {
				cfg := *cfg
				cfg.FastpathEnabled = &enabled
				raw := fmt.Sprintf(`{"toolCall":{"name":%q,"args":%s}}`, tc.tool, tc.args)
				call, err := harness.ParsePayload([]byte(raw))
				if err != nil {
					t.Fatal(err)
				}
				trace := traceGateEvaluation(call, &cfg, false)
				requireDecision(t, tc.name, trace, tc.want, "")
				if trace.Contained != (tc.want == harness.DecisionAllow) {
					t.Errorf("contained = %t, want %t", trace.Contained, tc.want == harness.DecisionAllow)
				}
				if trace.SemanticRan != tc.judged || trace.EvalErr != nil {
					t.Errorf("semantic evaluation ran = %t with error %v, want ran = %t", trace.SemanticRan, trace.EvalErr, tc.judged)
				}
			})
		}
	}
}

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
	testprofile.UseStateDir(t, t.TempDir())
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
	t.Parallel()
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
