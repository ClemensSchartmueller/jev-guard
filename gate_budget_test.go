package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"jev-guard/internal/testpaths"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

// A file read exercises path resolution in anti-tampering, workspace boundary,
// fast path and taint. The workspace roots either share a deep prefix or consume
// the budget in separate trees. The read's missing leaf requires a lookup even
// after its parent is cached.
func TestTraceGateEvaluation_DeepPathsShareOneResolutionScope(t *testing.T) {
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const depth = 64
	shared := testpaths.NestedDirs(t, filepath.Join(ws, "shared"), depth)
	var sharedRoots, distinctRoots []string
	for i := range 8 {
		name := fmt.Sprint(i)
		sharedRoots = append(sharedRoots, testpaths.NestedDirs(t, filepath.Join(shared, name), 1))
		distinctRoots = append(distinctRoots, testpaths.NestedDirs(t, filepath.Join(ws, name), depth))
	}
	// The budget covers roughly three independent trees.
	budget := int64(3 * depth * (boundary.ResolvePathLength(ws) + depth + 4))
	target := filepath.Join(ws, "missing.txt")
	cfg := taintConfig(config.TaintModeEnforce)
	for _, tc := range []struct {
		name   string
		roots  []string
		want   harness.Decision
		source string
	}{
		{"shared prefix", sharedRoots, harness.DecisionAllow, "fastpath_trusted"},
		{"distinct trees", distinctRoots, harness.DecisionAsk, "boundary_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(boundary.SetWorkBudgetForTesting(budget))
			call := &harness.NormalizedToolCall{
				ToolName: "Read", TargetPath: target, RawArgs: map[string]interface{}{"file_path": target},
				Cwd: ws, WorkspaceRoots: append([]string{ws}, tc.roots...),
				Taint: &session.TaintSource{ToolName: "WebFetch", At: time.Now()},
			}
			trace := traceGateEvaluation(call, cfg, true)
			if trace.Fastpath == nil || trace.Fastpath.Decision != tc.want || trace.Fastpath.Source != tc.source {
				t.Fatalf("fast path = %+v, want %s from %s", trace.Fastpath, tc.want, tc.source)
			}
			// Even an empty command can hit the anti-tampering deadline if the
			// runner stalls. The gate must preserve the stricter ASK in that case.
			want, source := tc.want, tc.source
			if want == harness.DecisionAllow && trace.TamperingLimit != nil {
				want, source = harness.DecisionAsk, fastpath.SourceAntiTamperingLimit
			}
			if trace.Final == nil || trace.Final.Decision != want || trace.Final.Source != source || trace.Final.TaintNote != "" {
				t.Fatalf("final = %+v, want %s from %s without taint escalation", trace.Final, want, source)
			}
		})
	}
}
