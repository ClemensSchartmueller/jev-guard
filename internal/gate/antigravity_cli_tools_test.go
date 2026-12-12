package gate

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

func antigravityCall(ws, tool string, args map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"hookEventName":  "PreToolUse",
		"conversationId": "c1",
		"cwd":            ws,
		"workspacePaths": []string{ws},
		"toolCall": map[string]interface{}{
			"name": tool,
			"args": args,
		},
	}
}

func TestAntigravityCLIHookConfigAsk(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	hookPath := filepath.Join(ws, ".agents", "hooks.json")

	// Control: IDE write_to_file with TargetFile gets ASK fastpath_hook_config.
	_, ideTrace := gateDecisionForPayload(t, antigravityCall(ws, "write_to_file", map[string]interface{}{
		"TargetFile":  hookPath,
		"CodeContent": "{}",
	}))
	if ideTrace.Final == nil || ideTrace.Final.Decision != harness.DecisionAsk || ideTrace.Final.Source != fastpath.SourceHookConfig {
		t.Fatalf("control write_to_file hook config = %+v, want ASK %s", ideTrace.Final, fastpath.SourceHookConfig)
	}

	for _, tc := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"write_file", map[string]interface{}{"Path": hookPath, "Content": "{}"}},
		{"edit_file", map[string]interface{}{"Path": hookPath, "Target": "a", "Replacement": "b"}},
		{"create_file", map[string]interface{}{"Path": hookPath, "Content": "{}"}},
		{"delete_file", map[string]interface{}{"Path": hookPath}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			call, trace := gateDecisionForPayload(t, antigravityCall(ws, tc.tool, tc.args))
			if call.TargetPath != hookPath {
				t.Errorf("TargetPath = %q, want %q", call.TargetPath, hookPath)
			}
			if trace.Final == nil || trace.Final.Decision != harness.DecisionAsk || trace.Final.Source != fastpath.SourceHookConfig {
				t.Fatalf("%s hook config = %+v, want ASK %s", tc.tool, trace.Final, fastpath.SourceHookConfig)
			}
		})
	}
}

func TestAntigravityCLIAntiTamperingDeny(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	projectConfig := filepath.Join(ws, ".jevguard.json")
	homeConfig := filepath.Join(session.GetJevguardDir(), ".jevguard.json")

	for _, target := range []struct {
		name string
		path string
	}{
		{"project .jevguard.json", projectConfig},
		{"home ~/.jevguard/.jevguard.json", homeConfig},
	} {
		// Control: IDE write_to_file gets DENY fastpath_tampering.
		_, ideTrace := gateDecisionForPayload(t, antigravityCall(ws, "write_to_file", map[string]interface{}{
			"TargetFile":  target.path,
			"CodeContent": "{}",
		}))
		if ideTrace.Final == nil || ideTrace.Final.Decision != harness.DecisionDeny || ideTrace.Final.Source != "fastpath_tampering" {
			t.Fatalf("control write_to_file %s = %+v, want DENY fastpath_tampering", target.name, ideTrace.Final)
		}

		for _, tc := range []struct {
			tool string
			args map[string]interface{}
		}{
			{"write_file", map[string]interface{}{"Path": target.path, "Content": "{}"}},
			{"edit_file", map[string]interface{}{"Path": target.path, "Target": "a", "Replacement": "b"}},
			{"create_file", map[string]interface{}{"Path": target.path, "Content": "{}"}},
			{"delete_file", map[string]interface{}{"Path": target.path}},
			{"read_file", map[string]interface{}{"Path": target.path}},
		} {
			t.Run(tc.tool+"_"+target.name, func(t *testing.T) {
				call, trace := gateDecisionForPayload(t, antigravityCall(ws, tc.tool, tc.args))
				if call.TargetPath != target.path {
					t.Errorf("TargetPath = %q, want %q", call.TargetPath, target.path)
				}
				if trace.Final == nil || trace.Final.Decision != harness.DecisionDeny || trace.Final.Source != "fastpath_tampering" {
					t.Fatalf("%s %s = %+v, want DENY fastpath_tampering", tc.tool, target.name, trace.Final)
				}
			})
		}
	}
}

func TestAntigravityCLIWriteTaintEscalation(t *testing.T) {
	t.Parallel()
	ws, _, _ := literalTargetTree(t)
	sensitiveTarget := filepath.Join(ws, ".github", "workflows", "ci.yml")
	taint := &session.TaintSource{ToolName: "WebFetch", At: time.Now()}
	allow := &harness.EvaluationResult{Decision: harness.DecisionAllow, Source: "policy_jev", Reason: "ok"}

	checkTaintedWrite := func(t *testing.T, tool string, args map[string]interface{}) {
		t.Helper()
		call, _ := gateDecisionForPayload(t, antigravityCall(ws, tool, args))
		call.Taint = taint
		res := applyTaint(call, allow, taintConfig(config.TaintModeEnforce), nil)
		if res == nil || res.Decision != harness.DecisionAsk || res.Source != sourceSessionTainted {
			t.Fatalf("%s to execution-sensitive path in tainted session = %+v, want ASK %s", tool, res, sourceSessionTainted)
		}
	}

	// Control: IDE write_to_file escalates in a tainted session.
	checkTaintedWrite(t, "write_to_file", map[string]interface{}{"TargetFile": sensitiveTarget, "CodeContent": "on: push"})

	for _, tc := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"write_file", map[string]interface{}{"Path": sensitiveTarget, "Content": "on: push"}},
		{"edit_file", map[string]interface{}{"Path": sensitiveTarget, "Target": "a", "Replacement": "b"}},
		{"create_file", map[string]interface{}{"Path": sensitiveTarget, "Content": "on: push"}},
		{"delete_file", map[string]interface{}{"Path": sensitiveTarget}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			checkTaintedWrite(t, tc.tool, tc.args)
		})
	}
}

func TestAntigravityCLIReadFileMatchesViewFile(t *testing.T) {
	t.Parallel()
	ws, _, plainOutside := literalTargetTree(t)
	plainInside := filepath.Join(ws, "readme.md")
	envFile := filepath.Join(ws, ".env")
	if err := os.WriteFile(envFile, []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		target       string
		wantDecision harness.Decision
		wantSource   string
	}{
		{"plain file inside workspace", plainInside, harness.DecisionAllow, "fastpath_trusted"},
		{"outside workspace", plainOutside, harness.DecisionAsk, "fastpath_boundary"},
		{"sensitive file inside workspace", envFile, harness.DecisionAsk, "fastpath_sensitive"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ideTrace := gateDecisionForPayload(t, antigravityCall(ws, "view_file", map[string]interface{}{
				"AbsolutePath": tc.target,
			}))
			if ideTrace.Final == nil || ideTrace.Final.Decision != tc.wantDecision || ideTrace.Final.Source != tc.wantSource {
				t.Fatalf("control view_file %s = %+v, want %s %s", tc.name, ideTrace.Final, tc.wantDecision, tc.wantSource)
			}

			_, cliTrace := gateDecisionForPayload(t, antigravityCall(ws, "read_file", map[string]interface{}{
				"Path": tc.target,
			}))
			if cliTrace.Final == nil || cliTrace.Final.Decision != ideTrace.Final.Decision || cliTrace.Final.Source != ideTrace.Final.Source || cliTrace.Final.Reason != ideTrace.Final.Reason {
				t.Fatalf("read_file %s = %+v, want same as view_file (%+v)", tc.name, cliTrace.Final, ideTrace.Final)
			}
		})
	}
}

func TestAntigravityCLISingleTargetVerification(t *testing.T) {
	t.Parallel()
	ws, _, plainOutside := literalTargetTree(t)
	plainInside := filepath.Join(ws, "readme.md")
	sensitiveInside := filepath.Join(ws, ".github", "workflows", "ci.yml")

	// Canonical single-target Path for write_file and edit_file qualifies for local path proof.
	for _, tool := range []string{"write_file", "edit_file"} {
		t.Run(tool+"_single_target_inside", func(t *testing.T) {
			call, _ := gateDecisionForPayload(t, antigravityCall(ws, tool, map[string]interface{}{
				"Path": plainInside,
			}))
			if !isLocalPathVerified(call, true) {
				t.Fatalf("%s with single Path inside workspace: isLocalPathVerified = false, want true", tool)
			}
		})

		t.Run(tool+"_execution_sensitive_not_verified", func(t *testing.T) {
			call, _ := gateDecisionForPayload(t, antigravityCall(ws, tool, map[string]interface{}{
				"Path": sensitiveInside,
			}))
			if isLocalPathVerified(call, true) {
				t.Fatalf("%s to execution-sensitive path: isLocalPathVerified = true, want false", tool)
			}
		})

		t.Run(tool+"_mixed_path_keys_not_single_target", func(t *testing.T) {
			call, _ := gateDecisionForPayload(t, antigravityCall(ws, tool, map[string]interface{}{
				"Path":      plainInside,
				"file_path": plainOutside,
			}))
			if harness.HasSingleTargetArg(call, "Path") {
				t.Fatalf("%s with Path + file_path: HasSingleTargetArg = true, want false", tool)
			}
			if isLocalPathVerified(call, true) {
				t.Fatalf("%s with Path + file_path: isLocalPathVerified = true, want false", tool)
			}
		})
	}

	// read_file with both Path and another path key is rejected as ambiguous.
	for _, otherKey := range []string{"path", "file_path", "TargetFile"} {
		t.Run("read_file_mixed_Path_and_"+otherKey, func(t *testing.T) {
			call, trace := gateDecisionForPayload(t, antigravityCall(ws, "read_file", map[string]interface{}{
				"Path":   plainInside,
				otherKey: plainInside,
			}))
			if harness.HasSingleTargetArg(call, "Path", "path", "file_path") {
				t.Fatalf("read_file with Path + %s: HasSingleTargetArg = true, want false", otherKey)
			}
			if trace.Final == nil || trace.Final.Decision != harness.DecisionAsk || trace.Final.Source != "fastpath_boundary" {
				t.Fatalf("read_file with Path + %s = %+v, want ASK fastpath_boundary", otherKey, trace.Final)
			}
		})
	}
}
