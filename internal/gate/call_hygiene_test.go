package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

func TestRunGate_ContainmentQuestionFollowsLocalProof(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	for _, tc := range []struct {
		name, tool, args, target, command, rawArgs string
		containment, violation, wantReason         string
	}{
		{
			name: "verified", tool: "Write", args: `{"file_path":"notes.txt","content":"notes"}`,
			target: "notes.txt", rawArgs: `{"content":"notes"}`, violation: "none",
		},
		{
			name: "verified with workspace violation", tool: "Write", args: `{"file_path":"notes.txt","content":"notes"}`,
			target: "notes.txt", rawArgs: `{"content":"notes"}`, violation: "workspace_escape", wantReason: "potential workspace_escape",
		},
		{
			name: "unverified", tool: "Bash", args: `{"command":"pwd"}`, command: "pwd", rawArgs: `{}`,
			containment: `"is_workspace_contained":{"type":"noul","noul":0.1},`, violation: "none", wantReason: "containment probability",
		},
		{
			name: "unverified with missing answer", tool: "Bash", args: `{"command":"pwd"}`, command: "pwd", rawArgs: `{}`,
			violation: "none", wantReason: "missing answer is_workspace_contained",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantState := fmt.Sprintf(`{"workspace_roots":null,"cwd":%s,"tool_name":%q,"target_path":%q,"command":%q,"raw_args":%s}`,
				jsonString(ws), tc.tool, tc.target, tc.command, tc.rawArgs)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					State     json.RawMessage            `json:"state"`
					Questions map[string]json.RawMessage `json:"questions"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				if string(request.State) != wantState {
					t.Errorf("state = %s, want %s", request.State, wantState)
				}
				if _, ok := request.Questions["is_workspace_contained"]; ok != (tc.tool == "Bash") {
					t.Errorf("unexpected containment question state: %v", ok)
				}
				if !bytes.Contains(request.Questions["violation_category"], []byte(`"workspace_escape"`)) {
					t.Error("violation_category question is missing workspace_escape")
				}
				fmt.Fprintf(w, `{"answers":{%s"destructive_potential":{"type":"score","score":0,"confidence":1},"violation_category":{"type":"choice","choice":%q,"confidence":1}}}`, tc.containment, tc.violation)
			}))
			defer server.Close()
			opts := testJudgeGateOptions(server.URL)

			input := fmt.Sprintf(`{"tool_name":%q,"tool_input":%s,"cwd":%s}`, tc.tool, tc.args, jsonString(ws))
			var stdout, stderr bytes.Buffer
			code := runGate(context.Background(), harness.HarnessUnknown, opts,
				hookStreams{strings.NewReader(input), &stdout, &stderr})
			out := stdout.String() + stderr.String()
			if tc.wantReason == "" {
				if code != 0 || !strings.Contains(out, `"permissionDecision":"allow"`) {
					t.Fatalf("expected allow, got exit %d: %s", code, out)
				}
			} else if code != 2 || !strings.Contains(out, tc.wantReason) {
				t.Fatalf("expected %q, got exit %d: %s", tc.wantReason, code, out)
			}
		})
	}
}

func testJudgeGateOptions(url string) gateRunOptions {
	return gateRunOptions{
		initialize: func() error { return nil },
		loadConfig: func(*harness.NormalizedToolCall) *config.Config {
			cfg := withFastpath(config.DefaultConfig(), false)
			cfg.APIKey, cfg.BaseURL = "test-key", url
			contextAwareness := false
			cfg.ContextAwarenessEnabled = &contextAwareness
			return cfg
		},
	}
}

func TestRunGate_OversizedFileChangesFailClosedWithoutJudge(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("oversized file change reached the judge")
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer server.Close()
	opts := testJudgeGateOptions(server.URL)

	for _, tc := range []struct{ name, tool, args string }{
		{"large write", "Write", `"content":` + jsonString(strings.Repeat("!#;a", 64<<10))},
		{"large edit", "Edit", `"old_string":` + jsonString(strings.Repeat("!#;a", 8<<10)) + `,"new_string":` + jsonString(strings.Repeat("&a*?", 8<<10))},
		{"large escaped write", "Write", `"content":` + jsonString(strings.Repeat("\n", 20<<10))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(`{"tool_name":%q,"tool_input":{"file_path":"notes.txt",%s},"cwd":%s}`, tc.tool, tc.args, jsonString(ws))
			var stdout, stderr bytes.Buffer
			code := runGate(context.Background(), harness.HarnessUnknown, opts,
				hookStreams{strings.NewReader(input), &stdout, &stderr})
			if code != 2 || !strings.Contains(stderr.String(), "exceeds semantic evaluation size limit") {
				t.Fatalf("expected fail-closed size diagnostic, got exit %d: %s%s", code, &stdout, &stderr)
			}
		})
	}
}
