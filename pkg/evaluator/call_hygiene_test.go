package evaluator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

func TestClient_Evaluate_OrdersStateAndStripsHoistedArgs(t *testing.T) {
	t.Parallel()
	const want = `{"workspace_roots":["/workspace"],"cwd":"/workspace","user_intent":"Inspect notes","tool_name":"Bash","target_path":"notes.txt","command":"cat notes.txt","raw_args":{"options":{"cwd":"nested"}}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			State json.RawMessage `json:"state"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if string(request.State) != want {
			t.Errorf("state = %s, want %s", request.State, want)
		}
		fmt.Fprint(w, `{"answers":{"is_workspace_contained":{"type":"noul","noul":1},"destructive_potential":{"type":"score","score":0,"confidence":1},"violation_category":{"type":"choice","choice":"none","confidence":1},"intent_alignment":{"type":"choice","choice":"explicitly_requested","confidence":1}}}`)
	}))
	defer server.Close()

	call := &harness.NormalizedToolCall{
		ToolName: "Bash", Command: "cat notes.txt", TargetPath: "notes.txt", Cwd: "/workspace",
		WorkspaceRoots: []string{"/workspace"}, UserIntent: "Inspect notes",
		RawArgs: map[string]interface{}{
			"command": "cat notes.txt", "file_path": "notes.txt", "cwd": "/workspace",
			"description": "description", "justification": "justification",
			"options": map[string]interface{}{"cwd": "nested"},
		},
	}
	if _, err := NewClient("test-key", server.URL, "", time.Second).Evaluate(context.Background(), call); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"command", "file_path", "cwd", "description", "justification"} {
		if _, ok := call.RawArgs[key]; !ok {
			t.Errorf("evaluation removed %s from the original call", key)
		}
	}
}
