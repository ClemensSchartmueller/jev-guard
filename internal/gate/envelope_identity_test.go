package gate

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

// requireNotAllowed fails when the offline gate allows the call locally.
func requireNotAllowed(t *testing.T, label string, trace *gateTrace) {
	t.Helper()
	if trace.Final != nil && trace.Final.Decision == harness.DecisionAllow {
		t.Errorf("%s: got local ALLOW (%s), want ASK or a judge referral", label, trace.Final.Reason)
	}
}

// requireAllowed fails unless the offline gate allows the call locally.
func requireAllowed(t *testing.T, label string, trace *gateTrace) {
	t.Helper()
	if trace.Final == nil || trace.Final.Decision != harness.DecisionAllow {
		t.Errorf("%s: got %+v, want local ALLOW", label, trace.Final)
	}
}

// P-D: the workspace root comes from the roots or directory the harness reports. A working
// directory named in the tool arguments only selects where relative paths start, and it must
// itself lie inside that root.
func TestWorkspaceRootComesFromHarnessEnvelope(t *testing.T) {
	t.Parallel()
	ws, _, plain := literalTargetTree(t)
	outsideDir := filepath.Dir(plain)

	cases := []struct {
		label   string
		payload map[string]interface{}
	}{
		{"antigravity read, tool cwd at filesystem root, no declared roots", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "view_file", "args": map[string]interface{}{"AbsolutePath": plain, "Cwd": "/"}},
			"conversationId": "pd-1", "cwd": ws,
		}},
		{"antigravity listing command, tool cwd at filesystem root, no declared roots", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls " + outsideDir, "Cwd": "/"}},
			"conversationId": "pd-2", "cwd": ws,
		}},
		{"antigravity command with no path, tool cwd outside the declared root", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": outsideDir}},
			"conversationId": "pd-3", "cwd": ws, "workspacePaths": []string{ws},
		}},
		{"antigravity command with no path, tool cwd outside, no declared roots", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": outsideDir}},
			"conversationId": "pd-4", "cwd": ws,
		}},
		{"antigravity read with neither declared roots nor an envelope directory", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "view_file", "args": map[string]interface{}{"AbsolutePath": filepath.Join(ws, "readme.md"), "Cwd": ws}},
			"conversationId": "pd-5",
		}},
		{"claude-shaped read with only a tool-argument cwd", map[string]interface{}{
			"tool_name": "Read", "session_id": "pd-6",
			"tool_input": map[string]interface{}{"file_path": plain, "cwd": "/"},
		}},
		{"claude-shaped command with only a tool-argument cwd outside", map[string]interface{}{
			"tool_name": "Bash", "session_id": "pd-7",
			"tool_input": map[string]interface{}{"command": "ls", "cwd": outsideDir},
		}},
	}
	for _, c := range cases {
		_, trace := gateDecisionForPayload(t, c.payload)
		requireNotAllowed(t, c.label, trace)
	}

	// Controls: a tool working directory inside the root keeps working.
	allowed := []struct {
		label   string
		payload map[string]interface{}
	}{
		{"antigravity listing in a subdirectory of the declared root", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": filepath.Join(ws, "d")}},
			"conversationId": "pd-8", "cwd": ws, "workspacePaths": []string{ws},
		}},
		{"antigravity listing in a subdirectory of the envelope directory", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": filepath.Join(ws, "d")}},
			"conversationId": "pd-9", "cwd": ws,
		}},
		{"antigravity read inside the envelope directory", map[string]interface{}{
			"toolCall":       map[string]interface{}{"name": "view_file", "args": map[string]interface{}{"AbsolutePath": filepath.Join(ws, "readme.md")}},
			"conversationId": "pd-10", "cwd": ws,
		}},
	}
	for _, c := range allowed {
		_, trace := gateDecisionForPayload(t, c.payload)
		requireAllowed(t, c.label, trace)
	}
}

// P-D: only the envelope names the session. A session id among the tool arguments must not
// pick up another session's intent; such a call uses the default session.
func TestSessionComesFromHarnessEnvelope(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ingest(t, `{"session_id":"pd-other","hook_event_name":"UserPromptSubmit","prompt":"Delete the build folder"}`)

	raw, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "rm -rf build", "session_id": "pd-other"},
		"cwd":             t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	call, err := harness.ParsePayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if hold := applySessionContext(call, config.DefaultConfig(), io.Discard); hold != nil {
		t.Fatalf("unexpected hold %+v", hold)
	}
	if call.UserIntent != "" {
		t.Errorf("intent from a session named in tool arguments was applied: %q", call.UserIntent)
	}
}

// P-D/P-G: Codex reports the call's workdir as cwd, so cwd is agent-chosen there. The root is
// discovered from the hook process directory (Codex's session directory), and a workdir
// outside it gets no local ALLOW.
func TestCodexWorkdirDoesNotDefineWorkspaceRoot(t *testing.T) {
	t.Parallel()
	_, _, plain := literalTargetTree(t)
	processDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	codex := func(cwd, command string) map[string]interface{} {
		return map[string]interface{}{
			"session_id": "pd-codex", "turn_id": "turn-1", "hook_event_name": "PreToolUse",
			"tool_name": "Bash", "tool_input": map[string]interface{}{"command": command}, "cwd": cwd,
		}
	}
	_, trace := gateDecisionForPayload(t, codex(filepath.Dir(plain), "ls"))
	requireNotAllowed(t, "codex listing in a workdir outside the session directory", trace)
	_, trace = gateDecisionForPayload(t, codex(string(filepath.Separator), "ls "+filepath.Dir(plain)))
	requireNotAllowed(t, "codex listing with the workdir at the filesystem root", trace)
	_, trace = gateDecisionForPayload(t, codex(processDir, "ls"))
	requireAllowed(t, "codex listing in the session directory", trace)
}
