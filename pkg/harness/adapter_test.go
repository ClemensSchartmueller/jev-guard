package harness

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParsePayload_Antigravity(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"toolCall": {
			"name": "run_command",
			"args": {
				"CommandLine": "git status",
				"Cwd": "C:\\project"
			}
		},
		"workspacePaths": ["C:\\project"],
		"conversationId": "conv-123"
	}`)

	normalized, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error parsing antigravity payload: %v", err)
	}

	if normalized.Harness != HarnessAntigravity {
		t.Errorf("expected harness %s, got %s", HarnessAntigravity, normalized.Harness)
	}
	if normalized.ToolName != "run_command" {
		t.Errorf("expected toolName run_command, got %s", normalized.ToolName)
	}
	if normalized.Command != "git status" {
		t.Errorf("expected command 'git status', got '%s'", normalized.Command)
	}
	if normalized.Cwd != "C:\\project" {
		t.Errorf("expected cwd 'C:\\project', got '%s'", normalized.Cwd)
	}
	if len(normalized.WorkspaceRoots) != 1 || normalized.WorkspaceRoots[0] != "C:\\project" {
		t.Errorf("expected workspace root C:\\project, got %v", normalized.WorkspaceRoots)
	}
}

func TestParsePayload_AntigravityFallback(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"toolCall": {
			"name": "write_to_file",
			"args": {
				"TargetFile": "C:\\project\\file.txt",
				"CodeContent": "hello"
			}
		},
		"workspacePaths": ["C:\\project"],
		"conversationId": "conv-456"
	}`)

	normalized, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if normalized.Cwd != "C:\\project" {
		t.Errorf("expected cwd to fallback to workspace path 'C:\\project', got '%s'", normalized.Cwd)
	}
	if normalized.TargetPath != "C:\\project\\file.txt" {
		t.Errorf("expected target path 'C:\\project\\file.txt', got '%s'", normalized.TargetPath)
	}
}

func TestParsePayload_ClaudeInputCwd(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"tool_name": "Bash",
		"tool_input": {
			"command": "go test ./...",
			"cwd": "/repo/subfolder"
		}
	}`)

	normalized, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if normalized.Cwd != "/repo/subfolder" {
		t.Errorf("expected cwd from tool_input '/repo/subfolder', got '%s'", normalized.Cwd)
	}
}

func TestParsePayload_Claude(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"tool_name": "Bash",
		"tool_input": {
			"command": "npm test"
		},
		"cwd": "/home/user/app"
	}`)

	normalized, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error parsing claude payload: %v", err)
	}

	if normalized.Harness != HarnessClaudeCode {
		t.Errorf("expected harness %s, got %s", HarnessClaudeCode, normalized.Harness)
	}
	if normalized.ToolName != "Bash" {
		t.Errorf("expected toolName Bash, got %s", normalized.ToolName)
	}
	if normalized.Command != "npm test" {
		t.Errorf("expected command 'npm test', got '%s'", normalized.Command)
	}
}

func TestParsePayload_ClaudeView(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"tool_name": "View",
		"tool_input": {
			"file_path": "/etc/shadow"
		},
		"cwd": "/home/user/app"
	}`)

	normalized, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error parsing claude view payload: %v", err)
	}

	if normalized.Harness != HarnessClaudeCode {
		t.Errorf("expected harness %s, got %s", HarnessClaudeCode, normalized.Harness)
	}
	if normalized.ToolName != "View" {
		t.Errorf("expected toolName View, got %s", normalized.ToolName)
	}
	if normalized.TargetPath != "/etc/shadow" {
		t.Errorf("expected targetPath '/etc/shadow', got '%s'", normalized.TargetPath)
	}
}

func TestParsePayload_CodexReadFile(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"tool_name": "read_file",
		"tool_input": {
			"path": "C:\\Windows\\system.ini"
		},
		"cwd": "C:\\myproject"
	}`)

	normalized, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error parsing codex read_file payload: %v", err)
	}

	if normalized.ToolName != "read_file" {
		t.Errorf("expected toolName read_file, got %s", normalized.ToolName)
	}
	if normalized.TargetPath != "C:\\Windows\\system.ini" {
		t.Errorf("expected targetPath 'C:\\Windows\\system.ini', got '%s'", normalized.TargetPath)
	}
}

func TestParsePayload_EmptyAndInvalid(t *testing.T) {
	t.Parallel()
	if _, err := ParsePayload([]byte("")); err != ErrEmptyPayload {
		t.Errorf("expected ErrEmptyPayload, got %v", err)
	}
	if _, err := ParsePayload([]byte(`{"unknown_field": 123}`)); err != ErrUnknownPayload {
		t.Errorf("expected ErrUnknownPayload, got %v", err)
	}
}

func TestFormatResponse_Antigravity(t *testing.T) {
	t.Parallel()
	res := EvaluationResult{
		Decision: DecisionAllow,
		Reason:   "Benign inspection",
	}

	exitCode, out, err := FormatResponse(HarnessAntigravity, res)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	var parsed AntigravityDecisionOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}
	if parsed.Decision != "allow" || parsed.Reason != "Benign inspection" {
		t.Errorf("unexpected output structure: %+v", parsed)
	}
}

func TestFormatResponseForCall_AntigravityPermissionOverrides_Allow(t *testing.T) {
	t.Parallel()
	call := &NormalizedToolCall{
		Harness:  HarnessAntigravity,
		ToolName: "run_command",
		Command:  "go test -v ./pkg/fastpath",
	}
	res := EvaluationResult{
		Decision: DecisionAllow,
		Reason:   "Verified safe by TypeSafe AI",
	}

	exitCode, out, err := FormatResponseForCall(call, res)
	if err != nil || exitCode != 0 {
		t.Fatalf("unexpected error or exitCode: err=%v, code=%d", err, exitCode)
	}

	var parsed AntigravityDecisionOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}
	if len(parsed.PermissionOverrides) != 1 || parsed.PermissionOverrides[0] != "command(go test -v ./pkg/fastpath)" {
		t.Errorf("expected permission override 'command(go test -v ./pkg/fastpath)', got %v", parsed.PermissionOverrides)
	}
}

// P-D: an allowed command is approved only as its exact text. A command containing syntax
// that a permission pattern could read as a wildcard, a group or a second entry, or spanning
// several lines, gets no override at all.
func TestFormatResponseForCall_AntigravityPermissionOverridesAreExact(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		"ls *", "cat ?.txt", "ls [ab]", "echo a) command(rm", "echo {a,b}", "ls\nrm x", "ls\n", " ls", "ls ", "ls\tx",
	} {
		call := &NormalizedToolCall{Harness: HarnessAntigravity, ToolName: "run_command", Command: command}
		_, out, err := FormatResponseForCall(call, EvaluationResult{Decision: DecisionAllow, Reason: "ok"})
		if err != nil {
			t.Fatal(err)
		}
		var parsed AntigravityDecisionOutput
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Decision != "allow" || len(parsed.PermissionOverrides) != 0 {
			t.Errorf("command %q: got %+v, want allow without permission overrides", command, parsed)
		}
	}
}

func TestFormatResponseForCall_AntigravityPermissionOverrides_Ask(t *testing.T) {
	t.Parallel()
	call := &NormalizedToolCall{
		Harness:  HarnessAntigravity,
		ToolName: "run_command",
		Command:  "npm test",
	}
	res := EvaluationResult{
		Decision: DecisionAsk,
		Reason:   "Requires user confirmation",
	}

	exitCode, out, err := FormatResponseForCall(call, res)
	if err != nil || exitCode != 0 {
		t.Fatalf("unexpected error or exitCode: err=%v, code=%d", err, exitCode)
	}

	var parsed AntigravityDecisionOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}
	if parsed.Decision != "force_ask" {
		t.Errorf("expected decision 'force_ask' for Antigravity ask escalation, got '%s'", parsed.Decision)
	}
	// P-D: an approval prompt covers this one call; it must not carry a reusable approval.
	if len(parsed.PermissionOverrides) != 0 {
		t.Errorf("expected no permission overrides on an approval prompt, got %v", parsed.PermissionOverrides)
	}
}

func TestFormatResponseForCall_AntigravityForceAsk(t *testing.T) {
	t.Parallel()
	call := &NormalizedToolCall{
		Harness:  HarnessAntigravity,
		ToolName: "run_command",
		Command:  "git diff .env",
	}
	res := EvaluationResult{
		Decision: DecisionForceAsk,
		Reason:   "Sensitive environment file accessed",
	}

	exitCode, out, err := FormatResponseForCall(call, res)
	if err != nil || exitCode != 0 {
		t.Fatalf("unexpected error or exitCode: err=%v, code=%d", err, exitCode)
	}

	var parsed AntigravityDecisionOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}
	if parsed.Decision != "force_ask" {
		t.Errorf("expected decision 'force_ask', got '%s'", parsed.Decision)
	}
	if len(parsed.PermissionOverrides) != 0 {
		t.Errorf("expected no permission overrides on an approval prompt, got %v", parsed.PermissionOverrides)
	}
}

func TestFormatResponseForCall_AntigravityPermissionOverrides_Deny(t *testing.T) {
	t.Parallel()
	call := &NormalizedToolCall{
		Harness:  HarnessAntigravity,
		ToolName: "run_command",
		Command:  "rm -rf /",
	}
	res := EvaluationResult{
		Decision: DecisionDeny,
		Reason:   "Catastrophic deletion blocked",
	}

	exitCode, out, err := FormatResponseForCall(call, res)
	if err != nil || exitCode != 0 {
		t.Fatalf("unexpected error: err=%v, code=%d", err, exitCode)
	}

	var parsed AntigravityDecisionOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}
	if len(parsed.PermissionOverrides) != 0 {
		t.Errorf("expected no permission overrides on deny, got %v", parsed.PermissionOverrides)
	}
}

func TestFormatResponseForCall_AntigravityPermissionOverrides_NoCommand(t *testing.T) {
	t.Parallel()
	call := &NormalizedToolCall{
		Harness:    HarnessAntigravity,
		ToolName:   "write_to_file",
		TargetPath: "test.go",
	}
	res := EvaluationResult{
		Decision: DecisionAllow,
		Reason:   "File write allowed",
	}

	exitCode, out, err := FormatResponseForCall(call, res)
	if err != nil || exitCode != 0 {
		t.Fatalf("unexpected error: err=%v, code=%d", err, exitCode)
	}

	var parsed AntigravityDecisionOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}
	if len(parsed.PermissionOverrides) != 0 {
		t.Errorf("expected no permission overrides for tool without command, got %v", parsed.PermissionOverrides)
	}
}

func TestFormatResponse_Claude(t *testing.T) {
	t.Parallel()
	resAllow := EvaluationResult{
		Decision: DecisionAllow,
		Reason:   "Safe read command",
	}
	exitCode, out, err := FormatResponse(HarnessClaudeCode, resAllow)
	if err != nil || exitCode != 0 {
		t.Fatalf("unexpected allow formatting result: code=%d err=%v", exitCode, err)
	}

	var parsed ClaudeHookOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("failed to parse claude hook output: %v", err)
	}
	if parsed.HookSpecificOutput.PermissionDecision != "allow" || parsed.HookSpecificOutput.HookEventName != "PreToolUse" || parsed.HookSpecificOutput.PermissionDecisionReason != "Safe read command" {
		t.Errorf("unexpected claude output: %+v", parsed)
	}

	// DecisionAsk must fail-safe to exit code 2 to prevent silent bypass in bypass/autonomous modes
	resAsk := EvaluationResult{
		Decision: DecisionAsk,
		Reason:   "Sensitive file access",
	}
	exitCode, out, err = FormatResponse(HarnessClaudeCode, resAsk)
	if err != nil {
		t.Fatalf("unexpected error on ask: %v", err)
	}
	if exitCode != 2 {
		t.Errorf("expected exit code 2 for ask escalation in Claude Code, got %d", exitCode)
	}
	if string(out) != "Sensitive file access" {
		t.Errorf("expected error message in out, got %s", string(out))
	}

	// DecisionForceAsk must also fail-safe to exit code 2
	resForceAsk := EvaluationResult{
		Decision: DecisionForceAsk,
		Reason:   "Forced prompt escalation",
	}
	exitCode, out, err = FormatResponse(HarnessClaudeCode, resForceAsk)
	if err != nil {
		t.Fatalf("unexpected error on force_ask: %v", err)
	}
	if exitCode != 2 {
		t.Errorf("expected exit code 2 for force_ask in Claude Code, got %d", exitCode)
	}
	if string(out) != "Forced prompt escalation" {
		t.Errorf("expected error message in out, got %s", string(out))
	}

	resDeny := EvaluationResult{
		Decision: DecisionDeny,
		Reason:   "Destructive command blocked",
	}
	exitCode, out, err = FormatResponse(HarnessClaudeCode, resDeny)
	if err != nil {
		t.Fatalf("unexpected error on deny: %v", err)
	}
	if exitCode != 2 {
		t.Errorf("expected exit code 2 for deny, got %d", exitCode)
	}
	if string(out) != "Destructive command blocked" {
		t.Errorf("expected error message in out, got %s", string(out))
	}
}

func TestParsePayload_SessionExtraction(t *testing.T) {
	t.Parallel()
	antigravityRaw := []byte(`{
		"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
		"conversationId": "ag-conv-999",
		"invocationNum": 3
	}`)
	call, err := ParsePayload(antigravityRaw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if call.SessionID != "ag-conv-999" {
		t.Errorf("expected SessionID 'ag-conv-999', got '%s'", call.SessionID)
	}
	if call.TurnID != 3 {
		t.Errorf("expected TurnID 3, got %d", call.TurnID)
	}

	claudeRaw := []byte(`{
		"tool_name": "Bash",
		"tool_input": {"command": "git status", "session_id": "claude-sess-888"}
	}`)
	callClaude, err := ParsePayload(claudeRaw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// P-D: tool_input is agent-controlled, so it never names the session.
	if callClaude.SessionID != "" {
		t.Errorf("expected no SessionID from tool_input, got '%s'", callClaude.SessionID)
	}
}

func TestParseIngestPayload_ClaudePrompt(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"session_id": "claude-sess-1",
		"prompt": "Please delete the dist directory"
	}`)

	state, err := ParseIngestPayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.SessionID != "claude-sess-1" {
		t.Errorf("expected session_id 'claude-sess-1', got '%s'", state.SessionID)
	}
	if state.Prompt != "Please delete the dist directory" {
		t.Errorf("expected prompt, got '%s'", state.Prompt)
	}
}

func TestParseIngestPayload_AntigravityPrompt(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"conversationId": "ag-conv-1",
		"invocationNum": 2,
		"prompt": "Clean build artifacts"
	}`)

	state, err := ParseIngestPayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.SessionID != "ag-conv-1" {
		t.Errorf("expected session ID 'ag-conv-1', got '%s'", state.SessionID)
	}
	if state.TurnID != 2 {
		t.Errorf("expected TurnID 2, got %d", state.TurnID)
	}
	if state.Prompt != "Clean build artifacts" {
		t.Errorf("expected prompt 'Clean build artifacts', got '%s'", state.Prompt)
	}
}

func TestParsePayload_UTF8BOM(t *testing.T) {
	t.Parallel()
	bom := []byte("\xef\xbb\xbf")
	payload := []byte(`{"tool_name": "Bash", "tool_input": {"command": "git status"}}`)
	call, err := ParsePayload(append(bom, payload...))
	if err != nil {
		t.Fatalf("unexpected error parsing payload with UTF-8 BOM: %v", err)
	}
	if call.Command != "git status" {
		t.Errorf("expected command 'git status', got %q", call.Command)
	}
}

func TestParseIngestPayload_UTF8BOM(t *testing.T) {
	t.Parallel()
	bom := []byte("\xef\xbb\xbf")
	payload := []byte(`{"conversationId": "bom-conv", "prompt": "Run tests"}`)
	state, err := ParseIngestPayload(append(bom, payload...))
	if err != nil {
		t.Fatalf("unexpected error parsing ingest payload with UTF-8 BOM: %v", err)
	}
	if state.SessionID != "bom-conv" || state.Prompt != "Run tests" {
		t.Errorf("unexpected state: %+v", state)
	}
}

func TestParsePayload_AntigravityGrepSearch(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"toolCall": {
			"name": "grep_search",
			"args": {
				"SearchPath": "/outside/workspace",
				"Query": "secret"
			}
		},
		"workspacePaths": ["/inside/workspace"],
		"conversationId": "conv-grep"
	}`)

	call, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if call.TargetPath != "/outside/workspace" {
		t.Errorf("expected target path '/outside/workspace', got '%s'", call.TargetPath)
	}
}

func TestParsePayload_AntigravityReadResource(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"toolCall": {
			"name": "read_resource",
			"args": {
				"Uri": "file:///path/to/resource.txt"
			}
		},
		"workspacePaths": ["/workspace"],
		"conversationId": "conv-res"
	}`)

	call, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if call.TargetPath != "file:///path/to/resource.txt" {
		t.Errorf("expected target path 'file:///path/to/resource.txt', got '%s'", call.TargetPath)
	}
}

func TestParsePayload_ClaudeNotebookEdit(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"tool_name": "NotebookEdit",
		"tool_input": {
			"notebook_path": "/repo/nb.ipynb",
			"new_source": "x"
		},
		"cwd": "/repo"
	}`)

	call, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if call.TargetPath != "/repo/nb.ipynb" {
		t.Errorf("expected target path '/repo/nb.ipynb', got '%s'", call.TargetPath)
	}
}

func TestExtractCommandAndTarget_NotebookPath(t *testing.T) {
	t.Parallel()
	cmd, target, _ := extractCommandAndTarget(map[string]interface{}{"notebook_path": "/repo/nb.ipynb"})
	if cmd != "" {
		t.Errorf("expected empty command, got '%s'", cmd)
	}
	if target != "/repo/nb.ipynb" {
		t.Errorf("expected target '/repo/nb.ipynb', got '%s'", target)
	}
}

func TestParsePayload_CodexApplyPatch(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"tool_name": "apply_patch",
		"tool_input": {
			"file": "/repo/main.go",
			"patch": "*** main.go\n--- main.go\n"
		},
		"cwd": "/repo"
	}`)

	call, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if call.TargetPath != "/repo/main.go" {
		t.Errorf("expected target path '/repo/main.go', got '%s'", call.TargetPath)
	}
}

func TestParsePayload_ClaudeNewTools(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, payload, cmd, target string }{
		{"Read", `{"tool_name":"Read","tool_input":{"file_path":"/w/.env"}}`, "", "/w/.env"},
		{"PowerShell", `{"tool_name":"PowerShell","tool_input":{"command":"Get-ChildItem"}}`, "Get-ChildItem", ""},
		{"MultiEdit", `{"tool_name":"MultiEdit","tool_input":{"file_path":"/w/a.go","edits":[]}}`, "", "/w/a.go"},
		{"NotebookEdit", `{"tool_name":"NotebookEdit","tool_input":{"notebook_path":"/w/n.ipynb"}}`, "", "/w/n.ipynb"},
		{"WebFetch", `{"tool_name":"WebFetch","tool_input":{"url":"https://example.com","prompt":"x"}}`, "", "https://example.com"},
	}
	for _, tc := range cases {
		call, err := ParsePayload([]byte(tc.payload))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if call.ToolName != tc.name || call.Command != tc.cmd || call.TargetPath != tc.target {
			t.Errorf("%s: got tool=%q cmd=%q target=%q", tc.name, call.ToolName, call.Command, call.TargetPath)
		}
	}
}

func TestParseIngestPayload_CodexStringTurnID(t *testing.T) {
	t.Parallel()
	state, err := ParseIngestPayload([]byte(`{"session_id":"s","turn_id":"019-abc","prompt":"hi","hook_event_name":"UserPromptSubmit"}`))
	if err != nil {
		t.Fatalf("string turn_id must not fail: %v", err)
	}
	if state.TurnKey != "019-abc" || state.TurnID != 0 {
		t.Errorf("unexpected state %+v", state)
	}
	state, err = ParseIngestPayload([]byte(`{"session_id":"s","turn_id":7,"prompt":"hi"}`))
	if err != nil || state.TurnID != 7 || state.TurnKey != "" {
		t.Errorf("numeric turn_id: state=%+v err=%v", state, err)
	}
}

func TestParsePayload_CodexTurnKey(t *testing.T) {
	t.Parallel()
	call, err := ParsePayload([]byte(`{"session_id":"s","turn_id":"t-9","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if call.Harness != HarnessCodex || call.TurnKey != "t-9" {
		t.Errorf("got harness=%s key=%q", call.Harness, call.TurnKey)
	}
	claude, err := ParsePayload([]byte(`{"session_id":"s","tool_name":"Bash","tool_input":{"command":"ls"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if claude.Harness != HarnessClaudeCode || claude.TurnKey != "" || claude.TurnID != 0 {
		t.Errorf("claude payload changed: %+v", claude)
	}
}

// requireCodexDeny checks the Codex PreToolUse deny wire format: JSON on
// stdout with exit 0, so a shell that drops exit code 2 cannot turn a block
// into an allow.
func requireCodexDeny(t *testing.T, code int, out []byte, wantReason string) {
	t.Helper()
	var reply struct {
		HookSpecificOutput map[string]string `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out, &reply); err != nil || code != 0 {
		t.Fatalf("exit = %d, output = %q, err = %v; want exit 0 with JSON", code, out, err)
	}
	got := reply.HookSpecificOutput
	if got["hookEventName"] != "PreToolUse" || got["permissionDecision"] != "deny" {
		t.Fatalf("output = %q, want a PreToolUse deny", out)
	}
	if strings.TrimSpace(got["permissionDecisionReason"]) == "" {
		t.Fatalf("output = %q, want a non-empty reason", out)
	}
	if wantReason != "" && got["permissionDecisionReason"] != wantReason {
		t.Fatalf("reason = %q, want %q", got["permissionDecisionReason"], wantReason)
	}
}

func TestFormatResponse_CodexBlockedVerdictsDenyWithJSON(t *testing.T) {
	t.Parallel()
	call := &NormalizedToolCall{Harness: HarnessCodex, TurnKey: "t1"}
	for _, d := range []Decision{DecisionAsk, DecisionForceAsk, DecisionDeny} {
		t.Run(string(d), func(t *testing.T) {
			code, out, err := FormatResponseForCall(call, EvaluationResult{Decision: d, Reason: "because"})
			if err != nil {
				t.Fatal(err)
			}
			requireCodexDeny(t, code, out, "because")
		})
	}
}

func TestFormatResponse_CodexBlankReasonFallsBack(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"", "  \n\t"} {
		code, out, err := FormatResponse(HarnessCodex, EvaluationResult{Decision: DecisionDeny, Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		requireCodexDeny(t, code, out, "")
	}
}

func TestFormatResponse_CodexEscapesUnicodeForPowerShell(t *testing.T) {
	t.Parallel()
	const reason = "Blocked café 🔒 with a \"quote\" and \\"
	for _, decision := range []Decision{DecisionDeny, DecisionAsk} {
		t.Run(string(decision), func(t *testing.T) {
			code, out, err := FormatResponse(HarnessCodex, EvaluationResult{Decision: decision, Reason: reason})
			if err != nil || code != 0 {
				t.Fatalf("exit = %d, error = %v", code, err)
			}
			for _, b := range out {
				if b > 127 {
					t.Fatalf("stdout must be ASCII, got %q", out)
				}
			}
			var got ClaudeHookOutput
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			if got.HookSpecificOutput.PermissionDecisionReason != reason {
				t.Fatalf("decoded reason = %q, want %q", got.HookSpecificOutput.PermissionDecisionReason, reason)
			}
		})
	}
}

// Codex rejects a bare "permissionDecision":"allow" (it reads it as a hook failure, and from 0.173
// with onFailure "block" then blocks the call), so a Codex ALLOW is exit 0 with no output.
func TestFormatResponse_CodexAllowIsSilent(t *testing.T) {
	t.Parallel()
	pwd := &NormalizedToolCall{Harness: HarnessCodex, TurnKey: "t1", ToolName: "Bash", Command: "pwd", RawArgs: map[string]interface{}{"command": "pwd"}}
	code, out, err := FormatResponseForCall(pwd, EvaluationResult{Decision: DecisionAllow, Reason: "Trusted read-only operation verified by fast-path"})
	if err != nil || code != 0 || len(out) != 0 {
		t.Fatalf("pwd: exit = %d, output = %q, err = %v; want exit 0 with no output", code, out, err)
	}
	code, out, err = FormatResponse(HarnessCodex, EvaluationResult{Decision: DecisionAllow, Reason: "ok"})
	if err != nil || code != 0 || len(out) != 0 {
		t.Fatalf("no call context: exit = %d, output = %q, err = %v; want exit 0 with no output", code, out, err)
	}
}

func TestFormatResponse_CodexUnknownDecisionDenies(t *testing.T) {
	t.Parallel()
	code, out, err := FormatResponse(HarnessCodex, EvaluationResult{Decision: Decision("maybe"), Reason: "odd"})
	if err != nil {
		t.Fatal(err)
	}
	requireCodexDeny(t, code, out, "odd")
}

func TestFormatResponse_ClaudeAllowUnchanged(t *testing.T) {
	t.Parallel()
	code, out, err := FormatResponse(HarnessClaudeCode, EvaluationResult{Decision: DecisionAllow, Reason: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || string(out) != `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"ok"}}` {
		t.Fatalf("exit = %d, output = %q", code, out)
	}
}

func TestFormatResponse_ClaudeBlockedVerdictsExitTwo(t *testing.T) {
	t.Parallel()
	for _, d := range []Decision{DecisionAsk, DecisionForceAsk, DecisionDeny} {
		code, out, err := FormatResponse(HarnessClaudeCode, EvaluationResult{Decision: d, Reason: "because"})
		if err != nil || code != 2 || string(out) != "because" {
			t.Errorf("%s: code=%d out=%q err=%v, want 2 with plain reason", d, code, out, err)
		}
	}
}

func TestParsePayload_AntigravityTranscriptPath(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}},"conversationId":"c1","transcriptPath":"/h/t.jsonl","modelName":"m1"}`)
	got, err := ParsePayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.TranscriptPath != "/h/t.jsonl" || got.ModelName != "m1" {
		t.Errorf("got transcriptPath=%q modelName=%q", got.TranscriptPath, got.ModelName)
	}
}

func TestHoldOnFormatError(t *testing.T) {
	t.Parallel()
	encodeErr := errors.New("encoding failed")
	for _, protocol := range []HarnessType{HarnessClaudeCode, HarnessCodex, HarnessAntigravity, HarnessUnknown} {
		t.Run(string(protocol), func(t *testing.T) {
			code, output, err := holdOnFormatError(protocol, 1, nil, encodeErr)
			if !errors.Is(err, encodeErr) {
				t.Fatalf("error = %v, want %v", err, encodeErr)
			}
			if protocol == HarnessCodex {
				requireCodexDeny(t, code, output, "")
				return
			}
			if protocol != HarnessAntigravity {
				if code != 2 || len(output) == 0 {
					t.Fatalf("exit = %d, output = %q, want blocking error", code, output)
				}
				return
			}
			var verdict AntigravityDecisionOutput
			if err := json.Unmarshal(output, &verdict); code != 0 || err != nil || verdict.Decision != "force_ask" {
				t.Fatalf("exit = %d, output = %q, error = %v, want force_ask", code, output, err)
			}
		})
	}
}
