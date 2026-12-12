package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Payloads recorded from Claude Code 2.1.337 hooks for MCP calls, directly and in
// Code Mode (#90). docs/research/claude-code-mcp-hooks.md says how they were made.
const claudeMCPFixtures = "testdata/claude-code-mcp"

func parseClaudeMCPFixture(t *testing.T, name string) *NormalizedToolCall {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(claudeMCPFixtures, name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	call, err := ParsePayload(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	if call.Harness != HarnessClaudeCode {
		t.Errorf("%s: harness = %s, want %s", name, call.Harness, HarnessClaudeCode)
	}
	return call
}

// A Code Mode MCP call reaches the hook as its own mcp__ tool call, with the same
// shape as a direct one, so one adapter path handles both.
func TestClaudeMCPFixtures_MCPCalls(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ file, event string }{
		{"direct_pre_tool_use.json", "PreToolUse"},
		{"direct_post_tool_use.json", "PostToolUse"},
		{"code_mode_pre_tool_use.json", "PreToolUse"},
		{"code_mode_post_tool_use.json", "PostToolUse"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			call := parseClaudeMCPFixture(t, tc.file)
			if call.ToolName != "mcp__probe__delete_record" || !IsMCPTool(call.ToolName) {
				t.Errorf("tool name = %q, want mcp__probe__delete_record", call.ToolName)
			}
			if call.HookEvent != tc.event {
				t.Errorf("hook event = %q, want %q", call.HookEvent, tc.event)
			}
			if got := call.RawArgs["id"]; got != "a1" {
				t.Errorf("tool_input.id = %v, want a1", got)
			}
			if call.SessionID == "" || call.Cwd != "/home/user/work" {
				t.Errorf("session %q / cwd %q not taken from the payload", call.SessionID, call.Cwd)
			}
		})
	}
}

// An MCP error result (isError: true) reaches hooks as PostToolUseFailure, with the
// server's error text in "error" and no tool_response. A PostToolUse-only matcher
// or handler never sees it.
func TestClaudeMCPFixtures_PostToolUseFailure(t *testing.T) {
	t.Parallel()
	call := parseClaudeMCPFixture(t, "code_mode_post_tool_use_failure.json")
	if call.ToolName != "mcp__probe__fail" || !IsMCPTool(call.ToolName) {
		t.Errorf("tool name = %q, want mcp__probe__fail", call.ToolName)
	}
	if call.HookEvent != "PostToolUseFailure" {
		t.Errorf("hook event = %q, want PostToolUseFailure", call.HookEvent)
	}
	raw, err := os.ReadFile(filepath.Join(claudeMCPFixtures, "code_mode_post_tool_use_failure.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if msg, _ := payload["error"].(string); !strings.Contains(msg, "fail error") {
		t.Errorf("error = %q, want the server's error text", msg)
	}
	if _, ok := payload["tool_response"]; ok {
		t.Errorf("PostToolUseFailure unexpectedly has tool_response")
	}
}

// The Code Mode script itself (REPL) reaches hooks only at PostToolUse; its tool
// calls were gated one by one before that.
func TestClaudeMCPFixtures_CodeModeREPLPostToolUse(t *testing.T) {
	t.Parallel()
	call := parseClaudeMCPFixture(t, "code_mode_repl_post_tool_use.json")
	if call.ToolName != "REPL" || IsMCPTool(call.ToolName) {
		t.Errorf("tool name = %q, want REPL", call.ToolName)
	}
	if call.HookEvent != "PostToolUse" {
		t.Errorf("hook event = %q, want PostToolUse", call.HookEvent)
	}
	if _, ok := call.RawArgs["code"].(string); !ok {
		t.Errorf("tool_input.code missing: %v", call.RawArgs)
	}
}

// A built-in tool called from a Code Mode script arrives under its own name, so the
// existing built-in matcher and policy apply unchanged.
func TestClaudeMCPFixtures_CodeModeBuiltInCall(t *testing.T) {
	t.Parallel()
	call := parseClaudeMCPFixture(t, "code_mode_bash_pre_tool_use.json")
	if call.ToolName != "Bash" || call.Command != "echo hello-from-bash" {
		t.Errorf("got tool %q command %q, want Bash / echo hello-from-bash", call.ToolName, call.Command)
	}
	if call.HookEvent != "PreToolUse" {
		t.Errorf("hook event = %q, want PreToolUse", call.HookEvent)
	}
}
