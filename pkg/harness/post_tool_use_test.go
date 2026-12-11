package harness

import (
	"os"
	"path/filepath"
	"testing"
)

// The recorded post-tool payloads dispatch as post-tool events, before any
// tool arguments are decoded, for the gates that install them: Claude Code
// PostToolUse and PostToolUseFailure on the bare gate, Antigravity PostToolUse
// on the bare gate and on --antigravity-hook. A Claude Code gate accepts the
// Claude Code envelopes.
func TestParseGatePayload_RecordedPostToolEvents(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		dir, file string
		expected  HarnessType
		harness   HarnessType
		event     string
		tool      string
		session   string
	}{
		{claudeMCPFixtures, "code_mode_post_tool_use_failure.json", HarnessUnknown, HarnessClaudeCode, "PostToolUseFailure", "mcp__probe__fail", "3cf1a0a5-3881-42f5-9abd-417e2bc0af74"},
		{claudeMCPFixtures, "code_mode_post_tool_use_failure.json", HarnessClaudeCode, HarnessClaudeCode, "PostToolUseFailure", "mcp__probe__fail", "3cf1a0a5-3881-42f5-9abd-417e2bc0af74"},
		{claudeMCPFixtures, "direct_post_tool_use.json", HarnessUnknown, HarnessClaudeCode, "PostToolUse", "mcp__probe__delete_record", ""},
		{antigravityMCPFixtures, "call_mcp_tool_post_tool_use.json", HarnessAntigravity, HarnessAntigravity, "PostToolUse", "call_mcp_tool", "75c48b61-8aa1-4801-a8ce-6385ffaf4b19"},
		{antigravityMCPFixtures, "call_mcp_tool_post_tool_use_error.json", HarnessAntigravity, HarnessAntigravity, "PostToolUse", "call_mcp_tool", "6cd62b7f-4f49-4a90-bf87-6e21c544edc7"},
		{antigravityMCPFixtures, "list_resources_post_tool_use.json", HarnessAntigravity, HarnessAntigravity, "PostToolUse", "list_resources", "9d2a3303-173b-448c-b624-8947779a2693"},
		{antigravityMCPFixtures, "read_resource_post_tool_use.json", HarnessUnknown, HarnessAntigravity, "PostToolUse", "read_resource", "9d2a3303-173b-448c-b624-8947779a2693"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(tc.dir, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			call, post, err := ParseGatePayload(raw, tc.expected)
			if err != nil || !post {
				t.Fatalf("post = %v, err = %v; want a post-tool event", post, err)
			}
			if call.Harness != tc.harness || call.HookEvent != tc.event || call.ToolName != tc.tool || call.Cwd != "/home/user/work" {
				t.Fatalf("call = %+v", call)
			}
			if tc.session != "" && call.SessionID != tc.session {
				t.Fatalf("session = %q, want %q", call.SessionID, tc.session)
			}
			if call.RawArgs != nil || call.MCP != nil {
				t.Fatalf("post-tool event decoded tool arguments: %+v", call)
			}
		})
	}
}

// A gate accepts only its own harness's post-tool envelope: another harness's
// post event is normalized as a pending call (and rejected by the gate as an
// unexpected format).
func TestParseGatePayload_PostToolEventsFollowTheGateProtocol(t *testing.T) {
	t.Parallel()
	read := func(dir, file string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, tc := range []struct {
		name     string
		raw      []byte
		expected HarnessType
	}{
		{"claude failure on antigravity gate", read(claudeMCPFixtures, "code_mode_post_tool_use_failure.json"), HarnessAntigravity},
		{"claude failure on codex gate", read(claudeMCPFixtures, "code_mode_post_tool_use_failure.json"), HarnessCodex},
		{"antigravity post on codex gate", read(antigravityMCPFixtures, "call_mcp_tool_post_tool_use.json"), HarnessCodex},
		{"antigravity post on claude gate", read(antigravityMCPFixtures, "call_mcp_tool_post_tool_use.json"), HarnessClaudeCode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, post, _ := ParseGatePayload(tc.raw, tc.expected); post {
				t.Fatal("dispatched as a post-tool event")
			}
		})
	}
}
