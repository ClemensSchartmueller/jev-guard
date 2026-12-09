package harness

import (
	"bytes"
	"encoding/json"
	"strings"

	"jev-guard/pkg/session"
)

// HarnessType represents the calling agent platform.
type HarnessType string

const (
	HarnessClaudeCode  HarnessType = "claude-code"
	HarnessCodex       HarnessType = "codex"
	HarnessAntigravity HarnessType = "antigravity"
	HarnessUnknown     HarnessType = "unknown"
)

// UsesBash reports whether the harness guarantees Bash for this tool.
func (h HarnessType) UsesBash(tool string) bool {
	return h == HarnessClaudeCode && tool == "Bash"
}

// IsMCPTool reports whether the tool name has the MCP namespace prefix.
func IsMCPTool(toolName string) bool {
	return strings.HasPrefix(strings.ToLower(toolName), "mcp__")
}

// Decision represents the final tool gating policy verdict.
type Decision string

const (
	DecisionAllow    Decision = "allow"
	DecisionAsk      Decision = "ask"
	DecisionForceAsk Decision = "force_ask"
	DecisionDeny     Decision = "deny"
)

// NormalizedToolCall provides a unified abstraction over varying agent input shapes.
type NormalizedToolCall struct {
	Harness    HarnessType
	ToolName   string
	Command    string
	TargetPath string
	// ConflictingCommands means non-empty command aliases disagree, so no command is selected.
	ConflictingCommands bool
	// AdditionalTargets are the other paths the call may open: every further path argument,
	// and the files an apply_patch body names. Each must pass the same checks as TargetPath.
	AdditionalTargets []string
	// PatchTargetsUnverified means a shell patch does not have a verifiable body
	// at the call's working directory.
	PatchTargetsUnverified bool
	Cwd                    string
	WorkspaceRoots         []string
	// BoundaryCwd is the directory the harness itself reported for the call. Without
	// WorkspaceRoots the workspace root is discovered from it, and an empty value means the
	// hook process directory. It never comes from a tool argument.
	BoundaryCwd string
	// AgentCwd means Cwd was chosen by the agent (a tool argument, or Codex's per-call
	// working directory). It selects where relative paths start, never the workspace root,
	// and it must itself lie inside that root.
	AgentCwd bool
	// NoWorkspaceRoot means the harness reported neither workspace roots nor a directory,
	// so no path can be shown to lie inside the workspace.
	NoWorkspaceRoot bool
	RawArgs         map[string]interface{}
	SessionID       string
	TurnID          int
	// TurnKey is an opaque string turn identifier (Codex turn_id). Empty for Claude/Antigravity.
	TurnKey string
	// TurnUnusable means the payload had a turn_id that names no turn, such as "". The call gets no session intent.
	TurnUnusable   bool
	UserIntent     string
	TranscriptPath string // Antigravity only: path to the conversation transcript (unvalidated)
	ModelName      string // Antigravity only
	// HookEvent is the harness hook event ("PreToolUse", "PostToolUse",
	// "PostToolUseFailure"); empty when the payload does not carry one.
	HookEvent string
	// Taint is copied from the session when untrusted tool output entered it.
	Taint *session.TaintSource
	// MCP is set for MCP tool and resource calls in every harness. Its targets replace the
	// path-argument targets above (see applyMCP), and the call has no shell command.
	MCP *MCPCall
}

// Targets returns TargetPath (when set) followed by AdditionalTargets.
func (c *NormalizedToolCall) Targets() []string {
	var targets []string
	if c.TargetPath != "" {
		targets = append(targets, c.TargetPath)
	}
	return append(targets, c.AdditionalTargets...)
}

// RootBase returns the directory the workspace root is discovered from when no root is
// declared: BoundaryCwd, or Cwd when no agent chose it. "" means the hook process directory.
func (c *NormalizedToolCall) RootBase() string {
	if c.BoundaryCwd != "" || c.AgentCwd {
		return c.BoundaryCwd
	}
	return c.Cwd
}

// ClaudePayload represents the payload sent by Claude Code and Codex hooks.
type ClaudePayload struct {
	ToolName  string                 `json:"tool_name"`
	ToolInput map[string]interface{} `json:"tool_input"`
	Cwd       string                 `json:"cwd"`
	SessionID string                 `json:"session_id,omitempty"`
	TurnID    TurnValue              `json:"turn_id,omitempty"`
	HookEvent string                 `json:"hook_event_name,omitempty"`
	// MCPServer is Claude Code's mcp_server field. A value of another shape is kept as
	// unverified rather than failing the payload.
	MCPServer json.RawMessage `json:"mcp_server,omitempty"`
}

// AntigravityPayload represents the payload sent by Antigravity pre-tool hooks.
type AntigravityPayload struct {
	ToolCall       AntigravityToolCall `json:"toolCall"`
	WorkspacePaths []string            `json:"workspacePaths"`
	ConversationID string              `json:"conversationId"`
	StepIdx        int                 `json:"stepIdx,omitempty"`
	InvocationNum  int                 `json:"invocationNum,omitempty"`
	Cwd            string              `json:"cwd"`
	TranscriptPath string              `json:"transcriptPath,omitempty"`
	ModelName      string              `json:"modelName,omitempty"`
}

// IngestPayload represents prompt-bearing hook payloads or explicit ingest JSON.
type IngestPayload struct {
	SessionID      string    `json:"session_id,omitempty"`
	ConversationID string    `json:"conversationId,omitempty"`
	TurnID         TurnValue `json:"turn_id,omitempty"`
	InvocationNum  int       `json:"invocationNum,omitempty"`
	StepIdx        int       `json:"stepIdx,omitempty"`
	Prompt         string    `json:"prompt,omitempty"`
	UserPrompt     string    `json:"user_prompt,omitempty"`
	UserMessage    string    `json:"userMessage,omitempty"`
}

// TurnValue accepts a JSON turn_id that is either a number (integer turn) or a
// string (opaque Codex turn key) without failing to unmarshal. Unusable records a value
// that was supplied but names no turn: a blank string or another JSON type. It must not
// look like a missing turn_id, which numeric matching accepts for any turn.
type TurnValue struct {
	Num      int
	Key      string
	Unusable bool
}

// UnmarshalJSON implements json.Unmarshaler. JSON null means no turn_id.
func (t *TurnValue) UnmarshalJSON(data []byte) error {
	*t = TurnValue{}
	if string(bytes.TrimSpace(data)) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			t.Unusable = true
			return nil
		}
		t.Key = s
		return nil
	}
	var n float64
	if err := json.Unmarshal(data, &n); err == nil {
		t.Num = int(n)
		return nil
	}
	t.Unusable = true
	return nil
}

// AntigravityToolCall holds the tool call name and arguments from Antigravity.
type AntigravityToolCall struct {
	Name string                 `json:"name"`
	Args map[string]interface{} `json:"args"`
}

// ClaudeHookOutput shapes the stdout for Claude Code hook responses.
type ClaudeHookOutput struct {
	HookSpecificOutput ClaudeHookAction `json:"hookSpecificOutput"`
}

// ClaudeHookAction defines the PreToolUse decision schema for Claude Code.
type ClaudeHookAction struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"` // "allow", "deny", or "ask"
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// AntigravityDecisionOutput shapes the stdout for Antigravity pre-tool responses.
type AntigravityDecisionOutput struct {
	Decision            string   `json:"decision"` // "allow", "ask", or "deny"
	Reason              string   `json:"reason,omitempty"`
	PermissionOverrides []string `json:"permissionOverrides,omitempty"`
}

// EvaluationResult contains the decision, reason, and telemetry for the invocation.
type EvaluationResult struct {
	Decision   Decision
	Reason     string
	Source     string // "fastpath", "typesafe", or "policy_fallback"
	Confidence float64
	// TaintNote is set when a tainted session changed (enforce) or would have
	// changed (audit) this decision; it is written to the audit log.
	TaintNote string
	// MCPPolicyNote records a user MCP policy rule that matched without deciding the call
	// (an allow rule for a call not eligible to skip the judge); it is written to the audit log.
	MCPPolicyNote string
}
