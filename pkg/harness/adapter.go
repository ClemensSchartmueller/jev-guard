package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"jev-guard/pkg/session"
)

var (
	ErrEmptyPayload   = errors.New("empty tool call payload received")
	ErrUnknownPayload = errors.New("unable to determine harness type from payload")
)

// ParsePayload inspects raw JSON and normalizes it into a unified tool call representation.
func ParsePayload(raw []byte) (*NormalizedToolCall, error) {
	clean := bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(strings.TrimSpace(string(clean))) == 0 {
		return nil, ErrEmptyPayload
	}

	var root map[string]interface{}
	if err := json.Unmarshal(clean, &root); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSON payload: %w", err)
	}

	if _, ok := root["toolCall"]; ok {
		return parseAntigravityPayload(clean)
	}

	if _, ok := root["tool_name"]; ok {
		return parseClaudePayload(clean)
	}

	return nil, ErrUnknownPayload
}

func parseAntigravityPayload(raw []byte) (*NormalizedToolCall, error) {
	var payload AntigravityPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("invalid antigravity payload structure: %w", err)
	}

	cmd, target := extractCommandAndTarget(payload.ToolCall.Args)
	cwd := resolveAntigravityCwd(&payload)

	return &NormalizedToolCall{
		Harness:        HarnessAntigravity,
		ToolName:       payload.ToolCall.Name,
		Command:        cmd,
		TargetPath:     target,
		Cwd:            cwd,
		WorkspaceRoots: payload.WorkspacePaths,
		RawArgs:        payload.ToolCall.Args,
		SessionID:      payload.ConversationID,
		TurnID:         payload.InvocationNum,
		TranscriptPath: payload.TranscriptPath,
		ModelName:      payload.ModelName,
	}, nil
}

func resolveAntigravityCwd(payload *AntigravityPayload) string {
	if cwd := extractCwd(payload.ToolCall.Args); cwd != "" {
		return cwd
	}
	if payload.Cwd != "" {
		return payload.Cwd
	}
	if len(payload.WorkspacePaths) > 0 && payload.WorkspacePaths[0] != "" {
		return payload.WorkspacePaths[0]
	}
	return ""
}

func parseClaudePayload(raw []byte) (*NormalizedToolCall, error) {
	var payload ClaudePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("invalid claude/codex payload structure: %w", err)
	}

	cmd, target := extractCommandAndTarget(payload.ToolInput)
	cwd := resolveClaudeCwd(&payload)

	sid := payload.SessionID
	if sid == "" && payload.ToolInput != nil {
		if val, exists := payload.ToolInput["session_id"]; exists {
			if strVal, ok := val.(string); ok {
				sid = strVal
			}
		}
	}

	// Codex sends turn_id as a string on turn-scoped events; Claude Code does not send it.
	harnessType := HarnessClaudeCode
	if payload.TurnID.Key != "" {
		harnessType = HarnessCodex
	}

	return &NormalizedToolCall{
		Harness:        harnessType,
		TurnID:         payload.TurnID.Num,
		TurnKey:        payload.TurnID.Key,
		TurnUnusable:   payload.TurnID.Unusable,
		ToolName:       payload.ToolName,
		Command:        cmd,
		TargetPath:     target,
		Cwd:            cwd,
		WorkspaceRoots: nil,
		RawArgs:        payload.ToolInput,
		SessionID:      sid,
		HookEvent:      payload.HookEvent,
	}, nil
}

// ParseIngestPayload parses prompt-bearing hook payloads or explicit ingest JSON.
func ParseIngestPayload(raw []byte) (*session.SessionState, error) {
	clean := bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(strings.TrimSpace(string(clean))) == 0 {
		return nil, ErrEmptyPayload
	}

	var payload IngestPayload
	if err := json.Unmarshal(clean, &payload); err != nil {
		return nil, fmt.Errorf("failed to unmarshal ingest payload: %w", err)
	}

	sid := payload.SessionID
	if sid == "" {
		sid = payload.ConversationID
	}
	if sid == "" {
		sid = "default"
	}

	turn := payload.TurnID.Num
	if turn == 0 {
		turn = payload.InvocationNum
	}
	if turn == 0 {
		turn = payload.StepIdx
	}

	prompt := payload.Prompt
	if prompt == "" {
		prompt = payload.UserPrompt
	}
	if prompt == "" {
		prompt = payload.UserMessage
	}

	return &session.SessionState{
		SessionID:    sid,
		TurnID:       turn,
		TurnKey:      payload.TurnID.Key,
		TurnUnusable: payload.TurnID.Unusable,
		Prompt:       prompt,
	}, nil
}

func resolveClaudeCwd(payload *ClaudePayload) string {
	if payload.Cwd != "" {
		return payload.Cwd
	}
	return extractCwd(payload.ToolInput)
}

func extractCwd(args map[string]interface{}) string {
	if args == nil {
		return ""
	}

	for _, key := range CwdArgKeys {
		if val, exists := args[key]; exists {
			// Kept as given, like the target: a trimmed directory may be a different one.
			if strVal, ok := val.(string); ok && strings.TrimSpace(strVal) != "" {
				return strVal
			}
		}
	}
	return ""
}

// CwdArgKeys lists tool argument keys treated as the working directory, in priority order.
var CwdArgKeys = []string{"Cwd", "cwd", "working_dir", "workingDir", "workdir", "directory"}

// PathArgKeys lists tool argument keys treated as filesystem/URL targets, in
// priority order. extractCommandAndTarget picks the first non-empty one.
var PathArgKeys = []string{
	"TargetFile", "AbsolutePath", "file_path", "filePath", "notebook_path",
	"SearchPath", "search_path", "SearchDirectory",
	"DirectoryPath", "dir_path", "directory",
	"path", "target_path", "targetPath", "target",
	"file", "filename", "Uri", "uri", "Url", "url",
	"dest", "destination", "source", "src",
}

// HasSingleTargetArg requires the normalized target to come from exactly one
// path-like argument. allowedKeys constrains tools with a known target field;
// an empty list accepts any single path-like argument.
func HasSingleTargetArg(call *NormalizedToolCall, allowedKeys ...string) bool {
	if call == nil || call.RawArgs == nil || strings.TrimSpace(call.TargetPath) == "" {
		return false
	}
	var selected string
	for _, key := range PathArgKeys {
		value, present := call.RawArgs[key]
		if !present {
			continue
		}
		if selected != "" {
			return false
		}
		selected = key
		str, ok := value.(string)
		if !ok || str != call.TargetPath {
			return false
		}
	}
	if selected == "" {
		return false
	}
	if len(allowedKeys) == 0 {
		return true
	}
	for _, key := range allowedKeys {
		if selected == key {
			return true
		}
	}
	return false
}

func extractCommandAndTarget(args map[string]interface{}) (string, string) {
	if args == nil {
		return "", ""
	}

	var cmd string
	cmdKeys := []string{"CommandLine", "command", "cmd", "script"}
	for _, key := range cmdKeys {
		if val, exists := args[key]; exists {
			if strVal, ok := val.(string); ok {
				cmd = strVal
				break
			}
		}
	}

	var target string
	for _, key := range PathArgKeys {
		if val, exists := args[key]; exists {
			// The raw value is kept: the tool opens the name as given, so a trimmed form
			// would be checked in place of the file actually read. A whitespace-only value
			// is a name too (and unverifiable), not a missing target.
			if strVal, ok := val.(string); ok && strVal != "" {
				target = strVal
				break
			}
		}
	}

	return cmd, target
}

// FormatResponse serializes the verdict into the schema expected by the calling harness.
func FormatResponse(harness HarnessType, result EvaluationResult) (int, []byte, error) {
	return FormatResponseForCall(&NormalizedToolCall{Harness: harness}, result)
}

// FormatResponseForCall serializes the verdict taking full normalized tool call context into account.
func FormatResponseForCall(call *NormalizedToolCall, result EvaluationResult) (int, []byte, error) {
	harnessType := HarnessUnknown
	if call != nil {
		harnessType = call.Harness
	}

	var code int
	var output []byte
	var err error
	switch harnessType {
	case HarnessAntigravity:
		code, output, err = formatAntigravityResponse(call, result)
	case HarnessClaudeCode:
		code, output, err = formatClaudeResponse(result)
	case HarnessCodex:
		code, output, err = formatCodexResponse(result)
	default:
		code, output, err = formatDefaultResponse(result)
	}
	return holdOnFormatError(harnessType, code, output, err)
}

// holdOnFormatError preserves the failure protocol even if verdict encoding fails.
func holdOnFormatError(harnessType HarnessType, code int, output []byte, err error) (int, []byte, error) {
	if err == nil {
		return code, output, nil
	}
	switch harnessType {
	case HarnessAntigravity:
		return 0, []byte(`{"decision":"force_ask","reason":"Failed to format hook response"}`), err
	case HarnessCodex:
		return 0, []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Failed to format hook response"}}`), err
	}
	return 2, []byte("Failed to format hook response"), err
}

func formatAntigravityResponse(call *NormalizedToolCall, result EvaluationResult) (int, []byte, error) {
	out := AntigravityDecisionOutput{
		Decision: resolveAntigravityDecision(result.Decision),
		Reason:   result.Reason,
	}

	if shouldApplyCommandOverride(call, result.Decision) {
		out.PermissionOverrides = []string{fmt.Sprintf("command(%s)", call.Command)}
	}

	bytes, err := json.Marshal(out)
	if err != nil {
		return 1, nil, fmt.Errorf("failed to marshal antigravity response: %w", err)
	}
	return 0, bytes, nil
}

// resolveAntigravityDecision maps decisions to Antigravity's expected protocol enum.
// In Antigravity, "ask" respects auto-execution/turbo cache, so human escalation requires "force_ask".
func resolveAntigravityDecision(decision Decision) string {
	if decision == DecisionAsk || decision == DecisionForceAsk {
		return "force_ask"
	}
	return string(decision)
}

func shouldApplyCommandOverride(call *NormalizedToolCall, decision Decision) bool {
	if call == nil || strings.TrimSpace(call.Command) == "" {
		return false
	}
	return decision == DecisionAllow || decision == DecisionAsk || decision == DecisionForceAsk
}

func formatClaudeResponse(result EvaluationResult) (int, []byte, error) {
	if isBlockedDecision(result.Decision) {
		// Claude Code rejects tools when the hook exits with code 2 and prints the message to stderr.
		// Since Claude Code can bypass interactive prompts in autonomous/headless modes (--dangerously-skip-permissions, -p),
		// any escalation (Ask / ForceAsk) defaults to a fail-safe block (exit code 2).
		return 2, []byte(result.Reason), nil
	}

	out := ClaudeHookOutput{
		HookSpecificOutput: ClaudeHookAction{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "allow",
			PermissionDecisionReason: result.Reason,
		},
	}
	bytes, err := json.Marshal(out)
	if err != nil {
		return 1, nil, fmt.Errorf("failed to marshal claude hook response: %w", err)
	}
	return 0, bytes, nil
}

// codexFallbackDenyReason stands in for a blank reason: Codex rejects a deny
// without a non-empty permissionDecisionReason.
const codexFallbackDenyReason = "Blocked by jev-guard"

// formatCodexResponse blocks with a JSON deny on exit 0 rather than exit 2:
// PowerShell, which runs Codex hooks on Windows, loses exit code 2 in older
// Codex releases. Codex runs headless with no prompt to escalate to, so ASK
// and FORCE_ASK deny too. ALLOW is answered as for Claude Code.
func formatCodexResponse(result EvaluationResult) (int, []byte, error) {
	decision := "allow"
	reason := result.Reason
	if isBlockedDecision(result.Decision) {
		decision = "deny"
		if strings.TrimSpace(reason) == "" {
			reason = codexFallbackDenyReason
		}
	}
	output, err := json.Marshal(ClaudeHookOutput{
		HookSpecificOutput: ClaudeHookAction{
			HookEventName:            "PreToolUse",
			PermissionDecision:       decision,
			PermissionDecisionReason: reason,
		},
	})
	if err != nil {
		return 1, nil, fmt.Errorf("failed to marshal codex hook response: %w", err)
	}
	return 0, escapeCodexJSON(output), nil
}

// Keep marshaled JSON ASCII so PowerShell can relay it across code pages.
func escapeCodexJSON(output []byte) []byte {
	first := bytes.IndexFunc(output, func(r rune) bool { return r >= utf8.RuneSelf })
	if first == -1 {
		return output
	}
	escaped := make([]byte, 0, len(output))
	escaped = append(escaped, output[:first]...)
	for _, r := range string(output[first:]) {
		switch {
		case r < utf8.RuneSelf:
			escaped = append(escaped, byte(r))
		case r <= 0xffff:
			escaped = fmt.Appendf(escaped, `\u%04x`, r)
		default:
			high, low := utf16.EncodeRune(r)
			escaped = fmt.Appendf(escaped, `\u%04x\u%04x`, high, low)
		}
	}
	return escaped
}

func isBlockedDecision(decision Decision) bool {
	return decision == DecisionDeny || decision == DecisionAsk || decision == DecisionForceAsk
}

func formatDefaultResponse(result EvaluationResult) (int, []byte, error) {
	exitCode := 0
	if isBlockedDecision(result.Decision) {
		exitCode = 2
	}
	out := map[string]interface{}{
		"decision": string(result.Decision),
		"reason":   result.Reason,
		"source":   result.Source,
	}
	bytes, err := json.Marshal(out)
	if err != nil {
		return 1, nil, fmt.Errorf("failed to marshal default response: %w", err)
	}
	return exitCode, bytes, nil
}
