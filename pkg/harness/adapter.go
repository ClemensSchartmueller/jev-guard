package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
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
	call, _, err := ParseHookPayload(raw, false)
	return call, err
}

func normalizeAntigravityPayload(payload *AntigravityPayload) *NormalizedToolCall {
	cmd, target, conflict := extractCommandAndTarget(payload.ToolCall.Args)
	extra, patchUnverified := additionalTargets(HarnessAntigravity, payload.ToolCall.Name, payload.ToolCall.Args, cmd, target)
	cwd := resolveAntigravityCwd(payload)

	call := &NormalizedToolCall{
		Harness:                HarnessAntigravity,
		ToolName:               payload.ToolCall.Name,
		Command:                cmd,
		ConflictingCommands:    conflict,
		TargetPath:             target,
		AdditionalTargets:      extra,
		PatchTargetsUnverified: patchUnverified,
		Cwd:                    cwd,
		BoundaryCwd:            payload.Cwd,
		AgentCwd:               extractCwd(payload.ToolCall.Args) != "",
		NoWorkspaceRoot:        payload.Cwd == "" && !hasDeclaredRoot(payload.WorkspacePaths),
		WorkspaceRoots:         payload.WorkspacePaths,
		RawArgs:                payload.ToolCall.Args,
		SessionID:              payload.ConversationID,
		TurnID:                 payload.InvocationNum,
		TranscriptPath:         payload.TranscriptPath,
		ModelName:              payload.ModelName,
	}
	call.applyMCP(normalizeAntigravityMCP(payload.ToolCall.Name, payload.ToolCall.Args))
	return call
}

// hasDeclaredRoot reports whether roots names at least one root, as the boundary resolver
// counts them: blank entries declare nothing.
func hasDeclaredRoot(roots []string) bool {
	for _, root := range roots {
		if strings.TrimSpace(root) != "" {
			return true
		}
	}
	return false
}

// resolveAntigravityCwd returns the directory relative paths start from. A tool-argument Cwd
// takes precedence here, but it never defines the workspace root (see BoundaryCwd).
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

func normalizeClaudePayload(payload *ClaudePayload, expected HarnessType) *NormalizedToolCall {
	cmd, target, conflict := extractCommandAndTarget(payload.ToolInput)
	cwd := resolveClaudeCwd(payload)

	// Codex sends turn_id as a string on turn-scoped events; Claude Code does not send it.
	harnessType := HarnessClaudeCode
	if expected == HarnessCodex || payload.TurnID.Key != "" {
		harnessType = HarnessCodex
	}
	extra, patchUnverified := additionalTargets(harnessType, payload.ToolName, payload.ToolInput, cmd, target)

	// The session is named only by the envelope. A session_id inside tool_input is an agent
	// argument; with none in the envelope the gate uses the default session.
	//
	// Claude Code reports the session directory as cwd. Codex reports the call's resolved
	// workdir there, a tool argument, so its workspace root is discovered from the hook
	// process directory, which Codex sets to the session directory.
	boundaryCwd := payload.Cwd
	agentCwd := payload.Cwd == "" && cwd != ""
	if harnessType == HarnessCodex {
		boundaryCwd = ""
		agentCwd = cwd != ""
	}

	call := &NormalizedToolCall{
		Harness:                harnessType,
		TurnID:                 payload.TurnID.Num,
		TurnKey:                payload.TurnID.Key,
		TurnUnusable:           payload.TurnID.Unusable,
		ToolName:               payload.ToolName,
		Command:                cmd,
		ConflictingCommands:    conflict,
		TargetPath:             target,
		AdditionalTargets:      extra,
		PatchTargetsUnverified: patchUnverified,
		Cwd:                    cwd,
		BoundaryCwd:            boundaryCwd,
		AgentCwd:               agentCwd,
		WorkspaceRoots:         nil,
		RawArgs:                payload.ToolInput,
		SessionID:              payload.SessionID,
		HookEvent:              payload.HookEvent,
	}
	call.applyMCP(normalizeClaudeMCP(harnessType, payload.ToolName, payload.ToolInput, decodeClaudeMCPServer(payload.MCPServer)))
	return call
}

// decodeClaudeMCPServer reads the server name and provenance supplied by Claude Code.
func decodeClaudeMCPServer(raw json.RawMessage) *claudeMCPServer {
	var server struct {
		Name    interface{} `json:"name"`
		Source  interface{} `json:"source"`
		BuiltIn interface{} `json:"built_in"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &server) != nil {
		return nil
	}
	name, ok := server.Name.(string)
	if !ok {
		return nil
	}
	source, _ := server.Source.(string)
	builtIn, _ := server.BuiltIn.(bool)
	return &claudeMCPServer{Name: name, Source: source, BuiltIn: builtIn}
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
	"Path", "path", "target_path", "targetPath", "target",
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

// additionalTargets lists the paths beyond target that a call may open: every other string
// (or list of strings) under a path-like argument key, and the files named by an apply_patch
// body. The second result reports shell patch targets whose base or body is unverified.
func additionalTargets(h HarnessType, tool string, args map[string]interface{}, cmd, target string) ([]string, bool) {
	var extra []string
	seen := map[string]bool{target: true}
	add := func(path string) {
		if path != "" && !seen[path] {
			seen[path] = true
			extra = append(extra, path)
		}
	}
	for _, key := range PathArgKeys {
		switch val := args[key].(type) {
		case string:
			add(val)
		case []interface{}:
			for _, item := range val {
				if str, ok := item.(string); ok {
					add(str)
				}
			}
		}
	}
	patchTargets, unverified := toolPatchTargets(h, tool, args, cmd)
	for _, path := range patchTargets {
		add(path)
	}
	return extra, unverified
}

// extractCommandAndTarget returns no command when multiple non-empty aliases
// disagree. A shell string and an argument list are different command forms.
func extractCommandAndTarget(args map[string]interface{}) (string, string, bool) {
	var cmd string
	var commandIsString, conflict bool
	cmdKeys := []string{"CommandLine", "command", "cmd", "script"}
	for _, key := range cmdKeys {
		val := args[key]
		command, isString := val.(string)
		if !isString {
			command, _ = joinArgv(val)
		}
		if strings.TrimSpace(command) == "" {
			continue
		}
		if cmd != "" && (cmd != command || commandIsString != isString) {
			cmd, conflict = "", true
			break
		}
		cmd, commandIsString = command, isString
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

	return cmd, target, conflict
}

// joinArgv turns a command given as an argument list into the shell text that runs exactly
// that argument list: each word that is not plainly safe is single-quoted, as Python's
// shlex.join does. ok is false unless val is a non-empty list of strings.
func joinArgv(val interface{}) (string, bool) {
	list, ok := val.([]interface{})
	if !ok || len(list) == 0 {
		return "", false
	}
	words := make([]string, 0, len(list))
	for _, item := range list {
		word, ok := item.(string)
		if !ok {
			return "", false
		}
		words = append(words, word)
	}
	return QuoteArgv(words), true
}

// QuoteArgv returns the shell text that runs exactly the argument list words: each word that
// is not plainly safe is single-quoted, as Python's shlex.join does.
func QuoteArgv(words []string) string {
	quoted := make([]string, len(words))
	for i, word := range words {
		quoted[i] = quoteWord(word)
	}
	return strings.Join(quoted, " ")
}

func quoteWord(word string) string {
	if word != "" && strings.IndexFunc(word, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./-_", r))
	}) < 0 {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'"'"'`) + "'"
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

	if deferToHarnessPermissions(call, result.Decision) {
		return 0, nil, nil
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

// deferToHarnessPermissions reports whether an ALLOW is answered with exit 0 and no output.
// For MCP calls in Claude Code and Codex, "permissionDecision": "allow" would pre-approve a
// tool the user never allowed; no output leaves the decision to the harness's own
// permission rules. Antigravity's "allow" already defers to them (its "auto_approve" would not).
func deferToHarnessPermissions(call *NormalizedToolCall, decision Decision) bool {
	if call == nil || call.MCP == nil || decision != DecisionAllow {
		return false
	}
	return call.Harness == HarnessClaudeCode || call.Harness == HarnessCodex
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

// shouldApplyCommandOverride emits permissionOverrides only for an allowed command
// without pattern-like syntax, surrounding whitespace, or control characters.
// Antigravity matches command(<cmd>) as a prefix (e.g. command(echo one) also matches
// "echo one two"), but the hook still runs on every call and jev-guard answers every
// ASK with force_ask, which overrides allow rules so a prefix match cannot approve a
// later command the gate asks about. An approval prompt (ask, force_ask) carries no
// override. In headless agy -p mode, overrides do not suppress agy's own confirmation.
func shouldApplyCommandOverride(call *NormalizedToolCall, decision Decision) bool {
	if call == nil || decision != DecisionAllow {
		return false
	}
	command := call.Command
	if command == "" || command != strings.TrimSpace(command) {
		return false
	}
	return !strings.ContainsFunc(command, func(r rune) bool {
		return strings.ContainsRune("*?[](){},", r) || unicode.IsControl(r) || (unicode.IsSpace(r) && r != ' ')
	})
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
