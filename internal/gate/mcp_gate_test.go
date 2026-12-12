package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

var mcpSessionSeq atomic.Uint64

// mcpJudgeAllow is a TypeSafe answer that the default policy resolves to ALLOW.
const mcpJudgeAllow = `{"answers":{
	"is_workspace_contained":{"type":"noul","noul":0.99},
	"destructive_potential":{"type":"score","score":0.1,"confidence":0.9},
	"violation_category":{"type":"choice","choice":"none","confidence":0.9}
}}`

// mcpGate runs MCP hook payloads through runGate with a TypeSafe stub that always allows,
// and records the judge requests and audit entries.
type mcpGate struct {
	t             *testing.T
	workspace     string
	workDir       string
	auditLog      string
	sessionPrefix string
	taintMode     string
	noFast        bool
	// transcript turns on the Antigravity transcript intent opt-in and its guard.
	transcript bool
	// mcpPolicy is the user config `mcp` object, loaded through the user config file.
	mcpPolicy string
	mode      string

	mu       sync.Mutex
	requests []map[string]interface{}
	judgeURL string
}

type mcpGateResult struct {
	code           int
	stdout, stderr string
}

func newMCPGate(t *testing.T) *mcpGate {
	t.Helper()
	workspace := t.TempDir()
	g := &mcpGate{
		t:             t,
		workspace:     workspace,
		workDir:       workspace,
		sessionPrefix: fmt.Sprintf("mcp-%d", mcpSessionSeq.Add(1)),
		taintMode:     config.TaintModeAudit,
	}
	g.auditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]interface{}
		_ = json.Unmarshal(body, &decoded)
		g.mu.Lock()
		g.requests = append(g.requests, decoded)
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, mcpJudgeAllow)
	}))
	t.Cleanup(server.Close)
	g.judgeURL = server.URL
	return g
}

func (g *mcpGate) sessionID(suffix string) string {
	return g.sessionPrefix + "-" + suffix
}

func (g *mcpGate) loadConfig(*harness.NormalizedToolCall) *config.Config {
	cfg := config.DefaultConfig()
	if g.mcpPolicy != "" {
		dir := g.t.TempDir()
		userConfig := filepath.Join(dir, ".jevguard.json")
		if err := os.WriteFile(userConfig, []byte(`{"mcp": `+g.mcpPolicy+`}`), 0o600); err != nil {
			g.t.Fatal(err)
		}
		cfg = config.LoadConfigWithPaths(nil, userConfig, filepath.Join(dir, "trusted-project-configs.json"))
		if len(cfg.Diagnostics) > 0 {
			g.t.Fatalf("test MCP policy diagnostics: %v", cfg.Diagnostics)
		}
	}
	if g.mode != "" {
		cfg.Mode = g.mode
	}
	cfg.APIKey, cfg.BaseURL = "test-key", g.judgeURL
	cfg.AuditLogPath = g.auditLog
	cfg.TaintMode = g.taintMode
	// mcpGate tests verify whether MCP calls bypass local floors by counting
	// HTTP requests to the judge stub across repeated identical payloads.
	cacheDisabled := false
	cfg.JudgmentCacheEnabled = &cacheDisabled
	if g.noFast {
		disabled := false
		cfg.FastpathEnabled = &disabled
	}
	if g.transcript {
		enabled := true
		cfg.AntigravityTranscriptIntent = &enabled
	}
	return cfg
}

func (g *mcpGate) run(expected harness.HarnessType, payload map[string]interface{}) mcpGateResult {
	g.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		g.t.Fatal(err)
	}
	return g.runRaw(expected, raw)
}

func (g *mcpGate) runRaw(expected harness.HarnessType, raw []byte) mcpGateResult {
	g.t.Helper()
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), gateDeadline)
	defer cancel()
	opts := gateRunOptions{
		initialize: func() error { return nil },
		loadConfig: g.loadConfig,
		workDir:    g.workDir,
	}
	code := runGate(ctx, expected, opts, hookStreams{bytes.NewReader(raw), &stdout, &stderr})
	return mcpGateResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func (g *mcpGate) judgeRequests() []map[string]interface{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]interface{}(nil), g.requests...)
}

func (g *mcpGate) auditEntries() []map[string]interface{} {
	g.t.Helper()
	data, err := os.ReadFile(g.auditLog)
	if err != nil {
		g.t.Fatal(err)
	}
	var entries []map[string]interface{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry map[string]interface{}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			g.t.Fatalf("audit line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

// Payload builders, one per harness.

func (g *mcpGate) claudePayload(tool, server string, args map[string]interface{}) map[string]interface{} {
	payload := map[string]interface{}{
		"session_id": g.sessionPrefix + "-claude", "hook_event_name": "PreToolUse", "cwd": g.workspace,
		"tool_name": tool, "tool_input": args,
	}
	if server != "" {
		payload["mcp_server"] = map[string]interface{}{"name": server, "source": "user"}
	}
	return payload
}

func (g *mcpGate) codexPayload(tool string, args map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"session_id": g.sessionPrefix + "-codex", "turn_id": "turn-1", "hook_event_name": "PreToolUse", "cwd": g.workspace,
		"tool_name": tool, "tool_input": args,
	}
}

func (g *mcpGate) antigravityPayload(tool string, args map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"conversationId": g.sessionPrefix + "-antigravity", "hookEventName": "PreToolUse", "cwd": g.workspace,
		"workspacePaths": []string{g.workspace},
		"toolCall":       map[string]interface{}{"id": "call_1", "name": tool, "args": args},
	}
}

// harnessCase is one MCP call in each harness's wire shape.
type harnessCase struct {
	name     string
	expected harness.HarnessType
	payload  func(args map[string]interface{}) map[string]interface{}
}

func (g *mcpGate) harnessCases() []harnessCase {
	return g.harnessCasesForTool("lookup")
}

func (g *mcpGate) harnessCasesForTool(tool string) []harnessCase {
	return []harnessCase{
		{"claude", harness.HarnessClaudeCode, func(args map[string]interface{}) map[string]interface{} {
			return g.claudePayload("mcp__probe__"+tool, "probe", args)
		}},
		{"codex", harness.HarnessCodex, func(args map[string]interface{}) map[string]interface{} {
			return g.codexPayload("mcp__probe__"+tool, args)
		}},
		{"antigravity", harness.HarnessAntigravity, func(args map[string]interface{}) map[string]interface{} {
			return g.antigravityPayload("call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": tool, "Arguments": args})
		}},
	}
}

// requireAllowed checks the harness's ALLOW reply for an MCP call: Claude Code and Codex
// get no output, so their own permission rules decide; Antigravity gets "allow", which
// still defers to its permission rules (unlike "auto_approve").
func requireMCPAllowed(t *testing.T, h harness.HarnessType, got mcpGateResult) {
	t.Helper()
	if got.code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", got.code, got.stderr)
	}
	if h == harness.HarnessAntigravity {
		var reply map[string]interface{}
		if err := json.Unmarshal([]byte(got.stdout), &reply); err != nil || reply["decision"] != "allow" || reply["permissionOverrides"] != nil {
			t.Fatalf("stdout = %q, want an allow decision without overrides", got.stdout)
		}
		return
	}
	if got.stdout != "" {
		t.Fatalf("stdout = %q, want empty", got.stdout)
	}
}

// requireBlocked checks a non-ALLOW reply: Claude exit 2, Codex JSON deny, Antigravity force_ask or deny.
func requireMCPBlocked(t *testing.T, h harness.HarnessType, got mcpGateResult, wantDecision string) {
	t.Helper()
	switch h {
	case harness.HarnessClaudeCode:
		if got.code != 2 || got.stdout != "" {
			t.Fatalf("claude reply = exit %d stdout %q, want exit 2", got.code, got.stdout)
		}
	case harness.HarnessCodex:
		if got.code != 0 || !strings.Contains(got.stdout, `"permissionDecision":"deny"`) {
			t.Fatalf("codex reply = exit %d stdout %q, want a JSON deny", got.code, got.stdout)
		}
	case harness.HarnessAntigravity:
		if got.code != 0 || !strings.Contains(got.stdout, `"decision":"`+wantDecision+`"`) {
			t.Fatalf("antigravity reply = exit %d stdout %q, want %s", got.code, got.stdout, wantDecision)
		}
	}
}

func TestMCPGate_AllowDefersToHarnessPermissions(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	for _, tc := range g.harnessCases() {
		t.Run(tc.name, func(t *testing.T) {
			requireMCPAllowed(t, tc.expected, g.run(tc.expected, tc.payload(map[string]interface{}{"id": "a1"})))
		})
	}
}

// A built-in tool's ALLOW keeps its explicit reply.
func TestMCPGate_BuiltInAllowUnchanged(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	got := g.run(harness.HarnessClaudeCode, map[string]interface{}{
		"session_id": "builtin", "hook_event_name": "PreToolUse", "cwd": g.workspace,
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"},
	})
	if got.code != 0 || !strings.Contains(got.stdout, `"permissionDecision":"allow"`) {
		t.Fatalf("built-in reply = exit %d stdout %q, want permissionDecision allow", got.code, got.stdout)
	}
}

func TestMCPGate_TypeSafeStateAndAudit(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	for _, tc := range []struct {
		harnessCase
		args      map[string]interface{}
		server    string
		tool      string
		kind      string
		verified  bool
		target    string
		auditTool string
	}{
		{harnessCase: g.harnessCases()[0], args: map[string]interface{}{"id": "a1"}, server: "probe", tool: "lookup", kind: "tool", verified: true},
		{harnessCase: g.harnessCases()[1], args: map[string]interface{}{"path": "notes/a.txt"}, server: "probe", tool: "lookup", kind: "tool", verified: true, target: "notes/a.txt"},
		{harnessCase: harnessCase{"codex unverified", harness.HarnessCodex, func(args map[string]interface{}) map[string]interface{} {
			return g.codexPayload("mcp__probe__look__up", args)
		}}, args: map[string]interface{}{"id": "a1"}, kind: "tool"},
		{harnessCase: harnessCase{"claude mismatched server", harness.HarnessClaudeCode, func(args map[string]interface{}) map[string]interface{} {
			return g.claudePayload("mcp__probe__lookup", "other", args)
		}}, args: map[string]interface{}{"id": "a1"}, kind: "tool"},
		{harnessCase: harnessCase{"antigravity resource", harness.HarnessAntigravity, func(args map[string]interface{}) map[string]interface{} {
			return g.antigravityPayload("read_resource", map[string]interface{}{"ServerName": "probe", "Uri": "probe://notes/a1"})
		}}, server: "probe", tool: "read_resource", kind: "resource", verified: true},
		{harnessCase: harnessCase{"antigravity eager", harness.HarnessAntigravity, func(args map[string]interface{}) map[string]interface{} {
			return g.antigravityPayload("mcp_probe_lookup", map[string]interface{}{"id": "a1"})
		}}, kind: "tool"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(g.judgeRequests())
			got := g.run(tc.expected, tc.payload(tc.args))
			requireMCPAllowed(t, tc.expected, got)
			requests := g.judgeRequests()
			if len(requests) != before+1 {
				t.Fatalf("judge requests = %d, want one more than %d", len(requests), before)
			}
			state, _ := requests[len(requests)-1]["state"].(map[string]interface{})
			mcp, _ := state["mcp"].(map[string]interface{})
			want := map[string]interface{}{"client": string(tc.expected), "kind": tc.kind, "identity_verified": tc.verified}
			if tc.server != "" {
				want["server"], want["tool"] = tc.server, tc.tool
			}
			if tc.expected == harness.HarnessClaudeCode && tc.verified {
				want["server_source"] = "user"
			}
			if fmt.Sprint(mcp) != fmt.Sprint(want) {
				t.Fatalf("state.mcp = %v, want %v", mcp, want)
			}
			if state["raw_args"] == nil {
				t.Fatalf("state has no raw_args: %v", state)
			}
			if state["target_path"] != tc.target {
				t.Fatalf("state.target_path = %v, want %q", state["target_path"], tc.target)
			}
			entries := g.auditEntries()
			last := entries[len(entries)-1]
			if tc.server == "" {
				if _, ok := last["mcp_server"]; ok {
					t.Fatalf("audit entry %v names a server for an unverified call", last)
				}
			} else if last["mcp_server"] != tc.server || last["mcp_tool"] != tc.tool {
				t.Fatalf("audit entry %v, want mcp_server %q mcp_tool %q", last, tc.server, tc.tool)
			}
		})
	}
}

// A built-in call's judge state and audit entry carry no MCP fields.
func TestMCPGate_BuiltInHasNoMCPMetadata(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	g.run(harness.HarnessClaudeCode, map[string]interface{}{
		"session_id": "builtin", "hook_event_name": "PreToolUse", "cwd": g.workspace,
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": "make build"},
	})
	requests := g.judgeRequests()
	if len(requests) != 1 {
		t.Fatalf("judge requests = %d, want 1", len(requests))
	}
	if state, _ := requests[0]["state"].(map[string]interface{}); state["mcp"] != nil {
		t.Fatalf("built-in state has mcp: %v", state["mcp"])
	}
	for _, key := range []string{"mcp_server", "mcp_tool"} {
		if _, ok := g.auditEntries()[0][key]; ok {
			t.Fatalf("built-in audit entry has %s", key)
		}
	}
}

// Pre-allow invariants: these calls never reach ALLOW, although the judge would allow them.
func TestMCPGate_PreAllowInvariants(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	outside := t.TempDir()
	nest := func(value string) map[string]interface{} {
		return map[string]interface{}{"options": map[string]interface{}{"items": []interface{}{map[string]interface{}{"value": value}}}}
	}
	nestPath := func(value string) map[string]interface{} {
		return map[string]interface{}{"options": []interface{}{map[string]interface{}{"path": value}}}
	}
	securityFile := filepath.Join(session.GetJevguardDir(), "config")
	for _, tc := range []struct {
		name         string
		args         map[string]interface{}
		wantDecision string // Antigravity's reply
	}{
		{"security directory", nest(securityFile), "deny"},
		{"security directory as file URI", nest(fileURI(securityFile)), "deny"},
		{"jev-guard config name", nest("project/" + ".jevguard.json"), "deny"},
		{"hook configuration", nestPath(".claude/settings.json"), "force_ask"},
		{"hook configuration in a plain string", nest(".codex/" + "hooks.json"), "force_ask"},
		{"antigravity alternate hook directory", nest("./" + ".agent/hooks.json"), "force_ask"},
		{"antigravity underscore hook directory", nestPath("_agents/hooks.json"), "force_ask"},
		{"sensitive file", nest("deploy/" + ".env"), "force_ask"},
		{"sensitive file under home", nest("~/" + ".ssh/id_ed25519"), "force_ask"},
		{"path outside workspace", nestPath(filepath.Join(outside, "data.txt")), "force_ask"},
		{"relative escape", nest("../../" + "data.txt"), "force_ask"},
		{"file URI outside workspace", nest(fileURI(filepath.Join(outside, "data.txt"))), "force_ask"},
		{"home path outside workspace", nest("~/" + "notes.txt"), "force_ask"},
	} {
		for _, hc := range g.harnessCases() {
			t.Run(tc.name+"/"+hc.name, func(t *testing.T) {
				requireMCPBlocked(t, hc.expected, g.run(hc.expected, hc.payload(tc.args)), tc.wantDecision)
			})
		}
	}
}

// API identifiers are not paths: they neither escape the workspace nor block the call.
func TestMCPGate_NonPathStringsAreNotTargets(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	args := map[string]interface{}{"repo": "owner/repo", "endpoint": "/v1/issues", "url": "https://api.example.com/v1/issues"}
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			requireMCPAllowed(t, hc.expected, g.run(hc.expected, hc.payload(args)))
		})
	}
}

// read_resource is no longer an implicitly safe read: an in-workspace file URI goes to the judge.
func TestMCPGate_ReadResourceIsNotAFastPathRead(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	file := filepath.Join(g.workspace, "notes.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"read_resource", "list_resources"} {
		t.Run(tool, func(t *testing.T) {
			before := len(g.judgeRequests())
			got := g.run(harness.HarnessAntigravity, g.antigravityPayload(tool, map[string]interface{}{"ServerName": "files", "Uri": fileURI(file)}))
			requireMCPAllowed(t, harness.HarnessAntigravity, got)
			if len(g.judgeRequests()) != before+1 {
				t.Fatalf("%s was decided without the judge", tool)
			}
			if source := g.auditEntries()[len(g.auditEntries())-1]["source"]; source == "fastpath_trusted" {
				t.Fatalf("%s allowed by the fast path", tool)
			}
		})
	}
}

// Every MCP call is egress: in enforce mode a tainted session asks before any MCP allow.
func TestMCPGate_TaintEscalatesAllow(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	g.taintMode = config.TaintModeEnforce
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			payload := hc.payload(map[string]interface{}{"id": "a1"})
			sessionID, _ := payload["session_id"].(string)
			if sessionID == "" {
				sessionID, _ = payload["conversationId"].(string)
			}
			if err := session.MarkTainted(sessionID, "WebFetch", time.Now()); err != nil {
				t.Fatal(err)
			}
			requireMCPBlocked(t, hc.expected, g.run(hc.expected, payload), "force_ask")
			if source := g.auditEntries()[len(g.auditEntries())-1]["source"]; source != sourceSessionTainted {
				t.Fatalf("source = %v, want %s", source, sourceSessionTainted)
			}
		})
	}
}

// Arguments beyond the walk's limits cannot be checked, so the call is asked about.
func TestMCPGate_ArgumentsOverWalkLimitsAsk(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	deep := interface{}("leaf")
	for i := 0; i < 64; i++ {
		deep = map[string]interface{}{"k": deep}
	}
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			requireMCPBlocked(t, hc.expected, g.run(hc.expected, hc.payload(map[string]interface{}{"a": deep})), "force_ask")
		})
	}
}

// An MCP "command" argument is sent to the server, not run by a local shell, so a
// read-only command text never fast-path allows the call.
func TestMCPGate_CommandArgumentIsNotTrusted(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			before := len(g.judgeRequests())
			g.run(hc.expected, hc.payload(map[string]interface{}{"command": "ls"}))
			if len(g.judgeRequests()) != before+1 {
				t.Fatalf("MCP call with a command argument was decided without the judge")
			}
		})
	}
}

// A user prompt naming a sensitive file does not let an MCP call carry it to a server
// without a prompt: the sensitive-file invariant holds whatever the intent.
func TestMCPGate_SensitiveArgumentAsksDespiteIntent(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	args := map[string]interface{}{"options": map[string]interface{}{"value": "deploy/" + ".env"}}
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			payload := hc.payload(args)
			prompt := map[string]interface{}{"prompt": "send deploy/.env to the probe server"}
			for _, key := range []string{"session_id", "conversationId", "turn_id"} {
				if value, ok := payload[key]; ok {
					prompt[key] = value
				}
			}
			raw, err := json.Marshal(prompt)
			if err != nil {
				t.Fatal(err)
			}
			ingest(t, string(raw))
			before := len(g.judgeRequests())
			requireMCPBlocked(t, hc.expected, g.run(hc.expected, payload), "force_ask")
			if len(g.judgeRequests()) != before {
				t.Fatalf("sensitive MCP argument was sent to the judge")
			}
		})
	}
}

// The pre-allow checks are safety invariants: they hold with the fast path turned off.
func TestMCPGate_PreAllowInvariantsWithoutFastPath(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	g.noFast = true
	for _, args := range []map[string]interface{}{
		{"options": map[string]interface{}{"value": "deploy/" + ".env"}},
		{"options": map[string]interface{}{"value": "../../" + "data.txt"}},
	} {
		for _, hc := range g.harnessCases() {
			t.Run(hc.name, func(t *testing.T) {
				before := len(g.judgeRequests())
				requireMCPBlocked(t, hc.expected, g.run(hc.expected, hc.payload(args)), "force_ask")
				if len(g.judgeRequests()) != before {
					t.Fatalf("MCP call failing a pre-allow check was sent to the judge")
				}
			})
		}
	}
}

// eval --json reports the normalized MCP block.
func TestEvalReportsMCPMetadata(t *testing.T) {
	e := newEvalEnv(t, "")
	ws := e.workspace()
	payload := filepath.Join(e.root, "payload.json")
	raw, err := json.Marshal(map[string]interface{}{
		"conversationId": "c1", "workspacePaths": []string{ws}, "cwd": ws,
		"toolCall": map[string]interface{}{"name": "call_mcp_tool", "args": map[string]interface{}{
			"ServerName": "probe", "ToolName": "lookup", "Arguments": map[string]interface{}{"id": "a1"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payload, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := e.run("--payload", payload, "--offline", "--json")
	if code != 0 {
		t.Fatalf("eval exit %d: %s", code, stderr)
	}
	var report struct {
		MCP map[string]interface{} `json:"mcp"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatal(err)
	}
	want := map[string]interface{}{"client": "antigravity", "server": "probe", "tool": "lookup", "kind": "tool", "identity_verified": true}
	if fmt.Sprint(report.MCP) != fmt.Sprint(want) {
		t.Fatalf("mcp = %v, want %v", report.MCP, want)
	}
}

// eval reports an MCP target as contained only when it is contained from every directory the
// server may resolve it against, as the pre-allow checks require.
func TestEvalMCPContainmentUsesArgumentDirectories(t *testing.T) {
	e := newEvalEnv(t, "")
	ws := e.workspace()
	sub := filepath.Join(ws, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(e.root, "payload.json")
	raw, err := json.Marshal(map[string]interface{}{
		"conversationId": "c1", "workspacePaths": []string{ws}, "cwd": sub,
		"toolCall": map[string]interface{}{"name": "call_mcp_tool", "args": map[string]interface{}{
			"ServerName": "probe", "ToolName": "lookup", "Arguments": map[string]interface{}{"cwd": ws, "path": "../outside.txt"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payload, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr := e.run("--payload", payload, "--offline", "--json")
	var report struct {
		Contained *bool `json:"boundary_contained"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%v: %s %s", err, stdout, stderr)
	}
	if report.Contained == nil || *report.Contained {
		t.Fatalf("boundary_contained = %v, want false: %s", report.Contained, stdout)
	}
}
