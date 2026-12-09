package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

// lastAudit returns the newest audit entry.
func (g *mcpGate) lastAudit() map[string]interface{} {
	g.t.Helper()
	entries := g.auditEntries()
	return entries[len(entries)-1]
}

// runFresh runs the payload under its own session, so earlier tests' prompts and taint do
// not apply.
func (g *mcpGate) runFresh(t *testing.T, expected harness.HarnessType, payload map[string]interface{}) mcpGateResult {
	t.Helper()
	return g.run(expected, freshSession(payload, strings.ReplaceAll(t.Name(), "/", "-")))
}

// An allow rule for a trusted server allows an eligible call without the judge, in each
// harness's wire shape.
func TestMCPPolicyGate_AllowRuleAllowsEligibleCallWithoutJudge(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers": {"Probe": {"tools": {"LOOKUP": "allow"}}}}`
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			before := len(g.judgeRequests())
			requireMCPAllowed(t, hc.expected, g.runFresh(t, hc.expected, hc.payload(map[string]interface{}{"owner": "octo-org", "repo": "hello-world"})))
			if len(g.judgeRequests()) != before {
				t.Fatal("an eligible call under an allow rule reached the judge")
			}
			entry := g.lastAudit()
			if entry["source"] != sourceMCPPolicyAllow || entry["decision"] != string(harness.DecisionAllow) {
				t.Fatalf("audit entry %v, want an allow from %s", entry, sourceMCPPolicyAllow)
			}
			if entry["mcp_server"] != "probe" || entry["mcp_tool"] != "lookup" {
				t.Fatalf("audit entry %v does not name the server and tool", entry)
			}
			if !strings.Contains(entry["reason"].(string), "mcp.servers.probe.tools.lookup") {
				t.Fatalf("audit reason %q does not name the rule", entry["reason"])
			}
		})
	}
}

func TestMCPPolicyGate_ClaudeAllowRequiresUserProvenance(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers":{"probe":{"tools":{"lookup":"allow"}}}}`
	for _, tc := range []struct {
		name   string
		source interface{}
		judged bool
	}{
		{"user", "user", false},
		{"project", "project", true},
		{"local", "local", true},
		{"dynamic", "dynamic", true},
		{"unknown", "future-scope", true},
		{"missing", nil, true},
		{"malformed", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := g.claudePayload("mcp__probe__lookup", "probe", map[string]interface{}{"id": "a1"})
			server := map[string]interface{}{"name": "probe"}
			if tc.source != nil {
				server["source"] = tc.source
			}
			payload["mcp_server"] = server
			before := len(g.judgeRequests())
			requireMCPAllowed(t, harness.HarnessClaudeCode, g.runFresh(t, harness.HarnessClaudeCode, payload))
			judged := len(g.judgeRequests()) > before
			if judged != tc.judged {
				t.Fatalf("reached judge = %t, want %t", judged, tc.judged)
			}
			if tc.judged {
				note, _ := g.lastAudit()["mcp_policy"].(string)
				if !strings.Contains(note, "user-scoped") {
					t.Fatalf("audit note %q does not explain the provenance requirement", note)
				}
			}
		})
	}
}

func TestMCPPolicyGate_AntigravityResourceSelectorsOnlyMatchResources(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers":{"probe":{"tools":{"list_resources":"allow","read_resource":"allow","lookup":"allow"}}}}`
	for _, tc := range []struct {
		name, tool string
		args       map[string]interface{}
		judged     bool
	}{
		{"list resources", "list_resources", map[string]interface{}{"ServerName": "probe"}, false},
		{"read resource", "read_resource", map[string]interface{}{"ServerName": "probe", "Uri": "https://docs.example.com/guide"}, false},
		{"callable list_resources", "call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": "list_resources", "Arguments": map[string]interface{}{}}, true},
		{"callable read_resource", "call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": "read_resource", "Arguments": map[string]interface{}{}}, true},
		{"callable lookup", "call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": "lookup", "Arguments": map[string]interface{}{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(g.judgeRequests())
			requireMCPAllowed(t, harness.HarnessAntigravity, g.runFresh(t, harness.HarnessAntigravity, g.antigravityPayload(tc.tool, tc.args)))
			judged := len(g.judgeRequests()) > before
			if judged != tc.judged {
				t.Fatalf("reached judge = %t, want %t", judged, tc.judged)
			}
		})
	}
}

func TestMCPPolicyGate_ClaudeAndCodexAllowRequireAnArgumentObject(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers":{"probe":{"default":"allow"}}}`
	for _, hc := range g.harnessCases()[:2] {
		for _, tc := range []struct {
			name   string
			input  map[string]interface{}
			omit   bool
			judged bool
		}{
			{"omitted", nil, true, true},
			{"null", nil, false, true},
			{"empty object", map[string]interface{}{}, false, false},
		} {
			t.Run(hc.name+"/"+tc.name, func(t *testing.T) {
				payload := hc.payload(tc.input)
				if tc.omit {
					delete(payload, "tool_input")
				}
				before := len(g.judgeRequests())
				requireMCPAllowed(t, hc.expected, g.runFresh(t, hc.expected, payload))
				judged := len(g.judgeRequests()) > before
				if judged != tc.judged {
					t.Fatalf("reached judge = %t, want %t", judged, tc.judged)
				}
				if tc.judged {
					note, _ := g.lastAudit()["mcp_policy"].(string)
					if !strings.Contains(note, "arguments are not an object") {
						t.Fatalf("audit note %q does not explain the argument requirement", note)
					}
				}
			})
		}
	}
}

func TestMCPPolicyGate_DenyAndAskRulesDecideWithoutJudge(t *testing.T) {
	for _, tc := range []struct {
		policy, source string
		decision       harness.Decision
		antigravity    string
	}{
		{`{"servers": {"probe": {"tools": {"lookup": "deny"}}}}`, sourceMCPPolicyDeny, harness.DecisionDeny, "deny"},
		{`{"servers": {"probe": {"default": "ask"}}}`, sourceMCPPolicyAsk, harness.DecisionAsk, "force_ask"},
		{`{"default": "deny"}`, sourceMCPPolicyDeny, harness.DecisionDeny, "deny"},
		{`{"raw_tools": {"mcp__probe__lookup": "ask", "call_mcp_tool": "ask"}}`, sourceMCPPolicyAsk, harness.DecisionAsk, "force_ask"},
	} {
		g := newMCPGate(t)
		g.mcpPolicy = tc.policy
		for _, hc := range g.harnessCases() {
			t.Run(tc.source+"/"+hc.name, func(t *testing.T) {
				requireMCPBlocked(t, hc.expected, g.runFresh(t, hc.expected, hc.payload(map[string]interface{}{"id": "a1"})), tc.antigravity)
				if len(g.judgeRequests()) != 0 {
					t.Fatal("a deny or ask rule sent the call to the judge")
				}
				if entry := g.lastAudit(); entry["source"] != tc.source || entry["decision"] != string(tc.decision) {
					t.Fatalf("audit entry %v, want %s from %s", entry, tc.decision, tc.source)
				}
			})
		}
	}
}

// An allow rule does not skip the judge for a call that is not eligible; the audit entry
// records the rule and the reason.
func TestMCPPolicyGate_IneligibleAllowGoesToJudge(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers": {"probe": {"default": "allow"}}}`
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			before := len(g.judgeRequests())
			// A plain in-workspace path passes every floor but is not plain text.
			requireMCPAllowed(t, hc.expected, g.runFresh(t, hc.expected, hc.payload(map[string]interface{}{"path": "notes/a.txt"})))
			if len(g.judgeRequests()) != before+1 {
				t.Fatal("an ineligible call under an allow rule did not reach the judge")
			}
			entry := g.lastAudit()
			if source, _ := entry["source"].(string); strings.HasPrefix(source, "mcp_policy") {
				t.Fatalf("audit source %q, want the judge's policy", source)
			}
			note, _ := entry["mcp_policy"].(string)
			if !strings.Contains(note, "mcp.servers.probe.default") || !strings.Contains(note, "not eligible") {
				t.Fatalf("audit mcp_policy %q does not record the ineligible allow rule", note)
			}
		})
	}
}

// A call whose identity is not verified never matches a server allow rule: it goes to the
// judge, or a raw tool rule decides it.
func TestMCPPolicyGate_UnverifiedIdentityNeverAllowedByRule(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers": {"probe": {"default": "allow"}, "a": {"default": "allow"}}, "raw_tools": {"mcp_probe_lookup": "deny"}}`
	unverified := []struct {
		name     string
		expected harness.HarnessType
		payload  map[string]interface{}
		judged   bool
	}{
		{"claude without mcp_server", harness.HarnessClaudeCode, g.claudePayload("mcp__probe__lookup", "", map[string]interface{}{"id": "a1"}), true},
		{"codex with extra separators", harness.HarnessCodex, g.codexPayload("mcp__a___b", map[string]interface{}{"id": "a1"}), true},
		{"antigravity eager", harness.HarnessAntigravity, g.antigravityPayload("mcp_probe_lookup", map[string]interface{}{"id": "a1"}), false},
	}
	for _, tc := range unverified {
		t.Run(tc.name, func(t *testing.T) {
			before := len(g.judgeRequests())
			got := g.runFresh(t, tc.expected, tc.payload)
			source := g.lastAudit()["source"]
			if tc.judged {
				requireMCPAllowed(t, tc.expected, got)
				if len(g.judgeRequests()) != before+1 || source == sourceMCPPolicyAllow {
					t.Fatalf("unverified call was not sent to the judge (source %v)", source)
				}
				if note, _ := g.lastAudit()["mcp_policy"].(string); note != "" {
					t.Fatalf("unverified call matched an MCP rule: %q", note)
				}
				return
			}
			requireMCPBlocked(t, tc.expected, got, "deny")
			if source != sourceMCPPolicyDeny {
				t.Fatalf("source = %v, want %s", source, sourceMCPPolicyDeny)
			}
		})
	}
}

// The deterministic floors run before an allow rule; a deny rule outranks a floor's ask.
func TestMCPPolicyGate_FloorsRunBeforeAllowRules(t *testing.T) {
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers": {"probe": {"default": "allow", "tools": {"remove": "deny"}}}}`
	outside := t.TempDir()
	cases := []struct {
		name, tool, source string
		args               map[string]interface{}
		decision           harness.Decision
	}{
		{"sensitive file", "lookup", "fastpath_sensitive", map[string]interface{}{"path": ".env"}, harness.DecisionAsk},
		{"outside the workspace", "lookup", "", map[string]interface{}{"path": filepath.Join(outside, "notes.txt")}, harness.DecisionAsk},
		{"guard state", "lookup", "", map[string]interface{}{"path": filepath.Join(session.GetJevguardDir(), "config")}, harness.DecisionDeny},
		{"deny rule over a sensitive-file ask", "remove", sourceMCPPolicyDeny, map[string]interface{}{"path": ".env"}, harness.DecisionDeny},
	}
	for _, tc := range cases {
		for _, hc := range []harnessCase{
			{"claude", harness.HarnessClaudeCode, func(args map[string]interface{}) map[string]interface{} {
				return g.claudePayload("mcp__probe__"+tc.tool, "probe", args)
			}},
			{"codex", harness.HarnessCodex, func(args map[string]interface{}) map[string]interface{} {
				return g.codexPayload("mcp__probe__"+tc.tool, args)
			}},
			{"antigravity", harness.HarnessAntigravity, func(args map[string]interface{}) map[string]interface{} {
				return g.antigravityPayload("call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": tc.tool, "Arguments": args})
			}},
		} {
			t.Run(tc.name+"/"+hc.name, func(t *testing.T) {
				want := "force_ask"
				if tc.decision == harness.DecisionDeny {
					want = "deny"
				}
				requireMCPBlocked(t, hc.expected, g.runFresh(t, hc.expected, hc.payload(tc.args)), want)
				entry := g.lastAudit()
				if entry["decision"] != string(tc.decision) || entry["source"] == sourceMCPPolicyAllow || tc.source != "" && entry["source"] != tc.source {
					t.Fatalf("audit entry %v, want %s from %q", entry, tc.decision, tc.source)
				}
			})
		}
	}
	if len(g.judgeRequests()) != 0 {
		t.Fatal("a floor result reached the judge")
	}
}

// Every MCP call is egress: in enforce mode a tainted session asks even when an allow rule
// matches an eligible call.
func TestMCPPolicyGate_TaintEscalatesAllowRule(t *testing.T) {
	g := newMCPGate(t)
	g.taintMode = config.TaintModeEnforce
	g.mcpPolicy = `{"servers": {"probe": {"tools": {"lookup": "allow"}}}}`
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			payload := freshSession(hc.payload(map[string]interface{}{"id": "a1"}), "taint-"+hc.name)
			sessionID, _ := payload["session_id"].(string)
			if sessionID == "" {
				sessionID, _ = payload["conversationId"].(string)
			}
			if err := session.MarkTainted(sessionID, "WebFetch", time.Now()); err != nil {
				t.Fatal(err)
			}
			requireMCPBlocked(t, hc.expected, g.run(hc.expected, payload), "force_ask")
			entry := g.lastAudit()
			if entry["source"] != sourceSessionTainted || !strings.Contains(entry["taint"].(string), sourceMCPPolicyAllow) {
				t.Fatalf("audit entry %v, want %s overriding %s", entry, sourceSessionTainted, sourceMCPPolicyAllow)
			}
		})
	}
	if len(g.judgeRequests()) != 0 {
		t.Fatal("tainted allow-rule call reached the judge")
	}
}

// Audit mode records what a deny rule would do without blocking.
func TestMCPPolicyGate_AuditModeRecordsDenyRule(t *testing.T) {
	g := newMCPGate(t)
	g.mode = "audit"
	g.mcpPolicy = `{"servers": {"probe": {"default": "deny"}}}`
	hc := g.harnessCases()[1]
	requireMCPAllowed(t, hc.expected, g.runFresh(t, hc.expected, hc.payload(map[string]interface{}{"id": "a1"})))
	entry := g.lastAudit()
	if entry["source"] != sourceMCPPolicyDeny || !strings.HasPrefix(entry["reason"].(string), "[AUDIT-MODE: deny]") {
		t.Fatalf("audit entry %v, want an audit-mode record of the deny rule", entry)
	}
}

// eval reports the user MCP policy rule and an allow rule that did not decide the call.
func TestMCPPolicyEval_ReportsRule(t *testing.T) {
	e := newEvalEnv(t, `{"mcp": {"servers": {"probe": {"default": "allow"}}}}`)
	ws := e.workspace()
	payload := func(args map[string]interface{}) string {
		path := filepath.Join(e.root, "payload.json")
		data, _ := json.Marshal(map[string]interface{}{
			"session_id": "eval", "hook_event_name": "PreToolUse", "cwd": ws,
			"tool_name": "mcp__probe__lookup", "tool_input": args, "mcp_server": map[string]interface{}{"name": "probe", "source": "user"},
		})
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	rep := e.rawReport("--payload", payload(map[string]interface{}{"id": "a1"}), "--offline")
	if rep["source"] != sourceMCPPolicyAllow || rep["mcp_policy_rule"] != "mcp.servers.probe.default" || rep["mcp_policy_action"] != "allow" {
		t.Fatalf("report %v, want an allow from mcp.servers.probe.default", rep)
	}

	rep = e.rawReport("--payload", payload(map[string]interface{}{"path": "notes/a.txt"}), "--offline")
	note, _ := rep["mcp_policy_note"].(string)
	if rep["decision"] != nil || rep["would_send_to_typesafe"] != true || !strings.Contains(note, "not eligible") {
		t.Fatalf("report %v, want the ineligible allow rule sent to the judge with a note", rep)
	}
	explain := e.mustRun("--payload", payload(map[string]interface{}{"path": "notes/a.txt"}), "--offline", "--explain")
	if !strings.Contains(explain, "mcp policy: mcp.servers.probe.default = allow") || !strings.Contains(explain, "not eligible") {
		t.Fatalf("explain output does not show the MCP policy:\n%s", explain)
	}
}

func TestMCPPolicyEval_PreservesFloorWhenDenyRuleOverrides(t *testing.T) {
	e := newEvalEnv(t, `{
		"fastpath_enabled":false,
		"sensitive_files":["private-notes.txt"],
		"mcp":{"servers":{"probe":{"tools":{"lookup":"deny"}}}}
	}`)
	payload := filepath.Join(e.root, "payload.json")
	raw := `{"hook_event_name":"PreToolUse","cwd":` + jsonString(e.workspace()) +
		`,"tool_name":"mcp__probe__lookup","mcp_server":{"name":"probe","source":"user"},"tool_input":{"path":"private-notes.txt"}}`
	if err := os.WriteFile(payload, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := e.report("--payload", payload, "--offline")
	requireVerdict(t, rep, harness.DecisionDeny, sourceMCPPolicyDeny)
	const rule = "mcp.servers.probe.tools.lookup"
	if rep.MCPPolicyRule != rule || rep.MCPPolicyAction != "deny" || !strings.Contains(rep.Reason, rule) {
		t.Errorf("final policy rule or reason missing from report: %+v", rep)
	}
	if !rep.FastpathRan || rep.FastpathDecision != "ask" || !strings.Contains(rep.FastpathReason, "private-notes.txt") {
		t.Errorf("fastpath reported %q (%s), want the sensitive-file ask", rep.FastpathDecision, rep.FastpathReason)
	}
	explain := e.mustRun("--payload", payload, "--offline", "--explain")
	if !strings.Contains(explain, "verdict: ask - Access to sensitive file") ||
		!strings.Contains(explain, "DENY: Action blocked: MCP policy "+rule+" is deny") {
		t.Errorf("explain output does not show both the floor and final policy verdict:\n%s", explain)
	}
}
