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
	t.Parallel()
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
	t.Parallel()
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
		{"case-sensitive scope", "User", true},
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

func TestMCPPolicyGate_AllowsRequireExactServerProvenanceWhenPresent(t *testing.T) {
	t.Parallel()
	const userServer = `{"name":"probe","source":"user"}`
	const projectServer = `{"name":"probe","source":"project"}`
	const exactField = `"mcp_server":`
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers":{"probe":{"default":"allow"}}}`
	for _, tc := range []struct {
		name        string
		wireHarness harness.HarnessType
		provenance  string
		judged      bool
	}{
		{"case variant of source key", harness.HarnessClaudeCode, exactField + `{"name":"probe","Source":"user"}`, true},
		{"case variants of source key", harness.HarnessClaudeCode, exactField + `{"name":"probe","source":"user","Source":"user"}`, true},
		{"case variant of name key", harness.HarnessClaudeCode, exactField + `{"Name":"probe","source":"user"}`, true},
		{"duplicate source key", harness.HarnessClaudeCode, exactField + `{"name":"probe","source":"user","source":"user"}`, true},
		{"duplicate name key", harness.HarnessClaudeCode, exactField + `{"name":"probe","name":"probe","source":"user"}`, true},
		{"case variant of envelope key", harness.HarnessClaudeCode, `"MCP_SERVER":` + userServer, true},
		{"duplicate envelope key", harness.HarnessClaudeCode, exactField + userServer + "," + exactField + userServer, true},
		{"case variants of envelope key", harness.HarnessClaudeCode, exactField + userServer + `,"MCP_Server":` + userServer, true},
		{"turn payload with user scope", harness.HarnessCodex, exactField + userServer, false},
		{"turn payload with project scope", harness.HarnessCodex, exactField + projectServer, true},
		{"turn payload with null provenance", harness.HarnessCodex, exactField + "null", true},
		{"Antigravity payload with project scope", harness.HarnessAntigravity, exactField + projectServer, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]interface{}{}
			var payload map[string]interface{}
			switch tc.wireHarness {
			case harness.HarnessCodex:
				payload = g.codexPayload("mcp__probe__lookup", args)
			case harness.HarnessAntigravity:
				payload = g.antigravityPayload("call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": "lookup", "Arguments": args})
			default:
				payload = g.claudePayload("mcp__probe__lookup", "", args)
			}
			data, err := json.Marshal(freshSession(payload, strings.ReplaceAll(t.Name(), "/", "-")))
			if err != nil {
				t.Fatal(err)
			}
			raw := strings.TrimSuffix(string(data), "}") + "," + tc.provenance + "}"
			before := len(g.judgeRequests())
			requireMCPAllowed(t, tc.wireHarness, g.runRaw(harness.HarnessUnknown, []byte(raw)))
			if judged := len(g.judgeRequests()) > before; judged != tc.judged {
				t.Fatalf("reached judge = %t, want %t", judged, tc.judged)
			}
			if tc.judged && tc.wireHarness != harness.HarnessClaudeCode {
				note, _ := g.lastAudit()["mcp_policy"].(string)
				if !strings.Contains(note, "user-scoped") {
					t.Fatalf("audit note %q does not explain the provenance requirement", note)
				}
			}
		})
	}
}

func TestMCPPolicyGate_RepeatedProvenanceKeepsDenyForAnAgreedServerName(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers":{"probe":{"default":"deny"}}}`
	const server = `"mcp_server":{"name":"probe","source":"user"}`
	for _, tc := range []struct{ name, fields string }{
		{"repeated server object", server + "," + server},
		{"repeated server name", `"mcp_server":{"name":"probe","name":"probe","source":"user"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := g.claudePayload("mcp__probe__lookup", "", map[string]interface{}{})
			data, err := json.Marshal(freshSession(payload, strings.ReplaceAll(t.Name(), "/", "-")))
			if err != nil {
				t.Fatal(err)
			}
			raw := strings.TrimSuffix(string(data), "}") + "," + tc.fields + "}"
			requireMCPBlocked(t, harness.HarnessClaudeCode, g.runRaw(harness.HarnessClaudeCode, []byte(raw)), "deny")
			if entry := g.lastAudit(); entry["source"] != sourceMCPPolicyDeny {
				t.Fatalf("audit entry %v, want the server deny", entry)
			}
		})
	}
}

func TestMCPPolicyGate_AntigravityResourceSelectorsOnlyMatchResources(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

func TestMCPPolicyGate_CodexChecksProjectConfigBeforeSkippingJudge(t *testing.T) {
	const serverTable = "[mcp_servers.probe]\n"
	for _, tc := range []struct {
		name, layer, contents, note string
	}{
		{name: "no project config"},
		{name: "unrelated settings", layer: "session", contents: "model = 'example'\n[features]\nexample = true # mcp_servers\n"},
		{name: "above repository", layer: "parent", contents: serverTable},
		{name: "repository root", layer: "repo", contents: serverTable, note: "defines mcp_servers"},
		{name: "session root", layer: "session", contents: serverTable, note: "defines mcp_servers"},
		{name: "intermediate directory", layer: "sub", contents: serverTable, note: "defines mcp_servers"},
		{name: "call directory", layer: "cwd", contents: serverTable, note: "defines mcp_servers"},
		{name: "dotted key", layer: "repo", contents: "mcp_servers.probe.enabled = false\n", note: "defines mcp_servers"},
		{name: "quoted inline table key", layer: "repo", contents: `"mcp_servers" = { probe = { enabled = false } }`, note: "defines mcp_servers"},
		{name: "malformed settings", layer: "repo", contents: "model = [\n", note: "could not verify"},
		{name: "duplicate key", layer: "repo", contents: "model = 'one'\nmodel = 'two'\n", note: "could not verify"},
		{name: "unreadable config", layer: "repo", note: "could not read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newMCPGate(t)
			g.mcpPolicy = `{"servers":{"probe":{"default":"allow"}}}`

			parent := g.workspace
			repo := filepath.Join(parent, "repo")
			sessionDir := filepath.Join(repo, "session")
			sub := filepath.Join(sessionDir, "sub")
			cwd := filepath.Join(sub, "cwd")
			for _, dir := range []string{cwd, filepath.Join(repo, ".git")} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			chdirForTest(t, sessionDir)
			g.workDir = ""
			if tc.layer != "" {
				layers := map[string]string{"parent": parent, "repo": repo, "session": sessionDir, "sub": sub, "cwd": cwd}
				path := filepath.Join(layers[tc.layer], ".codex", "config.toml")
				if tc.contents == "" {
					if err := os.MkdirAll(path, 0o700); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			payload := g.codexPayload("mcp__probe__lookup", map[string]interface{}{})
			payload["cwd"] = cwd
			requireMCPAllowed(t, harness.HarnessCodex, g.runFresh(t, harness.HarnessCodex, payload))
			if judged := len(g.judgeRequests()) == 1; judged != (tc.note != "") {
				t.Fatalf("reached judge = %t, want %t", judged, tc.note != "")
			}
			entry := g.lastAudit()
			note, _ := entry["mcp_policy"].(string)
			if tc.note == "" {
				if entry["source"] != sourceMCPPolicyAllow || note != "" {
					t.Fatalf("audit entry %v, want an eligible policy allow", entry)
				}
			} else if !strings.Contains(note, ".codex/config.toml") || !strings.Contains(note, tc.note) {
				t.Fatalf("audit note %q, want .codex/config.toml and %q", note, tc.note)
			}
		})
	}
}

func TestMCPPolicyGate_AntigravityChecksWorkspaceConfigBeforeSkippingJudge(t *testing.T) {
	t.Parallel()
	const present = "workspace .agents/mcp_config.json exists"
	const unreadable = "could not read workspace .agents/mcp_config.json"
	for _, tc := range []struct {
		name, layer, contents, note string
	}{
		{name: "workspace root", layer: "workspace", contents: `{"mcpServers":{}}`, note: present},
		{name: "subdirectory", layer: "sub", contents: `{"mcpServers":{}}`, note: present},
		{name: "second workspace root", layer: "second", contents: `{"mcpServers":{}}`, note: present},
		{name: "malformed config", layer: "workspace", contents: "{", note: present},
		{name: "unrelated JSON", layer: "workspace", contents: `{"example":true}`, note: present},
		{name: "symlinked agents directory", layer: "workspace", contents: "directory link", note: unreadable},
		{name: "symlinked config", layer: "workspace", contents: "file link", note: unreadable},
		{name: "nonregular config", layer: "workspace", contents: "directory", note: unreadable},
		{name: "unrelated workspace", layer: "unrelated", contents: `{"mcpServers":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newMCPGate(t)
			g.mcpPolicy = `{"servers":{"probe":{"default":"allow"}}}`

			workspace := filepath.Join(g.workspace, "workspace")
			sub := filepath.Join(workspace, "sub")
			cwd := filepath.Join(sub, "cwd")
			second := filepath.Join(g.workspace, "second")
			layers := map[string]string{"workspace": workspace, "sub": sub, "second": second, "unrelated": filepath.Join(g.workspace, "unrelated")}
			agents := filepath.Join(layers[tc.layer], ".agents")
			path := filepath.Join(agents, "mcp_config.json")
			for _, dir := range []string{cwd, second, filepath.Dir(agents)} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.contents == "directory link" {
				if err := os.Symlink(t.TempDir(), agents); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			} else {
				if err := os.Mkdir(agents, 0o700); err != nil {
					t.Fatal(err)
				}
				switch tc.contents {
				case "file link":
					if err := os.Symlink(filepath.Join(agents, "missing.json"), path); err != nil {
						t.Skipf("symlinks unavailable: %v", err)
					}
				case "directory":
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				default:
					if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}

			payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{
				"ServerName": "probe", "ToolName": "lookup", "Arguments": map[string]interface{}{},
			})
			payload["cwd"] = cwd
			payload["workspacePaths"] = []string{workspace, second}
			requireMCPAllowed(t, harness.HarnessAntigravity, g.runFresh(t, harness.HarnessAntigravity, payload))
			entry := g.lastAudit()
			note, _ := entry["mcp_policy"].(string)
			if tc.note == "" {
				if len(g.judgeRequests()) != 0 || entry["source"] != sourceMCPPolicyAllow || note != "" {
					t.Fatalf("audit entry %v, want an eligible policy allow without a judge request", entry)
				}
			} else if len(g.judgeRequests()) != 1 || !strings.Contains(note, tc.note) {
				t.Fatalf("judge requests = %d, audit note = %q, want one request and note containing %q", len(g.judgeRequests()), note, tc.note)
			}
		})
	}
}

func TestMCPPolicyGate_MixedWorkspaceSpellings(t *testing.T) {
	t.Parallel()
	for _, client := range []harness.HarnessType{harness.HarnessCodex, harness.HarnessAntigravity} {
		t.Run(string(client), func(t *testing.T) {
			g := newMCPGate(t)
			g.mcpPolicy = `{"servers":{"probe":{"default":"allow"}}}`
			workspace, err := filepath.EvalSymlinks(g.workspace)
			if err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(t.TempDir(), "workspace")
			if err := os.Symlink(workspace, alias); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if _, err := os.Readlink(alias); err != nil {
				t.Skipf("created symlink could not be read: %v", err)
			}
			payload := g.codexPayload("mcp__probe__lookup", map[string]interface{}{})
			if client == harness.HarnessAntigravity {
				payload = g.antigravityPayload("call_mcp_tool", map[string]interface{}{
					"ServerName": "probe", "ToolName": "lookup", "Arguments": map[string]interface{}{},
				})
				payload["workspacePaths"] = []string{workspace}
			}
			payload["cwd"] = alias
			requireMCPAllowed(t, client, g.runFresh(t, client, payload))
			if entry := g.lastAudit(); len(g.judgeRequests()) != 0 || entry["source"] != sourceMCPPolicyAllow {
				t.Fatalf("audit entry %v, want an eligible policy allow without a judge request", entry)
			}

			// An ancestor in the reported spelling can have a config even when
			// the working directory resolves directly to the workspace root.
			branch := filepath.Join(workspace, "branch")
			configPath, content := filepath.Join(branch, ".codex", "config.toml"), "[mcp_servers.probe]\n"
			wantNote := "defines mcp_servers"
			if client == harness.HarnessAntigravity {
				configPath, content = filepath.Join(branch, ".agents", "mcp_config.json"), `{"mcpServers":{}}`
				wantNote = "mcp_config.json exists"
			}
			if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(branch, "workspace")
			if err := os.Symlink(workspace, link); err != nil {
				t.Fatal(err)
			}
			payload["cwd"] = link
			requireMCPAllowed(t, client, g.runFresh(t, client, payload))
			note, _ := g.lastAudit()["mcp_policy"].(string)
			if len(g.judgeRequests()) != 1 || !strings.Contains(note, wantNote) {
				t.Fatalf("judge requests = %d, audit note = %q, want one request and note containing %q", len(g.judgeRequests()), note, wantNote)
			}
		})
	}
}

func TestMCPPolicyGate_DenyAndAskRulesDecideWithoutJudge(t *testing.T) {
	t.Parallel()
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

func TestMCPPolicyGate_ResourceRulesCanTightenSameNamedCallableTools(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	g.mcpPolicy = `{"servers":{"probe":{"default":"allow","tools":{"read_resource":"deny","List_Resources":"ask"}}}}`
	for _, tc := range []struct {
		tool, source, reply string
		decision            harness.Decision
	}{
		{"read_resource", sourceMCPPolicyDeny, "deny", harness.DecisionDeny},
		{"list_resources", sourceMCPPolicyAsk, "force_ask", harness.DecisionAsk},
	} {
		for _, hc := range g.harnessCasesForTool(tc.tool) {
			t.Run(hc.name+"/"+tc.tool, func(t *testing.T) {
				requireMCPBlocked(t, hc.expected, g.runFresh(t, hc.expected, hc.payload(map[string]interface{}{})), tc.reply)
				if entry := g.lastAudit(); entry["source"] != tc.source || entry["decision"] != string(tc.decision) {
					t.Fatalf("audit entry %v, want %s from %s", entry, tc.decision, tc.source)
				}
			})
		}
	}
	if len(g.judgeRequests()) != 0 {
		t.Fatal("a deny or ask rule sent a callable tool to the judge")
	}
}

// An allow rule does not skip the judge for a call that is not eligible; the audit entry
// records the rule and the reason.
func TestMCPPolicyGate_IneligibleAllowGoesToJudge(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// When anti-tampering denies an MCP call, the MCP policy never runs: --explain says the
// policy was not reached instead of printing an empty rule, and --json omits the fields.
func TestMCPPolicyEval_ExplainsPolicyNotReached(t *testing.T) {
	e := newEvalEnv(t, `{"mcp": {"servers": {"probe": {"default": "allow"}}}}`)
	path := filepath.Join(e.root, "payload.json")
	program, subcommand := "jev-guard", "init"
	data, _ := json.Marshal(map[string]interface{}{
		"session_id": "eval", "hook_event_name": "PreToolUse", "cwd": e.workspace(),
		"tool_name": "mcp__probe__run", "tool_input": map[string]interface{}{"command": program + " " + subcommand},
		"mcp_server": map[string]interface{}{"name": "probe", "source": "user"},
	})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := e.rawReport("--payload", path, "--offline")
	if rep["tampering_denied"] != true {
		t.Fatalf("report %v, want an anti-tampering denial", rep)
	}
	for _, field := range []string{"mcp_policy_rule", "mcp_policy_action", "mcp_policy_note"} {
		if _, ok := rep[field]; ok {
			t.Errorf("report has %s although the MCP policy did not run: %v", field, rep)
		}
	}
	explain := e.mustRun("--payload", path, "--offline", "--explain")
	if !strings.Contains(explain, "mcp policy: not reached (anti-tampering denied the call first)") || strings.Contains(explain, "mcp policy:  = ") {
		t.Fatalf("explain output does not say the MCP policy was not reached:\n%s", explain)
	}

	// A stop intent holds the call as an aborted session before the policy runs too.
	data, _ = json.Marshal(map[string]interface{}{
		"session_id": "eval", "hook_event_name": "PreToolUse", "cwd": e.workspace(),
		"tool_name": "mcp__probe__lookup", "tool_input": map[string]interface{}{"id": "a1"},
		"mcp_server": map[string]interface{}{"name": "probe", "source": "user"},
	})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	explain = e.mustRun("--payload", path, "--offline", "--intent", "don't run this", "--explain")
	if !strings.Contains(explain, "mcp policy: not reached (the session is held as aborted first)") {
		t.Fatalf("explain output does not say the MCP policy was not reached:\n%s", explain)
	}
}
