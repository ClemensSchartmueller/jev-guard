package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/pkg/harness"
)

// mcpPolicyEnv loads configuration for MCP hook payloads from a temporary user config.
type mcpPolicyEnv struct {
	t         *testing.T
	root      string
	workspace string
}

func newMCPPolicyEnv(t *testing.T) *mcpPolicyEnv {
	t.Helper()
	clearConfigEnvironment(t)
	root := t.TempDir()
	return &mcpPolicyEnv{t: t, root: root, workspace: filepath.Join(root, "workspace")}
}

func (e *mcpPolicyEnv) userConfigPath() string {
	return filepath.Join(e.root, "user", ".jevguard.json")
}

func (e *mcpPolicyEnv) registryPath() string {
	return filepath.Join(e.root, "user", "trusted-project-configs.json")
}

// load writes the user config and loads configuration for the call, as the hook does.
func (e *mcpPolicyEnv) load(userConfig string, call *harness.NormalizedToolCall) *Config {
	e.t.Helper()
	writeConfig(e.t, e.userConfigPath(), userConfig)
	return loadConfigForCallWithPaths(call, e.userConfigPath(), e.registryPath())
}

func (e *mcpPolicyEnv) parse(expected harness.HarnessType, payload map[string]interface{}) *harness.NormalizedToolCall {
	e.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		e.t.Fatal(err)
	}
	call, _, err := harness.ParseGatePayload(raw, expected)
	if err != nil {
		e.t.Fatal(err)
	}
	if call.MCP == nil {
		e.t.Fatalf("payload %s is not an MCP call", raw)
	}
	return call
}

func (e *mcpPolicyEnv) claude(tool, server string) *harness.NormalizedToolCall {
	payload := map[string]interface{}{
		"session_id": "s", "hook_event_name": "PreToolUse", "cwd": e.workspace,
		"tool_name": tool, "tool_input": map[string]interface{}{},
	}
	if server != "" {
		payload["mcp_server"] = map[string]interface{}{"name": server}
	}
	return e.parse(harness.HarnessClaudeCode, payload)
}

func (e *mcpPolicyEnv) codex(tool string) *harness.NormalizedToolCall {
	return e.parse(harness.HarnessCodex, map[string]interface{}{
		"session_id": "s", "turn_id": "t", "hook_event_name": "PreToolUse", "cwd": e.workspace,
		"tool_name": tool, "tool_input": map[string]interface{}{},
	})
}

func (e *mcpPolicyEnv) antigravity(tool string, args map[string]interface{}) *harness.NormalizedToolCall {
	return e.parse(harness.HarnessAntigravity, map[string]interface{}{
		"conversationId": "s", "hookEventName": "PreToolUse", "cwd": e.workspace,
		"workspacePaths": []string{e.workspace},
		"toolCall":       map[string]interface{}{"id": "c", "name": tool, "args": args},
	})
}

func TestMCPPolicy_ServerAndToolRulesMatchCaseInsensitiveExactNames(t *testing.T) {
	env := newMCPPolicyEnv(t)
	userConfig := `{"mcp": {
		"default": "ask",
		"servers": {
			"GitHub": {"default": "deny", "tools": {"List_Issues": "allow", "create_issue": "evaluate"}},
			"docs": {"tools": {"LIST_RESOURCES": "allow", "read_resource": "ask"}}
		}
	}}`
	cases := []struct {
		name     string
		call     *harness.NormalizedToolCall
		action   MCPAction
		ruleName string
	}{
		{"claude tool rule", env.claude("mcp__github__list_issues", "github"), MCPAllow, "mcp.servers.github.tools.list_issues"},
		{"codex tool rule", env.codex("mcp__GITHUB__LIST_ISSUES"), MCPAllow, "mcp.servers.github.tools.list_issues"},
		{"antigravity tool rule", env.antigravity("call_mcp_tool", map[string]interface{}{"ServerName": "github", "ToolName": "list_issues", "Arguments": map[string]interface{}{}}), MCPAllow, "mcp.servers.github.tools.list_issues"},
		{"tool evaluate", env.codex("mcp__github__create_issue"), MCPEvaluate, "mcp.servers.github.tools.create_issue"},
		{"server default", env.claude("mcp__github__delete_repo", "github"), MCPDeny, "mcp.servers.github.default"},
		{"no prefix or glob matching", env.codex("mcp__github__list_issues_all"), MCPDeny, "mcp.servers.github.default"},
		{"global default", env.codex("mcp__other__list_issues"), MCPAsk, "mcp.default"},
		{"server without default falls back to mcp.default", env.codex("mcp__docs__search"), MCPAsk, "mcp.default"},
		{"antigravity list_resources", env.antigravity("list_resources", map[string]interface{}{"ServerName": "Docs"}), MCPAllow, "mcp.servers.docs.tools.list_resources"},
		{"antigravity read_resource", env.antigravity("read_resource", map[string]interface{}{"ServerName": "docs", "Uri": "docs://a"}), MCPAsk, "mcp.servers.docs.tools.read_resource"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := env.load(userConfig, tc.call)
			if len(cfg.Diagnostics) != 0 {
				t.Fatalf("unexpected diagnostics: %v", cfg.Diagnostics)
			}
			rule := cfg.MCPRule(tc.call.MCP)
			if rule.Action != tc.action || rule.Name != tc.ruleName {
				t.Errorf("rule = %+v, want %s from %s", rule, tc.action, tc.ruleName)
			}
		})
	}
}

func TestMCPPolicy_DefaultsToEvaluateWithoutConfig(t *testing.T) {
	env := newMCPPolicyEnv(t)
	call := env.codex("mcp__github__list_issues")
	cfg := env.load(`{}`, call)
	if rule := cfg.MCPRule(call.MCP); rule.Action != MCPEvaluate || rule.Name != "mcp.default" {
		t.Errorf("rule = %+v, want evaluate from mcp.default", rule)
	}
	if rule := cfg.MCPRule(nil); rule.Action != "" {
		t.Errorf("a built-in tool call matched MCP rule %+v", rule)
	}
}

func TestMCPPolicy_MismatchedKindCanOnlyTightenFallback(t *testing.T) {
	env := newMCPPolicyEnv(t)
	call := env.codex("mcp__probe__read_resource")
	const toolRule = "mcp.servers.probe.tools.read_resource"
	for _, tc := range []struct {
		name, policy string
		want         MCPRule
	}{
		{"deny over server allow", `{"servers":{"probe":{"default":"allow","tools":{"read_resource":"deny"}}}}`, MCPRule{MCPDeny, toolRule}},
		{"ask over global evaluate", `{"servers":{"probe":{"tools":{"read_resource":"ask"}}}}`, MCPRule{MCPAsk, toolRule}},
		{"evaluate over server allow", `{"servers":{"probe":{"default":"allow","tools":{"read_resource":"evaluate"}}}}`, MCPRule{MCPEvaluate, toolRule}},
		{"retain server deny", `{"servers":{"probe":{"default":"deny","tools":{"read_resource":"ask"}}}}`, MCPRule{MCPDeny, "mcp.servers.probe.default"}},
		{"retain global evaluate", `{"servers":{"probe":{"tools":{"read_resource":"allow"}}}}`, MCPRule{MCPEvaluate, "mcp.default"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := env.load(`{"mcp":`+tc.policy+`}`, call)
			if got := cfg.MCPRule(call.MCP); got != tc.want {
				t.Errorf("rule = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestMCPPolicy_DefaultFieldPresence(t *testing.T) {
	env := newMCPPolicyEnv(t)
	call := env.codex("mcp__github__list_issues")
	for _, tc := range []struct {
		name, userConfig     string
		action               MCPAction
		ruleName, diagnostic string
	}{
		{"omitted mcp", `{}`, MCPEvaluate, "mcp.default", ""},
		{"empty mcp object", `{"mcp":{}}`, MCPEvaluate, "mcp.default", ""},
		{"null mcp", `{"mcp":null}`, MCPAsk, "mcp.default", "user config mcp ignored"},
		{"empty global default", `{"mcp":{"default":""}}`, MCPAsk, "mcp.default", "mcp.default"},
		{"null global default", `{"mcp":{"default":null}}`, MCPAsk, "mcp.default", "mcp.default"},
		{"omitted server default", `{"mcp":{"default":"deny","servers":{"github":{}}}}`, MCPDeny, "mcp.default", ""},
		{"empty server default", `{"mcp":{"default":"deny","servers":{"github":{"default":""}}}}`, MCPAsk, "mcp.servers.github.default", "mcp.servers.github.default"},
		{"null server default", `{"mcp":{"default":"deny","servers":{"github":{"default":null}}}}`, MCPAsk, "mcp.servers.github.default", "mcp.servers.github.default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := env.load(tc.userConfig, call)
			if rule := cfg.MCPRule(call.MCP); rule.Action != tc.action || rule.Name != tc.ruleName {
				t.Errorf("rule = %+v, want %s from %s", rule, tc.action, tc.ruleName)
			}
			if tc.diagnostic == "" && len(cfg.Diagnostics) != 0 || tc.diagnostic != "" && !diagnosticsMention(cfg.Diagnostics, tc.diagnostic) {
				t.Errorf("diagnostics = %q, want %q", cfg.Diagnostics, tc.diagnostic)
			}
		})
	}
}

func diagnosticsMention(diagnostics []string, fragment string) bool {
	for _, d := range diagnostics {
		if strings.Contains(d, fragment) {
			return true
		}
	}
	return false
}

func TestMCPPolicy_RejectedAndInvalidActionsFailClosed(t *testing.T) {
	env := newMCPPolicyEnv(t)
	userConfig := `{"mcp": {
		"default": "allow",
		"servers": {
			"github": {"default": "allow", "tools": {"delete_repo": "dney"}}
		},
		"raw_tools": {"mcp__github__list_issues": "allow", "mcp__a___b": "deny"}
	}}`
	cases := []struct {
		name     string
		call     *harness.NormalizedToolCall
		action   MCPAction
		ruleName string
	}{
		{"mcp.default allow is rejected", env.codex("mcp__other__x"), MCPAsk, "mcp.default"},
		{"misspelled tool action does not fall back to the server allow", env.codex("mcp__github__delete_repo"), MCPAsk, "mcp.servers.github.tools.delete_repo"},
		{"raw_tools allow is rejected and only tightens", env.codex("mcp__github__list_issues"), MCPAsk, "mcp.raw_tools.mcp__github__list_issues"},
		{"server allow still applies to other tools", env.claude("mcp__github__get_issue", "github"), MCPAllow, "mcp.servers.github.default"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := env.load(userConfig, tc.call)
			if rule := cfg.MCPRule(tc.call.MCP); rule.Action != tc.action || rule.Name != tc.ruleName {
				t.Errorf("rule = %+v, want %s from %s", rule, tc.action, tc.ruleName)
			}
			for _, fragment := range []string{`mcp.default "allow" rejected`, `mcp.raw_tools.mcp__github__list_issues "allow" rejected`, `mcp.servers.github.tools.delete_repo "dney" ignored`} {
				if !diagnosticsMention(cfg.Diagnostics, fragment) {
					t.Errorf("diagnostics %q do not mention %q", cfg.Diagnostics, fragment)
				}
			}
		})
	}
}

func TestMCPPolicy_UnreadableObjectMakesEveryMCPCallAsk(t *testing.T) {
	env := newMCPPolicyEnv(t)
	call := env.claude("mcp__github__list_issues", "github")
	for name, mcp := range map[string]string{
		"not an object":     `"allow"`,
		"wrong value type":  `{"servers": {"github": {"tools": {"list_issues": true}}}}`,
		"misspelled key":    `{"server": {"github": {"default": "deny"}}}`,
		"servers not a map": `{"servers": ["github"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := env.load(`{"mode": "enforcing", "taint_mode": "enforce", "mcp": `+mcp+`}`, call)
			if rule := cfg.MCPRule(call.MCP); rule.Action != MCPAsk {
				t.Errorf("rule = %+v, want ask", rule)
			}
			if !diagnosticsMention(cfg.Diagnostics, "user config mcp ignored") {
				t.Errorf("diagnostics %q do not report the invalid mcp object", cfg.Diagnostics)
			}
			// The rest of the user config still applies.
			if cfg.EffectiveTaintMode() != TaintModeEnforce || cfg.Sources["taint_mode"] != "user config" {
				t.Errorf("an invalid mcp object discarded the rest of the user config: taint_mode %q", cfg.EffectiveTaintMode())
			}
		})
	}
}

func TestMCPPolicy_NamesDifferingOnlyInCaseKeepTheStrictestAction(t *testing.T) {
	env := newMCPPolicyEnv(t)
	call := env.codex("mcp__github__list_issues")
	cfg := env.load(`{"mcp": {
		"servers": {"GitHub": {"tools": {"list_issues": "allow"}}, "github": {"tools": {"LIST_ISSUES": "deny"}}},
		"raw_tools": {"MCP__GITHUB__LIST_ISSUES": "ask", "mcp__github__list_issues": "deny"}
	}}`, call)
	if rule := cfg.MCPRule(call.MCP); rule.Action != MCPDeny {
		t.Errorf("rule = %+v, want deny", rule)
	}
	if !diagnosticsMention(cfg.Diagnostics, "case-insensitive") {
		t.Errorf("diagnostics %q do not report the duplicate names", cfg.Diagnostics)
	}
}

func TestMCPPolicy_ExactDuplicateKeysKeepTheStrictestRule(t *testing.T) {
	env := newMCPPolicyEnv(t)
	call := env.codex("mcp__github__list_issues")
	for _, tc := range []struct {
		name, userConfig, ruleName, duplicatePath string
	}{
		{"mcp", `{"mcp":{"default":"deny"},"mcp":{"default":"evaluate"}}`, "mcp.default", "mcp"},
		{"global default", `{"mcp":{"default":"deny","default":"evaluate"}}`, "mcp.default", "mcp.default"},
		{"servers", `{"mcp":{"servers":{"github":{"default":"deny"}},"servers":{"github":{"default":"allow"}}}}`, "mcp.servers.github.default", "mcp.servers"},
		{"server", `{"mcp":{"servers":{"github":{"default":"deny"},"github":{"default":"allow"}}}}`, "mcp.servers.github.default", "mcp.servers.github"},
		{"server default", `{"mcp":{"servers":{"github":{"default":"deny","default":"allow"}}}}`, "mcp.servers.github.default", "mcp.servers.github.default"},
		{"tools", `{"mcp":{"servers":{"github":{"tools":{"list_issues":"deny"},"tools":{"list_issues":"allow"}}}}}`, "mcp.servers.github.tools.list_issues", "mcp.servers.github.tools"},
		{"tool", `{"mcp":{"servers":{"github":{"tools":{"list_issues":"deny","list_issues":"allow"}}}}}`, "mcp.servers.github.tools.list_issues", "mcp.servers.github.tools.list_issues"},
		{"raw tools", `{"mcp":{"raw_tools":{"mcp__github__list_issues":"deny"},"raw_tools":{"mcp__github__list_issues":"ask"}}}`, "mcp.raw_tools.mcp__github__list_issues", "mcp.raw_tools"},
		{"raw tool", `{"mcp":{"raw_tools":{"mcp__github__list_issues":"deny","mcp__github__list_issues":"ask"}}}`, "mcp.raw_tools.mcp__github__list_issues", "mcp.raw_tools.mcp__github__list_issues"},
		{"stricter last", `{"mcp":{"default":"evaluate","default":"deny"}}`, "mcp.default", "mcp.default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := env.load(tc.userConfig, call)
			if rule := cfg.MCPRule(call.MCP); rule.Action != MCPDeny || rule.Name != tc.ruleName {
				t.Errorf("rule = %+v, want deny from %s", rule, tc.ruleName)
			}
			if !diagnosticsMention(cfg.Diagnostics, "duplicate key "+tc.duplicatePath+" ") {
				t.Errorf("diagnostics %q do not report the duplicate at %s", cfg.Diagnostics, tc.duplicatePath)
			}
		})
	}
}

func TestMCPPolicy_UnverifiedIdentityNeverMatchesServerRules(t *testing.T) {
	env := newMCPPolicyEnv(t)
	userConfig := `{"mcp": {
		"servers": {"github": {"default": "allow", "tools": {"list_issues": "allow"}}, "a": {"default": "allow"}},
		"raw_tools": {"mcp_github_list_issues": "deny", "MCP__A___B": "ask"}
	}}`
	cases := []struct {
		name     string
		call     *harness.NormalizedToolCall
		action   MCPAction
		ruleName string
	}{
		{"claude without mcp_server", env.claude("mcp__github__list_issues", ""), MCPEvaluate, "mcp.default"},
		{"claude with a mismatched mcp_server", env.claude("mcp__github__list_issues", "other"), MCPEvaluate, "mcp.default"},
		{"codex with extra separators", env.codex("mcp__a___b"), MCPAsk, "mcp.raw_tools.mcp__a___b"},
		{"antigravity eager tool", env.antigravity("mcp_github_list_issues", map[string]interface{}{}), MCPDeny, "mcp.raw_tools.mcp_github_list_issues"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.call.MCP.IdentityVerified {
				t.Fatal("fixture has a verified identity")
			}
			cfg := env.load(userConfig, tc.call)
			if rule := cfg.MCPRule(tc.call.MCP); rule.Action != tc.action || rule.Name != tc.ruleName {
				t.Errorf("rule = %+v, want %s from %s", rule, tc.action, tc.ruleName)
			}
		})
	}
}

func TestMCPPolicy_ProjectConfigCannotSetMCPPolicy(t *testing.T) {
	env := newMCPPolicyEnv(t)
	writeConfig(t, filepath.Join(env.workspace, ".jevguard.json"), `{
		"sensitive_files": [".project-secret"],
		"mcp": {"default": "evaluate", "servers": {"github": {"default": "allow"}}, "raw_tools": {}}
	}`)
	// Trust the project config, so only the mcp key can be the reason it does not apply.
	info, err := inspectProjectConfigIsolated(t, filepath.Join(env.workspace, ".jevguard.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeTrustRegistryFile(t, env.registryPath(), info.TrustRecord)

	call := env.codex("mcp__github__list_issues")
	call.WorkspaceRoots = []string{env.workspace}
	cfg := env.load(`{"mcp": {"servers": {"github": {"default": "deny"}}}}`, call)
	if cfg.ProjectConfig == nil || !cfg.ProjectConfig.Trusted || !containsConfigValue(cfg.SensitiveFiles, ".project-secret") {
		t.Fatalf("trusted project config not applied: %+v", cfg.ProjectConfig)
	}
	if rule := cfg.MCPRule(call.MCP); rule.Action != MCPDeny || rule.Name != "mcp.servers.github.default" {
		t.Errorf("project config changed the user MCP policy: %+v", rule)
	}
	if !containsConfigValue(cfg.ProjectConfig.IgnoredKeys, "mcp") || !diagnosticsMention(cfg.Diagnostics, "ignored unsupported keys: mcp") {
		t.Errorf("project mcp key not reported as ignored: %v / %q", cfg.ProjectConfig.IgnoredKeys, cfg.Diagnostics)
	}

	// Without a user mcp object, the project's allow does not apply either.
	cfg = env.load(`{}`, call)
	if rule := cfg.MCPRule(call.MCP); rule.Action != MCPEvaluate {
		t.Errorf("project config set an MCP rule: %+v", rule)
	}
}
