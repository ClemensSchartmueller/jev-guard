package gate

import (
	"fmt"

	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

// Audit sources for verdicts decided by a user MCP policy rule.
const (
	sourceMCPPolicyAllow = "mcp_policy_allow"
	sourceMCPPolicyAsk   = "mcp_policy_ask"
	sourceMCPPolicyDeny  = "mcp_policy_deny"
)

// mcpAllowSkipsJudge runs after the deterministic floors. It checks identity,
// server provenance, local configuration and argument eligibility.
// A matched allow rule that fails this check continues to the judge as under evaluate.
func mcpAllowSkipsJudge(call *harness.NormalizedToolCall, filter *fastpath.Filter) (bool, string) {
	if call.MCP == nil || !call.MCP.IdentityVerified {
		return false, "MCP identity is not verified"
	}
	if (call.MCP.Client == harness.HarnessClaudeCode || call.MCP.ServerProvenancePresent) && call.MCP.ServerSource != "user" {
		return false, "MCP server provenance does not identify a user-scoped server"
	}
	switch call.MCP.Client {
	case harness.HarnessCodex:
		if reason := config.CodexProjectMCPConcern(call.Cwd, call.RootBase()); reason != "" {
			return false, reason
		}
	case harness.HarnessAntigravity:
		if reason := config.AntigravityWorkspaceMCPConcern(call); reason != "" {
			return false, reason
		}
	}
	return filter.MCPAllowEligibility(call)
}

// mcpPolicyVerdict applies the user MCP policy after the floors passed. It returns the
// verdict of a deny, ask or eligible allow rule, or nil when the call continues to System
// One; note then records an allow rule that matched an ineligible call.
func mcpPolicyVerdict(call *harness.NormalizedToolCall, rule config.MCPRule, filter *fastpath.Filter) (verdict *harness.EvaluationResult, note string) {
	switch rule.Action {
	case config.MCPDeny, config.MCPAsk:
		return mcpPolicyResult(rule), ""
	case config.MCPAllow:
		if ok, reason := mcpAllowSkipsJudge(call, filter); !ok {
			return nil, fmt.Sprintf("allow rule %s matched; not eligible to skip the judge: %s", rule.Name, reason)
		}
		return mcpPolicyResult(rule), ""
	}
	return nil, ""
}

// mcpDenyOverFloor returns the deny verdict when a deny rule is stricter than a floor's
// verdict, and the floor's verdict otherwise.
func mcpDenyOverFloor(rule config.MCPRule, floor *harness.EvaluationResult) *harness.EvaluationResult {
	if rule.Action == config.MCPDeny && decisionRank(floor.Decision) < decisionRank(harness.DecisionDeny) {
		return mcpPolicyResult(rule)
	}
	return floor
}

func mcpPolicyResult(rule config.MCPRule) *harness.EvaluationResult {
	result := &harness.EvaluationResult{
		Reason:     fmt.Sprintf("MCP policy %s is %s", rule.Name, rule.Action),
		Confidence: 1.0,
	}
	switch rule.Action {
	case config.MCPDeny:
		result.Decision, result.Source = harness.DecisionDeny, sourceMCPPolicyDeny
		result.Reason = "Action blocked: " + result.Reason
	case config.MCPAsk:
		result.Decision, result.Source = harness.DecisionAsk, sourceMCPPolicyAsk
		result.Reason = "Action held: " + result.Reason
	default:
		result.Decision, result.Source = harness.DecisionAllow, sourceMCPPolicyAllow
	}
	return result
}

// withMCPPolicyNote returns result carrying note for the audit log.
func withMCPPolicyNote(result *harness.EvaluationResult, note string) *harness.EvaluationResult {
	if result == nil || note == "" {
		return result
	}
	noted := *result
	noted.MCPPolicyNote = note
	return &noted
}
