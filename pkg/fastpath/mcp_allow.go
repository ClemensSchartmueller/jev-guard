package fastpath

import (
	"strings"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
)

// MCPAllowEligibility reports whether a normalized call has the argument shape
// required for a user allow rule. The caller must enforce the deterministic floors
// separately. An ineligible allow rule leaves the decision to ordinary evaluation.
func (f *Filter) MCPAllowEligibility(call *harness.NormalizedToolCall) (eligible bool, reason string) {
	if call == nil || call.MCP == nil || !call.MCP.IdentityVerified {
		return false, "MCP identity is not verified"
	}
	if call.MCP.ArgumentsUnverified {
		return false, "MCP argument scan is incomplete"
	}
	if reason := call.MCP.ArgumentAllowBlocker(); reason != "" {
		return false, reason
	}
	if reason := f.checkSensitiveMCPStrings(call); reason != "" {
		return false, reason
	}
	if mcpArgumentsNameHookConfig(call) {
		return false, "an MCP argument names a harness hook configuration"
	}

	defer boundary.BeginEvaluation()()
	var hookNames []string
	for _, form := range call.MCP.ArgumentForms {
		if mentionsJevguard(form) {
			return false, "an MCP argument names protected Jev Guard state"
		}
		if !strings.ContainsAny(form, "*?[{") {
			continue
		}
		if patternTargetsJevguard(form) {
			return false, "an MCP argument pattern matches protected Jev Guard state"
		}
		if hookNames == nil {
			var err error
			hookNames, err = hookPatternNames(hookConfigRoots(targetDirs(call)))
			if err != nil {
				return false, "MCP argument patterns could not be verified"
			}
		}
		match, err := hookConfigPattern(form, hookNames)
		if err != nil {
			return false, "MCP argument patterns could not be verified"
		}
		if match {
			return false, "an MCP argument pattern matches a harness hook configuration"
		}
	}
	return true, ""
}
