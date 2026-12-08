package fastpath

import (
	"path"
	"strings"
	"time"

	"jev-guard/internal/shell"
	"jev-guard/pkg/harness"
)

// SourceSelfInvocation identifies deterministic decisions about agent CLI execution.
const SourceSelfInvocation = "fastpath_self_invocation"

// checkSelfInvocation checks executable positions, rather than mentions in operands.
// It shares the shell reader's bounds and nested-payload recognition. It only sees
// agent tool calls; starting the real hook process never goes through this rule.
func checkSelfInvocation(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	return checkSelfInvocationUntil(call, newAntiTamperingDeadline())
}

func checkSelfInvocationUntil(call *harness.NormalizedToolCall, deadline time.Time) *harness.EvaluationResult {
	return (&Evaluation{}).checkSelfInvocationUntil(call, deadline)
}

func (e *Evaluation) checkSelfInvocationUntil(call *harness.NormalizedToolCall, deadline time.Time) *harness.EvaluationResult {
	if call.ToolName == "apply_patch" {
		// Codex applies the patch body itself; no shell runs it, so it invokes no program.
		// The files it names are checked as targets.
		return nil
	}
	r := e.reader()
	r.Deadline = deadline
	var result *harness.EvaluationResult
	unquotedSubstitution := false
	record := func(words []string) {
		decision := guardInvocationDecision(words, r)
		if decision == "" || (result != nil && result.Decision == harness.DecisionDeny) {
			return
		}
		reason := "Agent invocation of the jev-guard CLI requires user approval"
		if decision == harness.DecisionDeny {
			reason = "Agent invocation of state-changing jev-guard CLI commands is prohibited"
		}
		result = &harness.EvaluationResult{Decision: decision, Reason: reason, Source: SourceSelfInvocation, Confidence: 1}
	}
	posixOnlyTool := call.Harness.UsesBash(call.ToolName)
	unquotedSubstitution = r.VisitInvocations(call.Command, 0, posixOnlyTool, record)
	for _, key := range commandArgKeys {
		if text, ok := call.RawArgs[key].(string); ok {
			if text != call.Command {
				unquotedSubstitution = r.VisitInvocations(text, 0, posixOnlyTool, record) || unquotedSubstitution
			}
		} else {
			words := stringValues(call.RawArgs[key])
			size := 0
			for _, word := range words {
				size += len(word)
			}
			if !r.Spend(size, len(words)) {
				continue
			}
			record(words)
			for _, payload := range shell.InvocationPayloads(r, words) {
				if !r.SpendPayload(len(payload)) {
					break
				}
				unquotedSubstitution = r.VisitInvocations(payload, 1, posixOnlyTool, record) || unquotedSubstitution
			}
		}
	}
	if result != nil && result.Decision == harness.DecisionDeny {
		if unquotedSubstitution {
			result.Reason += "; `…` and $(…) execute in unquoted heredocs: quote the delimiter (<<'EOF') to keep their contents literal"
		}
		return result
	}
	if limit := r.Incomplete(); limit != "" {
		return &harness.EvaluationResult{Decision: harness.DecisionAsk, Reason: "Guard CLI invocation could not be verified: " + limit, Source: SourceAntiTamperingLimit, Confidence: 1}
	}
	return result
}

func guardInvocationDecision(words []string, readers ...*shell.Reader) harness.Decision {
	words = shell.UnwrapInvocation(words, readers...)
	if len(words) > 0 {
		name := shell.ProgramName(words[0])
		switch name {
		case "npx", "bunx", "npm", "pnpm", "yarn", "bun":
			words = words[1:]

			for len(words) > 0 {
				if words[0] == "exec" || words[0] == "x" || words[0] == "dlx" {
					words = words[1:]
					continue
				}
				if !strings.HasPrefix(words[0], "-") {
					break
				}
				f := words[0]
				words = words[1:]
				if (f == "-p" || f == "--package") && len(words) > 0 {
					words = words[1:]
				}
			}
			if len(words) == 0 {
				return ""
			}
			pkg := strings.ToLower(words[0])
			if pkg == "@clemensschartmueller/jev-guard" || strings.HasPrefix(pkg, "@clemensschartmueller/jev-guard@") {
				words[0] = "jev-guard"
			}
			if len(words) > 1 && words[1] == "--" {
				words = append(words[:1], words[2:]...)
			}
		case "node":
			words = words[1:]
			for len(words) > 0 && strings.HasPrefix(words[0], "-") {
				words = words[1:]
			}
			if len(words) == 0 || (shell.ProgramName(words[0]) != "jev-guard.js" && shell.ProgramName(words[0]) != "jev-guard") {
				return ""
			}
			words[0] = "jev-guard"
		case "start-process":
			words = words[1:]
			if len(words) > 0 && strings.EqualFold(words[0], "-FilePath") {
				words = words[1:]
			}
			if len(words) > 2 && strings.EqualFold(words[1], "-ArgumentList") {
				words = append(words[:1], words[2:]...)
			}
		case "parallel":
			words = words[1:]
			if len(words) > 1 && words[1] == ":::" {
				words = append(words[:1], words[2:]...)
			}
		}
		if len(words) == 0 {
			return ""
		}
		name = shell.ProgramName(words[0])
		for _, ext := range []string{".cmd", ".bat", ".ps1"} {
			name = strings.TrimSuffix(name, ext)
		}
		match := name == "jev-guard" || isPublishedGuardName(name)
		badPattern := strings.Contains(name, "[:") || strings.Contains(name, "[=") || strings.Contains(name, "[.")
		patterns, _ := expandBraces(name, 64)
		for _, pattern := range patterns {
			for _, target := range []string{"jev-guard", "jev-guard.exe"} {
				ok, err := path.Match(strings.ReplaceAll(pattern, "[!", "[^"), target)
				match = match || ok
				badPattern = badPattern || err != nil
			}
		}
		if !match {
			if badPattern && name != "[" && name != "[[" {
				return harness.DecisionAsk
			}
			return ""
		}
		args := words[1:]
		if len(args) == 0 {
			return harness.DecisionAsk
		}
		switch strings.ToLower(args[0]) {
		case "--version", "-version", "-v", "version", "--help", "-help", "-h", "help":
			return ""
		case "ingest", "end-turn", "end_turn", "clear-intent", "clear_intent", "init":
			return harness.DecisionDeny
		case "cache":
			if len(args) > 1 && strings.EqualFold(args[1], "clear") {
				return harness.DecisionDeny
			}
		case "config":
			if len(args) > 1 && (strings.EqualFold(args[1], "trust") || strings.EqualFold(args[1], "untrust")) {
				return harness.DecisionDeny
			}
		}
		// Unknown commands also require approval, making future CLI additions fail closed.
		return harness.DecisionAsk
	}
	return ""
}

// isPublishedGuardName reports whether a lowercased program name, with its executable
// extension removed, is another name the guard binary ships or installs under: a release
// asset (jev-guard-<os>-<arch>, any architecture) or the Windows 8.3 short name of any of
// them (JEV-GU~1). Other names that merely start with "jev-guard-" are other programs.
func isPublishedGuardName(name string) bool {
	if rest, ok := strings.CutPrefix(name, "jev-guard-"); ok {
		osName, arch, found := strings.Cut(rest, "-")
		return found && (osName == "linux" || osName == "darwin" || osName == "windows") &&
			arch != "" && strings.Trim(arch, "abcdefghijklmnopqrstuvwxyz0123456789_") == ""
	}
	suffix, ok := strings.CutPrefix(name, "jev-gu~")
	if !ok || suffix == "" {
		return false
	}
	return strings.Trim(suffix, "0123456789") == ""
}
