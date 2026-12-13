package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"jev-guard/pkg/auditlog"
	"jev-guard/pkg/config"
	"jev-guard/pkg/evaluator"
	"jev-guard/pkg/session"
)

const (
	doctorOK   = "[OK]  "
	doctorWarn = "[WARN]"
	doctorFail = "[FAIL]"
)

var doctorAgents = []string{"claude", "codex", "antigravity"}

func (r *Runner) handleDoctor(args []string) (Action, int) {
	offline := false
	for _, arg := range args {
		switch arg {
		case "--offline":
			offline = true
		case "-h", "--help":
			fmt.Fprintln(r.Stdout, "Usage: jev-guard doctor [--offline]")
			return ActionHandled, 0
		default:
			fmt.Fprintf(r.Stderr, "Error: unknown doctor flag %q\n", arg)
			return ActionHandled, 1
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: find current directory: %v\n", err)
		return ActionHandled, 1
	}
	home, _ := userHomeDir()
	return ActionHandled, r.runDoctor(loadConfig(cwd), cwd, home, offline)
}

// runDoctor prints one line per check and returns 1 if any check failed, else 0.
func (r *Runner) runDoctor(cfg *config.Config, cwd, home string, offline bool) int {
	failed := false
	report := func(level, format string, a ...interface{}) {
		if level == doctorFail {
			failed = true
		}
		fmt.Fprintf(r.Stdout, "%s %s\n", level, fmt.Sprintf(format, a...))
	}

	// 1. User config and mode.
	path := cfg.UserConfigPath
	var userDiags, projectDiags []string
	for _, d := range cfg.Diagnostics {
		if strings.HasPrefix(d, "project config") || strings.HasPrefix(d, "trusted project config") {
			projectDiags = append(projectDiags, d)
		} else {
			userDiags = append(userDiags, d)
		}
	}
	switch {
	case path == "":
		report(doctorFail, "User config: %v", config.ErrAccountHomeUnavailable)
	case len(userDiags) > 0:
		report(doctorFail, "User config: %s problem: %s", path, strings.Join(userDiags, "; "))
	default:
		if _, err := os.Stat(path); err != nil {
			report(doctorWarn, "User config: %s not found; using built-in defaults until another jev-guard command creates it", path)
		} else {
			report(doctorOK, "User config: %s loaded", path)
		}
	}
	if len(projectDiags) > 0 {
		report(doctorWarn, "Project config: %s", strings.Join(projectDiags, "; "))
	}
	// Diagnostic only: name approvals recorded under another spelling of this path, and
	// approvals that use the legacy exact-path binding.
	if file := config.FindProjectConfigInDirectory(cwd); file != "" {
		if info, err := inspectProjectConfig(file); err == nil && !info.Trusted {
			for _, hint := range trustAliasHints(info, true) {
				report(doctorWarn, "Project config: %s", hint)
			}
		} else if err == nil {
			if hint := legacyTrustHint(info); hint != "" {
				report(doctorWarn, "Project config: %s", hint)
			}
		}
	}
	if cfg.Mode == "audit" {
		report(doctorWarn, "Mode: audit (decisions are logged but not enforced)")
	} else {
		report(doctorOK, "Mode: %s", cfg.Mode)
	}

	// 2. API key (never printed beyond a short masked prefix).
	if cfg.APIKey == "" {
		report(doctorWarn, "API key: not configured (set TYPESAFE_API_KEY or api_key in user config)")
	} else {
		report(doctorOK, "API key: configured (%s) from %s", maskKey(cfg.APIKey), cfg.Sources["api_key"])
	}

	// 3. Network. The API key is deliberately never sent.
	baseURL := effectiveBaseURL(cfg.BaseURL)
	if offline {
		report(doctorOK, "Network: skipped (--offline)")
	} else {
		c, timeout := r.doctorClient(cfg)
		start := time.Now()
		resp, err := c.Get(baseURL)
		if err != nil {
			report(doctorFail, "Network: %s unreachable within %s: %v", baseURL, timeout, err)
		} else {
			resp.Body.Close()
			report(doctorOK, "Network: %s reachable (HTTP %d, %d ms)", baseURL, resp.StatusCode, time.Since(start).Milliseconds())
		}
	}

	// 4. Model and feature flags.
	model := effectiveValue(cfg.Model, evaluator.DefaultModel)
	level, detail := r.probeModel(cfg, model, baseURL, offline)
	report(level, "Model: %s (%s)%s", model, modelPinning(model), detail)
	report(doctorOK, "Features: fastpath: %t; context awareness: %t", cfg.IsFastpathEnabled(), cfg.IsContextAwarenessEnabled())

	switch source := cfg.Sources["mcp"]; {
	case strings.HasPrefix(source, "safe fallback"):
		report(doctorWarn, "MCP policy: %s; every MCP call asks until the mcp object is fixed", source)
	case source == "user config":
		report(doctorOK, "MCP policy: user config")
	default:
		report(doctorOK, "MCP policy: %s; every MCP call is evaluated", effectiveValue(source, "built-in default"))
	}

	switch source := cfg.Sources["antigravity_transcript_intent"]; {
	case !cfg.IsAntigravityTranscriptIntentEnabled():
		report(doctorOK, "Antigravity transcript intent: off (%s); Codex and Claude Code intent do not depend on it", source)
	case !cfg.IsContextAwarenessEnabled():
		report(doctorWarn, "Antigravity transcript intent: on (%s), but context awareness is off, so no transcript is read; the transcript guard still runs for every agent", source)
	default:
		report(doctorWarn, "Antigravity transcript intent: on (%s); the transcript guard runs for every agent, but an agent with shell access can still forge a transcript, so this trusts your agents not to", source)
	}

	// 5. Workspace.
	if root := doctorGitRoot(cwd); root != "" {
		report(doctorOK, "Workspace: cwd %s, git root %s", cwd, root)
	} else {
		report(doctorWarn, "Workspace: cwd %s, no git root found", cwd)
	}

	if custom, ok := os.LookupEnv("JEV_GUARD_HOME"); ok && custom != "" {
		if dir := session.GetSessionsDir(); dir != "" {
			report(doctorWarn, "Session state: JEV_GUARD_HOME is set to %s but ignored; session state is stored in %s", custom, dir)
		} else {
			report(doctorWarn, "Session state: JEV_GUARD_HOME is ignored; the OS account home is unavailable")
		}
	}

	// 6. Audit log target and directory.
	auditTargetUsable := true
	if cfg.AuditLogPath == "" && cfg.AuditLogOffReason == config.AuditLogOffByMaxBytes {
		// The user turned the log off; that is a choice, not a fault.
		report(doctorOK, "Audit log: off (%s)", cfg.AuditLogOffReason)
	} else if cfg.AuditLogPath == "" && cfg.AuditLogOffReason != "" {
		report(doctorFail, "Audit log: off; %s", cfg.AuditLogOffReason)
	} else if cfg.AuditLogPath == "" {
		report(doctorOK, "Audit log: not configured")
	} else if state, err := auditlog.Inspect(cfg.AuditLogPath); err != nil {
		auditTargetUsable = false
		report(doctorFail, "Audit log: %s not writable: %v", cfg.AuditLogPath, err)
	} else {
		reportLooseMode(report, "Audit log", cfg.AuditLogPath, state, "the next audit write")
		if runtime.GOOS == "windows" && state.Exists {
			report(doctorWarn, "Audit log: append access to %s unverified (Windows ACLs)", cfg.AuditLogPath)
		}
		dir, _ := filepath.Split(cfg.AuditLogPath)
		if dir == "" {
			dir = "."
		}
		ancestor := nearestExistingDir(dir)
		switch err := auditlog.CheckDir(ancestor); {
		case errors.Is(err, auditlog.ErrCreateUnverified):
			report(doctorWarn, "Audit log: creation permission unverified in %s for %s", ancestor, cfg.AuditLogPath)
		case err != nil:
			auditTargetUsable = false
			report(doctorFail, "Audit log: directory for %s not writable: %v", cfg.AuditLogPath, err)
		case ancestor != dir:
			report(doctorOK, "Audit log: directory for %s will be created on first write", cfg.AuditLogPath)
		default:
			report(doctorOK, "Audit log: directory for %s is writable", cfg.AuditLogPath)
		}
	}
	if cfg.AuditLogPath != "" && cfg.AuditLogMaxBytes != 0 {
		// 0 means no audit log at all, not a log without a limit.
		reportAuditLogRotation(cfg, auditTargetUsable, report)
	}

	// 7. Hooks.
	for _, agent := range doctorAgents {
		scopes := []hookScope{{"project", initSettingsPath(agent, "project", cwd, "")}}
		if home != "" {
			if userPath := initSettingsPath(agent, "user", cwd, home); userPath != scopes[0].path {
				scopes = append(scopes, hookScope{"user", userPath})
			}
		}
		found := false
		var checked []string
		var gateScopes []hookScope
		for _, s := range scopes {
			checked = append(checked, s.path)
			entries, status := findHookEntries(s.path, agent, "PreToolUse", "gate")
			switch status {
			case "invalid":
				found = true
				report(doctorFail, "Hooks (%s): %s scope settings %s is not valid JSON", agent, s.name, s.path)
			case "disabled":
				found = true
				report(doctorFail, "Hooks (%s): %s scope integration disabled in %s; run `jev-guard init --agent %s --scope %s`", agent, s.name, s.path, agent, s.name)
			case "found":
				found = true
				gateScopes = append(gateScopes, s)
				level, detail := checkHookLaunch(agent, entries[0], home)
				report(level, "Hooks (%s): PreToolUse registered in %s scope (%s); %s", agent, s.name, s.path, detail)
				if agent == "codex" && slices.ContainsFunc(entries, codexGateLacksFlag) {
					report(doctorWarn, "Hooks (codex): PreToolUse in %s runs jev-guard without %s, so Codex releases that lose exit code 2 may not apply a block; run `%s` and re-approve the hook in /hooks", s.path, CodexHookFlag, initCommand(agent, s.name))
				}
				reportStaleMatcher(report, "Hooks", agent, "PreToolUse", s, entries)
			}
		}
		if len(gateScopes) > 0 {
			reportIntentSource(report, cfg, agent, checked, home, gateScopes[0].name)
			reportTaintHooks(report, cfg, agent, scopes, home, gateScopes[0].name)
		}
		if !found {
			report(doctorWarn, "Hooks (%s): no jev-guard PreToolUse entry in %s; run `jev-guard init --agent %s`", agent, strings.Join(checked, " or "), agent)
		}
	}

	if failed {
		return 1
	}
	return 0
}

// taintEvents are the post-tool events whose jev-guard hook taints a session
// after untrusted tool output, per agent. Codex has none.
var taintEvents = map[string][]string{
	"claude":      {"PostToolUse", "PostToolUseFailure"},
	"antigravity": {"PostToolUse"},
}

// hookScope is a settings file doctor checks: its scope ("project" or
// "user") and path.
type hookScope struct{ name, path string }

// reportTaintHooks checks the hooks that taint a session after untrusted tool
// output, in every scope. A missing or stale hook only warns: the gate still
// works, it just misses some taints. gateScope is the scope whose gate hook
// is registered, where a missing taint hook belongs.
func reportTaintHooks(report func(level, format string, a ...interface{}), cfg *config.Config, agent string, scopes []hookScope, home, gateScope string) {
	events := taintEvents[agent]
	if len(events) == 0 {
		return
	}
	mode := cfg.EffectiveTaintMode()
	if mode == config.TaintModeOff {
		report(doctorOK, "Taint (%s): off (taint_mode or context awareness disabled)", agent)
		return
	}
	var paths []string
	for _, s := range scopes {
		paths = append(paths, s.path)
	}
	var registered []string
	problem := false
	for _, event := range events {
		present := false
		for _, s := range scopes {
			// One read per scope and event: every check below uses these entries.
			entries, status := findHookEntries(s.path, agent, event, "gate")
			if status != "found" || len(entries) == 0 {
				continue
			}
			present = true
			if level, detail := checkHookLaunch(agent, entries[0], home); level != doctorOK {
				report(level, "Taint (%s): %s registered in %s scope (%s); %s", agent, event, s.name, s.path, detail)
				problem = true
			}
			if reportStaleMatcher(report, "Taint", agent, event, s, entries) {
				problem = true
			}
		}
		if !present {
			consequence := "untrusted tool output never taints the session"
			if event == "PostToolUseFailure" {
				consequence = "error output from a failed web or MCP call does not taint the session"
			}
			report(doctorWarn, "Taint (%s): no jev-guard %s entry in %s, so %s (taint_mode %s); run `%s`", agent, event, strings.Join(paths, " or "), consequence, mode, initCommand(agent, gateScope))
			problem = true
			continue
		}
		registered = append(registered, event)
	}
	if !problem {
		report(doctorOK, "Taint (%s): %s registered; taint_mode %s", agent, strings.Join(registered, " and "), mode)
	}
}

// initCommand is the init command that installs agent's hooks in scope.
func initCommand(agent, scope string) string {
	return fmt.Sprintf("jev-guard init --agent %s --scope %s", agent, scope)
}

// reportStaleMatcher checks the matchers of the jev-guard hooks for event in
// one scope, and reports whether it warned. A matcher an earlier version
// installed is stale until init runs again. A matcher set up by hand, which
// init leaves alone, warns when it skips tools this version's matcher
// selects, naming them, and when doctor cannot read it, such as a matcher
// field that is not a string.
func reportStaleMatcher(report func(level, format string, a ...interface{}), label, agent, event string, scope hookScope, entries []hookEntry) bool {
	want := managedMatchers[agent][event]
	reapprove := ""
	if agent == "codex" {
		reapprove = " and re-approve the hook in /hooks"
	}
	warned := false
	for _, entry := range entries {
		if entry.malformedMatcher != "" {
			coverage := malformedMatcherCoverage(agent, event)
			report(doctorWarn, "%s (%s): %s matcher in %s scope (%s) is not a string (%s), so which tools it selects is unknown and its MCP coverage is unverified; init leaves it unchanged. Replace it with the string %q, which selects %s, or remove it to select every tool%s", label, agent, event, scope.name, scope.path, entry.malformedMatcher, want, strings.Join(coverage.alternatives, ", "), reapprove)
			warned = true
			continue
		}
		if entry.matcher == want {
			continue
		}
		coverage := matcherCoverage(agent, event, entry.matcher)
		mcp := ""
		if coverage.missesMCP(agent) {
			mcp = ", and it does not cover MCP calls"
		}
		switch {
		case isShippedMatcher(agent, event, entry.matcher):
			report(doctorWarn, "%s (%s): %s matcher in %s scope (%s) is from an earlier jev-guard version and differs from the one this version installs%s; run `%s`%s", label, agent, event, scope.name, scope.path, mcp, initCommand(agent, scope.name), reapprove)
			warned = true
		case coverage.uncompilable:
			report(doctorWarn, "%s (%s): %s matcher %q in %s scope (%s) was set up by hand, so init leaves it unchanged; its coverage is unverified because doctor reads matchers with Go regular expressions, which cannot compile this one. Check that it selects %s%s", label, agent, event, entry.matcher, scope.name, scope.path, strings.Join(coverage.alternatives, ", "), reapprove)
			warned = true
		case len(coverage.missing) > 0:
			report(doctorWarn, "%s (%s): %s matcher %q in %s scope (%s) was set up by hand, so init leaves it unchanged; it does not select %s, which this version's matcher covers%s. Add them to the matcher%s", label, agent, event, entry.matcher, scope.name, scope.path, strings.Join(coverage.missing, ", "), mcp, reapprove)
			warned = true
		case len(coverage.unverified) > 0:
			kind := "its coverage is unverified"
			if len(coverage.unverifiedMCP(agent)) > 0 {
				kind = "its MCP coverage is unverified"
			}
			report(doctorWarn, "%s (%s): %s matcher %q in %s scope (%s) was set up by hand, so init leaves it unchanged; %s: it selects sample names but neither has %s as a top-level alternative nor selects every tool. Add %s to the matcher%s", label, agent, event, entry.matcher, scope.name, scope.path, kind, strings.Join(coverage.unverified, ", "), strings.Join(coverage.unverified, ", "), reapprove)
			warned = true
		}
	}
	return warned
}

// reportIntentSource says where an agent with a registered gate gets prompt intent.
// Claude Code and Codex need the UserPromptSubmit and Stop hooks, which may live in
// either scope; a missing hook only warns because the gate still works without intent.
func reportIntentSource(report func(level, format string, a ...interface{}), cfg *config.Config, agent string, paths []string, home, gateScope string) {
	if !cfg.IsContextAwarenessEnabled() {
		return
	}
	if agent == "antigravity" {
		return // It has no prompt hooks; its intent is the opt-in reported once for all agents.
	}
	var missing []string
	problem := false
	for _, hook := range []struct{ event, role string }{{"UserPromptSubmit", "ingest"}, {"Stop", "end-turn"}} {
		path, entry, ok := findManagedHook(paths, agent, hook.event, hook.role)
		if !ok {
			missing = append(missing, hook.event)
			continue
		}
		if level, detail := checkHookLaunch(agent, entry, home); level != doctorOK {
			report(level, "Intent (%s): %s registered in %s; %s", agent, hook.event, path, detail)
			problem = true
		}
	}
	if len(missing) > 0 {
		report(doctorWarn, "Intent (%s): no jev-guard %s hook in %s, so prompt intent is not tracked correctly; run `%s`", agent, strings.Join(missing, " or "), strings.Join(paths, " or "), initCommand(agent, gateScope))
		return
	}
	if !problem {
		report(doctorOK, "Intent (%s): UserPromptSubmit and Stop registered", agent)
	}
}

// codexGateLacksFlag reports whether a Codex gate hook starts jev-guard
// without CodexHookFlag on some platform, through command or the Windows
// override. It reads the settings only, so it does not depend on which Codex
// version is installed.
func codexGateLacksFlag(entry hookEntry) bool {
	for _, command := range []string{entry.command, entry.commandWindows} {
		if args, ok := readManagedShellCommand(command); ok && (len(args) != 1 || args[0] != CodexHookFlag) {
			return true
		}
	}
	return false
}

// findManagedHook returns the first settings file, in order, that registers a
// jev-guard hook with role for event, and that hook.
func findManagedHook(paths []string, agent, event, role string) (string, hookEntry, bool) {
	for _, path := range paths {
		if entries, status := findHookEntries(path, agent, event, role); status == "found" {
			return path, entries[0], true
		}
	}
	return "", hookEntry{}, false
}

// checkHookLaunch reports whether a registered jev-guard hook will start, as
// a doctor level and a description that names the binary or the problem.
func checkHookLaunch(agent string, entry hookEntry, home string) (level, detail string) {
	sh, command, ok := hookShellFor(agent, entry)
	if !ok {
		return doctorFail, fmt.Sprintf("it runs in %s, which was not found", sh)
	}
	exe, hint := hookExecutableFor(command, sh, home)
	resolved, ok := resolveHookExecutable(exe, sh)
	switch {
	case !ok && hint != "":
		return doctorFail, fmt.Sprintf("%s would not run %q: %s", sh, command, hint)
	case !ok:
		return doctorFail, fmt.Sprintf("command %q not found or not executable", exe)
	case hookExecForm[agent] && !entry.execForm:
		return doctorWarn, fmt.Sprintf("command %s runs as a shell command, which depends on the shell; run `jev-guard init --agent %s` to start it directly", resolved, agent)
	case agent == "antigravity" && sh == shellCmd && strings.Contains(command, "!"):
		return doctorWarn, fmt.Sprintf("command %q contains \"!\", which cmd.exe rewrites when delayed expansion is enabled; install jev-guard in a path without \"!\" and run `jev-guard init --agent antigravity`", command)
	}
	return doctorOK, "command " + resolved
}

func maskKey(key string) string {
	if len(key) <= 3 {
		return "***"
	}
	return key[:3] + "***"
}

func doctorGitRoot(start string) string {
	curr := filepath.Clean(start)
	for {
		if _, err := os.Lstat(filepath.Join(curr, ".git")); err == nil {
			return curr
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			return ""
		}
		curr = parent
	}
}

// reportLooseMode warns when a file audit logging opens has Unix permissions
// wider than 0600. Doctor does not attempt the mode change.
func reportLooseMode(report func(level, format string, a ...interface{}), label, path string, state auditlog.FileState, when string) {
	if state.LooseMode != 0 {
		report(doctorWarn, "%s: %s has mode %#o; %s will try to restrict it to 0600. Permission repair is unverified and failure prevents writing to this file", label, path, state.LooseMode, when)
	}
}

// reportAuditLogRotation reports the audit log's size limit, where the limit
// comes from, and the current size. With a positive limit it also fails when
// the rotated file or the rotation lock is something rotation refuses to
// touch, such as a link; with no limit Append never touches either. Doctor
// only inspects them: nothing is opened for writing, created or changed.
func reportAuditLogRotation(cfg *config.Config, usable bool, report func(level, format string, a ...interface{})) {
	path := cfg.AuditLogPath
	rotated := auditlog.RotatedPath(path)
	size := "size unknown"
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		size = formatBytes(info.Size())
	} else if errors.Is(err, fs.ErrNotExist) {
		size = "0 B (not created yet)"
	}
	source := effectiveValue(cfg.Sources["audit_log_max_bytes"], "built-in default")
	if cfg.AuditLogMaxBytes < 0 {
		if runtime.GOOS == "windows" && source == "built-in default" {
			report(doctorWarn, "Audit log size: %s, no limit. Windows rotation requires a positive audit_log_max_bytes. Check inherited folder permissions before enabling it.", size)
			return
		}
		report(doctorOK, "Audit log size: %s, no limit (%s sets audit_log_max_bytes to %d); the log is never rotated and grows without bound", size, source, cfg.AuditLogMaxBytes)
		return
	}
	if cfg.AuditLogMaxBytes > 0 && !auditRotationSupported {
		report(doctorWarn, "Audit log size: %s; the %s limit (%s) does not apply: rotation is not supported on this platform, so the log grows without bound", size, formatBytes(cfg.AuditLogMaxBytes), source)
		return
	}
	unverified := false
	// Only a positive limit rotates, so only then does Append touch these.
	if cfg.AuditLogMaxBytes > 0 {
		if err := auditlog.CheckRotationDir(path); err != nil {
			usable = false
			report(doctorFail, "Audit log: rotation directory unavailable: %v", err)
		}
		if state, err := auditlog.InspectRotationSibling(rotated); errors.Is(err, auditlog.ErrInspectionUnverified) {
			unverified = true
			report(doctorWarn, "Audit log: cannot inspect %s by full path: %v", rotated, err)
		} else if err != nil {
			usable = false
			report(doctorFail, "Audit log: rotated file %s is unusable, so the log is never rotated: %v", rotated, err)
		} else {
			reportLooseMode(report, "Audit log", rotated, state, "the next rotation")
		}
		lock := auditlog.LockPath(path)
		if state, err := auditlog.InspectRotationSibling(lock); errors.Is(err, auditlog.ErrInspectionUnverified) {
			unverified = true
			report(doctorWarn, "Audit log: cannot inspect %s by full path: %v", lock, err)
		} else if err != nil {
			usable = false
			report(doctorFail, "Audit log: rotation lock %s is unusable, so the log is never rotated: %v", lock, err)
		} else {
			reportLooseMode(report, "Audit log", lock, state, "the next rotation")
		}
	}
	line := fmt.Sprintf("Audit log size: %s of a %s limit (%s)", size, formatBytes(cfg.AuditLogMaxBytes), source)
	if info, err := os.Lstat(rotated); err == nil && info.Mode().IsRegular() {
		line += fmt.Sprintf(", plus %s in %s", formatBytes(info.Size()), rotated)
	}
	if !usable {
		report(doctorWarn, "%s; rotation unavailable", line)
		return
	}
	if unverified {
		report(doctorWarn, "%s; rotation availability unverified", line)
		return
	}
	if runtime.GOOS == "windows" {
		report(doctorWarn, "%s; rotation target %s; write access to rotation lock %s unverified (Windows ACLs)", line, rotated, auditlog.LockPath(path))
		return
	}
	report(doctorOK, "%s; append checks passed. Rotation target %s. Rename and retention are unverified", line, rotated)
}

// formatBytes renders n in binary units with at most one decimal: 512 B, 1.5 KiB, 25 MiB.
func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	value, suffix := float64(n)/unit, "KiB"
	for _, next := range []string{"MiB", "GiB", "TiB"} {
		if value < unit {
			break
		}
		value, suffix = value/unit, next
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", value), ".0") + " " + suffix
}

// nearestExistingDir returns dir or its closest ancestor that exists.
func nearestExistingDir(dir string) string {
	curr := dir
	for {
		if _, err := os.Stat(curr); !os.IsNotExist(err) {
			return curr
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			return curr
		}
		curr = parent
	}
}

// findHookEntries returns all jev-guard hooks with role (see hookRole) for
// event in a settings file, and a status of "found", "missing" (no file),
// "invalid" (bad JSON), "disabled" or "none" (no such jev-guard hook).
func findHookEntries(path, agent, event, role string) ([]hookEntry, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "missing"
	}
	var root map[string]interface{}
	if json.Unmarshal(data, &root) != nil || root == nil {
		return nil, "invalid"
	}
	key := "hooks"
	if agent == "antigravity" {
		key = "jev-guard"
	}
	section, _ := root[key].(map[string]interface{})
	if agent == "antigravity" && section["enabled"] == false {
		return nil, "disabled"
	}
	var foundEntries []hookEntry
	entries, _ := section[event].([]interface{})
	for _, entry := range entries {
		item, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		hooks, _ := item["hooks"].([]interface{})
		for _, hook := range hooks {
			obj, ok := hook.(map[string]interface{})
			if !ok {
				continue
			}
			args, execForm, ok := readManagedHook(obj, agent)
			if !ok || hookRole(args) != role {
				continue
			}
			found := hookEntry{execForm: execForm}
			found.matcher, found.malformedMatcher = readMatcher(item)
			found.command, _ = obj["command"].(string)
			if !execForm {
				found.shell, _ = obj["shell"].(string)
			}
			if agent == "codex" {
				for _, key := range codexWindowsCommandKeys {
					if found.commandWindows, _ = obj[key].(string); found.commandWindows != "" {
						break
					}
				}
			}
			foundEntries = append(foundEntries, found)
		}
	}
	if len(foundEntries) == 0 {
		return nil, "none"
	}
	return foundEntries, "found"
}

// hookExecutable extracts the first shell word of a hook command. It handles
// concatenated single- and double-quoted segments (as written by
// quoteHookExecutableForOS); backslashes are kept literally so Windows paths survive.
// When home is set, it also expands exactly these POSIX shell forms, so a
// home-relative command such as "$HOME/.jevguard/bin/jev-guard" resolves: $HOME
// and ${HOME} outside single quotes, and a leading unquoted ~ before "/" or the
// end of the word. Other variables and ~user stay literal. It returns "" (not
// resolvable) for an unterminated quote, which the shell rejects, and for an
// unquoted $HOME whose value the shell would split or glob.
func hookExecutable(command, home string) string {
	command = strings.TrimSpace(command)
	var b strings.Builder
	var quote byte
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case quote == '\'':
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case c == '$' && home != "":
			if n := homeVarLen(command[i:]); n > 0 {
				if quote == 0 && strings.ContainsAny(home, " \t\n*?[") {
					return ""
				}
				b.WriteString(home)
				i += n - 1
			} else {
				b.WriteByte(c)
			}
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == ' ' || c == '\t':
			return b.String()
		case c == '~' && i == 0 && home != "" && (len(command) == 1 || command[1] == '/' || command[1] == ' ' || command[1] == '\t'):
			b.WriteString(home)
		default:
			b.WriteByte(c)
		}
	}
	if quote != 0 {
		return ""
	}
	return b.String()
}

// homeVarLen returns the length of a $HOME or ${HOME} reference at the start of
// s, or 0 when s starts with any other variable, such as $HOMEDIR.
func homeVarLen(s string) int {
	if strings.HasPrefix(s, "${HOME}") {
		return len("${HOME}")
	}
	if !strings.HasPrefix(s, "$HOME") {
		return 0
	}
	if rest := s[len("$HOME"):]; rest != "" {
		if c := rest[0]; c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return 0
		}
	}
	return len("$HOME")
}

func resolveExecutable(exe string) (string, bool) {
	if exe == "" {
		return "", false
	}
	if filepath.IsAbs(exe) {
		if info, err := os.Stat(exe); err != nil || !info.Mode().IsRegular() {
			return "", false
		}
		// Windows does not use Unix execute bits; preserve exact absolute paths.
		if runtime.GOOS == "windows" {
			return exe, true
		}
	}
	p, err := exec.LookPath(exe)
	return p, err == nil
}

// defaultDoctorClient probes the network through the same transport the judge
// client uses, so proxy and CA settings from the environment are ignored here
// exactly as they are for real evaluations.
func defaultDoctorClient() *http.Client {
	return &http.Client{Transport: evaluator.NewTransport()}
}

// modelPinning says whether a configured model name is a floating alias, which
// the provider may move to a newer version at any time, or a pinned version.
func modelPinning(model string) string {
	switch model {
	case "jev-latest", "jev-preview":
		return "floating alias"
	}
	return "pinned version"
}

// doctorClient returns the isolated client doctor uses for its network checks:
// it never follows redirects and stops after the configured evaluation timeout.
func (r *Runner) doctorClient(cfg *config.Config) (*http.Client, time.Duration) {
	timeout := time.Duration(effectiveTimeout(cfg.TimeoutMs)) * time.Millisecond
	if cfg.Timeout > 0 {
		timeout = cfg.Timeout
	}
	client := r.HTTPClient
	if client == nil {
		client = defaultDoctorClient()
	}
	c := *client
	c.Timeout = timeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c, timeout
}

// maxModelsResponseBytes caps how much of a /v1/models response doctor reads.
const maxModelsResponseBytes = 1 << 20

// maxListedModels bounds how many available model names a failed check prints.
const maxListedModels = 20

// listedModelPattern bounds the provider-listed model names doctor prints;
// other names are untrusted text and are counted but not shown.
var listedModelPattern = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)

// modelsURL derives the models listing URL from a validated evaluation
// endpoint ending in /v1/systemone. It returns "" when the probe must be skipped.
func modelsURL(baseURL string) string {
	if config.ValidateBaseURL(baseURL) != nil {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	// Work on the escaped path so an encoded prefix such as %2F is kept as sent.
	escaped := u.EscapedPath()
	if !strings.HasSuffix(escaped, "/v1/systemone") {
		return ""
	}
	escaped = strings.TrimSuffix(escaped, "/systemone") + "/models"
	path, err := url.PathUnescape(escaped)
	if err != nil {
		return ""
	}
	u.Path, u.RawPath = path, escaped
	return u.String()
}

// probeModel checks that the configured model is offered by the provider. It
// returns the doctor level and a suffix for the Model line. Error details are
// limited to status codes: response bodies are never printed.
func (r *Runner) probeModel(cfg *config.Config, model, baseURL string, offline bool) (string, string) {
	var target string
	switch {
	case offline:
		return doctorOK, "; availability not checked (--offline)"
	case cfg.APIKey == "":
		return doctorOK, "; availability not checked (no API key)"
	case cfg.BaseURLRejected:
		return doctorOK, "; availability not checked (user config base_url was rejected)"
	default:
		if target = modelsURL(baseURL); target == "" {
			return doctorOK, "; availability not checked (base_url is not a validated /v1/systemone endpoint)"
		}
	}
	// The request goes straight to the transport, so no redirect is followed
	// or parsed: a redirect, malformed or not, is reported by its status.
	client, timeout := r.doctorClient(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return doctorWarn, fmt.Sprintf("; could not check availability at %s", target)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		// Error text can carry server-controlled data, so only a fixed message is printed.
		failure := "request failed"
		if ctx.Err() != nil {
			failure = "timed out"
		}
		return doctorWarn, fmt.Sprintf("; could not check availability at %s: %s", target, failure)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxModelsResponseBytes+1))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return doctorFail, fmt.Sprintf("; %s rejected the API key (HTTP %d)", target, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return doctorWarn, fmt.Sprintf("; could not check availability at %s (HTTP %d)", target, resp.StatusCode)
	case readErr != nil:
		return doctorWarn, fmt.Sprintf("; could not check availability at %s: response could not be read", target)
	case len(body) > maxModelsResponseBytes:
		return doctorWarn, fmt.Sprintf("; could not check availability at %s: response larger than 1 MiB", target)
	}
	listed, ok := parseModelListing(body)
	if !ok {
		return doctorWarn, fmt.Sprintf("; could not check availability at %s: response is not a model list", target)
	}
	var names []string
	hidden := 0
	for _, name := range listed {
		if name == model {
			return doctorOK, "; available at " + target
		}
		if listedModelPattern.MatchString(name) && !strings.Contains(name, cfg.APIKey) && len(names) < maxListedModels {
			names = append(names, name)
		} else {
			hidden++
		}
	}
	if modelPinning(model) == "pinned version" {
		// The provider accepts versioned IDs that its listing omits.
		return doctorWarn, fmt.Sprintf("; not listed by %s; could not verify (the listing may name aliases only)", target)
	}
	available := "none"
	if len(names) > 0 {
		available = strings.Join(names, ", ")
	}
	if hidden > 0 {
		available += fmt.Sprintf(" (and %d more not shown)", hidden)
	}
	return doctorFail, fmt.Sprintf("; not offered by %s; available: %s", target, available)
}

// parseModelListing reads a {"models":[{"name":"..."}]} listing. It reports
// false unless the response has a models array whose entries all carry a
// string name; an explicit empty array is a valid, empty listing.
func parseModelListing(body []byte) ([]string, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil, false
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(top["models"], &entries) != nil || entries == nil {
		return nil, false
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		raw := bytes.TrimSpace(entry["name"])
		var name string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &name) != nil {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

// auditRotationSupported is auditlog.RotationSupported, replaceable in tests.
var auditRotationSupported = auditlog.RotationSupported
