package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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
	default:
		if _, err := os.Stat(path); err != nil {
			report(doctorWarn, "User config: %s not found; using built-in defaults", path)
		} else if len(userDiags) > 0 {
			report(doctorFail, "User config: %s problem: %s", path, strings.Join(userDiags, "; "))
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
	report(doctorOK, "Model: %s; fastpath: %t; context awareness: %t", effectiveValue(cfg.Model, "jev-latest"), cfg.IsFastpathEnabled(), cfg.IsContextAwarenessEnabled())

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
	if cfg.AuditLogPath == "" {
		report(doctorOK, "Audit log: not configured")
	} else if err := checkAuditTargetWritable(cfg.AuditLogPath); err != nil {
		report(doctorFail, "Audit log: %s not writable: %v", cfg.AuditLogPath, err)
	} else {
		dir := filepath.Dir(cfg.AuditLogPath)
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			// Logging creates the directory (MkdirAll), so only the nearest existing ancestor must be writable.
			ancestor := nearestExistingDir(dir)
			if err := checkDirWritable(ancestor); err != nil {
				report(doctorFail, "Audit log: directory for %s does not exist and %s is not writable: %v", cfg.AuditLogPath, ancestor, err)
			} else {
				report(doctorOK, "Audit log: directory for %s will be created on first write", cfg.AuditLogPath)
			}
		} else if err := checkDirWritable(dir); err != nil {
			report(doctorFail, "Audit log: directory for %s not writable: %v", cfg.AuditLogPath, err)
		} else {
			report(doctorOK, "Audit log: directory for %s is writable", cfg.AuditLogPath)
		}
	}

	// 7. Hooks.
	for _, agent := range doctorAgents {
		type hookScope struct{ name, path string }
		scopes := []hookScope{{"project", initSettingsPath(agent, "project", cwd, "")}}
		if home != "" {
			if userPath := initSettingsPath(agent, "user", cwd, home); userPath != scopes[0].path {
				scopes = append(scopes, hookScope{"user", userPath})
			}
		}
		found, registered := false, false
		var checked []string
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
				found, registered = true, true
				level, detail := checkHookLaunch(agent, entries[0], home)
				report(level, "Hooks (%s): PreToolUse registered in %s scope (%s); %s", agent, s.name, s.path, detail)
				if agent == "codex" && slices.ContainsFunc(entries, codexGateLacksFlag) {
					report(doctorWarn, "Hooks (codex): PreToolUse in %s runs jev-guard without %s, so Codex releases that lose exit code 2 may not apply a block; run `jev-guard init --agent codex` and re-approve the hook in /hooks", s.path, CodexHookFlag)
				}
			}
		}
		if registered {
			reportIntentSource(report, cfg, agent, checked, home)
		}
		if !found {
			report(doctorWarn, "Hooks (%s): no jev-guard PreToolUse entry in %s; run `jev-guard init --agent %s`", agent, strings.Join(checked, " or "), agent)
		}
		if agent == "claude" {
			reportPostToolUse(report, cfg, checked, home)
		}
	}

	if failed {
		return 1
	}
	return 0
}

// reportPostToolUse checks the Claude Code PostToolUse hook that taints a
// session after untrusted tool output. A missing hook only warns: the gate
// still works, it just never sees a taint.
func reportPostToolUse(report func(level, format string, a ...interface{}), cfg *config.Config, paths []string, home string) {
	mode := cfg.EffectiveTaintMode()
	if mode == config.TaintModeOff {
		report(doctorOK, "Taint (claude): off (taint_mode or context awareness disabled)")
		return
	}
	if path, entry, ok := findManagedHook(paths, "claude", "PostToolUse", "gate"); ok {
		if level, detail := checkHookLaunch("claude", entry, home); level != doctorOK {
			report(level, "Taint (claude): PostToolUse registered in %s; %s", path, detail)
			return
		}
		report(doctorOK, "Taint (claude): PostToolUse registered in %s; taint_mode %s", path, mode)
		return
	}
	report(doctorWarn, "Taint (claude): no jev-guard PostToolUse entry in %s, so untrusted tool output never taints the session (taint_mode %s); run `jev-guard init --agent claude`", strings.Join(paths, " or "), mode)
}

// reportIntentSource says where an agent with a registered gate gets prompt intent.
// Claude Code and Codex need the UserPromptSubmit and Stop hooks, which may live in
// either scope; a missing hook only warns because the gate still works without intent.
func reportIntentSource(report func(level, format string, a ...interface{}), cfg *config.Config, agent string, paths []string, home string) {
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
		report(doctorWarn, "Intent (%s): no jev-guard %s hook in %s, so prompt intent is not tracked correctly; run `jev-guard init --agent %s`", agent, strings.Join(missing, " or "), strings.Join(paths, " or "), agent)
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

func checkDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".jev-guard-doctor-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// checkAuditTargetWritable opens an existing log the way audit logging does
// (no-follow, regular file, Unix mode clamped to 0600) without creating the
// log or its directory and without writing audit data.
func checkAuditTargetWritable(path string) error {
	f, err := auditlog.OpenExisting(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

// nearestExistingDir returns dir or its closest ancestor that exists.
func nearestExistingDir(dir string) string {
	curr := filepath.Clean(dir)
	for {
		if _, err := os.Stat(curr); err == nil {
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
