package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"jev-guard/pkg/hookconfig"
)

// AntigravityHookFlag selects the response protocol even if stdin cannot be parsed.
const AntigravityHookFlag = "--antigravity-hook"

// CodexHookFlag selects the Codex response protocol (a JSON deny on exit 0)
// even if stdin cannot be parsed or carries no turn_id.
const CodexHookFlag = "--codex-hook"

const preToolUseTimeoutSeconds = 20

var initAgents = []string{"claude", "codex", "antigravity"}

// managedMatchers are the tool matchers init writes, per agent and event.
// Claude Code and Codex read a matcher with any character beyond letters,
// digits, "_" and "|" as an unanchored regex, so "Write|mcp__.*" would also
// match TodoWrite. Every matcher is anchored the same way so that the names in
// it stay exact; Antigravity does not document anchoring, so it gets the same
// form. Antigravity names MCP calls call_mcp_tool, list_resources,
// read_resource and mcp_<server>_<tool>; Claude Code and Codex name them
// mcp__<server>__<tool>.
var managedMatchers = map[string]map[string]string{
	"claude": {
		"PreToolUse": anchorMatcher("Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS|mcp__.*"),
		// The taint hooks mark the session after untrusted output (web, MCP)
		// enters it; an MCP error result arrives as PostToolUseFailure.
		"PostToolUse":        claudeTaintMatcher,
		"PostToolUseFailure": claudeTaintMatcher,
	},
	"codex": {
		"PreToolUse": anchorMatcher("Bash|exec_command|apply_patch|view_file|read_file|list_dir|mcp__.*"),
	},
	"antigravity": {
		"PreToolUse":  anchorMatcher("run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file|search_web|call_mcp_tool|mcp_.*|list_resources"),
		"PostToolUse": anchorMatcher("call_mcp_tool|mcp_.*|list_resources|read_resource|read_url_content|search_web"),
	},
}

// claudeTaintMatcher selects the Claude Code tools whose output is untrusted
// external content.
var claudeTaintMatcher = anchorMatcher("WebFetch|WebSearch|mcp__.*")

func anchorMatcher(alternatives string) string { return "^(" + alternatives + ")$" }

func (r *Runner) handleInit(args []string) (Action, int) {
	agent, scope := "", "project"
	for i := 0; i < len(args); i++ {
		if value, ok := initFlag(args, &i, "--agent"); ok {
			if value == "" {
				fmt.Fprintln(r.Stderr, "Error: --agent requires a value")
				return ActionHandled, 1
			}
			agent = strings.ToLower(value)
			continue
		}
		if value, ok := initFlag(args, &i, "--scope"); ok {
			scope = strings.ToLower(value)
			continue
		}
		if args[i] == "--help" || args[i] == "-h" {
			fmt.Fprintln(r.Stdout, "Usage: jev-guard init [--agent claude|codex|antigravity|all] [--scope project|user]")
			return ActionHandled, 0
		}
		fmt.Fprintf(r.Stderr, "Error: unknown init option %q\n", args[i])
		return ActionHandled, 1
	}
	if scope != "project" && scope != "user" {
		fmt.Fprintf(r.Stderr, "Error: invalid scope %q (expected project or user)\n", scope)
		return ActionHandled, 1
	}
	if agent != "" && agent != "all" && agent != "claude" && agent != "codex" && agent != "antigravity" {
		fmt.Fprintf(r.Stderr, "Error: invalid agent %q (expected claude, codex, antigravity, or all)\n", agent)
		return ActionHandled, 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: find current directory: %v\n", err)
		return ActionHandled, 1
	}
	home, err := userHomeDir()
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: find home directory: %v\n", err)
		return ActionHandled, 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: find jev-guard executable: %v\n", err)
		return ActionHandled, 1
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: resolve jev-guard executable: %v\n", err)
		return ActionHandled, 1
	}
	// The npm launcher runs init from a private copy beneath the install
	// directory. Hooks must keep using the installed path after cleanup.
	launchDir := filepath.Dir(exe)
	if os.Getenv("JEV_GUARD_NPM_INIT") == "1" && strings.HasPrefix(filepath.Base(launchDir), ".npm-launch-") {
		exe = filepath.Join(filepath.Dir(launchDir), filepath.Base(exe))
	}
	selected := selectInitAgents(agent, scope, cwd, home)
	if agent == "" {
		fmt.Fprintf(r.Stdout, "Detected agents: %s\n", strings.Join(selected, ", "))
	}
	failed, codexChanged := false, false
	for _, name := range selected {
		path := initSettingsPath(name, scope, cwd, home)
		if scope == "project" {
			if err := requireRealProjectDir(filepath.Dir(path)); err != nil {
				fmt.Fprintf(r.Stderr, "Error: %s: %v\n", name, err)
				failed = true
				continue
			}
		}
		changed, err := installAgentHooks(path, name, exe)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error: %s: %v\n", name, err)
			failed = true
			continue
		}
		status := "already configured"
		if changed {
			status = "configured"
			codexChanged = codexChanged || name == "codex"
		}
		fmt.Fprintf(r.Stdout, "%s: %s (%s)\n", name, status, path)
	}
	if codexChanged {
		// Codex runs a new or changed hook only after the user trusts it again.
		fmt.Fprintln(r.Stdout, "Codex: init changed hooks.json. Codex does not run new or changed hooks until you re-approve them in `/hooks`, so the jev-guard gate can be off for Codex until then.")
	}
	if failed {
		return ActionHandled, 1
	}
	fmt.Fprintln(r.Stdout, "Run `jev-guard config show` to check policy and API key status.")
	return ActionHandled, 0
}

func initFlag(args []string, i *int, name string) (string, bool) {
	if args[*i] == name {
		if *i+1 >= len(args) {
			return "", true
		}
		*i++
		return args[*i], true
	}
	if strings.HasPrefix(args[*i], name+"=") {
		return strings.TrimPrefix(args[*i], name+"="), true
	}
	return "", false
}

func selectInitAgents(requested, scope, cwd, home string) []string {
	if requested != "" && requested != "all" {
		return []string{requested}
	}
	if requested == "all" {
		return initAgents
	}
	root := cwd
	if scope == "user" {
		root = home
	}
	var detected []string
	for _, agent := range initAgents {
		path := initSettingsPath(agent, scope, cwd, home)
		if _, err := os.Stat(path); err == nil {
			detected = append(detected, agent)
			continue
		}
		dir := filepath.Dir(path)
		if scope == "project" {
			dir = filepath.Dir(hookconfig.SettingsPath(agent, "project", root, home))
		}
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			detected = append(detected, agent)
		}
	}
	if len(detected) > 0 {
		return detected
	}
	return initAgents
}

// requireRealProjectDir refuses a project harness directory (.claude, .codex,
// .agents inside cwd) that exists as anything but a real directory, so init
// never writes hook files through a symlink or junction planted in the
// project. A missing directory is created later. User-scope directories are
// not checked: dotfile managers commonly symlink them.
func requireRealProjectDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing %s: not a real directory (a symbolic link, junction or file)", dir)
	}
	return nil
}

func initSettingsPath(agent, scope, cwd, home string) string {
	return hookconfig.SettingsPath(agent, scope, cwd, home)
}

// plainWindowsPath matches a drive path that every Windows shell reads as one
// word, unquoted: no spaces, quotes, variables or operators. "~" is allowed
// because 8.3 short names use it, and only a leading "~" means home.
var plainWindowsPath = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9._~\\-]+$`)

// quoteHookExecutable writes exe as the first word of a shell-form hook
// command for agent's shell.
func quoteHookExecutable(agent, exe string) (string, error) {
	return quoteHookExecutableForOS(agent, exe, runtime.GOOS, shortPath)
}

// quoteHookExecutableForOS is quoteHookExecutable for goos, with short
// returning a path's 8.3 short form ("" when it has none).
//
//   - macOS and Linux: POSIX single quotes, read the same by every sh.
//   - Windows: a plain path is written unquoted, which PowerShell and cmd.exe
//     both run. Otherwise its directory's 8.3 short form, when the volume keeps
//     one and the result is plain. Only the directory is shortened, so the file
//     is still named jev-guard.exe and a later init or doctor recognizes it.
//   - Windows, Codex, any other path: Codex runs hooks in PowerShell (cmd.exe
//     only when no PowerShell is installed), so the path follows PowerShell's
//     call operator as a single-quoted string.
//   - Windows, Antigravity, any other path: Antigravity runs hooks as
//     cmd /s /c "<command>", setting the command line itself, so cmd.exe gets
//     the command unchanged and the path is double-quoted. A path with a
//     character cmd.exe could still expand, or a quote, is rejected.
//     The unquoted and short forms come first because they need no quoting.
func quoteHookExecutableForOS(agent, exe, goos string, short func(string) string) (string, error) {
	if strings.ContainsAny(exe, "\r\n\x00") {
		return "", fmt.Errorf("path contains a control character")
	}
	if goos != "windows" {
		return "'" + strings.ReplaceAll(exe, "'", `'"'"'`) + "'", nil
	}
	if plainWindowsPath.MatchString(exe) {
		return exe, nil
	}
	if i := strings.LastIndexByte(exe, '\\'); i > 0 {
		if dir := short(exe[:i]); dir != "" {
			if s := strings.TrimRight(dir, `\`) + exe[i:]; plainWindowsPath.MatchString(s) {
				return s, nil
			}
		}
	}
	if agent == "codex" {
		// PowerShell also ends a single-quoted string at typographic quotes.
		if strings.ContainsAny(exe, "\u2018\u2019\u201a\u201b") {
			return "", fmt.Errorf("Windows path contains a typographic quote")
		}
		return "& '" + strings.ReplaceAll(exe, "'", "''") + "'", nil
	}
	// cmd.exe expands these inside double quotes.
	if strings.ContainsAny(exe, "%!$`^") || strings.Contains(exe, `"`) {
		return "", fmt.Errorf("Windows path contains a shell expansion character")
	}
	return `"` + exe + `"`, nil
}

// installAgentHooks registers jev-guard (at exe) in an agent's settings file,
// in exec form or as a shell string per hookExecForm.
func installAgentHooks(path, agent, exe string) (bool, error) {
	hook := managedHook{agent: agent, exe: exe}
	if strings.ContainsAny(exe, "\r\n\x00") {
		return false, fmt.Errorf("unsafe jev-guard executable path: path contains a control character")
	}
	if !hookExecForm[agent] {
		quoted, err := quoteHookExecutable(agent, exe)
		if err != nil {
			return false, fmt.Errorf("unsafe jev-guard executable path: %v", err)
		}
		hook.quoted = quoted
	}
	root := map[string]interface{}{}
	mode := os.FileMode(0600)
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("refusing non-regular settings file %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		if err := json.Unmarshal(data, &root); err != nil || root == nil {
			return false, fmt.Errorf("invalid JSON object at %s: %v", path, err)
		}
		// Keep the owner's read/write and at most read for others: a rewritten
		// file is never group- or world-writable.
		mode = info.Mode().Perm()&0644 | 0600
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	var section map[string]interface{}
	if agent == "antigravity" {
		section, err = childObject(root, "jev-guard")
	} else {
		section, err = childObject(root, "hooks")
	}
	if err != nil {
		return false, err
	}
	changed := false
	if agent == "antigravity" {
		if enabled, present := section["enabled"]; present {
			value, ok := enabled.(bool)
			if !ok {
				return false, fmt.Errorf("jev-guard.enabled must be a JSON boolean")
			}
			if !value {
				section["enabled"] = true
				changed = true
			}
		}
	}
	if agent == "claude" || agent == "codex" {
		c, err := ensureHook(section, "UserPromptSubmit", ".*", hook.with("ingest"), nil)
		if err != nil {
			return false, err
		}
		changed = changed || c
		c, err = ensureHook(section, "Stop", "", hook.with("end-turn"), nil)
		if err != nil {
			return false, err
		}
		changed = changed || c
	}
	switch agent {
	case "claude":
		for _, event := range taintEvents[agent] {
			c, err := ensureHook(section, event, managedMatchers[agent][event], hook.with(), nil)
			if err != nil {
				return false, err
			}
			changed = changed || c
		}
	case "antigravity":
		// The flag keeps any failure reply in Antigravity's protocol.
		for _, event := range taintEvents[agent] {
			c, err := ensureHook(section, event, managedMatchers[agent][event], hook.with(AntigravityHookFlag), nil)
			if err != nil {
				return false, err
			}
			changed = changed || c
		}
		// Antigravity's documented PreInvocation payload does not expose prompt text.
		// Remove the older managed ingest hook instead of installing a hook that
		// always fails validation, while preserving any unrelated user hooks.
		c, err := removeManagedDirectHook(section, "PreInvocation", agent, "ingest")
		if err != nil {
			return false, err
		}
		changed = changed || c
	}
	preToolUse := map[string]struct {
		onFailure string
		args      []string
	}{
		"claude":      {onFailure: "block"},
		"codex":       {onFailure: "block", args: []string{CodexHookFlag}},
		"antigravity": {args: []string{AntigravityHookFlag}},
	}[agent]
	c, err := ensureHook(section, "PreToolUse", managedMatchers[agent]["PreToolUse"], hook.with(preToolUse.args...), func(hook map[string]interface{}) bool {
		changed := setPreToolUseTimeout(hook)
		if preToolUse.onFailure != "" && hook["onFailure"] != preToolUse.onFailure {
			hook["onFailure"] = preToolUse.onFailure
			changed = true
		}
		return changed
	})
	if err != nil {
		return false, err
	}
	changed = changed || c
	if !changed {
		return false, nil
	}
	output, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	output = append(output, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return false, err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".jev-guard-hooks-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return false, err
	}
	if _, err := temp.Write(output); err != nil {
		temp.Close()
		return false, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return false, err
	}
	if err := temp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return false, err
	}
	return true, nil
}

func childObject(root map[string]interface{}, key string) (map[string]interface{}, error) {
	if value, ok := root[key]; ok {
		child, ok := value.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("%s must be a JSON object", key)
		}
		return child, nil
	}
	child := map[string]interface{}{}
	root[key] = child
	return child, nil
}

// ensureHook makes event run hook. It upgrades every jev-guard handler with
// the same role in place, whatever form an older init wrote it in, and adds
// one when there is none.
func ensureHook(section map[string]interface{}, event, matcher string, hook managedHook, configure func(map[string]interface{}) bool) (bool, error) {
	var entries []interface{}
	if value, ok := section[event]; ok {
		var ok bool
		entries, ok = value.([]interface{})
		if !ok {
			return false, fmt.Errorf("%s must be a JSON array", event)
		}
	}
	role := hookRole(hook.args)
	changed, found := false, false
	var split []interface{}
	for _, entry := range entries {
		item, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		hooks, ok := item["hooks"].([]interface{})
		if !ok {
			continue
		}
		for index := 0; index < len(hooks); index++ {
			obj, ok := hooks[index].(map[string]interface{})
			if !ok {
				continue
			}
			if args, _, ok := readManagedHook(obj, hook.agent); !ok || hookRole(args) != role {
				continue
			}
			found = true
			if configure != nil && configure(obj) {
				changed = true
			}
			if hook.writeTo(obj) {
				changed = true
			}
			if currentMatcher, _ := item["matcher"].(string); currentMatcher == matcher {
				continue
			}
			changed = true
			if len(hooks) == 1 {
				setMatcher(item, matcher)
				continue
			}
			// Keep the shared matcher's behavior for unrelated handlers.
			hooks = append(hooks[:index:index], hooks[index+1:]...)
			item["hooks"] = hooks
			index--
			split = append(split, newHookEntry(matcher, obj))
		}
	}
	if len(split) > 0 {
		entries = append(entries, split...)
		section[event] = entries
	}
	if found {
		return changed, nil
	}
	obj := map[string]interface{}{"type": "command"}
	hook.writeTo(obj)
	if configure != nil {
		configure(obj)
	}
	section[event] = append(entries, newHookEntry(matcher, obj))
	return true, nil
}

// newHookEntry builds a command hook group; an empty matcher is omitted (events such as Stop take none).
func newHookEntry(matcher string, hook map[string]interface{}) map[string]interface{} {
	entry := map[string]interface{}{"hooks": []interface{}{hook}}
	setMatcher(entry, matcher)
	return entry
}

func setPreToolUseTimeout(hook map[string]interface{}) bool {
	if seconds, ok := hook["timeout"].(float64); ok && seconds >= preToolUseTimeoutSeconds && math.Trunc(seconds) == seconds {
		return false
	}
	hook["timeout"] = preToolUseTimeoutSeconds
	return true
}

func setMatcher(item map[string]interface{}, matcher string) {
	if matcher == "" {
		delete(item, "matcher")
		return
	}
	item["matcher"] = matcher
}

// removeManagedDirectHook drops the direct jev-guard handlers with role from event.
func removeManagedDirectHook(section map[string]interface{}, event, agent, role string) (bool, error) {
	value, exists := section[event]
	if !exists {
		return false, nil
	}
	entries, ok := value.([]interface{})
	if !ok {
		return false, fmt.Errorf("%s must be a JSON array", event)
	}
	kept := make([]interface{}, 0, len(entries))
	removed := false
	for _, entry := range entries {
		item, ok := entry.(map[string]interface{})
		if ok {
			if args, _, ok := readManagedHook(item, agent); ok && hookRole(args) == role {
				removed = true
				continue
			}
		}
		kept = append(kept, entry)
	}
	if !removed {
		return false, nil
	}
	if len(kept) == 0 {
		delete(section, event)
	} else {
		section[event] = kept
	}
	return true, nil
}
