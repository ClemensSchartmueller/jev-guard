package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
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
		changed, kept, err := installAgentHooksReporting(path, name, exe)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error: %s: %s: %v\n", name, path, err)
			failed = true
			continue
		}
		status := "already configured"
		if changed {
			status = "configured"
			codexChanged = codexChanged || name == "codex"
		}
		fmt.Fprintf(r.Stdout, "%s: %s (%s)\n", name, status, path)
		for _, k := range kept {
			switch {
			case k.coverage.malformed:
				fmt.Fprintf(r.Stdout, "%s: %s matcher in %s is not a string (%s), so init left it unchanged and cannot check which tools it selects, MCP calls included. Replace it with the string %q or remove it to select every tool.\n", name, k.event, path, k.malformed, managedMatchers[name][k.event])
			case k.coverage.uncompilable:
				fmt.Fprintf(r.Stdout, "%s: %s matcher %q in %s was not installed by jev-guard, so init left it unchanged. init cannot check which tools it selects: Go regular expressions cannot compile it. Check that it selects %s.\n", name, k.event, k.matcher, path, strings.Join(k.coverage.alternatives, ", "))
			case len(k.coverage.missing) > 0:
				fmt.Fprintf(r.Stdout, "%s: %s matcher %q in %s was not installed by jev-guard, so init left it unchanged; the matcher this version installs also selects %s. Add them to the matcher to have jev-guard check those tools.\n", name, k.event, k.matcher, path, strings.Join(k.coverage.missing, ", "))
			default:
				fmt.Fprintf(r.Stdout, "%s: %s matcher %q in %s was not installed by jev-guard, so init left it unchanged. init cannot establish that it selects every tool %s stands for: it has no such top-level alternative and does not select every tool. Add %s as an alternative.\n", name, k.event, k.matcher, path, strings.Join(k.coverage.unverified, ", "), strings.Join(k.coverage.unverified, ", "))
			}
		}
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
	changed, _, err := installAgentHooksReporting(path, agent, exe)
	return changed, err
}

// installAgentHooksReporting is installAgentHooks that also returns the
// jev-guard hooks whose hand-set matcher it left unchanged although they skip
// tools this version's matcher selects. On error the file is left as it was.
func installAgentHooksReporting(path, agent, exe string) (bool, []keptMatcher, error) {
	hook := managedHook{agent: agent, exe: exe}
	if strings.ContainsAny(exe, "\r\n\x00") {
		return false, nil, fmt.Errorf("unsafe jev-guard executable path: path contains a control character")
	}
	if !hookExecForm[agent] {
		quoted, err := quoteHookExecutable(agent, exe)
		if err != nil {
			return false, nil, fmt.Errorf("unsafe jev-guard executable path: %v", err)
		}
		hook.quoted = quoted
	}
	root := map[string]interface{}{}
	mode := os.FileMode(0600)
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return false, nil, fmt.Errorf("refusing non-regular settings file %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return false, nil, err
		}
		if root, err = decodeSettingsObject(data); err != nil {
			return false, nil, fmt.Errorf("invalid JSON object at %s: %v", path, err)
		}
		// Keep the owner's read/write and at most read for others: a rewritten
		// file is never group- or world-writable.
		mode = info.Mode().Perm()&0644 | 0600
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, nil, err
	}
	var section map[string]interface{}
	if agent == "antigravity" {
		section, err = childObject(root, "jev-guard")
	} else {
		section, err = childObject(root, "hooks")
	}
	if err != nil {
		return false, nil, err
	}
	changed := false
	var kept []keptMatcher
	if agent == "antigravity" {
		if enabled, present := section["enabled"]; present {
			value, ok := enabled.(bool)
			if !ok {
				return false, nil, fmt.Errorf("jev-guard.enabled must be a JSON boolean")
			}
			if !value {
				section["enabled"] = true
				changed = true
			}
		}
	}
	if agent == "claude" || agent == "codex" {
		c, k, err := ensureHook(section, "UserPromptSubmit", ".*", hook.with("ingest"), nil)
		if err != nil {
			return false, nil, err
		}
		changed = changed || c
		kept = append(kept, k...)
		c, k, err = ensureHook(section, "Stop", "", hook.with("end-turn"), nil)
		if err != nil {
			return false, nil, err
		}
		changed = changed || c
		kept = append(kept, k...)
	}
	switch agent {
	case "claude":
		for _, event := range taintEvents[agent] {
			c, k, err := ensureHook(section, event, managedMatchers[agent][event], hook.with(), nil)
			if err != nil {
				return false, nil, err
			}
			changed = changed || c
			kept = append(kept, k...)
		}
	case "antigravity":
		// The flag keeps any failure reply in Antigravity's protocol.
		for _, event := range taintEvents[agent] {
			c, k, err := ensureHook(section, event, managedMatchers[agent][event], hook.with(AntigravityHookFlag), nil)
			if err != nil {
				return false, nil, err
			}
			changed = changed || c
			kept = append(kept, k...)
		}
		// Antigravity's documented PreInvocation payload does not expose prompt text.
		// Remove the older managed ingest hook instead of installing a hook that
		// always fails validation, while preserving any unrelated user hooks.
		c, err := removeManagedDirectHook(section, "PreInvocation", agent, "ingest")
		if err != nil {
			return false, nil, err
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
	c, k, err := ensureHook(section, "PreToolUse", managedMatchers[agent]["PreToolUse"], hook.with(preToolUse.args...), func(hook map[string]interface{}) bool {
		changed := setPreToolUseTimeout(hook)
		if preToolUse.onFailure != "" && hook["onFailure"] != preToolUse.onFailure {
			hook["onFailure"] = preToolUse.onFailure
			changed = true
		}
		return changed
	})
	if err != nil {
		return false, nil, err
	}
	changed = changed || c
	kept = append(kept, k...)
	if !changed {
		return false, kept, nil
	}
	output, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, nil, err
	}
	output = append(output, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return false, nil, err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".jev-guard-hooks-*")
	if err != nil {
		return false, nil, err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return false, nil, err
	}
	if _, err := temp.Write(output); err != nil {
		temp.Close()
		return false, nil, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return false, nil, err
	}
	if err := temp.Close(); err != nil {
		return false, nil, err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return false, nil, err
	}
	return true, kept, nil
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

// keptMatcher is a jev-guard hook whose matcher init left alone because no
// jev-guard version installed it, with what it selects of the matcher init
// installs.
type keptMatcher struct {
	event, matcher string
	// malformed is the JSON text of a matcher field that is not a string.
	malformed string
	coverage  hookCoverage
}

// ensureHook makes event run hook. It upgrades every jev-guard handler with
// the same role in place, whatever form an older init wrote it in, and adds
// one when there is none. A handler's matcher is replaced only when it is one
// an earlier version installed (see shippedMatchers); a matcher set up by
// hand is kept and returned when init cannot show that it selects every tool
// matcher selects. A handler under an earlier version's matcher is removed
// only when another jev-guard handler under matcher runs for every call it
// ran for (see coverageKey), so the hook does not run twice for one call;
// otherwise it moves to matcher.
func ensureHook(section map[string]interface{}, event, matcher string, hook managedHook, configure func(map[string]interface{}) bool) (bool, []keptMatcher, error) {
	var entries []interface{}
	if value, ok := section[event]; ok {
		var ok bool
		entries, ok = value.([]interface{})
		if !ok {
			return false, nil, fmt.Errorf("%s must be a JSON array", event)
		}
	}
	role := hookRole(hook.args)
	// handlers visits every jev-guard handler with role, in order.
	handlers := func(visit func(at handlerAt, item, obj map[string]interface{}) error) error {
		for e, entry := range entries {
			item, ok := entry.(map[string]interface{})
			if !ok {
				continue
			}
			hooks, _ := item["hooks"].([]interface{})
			for i, h := range hooks {
				obj, ok := h.(map[string]interface{})
				if !ok {
					continue
				}
				if args, _, ok := readManagedHook(obj, hook.agent); ok && hookRole(args) == role {
					if err := visit(handlerAt{e, i}, item, obj); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	isCurrent := func(item map[string]interface{}) bool {
		currentMatcher, isString := item["matcher"].(string)
		_, present := item["matcher"]
		return currentMatcher == matcher && (isString || !present)
	}
	// First check every handler, so that a refusal leaves the file as it was,
	// and note what the handlers already under matcher run for.
	current := map[string]bool{}
	err := handlers(func(_ handlerAt, item, obj map[string]interface{}) error {
		if field, mixed := foreignCommandField(obj, hook.agent); mixed {
			if field == "command" {
				return mixedHandlerError(event, field, "init cannot update it without changing that program")
			}
			// Codex applies the handler's other fields on every platform.
			if changed := sharedFieldChanges(obj, configure); len(changed) > 0 {
				return mixedHandlerError(event, field, fmt.Sprintf("init would change its %s, which also apply to that program", strings.Join(changed, " and ")))
			}
			if m, _ := item["matcher"].(string); !isCurrent(item) && isShippedMatcher(hook.agent, event, m) {
				return mixedHandlerError(event, field, "init would move or remove it together with that program")
			}
		}
		if isCurrent(item) {
			current[coverageKey(obj, hook, configure)] = true
		}
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	changed, found := false, false
	var kept []keptMatcher
	var split []interface{}
	stale := map[handlerAt]bool{}
	err = handlers(func(at handlerAt, item, obj map[string]interface{}) error {
		found = true
		key := coverageKey(obj, hook, configure)
		if configure != nil && configure(obj) {
			changed = true
		}
		if hook.writeTo(obj) {
			changed = true
		}
		currentMatcher, malformed := readMatcher(item)
		switch {
		case isCurrent(item):
			return nil
		case malformed != "":
			// A matcher that is not a string is not an omitted one: what it
			// selects is unknown, so it is kept and reported, never upgraded.
			kept = append(kept, keptMatcher{event: event, malformed: malformed, coverage: malformedMatcherCoverage(hook.agent, event)})
			return nil
		case !isShippedMatcher(hook.agent, event, currentMatcher):
			if coverage := matcherCoverage(hook.agent, event, currentMatcher); !coverage.complete() {
				kept = append(kept, keptMatcher{event: event, matcher: currentMatcher, coverage: coverage})
			}
			return nil
		}
		changed = true
		if current[key] {
			// A handler under matcher already runs for every call this one did.
			stale[at] = true
			return nil
		}
		current[key] = true
		if hooks := item["hooks"].([]interface{}); len(hooks) == 1 {
			setMatcher(item, matcher)
			return nil
		}
		// Keep the shared matcher's behavior for unrelated handlers.
		stale[at] = true
		split = append(split, newHookEntry(matcher, obj))
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	if len(stale) > 0 {
		entries = removeHandlers(entries, stale)
	}
	if len(split) > 0 || len(stale) > 0 {
		entries = append(entries, split...)
		section[event] = entries
	}
	if found {
		return changed, kept, nil
	}
	obj := map[string]interface{}{"type": "command"}
	hook.writeTo(obj)
	if configure != nil {
		configure(obj)
	}
	section[event] = append(entries, newHookEntry(matcher, obj))
	return true, nil, nil
}

// coverageKey describes which calls a jev-guard handler runs for once init
// has upgraded it: every field except those init writes. Two handlers with
// the same key under one matcher run for the same calls, so one of them is
// redundant. Any other difference, such as a Claude Code "if" filter, a
// status message, a failure policy init does not set or a different timeout
// after the upgrade, gives a different key, and both handlers stay.
func coverageKey(obj map[string]interface{}, hook managedHook, configure func(map[string]interface{}) bool) string {
	upgraded := maps.Clone(obj)
	hook.writeTo(upgraded)
	if configure != nil {
		// The key keeps the timeout after the upgrade: configure raises a
		// short one to the minimum and keeps a longer one, which init must
		// not drop by removing its handler.
		configure(upgraded)
	}
	data, err := json.Marshal(upgraded)
	if err != nil {
		// Not expected for decoded JSON; a unique key keeps the handler.
		return fmt.Sprintf("%p", obj)
	}
	return string(data)
}

// sharedFieldChanges names the fields configure would change in a handler,
// such as "timeout" and "onFailure".
func sharedFieldChanges(obj map[string]interface{}, configure func(map[string]interface{}) bool) []string {
	if configure == nil {
		return nil
	}
	upgraded := maps.Clone(obj)
	if !configure(upgraded) {
		return nil
	}
	var changed []string
	for _, key := range slices.Sorted(maps.Keys(upgraded)) {
		if !reflect.DeepEqual(obj[key], upgraded[key]) {
			changed = append(changed, key)
		}
	}
	return changed
}

// mixedHandlerError explains why init refuses a Codex handler that also runs
// another program through field.
func mixedHandlerError(event, field, reason string) error {
	return fmt.Errorf("a %s handler runs jev-guard on one platform and another program through %q on the other; %s, so the file was left unchanged. Move the other program into a handler of its own and run init again", event, field, reason)
}

// handlerAt is the position of a hook handler: its group's index in the
// event's array and its index in the group's "hooks".
type handlerAt struct{ entry, hook int }

// removeHandlers drops the handlers at the positions in remove from entries,
// and a group left with no handlers.
func removeHandlers(entries []interface{}, remove map[handlerAt]bool) []interface{} {
	kept := make([]interface{}, 0, len(entries))
	for e, entry := range entries {
		item, ok := entry.(map[string]interface{})
		if !ok {
			kept = append(kept, entry)
			continue
		}
		hooks, ok := item["hooks"].([]interface{})
		if !ok {
			kept = append(kept, entry)
			continue
		}
		left := make([]interface{}, 0, len(hooks))
		for i, h := range hooks {
			if remove[handlerAt{e, i}] {
				continue
			}
			left = append(left, h)
		}
		if len(left) == len(hooks) {
			kept = append(kept, entry)
			continue
		}
		if len(left) == 0 {
			continue
		}
		item["hooks"] = left
		kept = append(kept, item)
	}
	return kept
}

// newHookEntry builds a command hook group; an empty matcher is omitted (events such as Stop take none).
func newHookEntry(matcher string, hook map[string]interface{}) map[string]interface{} {
	entry := map[string]interface{}{"hooks": []interface{}{hook}}
	setMatcher(entry, matcher)
	return entry
}

func setPreToolUseTimeout(hook map[string]interface{}) bool {
	if seconds, ok := hookNumber(hook["timeout"]); ok && seconds >= preToolUseTimeoutSeconds && math.Trunc(seconds) == seconds {
		return false
	}
	hook["timeout"] = preToolUseTimeoutSeconds
	return true
}

// hookNumber reads a JSON number decoded by decodeSettingsObject.
func hookNumber(value interface{}) (float64, bool) {
	switch v := value.(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	case int:
		return float64(v), true
	}
	return 0, false
}

// decodeSettingsObject decodes a hook settings file into a JSON object whose
// numbers stay json.Number, so a rewrite writes every number init does not
// edit exactly as it was. A file with a duplicated object key is refused:
// clients may read either value, and a rewrite would keep only one.
func decodeSettingsObject(data []byte) (map[string]interface{}, error) {
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var root map[string]interface{}
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	if root == nil {
		return nil, errors.New("the top-level value is not an object")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the top-level object")
	}
	return root, nil
}

// checkDuplicateKeys returns an error naming the first object key that
// appears twice in the same object. Syntax errors are left to the decoder.
func checkDuplicateKeys(data []byte) error {
	type container struct {
		keys      map[string]bool // nil for an array
		expectKey bool
	}
	var stack []*container
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].keys != nil {
			stack[n-1].expectKey = true
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &container{keys: map[string]bool{}, expectKey: true})
			case '[':
				stack = append(stack, &container{})
			default:
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].keys != nil && stack[n-1].expectKey {
				if stack[n-1].keys[t] {
					return fmt.Errorf("duplicate key %q in one object, which clients may read either way; remove one of them and run init again", t)
				}
				stack[n-1].keys[t] = true
				stack[n-1].expectKey = false
				continue
			}
			valueDone()
		default:
			valueDone()
		}
	}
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
