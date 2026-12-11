package fastpath

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/hookconfig"
)

// SourceHookConfig identifies changes requiring human approval even when the
// optional fast path is disabled or the user intent appears to authorize them.
const SourceHookConfig = "fastpath_hook_config"

func checkHookConfigChanges(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	return newScopedEvaluation().checkHookConfigChanges(call)
}

func (e *Evaluation) checkHookConfigChanges(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	switch strings.ToLower(call.ToolName) {
	case "webfetch", "websearch", "web_fetch", "web_search", "readurlcontent", "search_web":
		return nil
	}
	if isSafeReadTool(call) {
		return nil
	}
	if mcpArgumentsNameHookConfig(call) {
		return hookConfigAsk()
	}
	dirs := callWorkingDirs(call)
	if len(dirs) == 0 {
		if cwd, err := os.Getwd(); err == nil {
			dirs = []string{cwd}
		}
	}
	if len(dirs) == 0 {
		dirs = []string{""}
	}
	targets := append(call.Targets(), hookConfigPathArgs(call.RawArgs)...)
	for _, text := range append(allStrings(call.RawArgs), call.Command) {
		if len(text) <= shell.MaxCommandBytes {
			targets = append(targets, harness.PatchFileTargets(text)...)
		}
	}
	reader := e.reader()
	var commands []string
	commands = append(commands, call.Command)
	for _, raw := range commandArgValues(call) {
		if command, ok := raw.(string); ok {
			commands = append(commands, command)
		} else {
			// An argument list is read as the shell text that runs exactly those words, and an
			// interpreter's inline script in it is read from the list itself.
			words := stringValues(raw)
			commands = append(commands, harness.QuoteArgv(words))
			commands = append(commands, reader.CommandPayloads(words)...)
			targets = append(targets, hookArgvLiteralTargets(words, reader)...)
		}
	}
	bash := call.Harness.UsesBash(call.ToolName)
	powerShell := call.Harness == harness.HarnessClaudeCode && strings.EqualFold(call.ToolName, "PowerShell")
	seenCommands := map[string]bool{}
	for _, command := range commands {
		if command == "" || seenCommands[command] {
			continue
		}
		seenCommands[command] = true
		// Codex and Antigravity may run a command through PowerShell on Windows, and an MCP
		// server may run it through any shell: read it both ways.
		if call.Harness != harness.HarnessClaudeCode || call.MCP != nil {
			targets = append(targets, hookCommandTargetsMode(command, dirs, reader, 0, false, false, true)...)
			targets = append(targets, hookCommandTargetsMode(command, dirs, reader, 0, false, true, false)...)
		} else {
			targets = append(targets, hookCommandTargetsMode(command, dirs, reader, 0, false, powerShell, bash)...)
		}
	}
	if reader.Incomplete() != "" {
		return hookConfigLimit()
	}
	roots := hookConfigRoots(dirs)
	if len(roots) > 128 {
		return hookConfigLimit()
	}
	var names []string
	namesRead := false
	seenPatterns := map[string]bool{}
	for _, target := range targets {
		if strings.Contains(target, "\x00u") {
			raw, directories, windows := hookTargetMode(target)
			match, err := hookUnknownTarget(raw, directories, windows, e.Scope)
			if err != nil {
				return hookConfigLimit()
			}
			if match {
				return hookConfigAsk()
			}
			continue
		}
		key := target
		target, directoryOps, windows := hookTargetMode(target)
		// A server may move or remove whatever an MCP argument names, directories included.
		directoryOps = directoryOps || call.MCP != nil
		if !strings.ContainsAny(target, "*?[{") || seenPatterns[key] {
			continue
		}
		seenPatterns[key] = true
		if !namesRead {
			var err error
			names, err = hookPatternNames(roots, e.Scope)
			if err != nil {
				return hookConfigLimit()
			}
			namesRead = true
		}
		match, err := hookConfigPatternMode(target, names, directoryOps, windows, e.Scope)
		if err != nil {
			return hookConfigLimit()
		}
		if match {
			return hookConfigAsk()
		}
	}
	var protectedPaths []string
	protectedRead := false
	for _, raw := range targets {
		target, directoryOps, _ := hookTargetMode(raw)
		directoryOps = directoryOps || call.MCP != nil
		// A pattern was matched above. An MCP argument is not expanded by a shell, so it is
		// also the literal name of a file, which may be an alias.
		if strings.ContainsAny(target, "*?[{") && call.MCP == nil {
			continue
		}
		// An MCP target is a local path even when it looks like a URI (see scanMCPArguments).
		if call.MCP == nil && isURL(target) {
			continue
		}
		var variants []string
		if call.MCP == nil {
			variants = pathVariants(target)
		} else {
			// The mode prefix is internal; check the spelling as written and with
			// separators normalized, each also with "~" expanded.
			for _, spelling := range uniqueStrings(hookTargetLiteral(raw), target) {
				variants = append(variants, spelling)
				if home := expandHome(spelling); home != spelling {
					variants = append(variants, home)
				}
			}
		}
		for _, variant := range variants {
			if len(variant) > maxPathLikeBytes {
				continue
			}
			for _, dir := range dirs {
				candidate := expandVariables(variant, dir)
				if candidate == "" {
					continue
				}
				candidate = boundary.JoinPath(dir, candidate)
				// Check both spellings: replacing a symlink changes the named config,
				// while writing through an alias changes its resolved destination.
				if hookConfigName(candidate, directoryOps) {
					return hookConfigAsk()
				}
				resolved, err := e.Paths.CanonicalizePath(candidate)
				if err != nil {
					if errors.Is(err, boundary.ErrOSNameTooLong) {
						continue
					}
					if errors.Is(err, boundary.ErrResolutionLimit) {
						return boundaryLimitResult("Hook configuration target could not be verified: ", err)
					}
					continue // not a usable path (often a shell flag or literal argument)
				}
				if hookConfigName(resolved, directoryOps) {
					return hookConfigAsk()
				}
				// Resolve the known destinations once to catch configs that are
				// themselves symlinks, as well as aliases pointing at configs.
				if !protectedRead {
					protectedRead = true
					missingDirs := make(map[string]bool)
					for _, root := range roots {
						for _, file := range hookconfig.Files() {
							relative := file.Project
							if root.user {
								relative = file.User
							}
							if root.env != "" {
								if file.Agent != root.env {
									continue
								}
								relative = filepath.Base(file.User)
							}
							configPath := filepath.Join(root.path, filepath.FromSlash(relative))
							if !root.user && root.env == "" && boundary.ResolvePathLength(configPath) <= boundary.MaxResolvePathLength() {
								dir := filepath.Dir(configPath)
								missing, checked := missingDirs[dir]
								if !checked {
									_, statErr := os.Lstat(dir)
									missing = os.IsNotExist(statErr)
									missingDirs[dir] = missing
								}
								// Missing project harness directories have no file aliases.
								// Their unresolved names are covered by hookConfigName.
								if missing {
									continue
								}
							}
							protected, err := e.Paths.CanonicalizePath(configPath)
							if err == nil {
								protectedPaths = append(protectedPaths, protected)
							}
							if errors.Is(err, boundary.ErrResolutionLimit) {
								return boundaryLimitResult("Hook configuration could not be verified: ", err)
							}
						}
					}
				}
				for _, protected := range protectedPaths {
					if sameHookConfigPath(protected, resolved) {
						return hookConfigAsk()
					}
				}
			}
		}
	}
	return nil
}

// mcpArgumentsNameHookConfig reports whether any string in an MCP call's arguments, at any
// depth and with file URIs decoded, names a harness hook configuration file. The arguments
// go to a server that may read any of them as a path, so each is matched as written.
func mcpArgumentsNameHookConfig(call *harness.NormalizedToolCall) bool {
	if call.MCP == nil {
		return false
	}
	for _, form := range call.MCP.ArgumentForms {
		// A harness directory counts too: moving or removing it changes the hooks.
		if hookConfigName(form, true) {
			return true
		}
	}
	return false
}

func hookConfigAsk() *harness.EvaluationResult {
	return &harness.EvaluationResult{Decision: harness.DecisionAsk, Reason: "Changes to harness hook configuration require human approval", Source: SourceHookConfig, Confidence: 1.0}
}

func hookConfigName(name string, directories bool) bool {
	// Case-folding on Linux is intentional: conservatively protect alternate spellings.
	// Separators are normalized before cleaning, so "." and ".." segments between
	// backslashes are removed as well.
	// Trailing dots and spaces are removed per component, as Windows does.
	name = "/" + strings.ToLower(path.Clean(boundary.TrimComponentSuffixes(normalizePathSeparators(name))))
	for _, file := range hookconfig.Files() {
		for _, relative := range []string{file.Project, file.User} {
			// Renaming or deleting the containing harness directory also removes
			// its hook configuration. Do not match unrelated descendants.
			for relative != "." {
				if strings.HasSuffix(name, "/"+relative) {
					return true
				}
				if !directories {
					break
				}
				relative = filepath.ToSlash(filepath.Dir(relative))
			}
		}
	}
	for _, root := range hookConfigRoots(nil) {
		if root.env == "" {
			continue
		}
		for _, file := range hookconfig.Files() {
			if file.Agent == root.env && strings.TrimLeft(name, "/") == strings.TrimLeft(strings.ToLower(normalizePathSeparators(filepath.Join(root.path, filepath.Base(file.User)))), "/") {
				return true
			}
		}
		if directories && strings.HasSuffix(name, "/"+strings.ToLower(normalizePathSeparators(root.path))) {
			return true
		}
	}
	return false
}

type hookConfigRoot struct {
	path string
	user bool
	env  string
}

func hookConfigRoots(dirs []string) []hookConfigRoot {
	var roots []hookConfigRoot
	for variable, agent := range map[string]string{"CODEX_HOME": "codex", "CLAUDE_CONFIG_DIR": "claude"} {
		if dir := os.Getenv(variable); dir != "" {
			roots = append(roots, hookConfigRoot{path: dir, env: agent})
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, hookConfigRoot{path: home, user: true})
	}
	for _, dir := range dirs {
		for dir != "" && dir != "." {
			roots = append(roots, hookConfigRoot{path: dir})
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return roots
}

func hookConfigLimit() *harness.EvaluationResult {
	return &harness.EvaluationResult{Decision: harness.DecisionAsk, Source: SourceAntiTamperingLimit, Reason: "Hook configuration analysis work budget exhausted", Confidence: 1}
}

// Build and deduplicate parents once, rather than walking every ancestor for every pattern.
func hookPatternNames(roots []hookConfigRoot, scope *boundary.Scope) ([]string, error) {
	seen := map[string]bool{}
	add := func(name string) error {
		for name != "." && name != "/" && !seen[name] {
			if err := scope.ChargeWork(len(name) + 1); err != nil {
				return err
			}
			seen[name] = true
			name = path.Dir(name)
		}
		return nil
	}
	for _, root := range roots {
		for _, file := range hookconfig.Files() {
			if file.ExactOnly {
				continue
			}
			relative := file.Project
			if root.user {
				relative = file.User
			}
			if root.env != "" {
				if root.env != file.Agent {
					continue
				}
				relative = filepath.Base(file.User)
			}
			for _, name := range []string{relative, normalizePathSeparators(filepath.Join(root.path, relative))} {
				if err := add(strings.ToLower(name)); err != nil {
					return nil, err
				}
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	return names, nil
}

// Target metadata keeps shell dialect and directory mutation separate from path text.
// hookTargetLiteral returns a target without its mode prefix and with its separators as written.
func hookTargetLiteral(target string) string {
	for strings.HasPrefix(target, "\x00") && len(target) > 1 {
		target = target[2:]
	}
	return target
}

func uniqueStrings(values ...string) []string {
	var out []string
	for _, value := range values {
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func hookTargetMode(target string) (string, bool, bool) {
	directories, windows := false, false
	for strings.HasPrefix(target, "\x00") && len(target) > 1 {
		switch target[1] {
		case 'd':
			directories = true
		case 'w':
			windows = true
		}
		target = target[2:]
	}
	return normalizePathSeparators(target), directories, windows
}

func hookGlob(pattern, name string, windows bool) bool {
	p, n := strings.Split(pattern, "/"), strings.Split(name, "/")
	if len(p) != len(n) {
		return false
	}
	for i := range p {
		if !windows && strings.HasPrefix(n[i], ".") && !strings.HasPrefix(p[i], ".") {
			return false
		}
		// Bracket expressions are read as Bash and ripgrep read them; one the check cannot read
		// exactly is matched as any one character (see globMatch).
		if match, _ := globMatch(p[i], n[i]); !match {
			return false
		}
	}
	return true
}

func hookConfigPatternMode(pattern string, names []string, directories, windows bool, scope *boundary.Scope) (bool, error) {
	alternatives, ok := expandBraces(strings.ToLower(expandBraceSequences(expandPatternVariables(pattern))), maxPatternExpansions)
	if !ok {
		return false, boundary.ErrWorkBudgetExhausted
	}
	var basenames []string
	for _, file := range hookconfig.Files() {
		if file.ExactOnly {
			continue
		}
		for _, relative := range []string{file.Project, file.User} {
			basenames = append(basenames, path.Base(relative))
			if directories {
				for parent := path.Dir(relative); parent != "."; parent = path.Dir(parent) {
					basenames = append(basenames, path.Base(parent))
				}
			}
		}
	}

	for _, root := range hookConfigRoots(nil) {
		if root.env != "" && directories {
			basenames = append(basenames, path.Base(root.path))
		}
	}
	for _, alternative := range alternatives {
		alternative = path.Clean(boundary.TrimComponentSuffixes(hookExpandPath(alternative, "")))
		last := path.Base(alternative)
		possible := false
		for _, name := range basenames {
			if hookGlob(last, name, windows) {
				possible = true
				break
			}
		}
		if !possible {
			continue
		}
		for _, name := range names {
			if strings.Count(alternative, "/") != strings.Count(name, "/") || !hookConfigName(name, directories) {
				continue
			}
			if err := scope.ChargeWork((len(alternative) + 1) * (len(name) + 1)); err != nil {
				return false, err
			}
			if hookGlob(alternative, name, windows) {
				return true, nil
			}
		}
	}
	return false, nil
}

// MultiEdit and similar tools may carry a list of edits with nested path keys.
func hookConfigPathArgs(raw interface{}) []string {
	var paths []string
	switch value := raw.(type) {
	case map[string]interface{}:
		for _, key := range harness.PathArgKeys {
			paths = append(paths, stringValues(value[key])...)
		}
		for _, nested := range value {
			paths = append(paths, hookConfigPathArgs(nested)...)
		}
	case []interface{}:
		for _, nested := range value {
			paths = append(paths, hookConfigPathArgs(nested)...)
		}
	}
	return paths
}

func sameHookConfigPath(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// With an unknown cwd only relative targets use basename fallback. Absolute
// targets continue through the exact path policy above.
func hookUnknownTarget(target string, directories, windows bool, scope *boundary.Scope) (bool, error) {
	patterns, ok := expandBraces(strings.ToLower(expandBraceSequences(expandPatternVariables(target))), maxPatternExpansions)
	if !ok {
		return false, boundary.ErrWorkBudgetExhausted
	}
	for _, pattern := range patterns {
		last := path.Base(path.Clean(boundary.TrimComponentSuffixes(pattern)))
		for _, file := range hookconfig.Files() {
			if file.ExactOnly {
				continue
			}
			for _, relative := range []string{file.Project, file.User} {
				for relative != "." {
					if err := scope.ChargeWork((len(last) + 1) * (len(relative) + 1)); err != nil {
						return false, err
					}
					if hookGlob(last, path.Base(relative), windows) {
						return true, nil
					}
					if !directories {
						break
					}
					relative = path.Dir(relative)
				}
			}
		}
	}
	return false, nil
}

// hookArgvLiteralTargets returns the literals of an inline interpreter script in an argument
// list (see hookInterpreterLiterals), as targets the server may write or remove.
func hookArgvLiteralTargets(words []string, reader *shell.Reader) []string {
	words = hookUnwrap(words, reader)
	if len(words) == 0 {
		return nil
	}
	var targets []string
	for _, literal := range hookInterpreterLiterals(shell.ProgramName(words[0]), words) {
		targets = append(targets, "\x00d"+literal)
	}
	return targets
}
