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
	rootDirs := append([]string(nil), dirs...)
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		resolved, err := e.Paths.CanonicalizePath(dir)
		if err != nil {
			if errors.Is(err, boundary.ErrResolutionLimit) {
				return boundaryLimitResult("Hook configuration target could not be verified: ", err)
			}
			continue
		}
		if resolved != "" && !slices.Contains(rootDirs, resolved) {
			rootDirs = append(rootDirs, resolved)
		}
	}
	roots := hookConfigRoots(rootDirs)
	if len(roots) > 128 {
		return hookConfigLimit()
	}
	var patterns hookPatternSet
	patternsRead := false
	resolvedPrefixes := map[string]string{}
	seenPatterns := map[string]bool{}
	for _, target := range targets {
		if strings.Contains(target, "\x00u") {
			raw, directories, windows := hookTargetMode(target)
			match, err := e.hookUnknownTarget(raw, directories, windows)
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
		if !patternsRead {
			var err error
			patterns, err = e.hookPatternNames(roots)
			if err != nil {
				if errors.Is(err, boundary.ErrResolutionLimit) && !errors.Is(err, boundary.ErrWorkBudgetExhausted) {
					return boundaryLimitResult("Hook configuration could not be verified: ", err)
				}
				return hookConfigLimit()
			}
			patternsRead = true
		}
		match, err := e.hookConfigPatternMode(target, dirs, &patterns, resolvedPrefixes, directoryOps, windows)
		if err != nil {
			if errors.Is(err, boundary.ErrResolutionLimit) && !errors.Is(err, boundary.ErrWorkBudgetExhausted) {
				return boundaryLimitResult("Hook configuration target could not be verified: ", err)
			}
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
	seen := map[hookConfigRoot]bool{}
	appendRoot := func(root hookConfigRoot) {
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	for variable, agent := range map[string]string{"CODEX_HOME": "codex", "CLAUDE_CONFIG_DIR": "claude"} {
		if dir := os.Getenv(variable); dir != "" {
			appendRoot(hookConfigRoot{path: dir, env: agent})
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		appendRoot(hookConfigRoot{path: home, user: true})
	}
	for _, dir := range dirs {
		for dir != "" && dir != "." {
			appendRoot(hookConfigRoot{path: dir})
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

type unresolvedHookName struct {
	base      string
	directory bool
	err       error
}

type hookPatternSet struct {
	unresolved    []unresolvedHookName
	files         []string
	dirs          []string
	fileBasenames []string
	dirBasenames  []string
}

// Build and deduplicate protected file and harness directory pattern names once per call,
// including canonicalized destinations of existing hook configuration files.
func (e *Evaluation) hookPatternNames(roots []hookConfigRoot) (hookPatternSet, error) {
	var set hookPatternSet
	// Keep lexical names available when an individual path exceeds the resolver limit.
	// Budget exhaustion still stops the entire evaluation immediately.
	recordLimit := func(name string, directory bool, err error) error {
		if !errors.Is(err, boundary.ErrResolutionLimit) {
			return nil
		}
		if !errors.Is(err, boundary.ErrPathTooLong) || boundary.ResolvePathLength(name) <= boundary.MaxResolvePathLength() {
			return err
		}
		base := path.Base(path.Clean(strings.ToLower(normalizePathSeparators(name))))
		set.unresolved = append(set.unresolved, unresolvedHookName{base, directory, err})
		return nil
	}
	seenFiles := map[string]bool{}
	seenDirs := map[string]bool{}
	seenFileBase := map[string]bool{}
	seenDirBase := map[string]bool{}
	addFile := func(name string) error {
		name = path.Clean(strings.ToLower(normalizePathSeparators(name)))
		if name == "." || name == "/" || seenFiles[name] {
			return nil
		}
		if err := e.pathLookups().ChargeWork(len(name) + 1); err != nil {
			return err
		}
		seenFiles[name] = true
		set.files = append(set.files, name)
		base := path.Base(name)
		if !seenFileBase[base] {
			seenFileBase[base] = true
			set.fileBasenames = append(set.fileBasenames, base)
		}
		return nil
	}
	addDir := func(name string) error {
		name = path.Clean(strings.ToLower(normalizePathSeparators(name)))
		if name == "." || name == "/" || seenDirs[name] {
			return nil
		}
		if err := e.pathLookups().ChargeWork(len(name) + 1); err != nil {
			return err
		}
		seenDirs[name] = true
		set.dirs = append(set.dirs, name)
		base := path.Base(name)
		if !seenDirBase[base] {
			seenDirBase[base] = true
			set.dirBasenames = append(set.dirBasenames, base)
		}
		return nil
	}
	// A relocated root (CODEX_HOME, CLAUDE_CONFIG_DIR) can sit inside a harness directory
	// that is not otherwise a candidate; removing or moving that directory removes the
	// relocated configuration too, so its harness-named ancestors are protected as well.
	addHarnessAncestors := func(root string) error {
		name := path.Clean(normalizePathSeparators(root))
		for parent := path.Dir(name); parent != name; name, parent = parent, path.Dir(parent) {
			if err := e.pathLookups().ChargeWork(len(parent) + 1); err != nil {
				return err
			}
			if hookConfigName(parent, true) {
				if err := addDir(parent); err != nil {
					return err
				}
			}
		}
		return nil
	}
	missingDirs := map[string]bool{}
	for _, root := range roots {
		if root.env != "" {
			if err := addDir(root.path); err != nil {
				return hookPatternSet{}, err
			}
			if err := addHarnessAncestors(root.path); err != nil {
				return hookPatternSet{}, err
			}
			if resolved, err := e.Paths.CanonicalizePath(root.path); err == nil {
				if err := addDir(resolved); err != nil {
					return hookPatternSet{}, err
				}
				if err := addHarnessAncestors(resolved); err != nil {
					return hookPatternSet{}, err
				}
			} else if err := recordLimit(root.path, true, err); err != nil {
				return hookPatternSet{}, err
			}
		}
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
			if root.env == "" {
				if err := addFile(relative); err != nil {
					return hookPatternSet{}, err
				}
			}
			configPath := filepath.Join(root.path, filepath.FromSlash(relative))
			if err := addFile(configPath); err != nil {
				return hookPatternSet{}, err
			}
			for parent := path.Dir(relative); parent != "." && parent != "/"; parent = path.Dir(parent) {
				if err := addDir(parent); err != nil {
					return hookPatternSet{}, err
				}
				if err := addDir(filepath.Join(root.path, filepath.FromSlash(parent))); err != nil {
					return hookPatternSet{}, err
				}
			}
			if !root.user && root.env == "" && boundary.ResolvePathLength(configPath) <= boundary.MaxResolvePathLength() {
				dir := filepath.Dir(configPath)
				missing, checked := missingDirs[dir]
				if !checked {
					_, statErr := os.Lstat(dir)
					missing = os.IsNotExist(statErr)
					missingDirs[dir] = missing
				}
				if missing {
					continue
				}
			}
			resolved, err := e.Paths.CanonicalizePath(configPath)
			if err == nil {
				if err := addFile(resolved); err != nil {
					return hookPatternSet{}, err
				}
				for parent := path.Dir(relative); parent != "." && parent != "/"; parent = path.Dir(parent) {
					resolvedDir, dirErr := e.Paths.CanonicalizePath(filepath.Join(root.path, filepath.FromSlash(parent)))
					if dirErr == nil {
						if err := addDir(resolvedDir); err != nil {
							return hookPatternSet{}, err
						}
					} else if dirErr := recordLimit(parent, true, dirErr); dirErr != nil {
						return hookPatternSet{}, dirErr
					}
				}
			} else if err := recordLimit(configPath, false, err); err != nil {
				return hookPatternSet{}, err
			}
		}
	}
	return set, nil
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

func hookGlobSegment(pat, seg string, windows bool) bool {
	if !windows && strings.HasPrefix(seg, ".") && !strings.HasPrefix(pat, ".") {
		return false
	}
	// Bracket expressions are read as Bash and ripgrep read them; one the check cannot read
	// exactly is matched as any one character (see globMatch).
	match, _ := globMatch(pat, seg)
	return match
}

func hasGlobstarSegment(pattern string) bool {
	return slices.Contains(strings.Split(pattern, "/"), "**")
}

func hookGlob(pattern, name string, windows bool) bool {
	p, n := strings.Split(pattern, "/"), strings.Split(name, "/")
	if !slices.Contains(p, "**") {
		if len(p) != len(n) {
			return false
		}
		for i := range p {
			if !hookGlobSegment(p[i], n[i], windows) {
				return false
			}
		}
		return true
	}
	// Match ** across zero or more path components using bounded dynamic programming,
	// conservatively allowing ** to traverse dot-prefixed segments.
	reach := make([][]bool, len(p)+1)
	for i := range reach {
		reach[i] = make([]bool, len(n)+1)
	}
	reach[0][0] = true
	for i := 0; i <= len(p); i++ {
		for j := 0; j <= len(n); j++ {
			if !reach[i][j] || i == len(p) {
				continue
			}
			if p[i] == "**" {
				reach[i+1][j] = true
				if j < len(n) && (j > 0 || n[j] != "") {
					reach[i][j+1] = true
				}
				continue
			}
			if j < len(n) && hookGlobSegment(p[i], n[j], windows) {
				reach[i+1][j+1] = true
			}
		}
	}
	return reach[len(p)][len(n)]
}

func splitStaticGlobPrefix(p string) (prefix, suffix string) {
	parts := strings.Split(p, "/")
	firstGlob := -1
	for i, seg := range parts {
		if strings.ContainsAny(seg, "*?[") {
			firstGlob = i
			break
		}
	}
	if firstGlob < 0 {
		return p, ""
	}
	if firstGlob == 0 {
		return "", p
	}
	if firstGlob == 1 && parts[0] == "" {
		return "/", strings.Join(parts[1:], "/")
	}
	if firstGlob == 1 && len(parts[0]) == 2 && parts[0][1] == ':' {
		return parts[0] + "/", strings.Join(parts[1:], "/")
	}
	return strings.Join(parts[:firstGlob], "/"), strings.Join(parts[firstGlob:], "/")
}

func joinGlobSuffix(prefix, suffix string) string {
	if suffix == "" {
		return prefix
	}
	if strings.HasSuffix(prefix, "/") {
		return prefix + suffix
	}
	return prefix + "/" + suffix
}

func cleanHookPattern(raw, dir string) string {
	return path.Clean(boundary.TrimComponentSuffixes(strings.ToLower(normalizePathSeparators(hookExpandPath(raw, dir)))))
}

func (e *Evaluation) matchHookAlternative(alternative string, patterns *hookPatternSet, directories, windows bool) (bool, error) {
	last := path.Base(alternative)
	possible, err := e.anyHookBasename(last, patterns.fileBasenames, windows)
	if err != nil {
		return false, err
	}
	if !possible && directories {
		if possible, err = e.anyHookBasename(last, patterns.dirBasenames, windows); err != nil {
			return false, err
		}
	}
	if !possible {
		return false, nil
	}
	hasGlobstar := hasGlobstarSegment(alternative)
	matchList := func(names []string) (bool, error) {
		for _, name := range names {
			if !hasGlobstar && strings.Count(alternative, "/") != strings.Count(name, "/") {
				continue
			}
			// A basename match elsewhere in the set says nothing about this
			// path. Reject unrelated overrides before charging for a full
			// comparison against a potentially very long directory prefix.
			if !hasGlobstar {
				base := path.Base(name)
				if err := e.pathLookups().ChargeWork((len(last) + 1) * (len(base) + 1)); err != nil {
					return false, err
				}
				if !hookGlobSegment(last, base, windows) {
					continue
				}
			}
			if err := e.pathLookups().ChargeWork((len(alternative) + 1) * (len(name) + 1)); err != nil {
				return false, err
			}
			if hookGlob(alternative, name, windows) {
				return true, nil
			}
		}
		return false, nil
	}
	if match, err := matchList(patterns.files); err != nil || match {
		return match, err
	}
	if directories {
		return matchList(patterns.dirs)
	}
	return false, nil
}

// anyHookBasename reports whether last matches any of the protected basenames, charging
// each comparison to the shared work budget first: a protected basename can be a very
// long directory name, and a glob comparison against it is not free.
func (e *Evaluation) anyHookBasename(last string, bases []string, windows bool) (bool, error) {
	for _, base := range bases {
		if err := e.pathLookups().ChargeWork((len(last) + 1) * (len(base) + 1)); err != nil {
			return false, err
		}
		if hookGlob(last, base, windows) {
			return true, nil
		}
	}
	return false, nil
}

// Canonical directory names are filesystem data. Only the suffix is glob syntax.
var hookPrefixEscaper = strings.NewReplacer("[", `\[`, "*", `\*`, "?", `\?`)

func (e *Evaluation) hookConfigPatternMode(pattern string, dirs []string, patterns *hookPatternSet, resolvedPrefixes map[string]string, directories, windows bool) (bool, error) {
	alternatives, ok := expandBraces(expandBraceSequences(expandPatternVariables(pattern)), maxPatternExpansions)
	if !ok {
		return false, boundary.ErrWorkBudgetExhausted
	}
	var unresolvedErr error
	for _, alternative := range alternatives {
		lexical := cleanHookPattern(alternative, "")
		match, err := e.matchHookAlternative(lexical, patterns, directories, windows)
		if err != nil || match {
			return match, err
		}
		for _, unresolved := range patterns.unresolved {
			if unresolved.directory && !directories {
				continue
			}
			match, err := e.anyHookBasename(path.Base(lexical), []string{unresolved.base}, windows)
			if err != nil {
				return false, err
			}
			if match {
				unresolvedErr = unresolved.err
				break
			}
		}
		prefix, suffix := splitStaticGlobPrefix(normalizePathSeparators(alternative))
		for _, dir := range dirs {
			expandedPrefix := hookExpandPath(prefix, dir)
			candidate := dir
			if expandedPrefix != "" {
				candidate = boundary.JoinPath(dir, expandedPrefix)
			}
			if candidate == "" || len(candidate) > maxPathLikeBytes {
				continue
			}
			resolved, cached := resolvedPrefixes[candidate]
			if !cached {
				var err error
				resolved, err = e.Paths.CanonicalizePath(candidate)
				if err != nil {
					if errors.Is(err, boundary.ErrOSNameTooLong) {
						resolvedPrefixes[candidate] = ""
						continue
					}
					if errors.Is(err, boundary.ErrResolutionLimit) {
						return false, err
					}
					resolvedPrefixes[candidate] = ""
					continue
				}
				resolvedPrefixes[candidate] = resolved
			}
			if resolved == "" {
				continue
			}
			literal := hookPrefixEscaper.Replace(normalizePathSeparators(resolved))
			combined := joinGlobSuffix(literal, boundary.TrimComponentSuffixes(suffix))
			cleaned := path.Clean(strings.ToLower(combined))
			if cleaned != lexical {
				match, err := e.matchHookAlternative(cleaned, patterns, directories, windows)
				if err != nil || match {
					return match, err
				}
			}
			if expandedPrefix != "" && isAbsoluteConfigDir(expandedPrefix) {
				break
			}
		}
	}
	return false, unresolvedErr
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
func (e *Evaluation) hookUnknownTarget(target string, directories, windows bool) (bool, error) {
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
					if err := e.pathLookups().ChargeWork((len(last) + 1) * (len(relative) + 1)); err != nil {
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
