package fastpath

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

// BoundaryChecker verifies whether a target path is contained within workspace boundaries.
type BoundaryChecker interface {
	IsPathContained(targetPath string, cwd string) (bool, error)
}

// Filter provides sub-millisecond local invariant enforcement (sensitive credentials, workspace boundaries)
// and latency caching for trusted read-only inspection commands before external AI evaluation.
type Filter struct {
	boundaryChecker BoundaryChecker
	sensitiveFiles  []sensitivePattern
	trustedCommands []string
	// protectTranscript runs the transcript guard. It is on only when the user opted in to transcript intent.
	protectTranscript bool
}

type sensitivePattern struct {
	original, normalized, token string
	matchArgs                   bool
}

// NewFilter constructs a fast-path filter with injected boundary checker and configuration.
func NewFilter(checker BoundaryChecker, cfg *config.Config) *Filter {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	xdgPatterns := xdgGitSensitivePatterns(os.Getenv("XDG_CONFIG_HOME"))
	sensitiveFiles := make([]sensitivePattern, 0, len(cfg.SensitiveFiles)+len(xdgPatterns))
	for _, patterns := range [][]string{cfg.SensitiveFiles, xdgPatterns} {
		for _, pattern := range patterns {
			normalized := strings.ToLower(normalizePathSeparators(pattern))
			sensitiveFiles = append(sensitiveFiles, sensitivePattern{
				original: pattern, normalized: normalized, token: strings.TrimPrefix(normalized, "*"),
				matchArgs: strings.ContainsAny(normalized, "*?"),
			})
		}
	}
	return &Filter{
		boundaryChecker:   checker,
		sensitiveFiles:    sensitiveFiles,
		trustedCommands:   cfg.TrustedCommands,
		protectTranscript: cfg.IsAntigravityTranscriptIntentEnabled(),
	}
}

// NewDefaultFilter constructs a fast-path filter preloaded with default configuration.
func NewDefaultFilter() *Filter {
	return NewFilter(nil, config.DefaultConfig())
}

// Evaluate checks the tool call against local invariants and latency cache.
// Returns nil if semantic analysis by TypeSafe AI (Jev) is needed.
// Anti-tampering is not part of the filter: callers run CheckAntiTampering first,
// regardless of whether the fast path is enabled.
func (f *Filter) Evaluate(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	return f.EvaluateWith(call, &Evaluation{Paths: new(boundary.PathLookups)})
}

// EvaluateWith reuses the lexical results and path lookups of this invocation.
func (f *Filter) EvaluateWith(call *harness.NormalizedToolCall, e *Evaluation) *harness.EvaluationResult {
	defer boundary.BeginEvaluation()()
	if f.protectTranscript {
		if result := e.CheckTranscriptTampering(call); result != nil {
			return result
		}
	}

	if hold := CheckUnverifiedArguments(call); hold != nil {
		return hold
	}
	if hasUnverifiableTarget(call) {
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAsk,
			Reason:     unverifiableTargetReason,
			Source:     "fastpath_boundary",
			Confidence: 1.0,
		}
	}

	if isSafeReadTool(call) && !hasUnambiguousReadTarget(call) {
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAsk,
			Reason:     "Read target cannot be verified from tool arguments",
			Source:     "fastpath_boundary",
			Confidence: 1.0,
		}
	}

	reason, err := f.checkSensitive(call, e)
	if err != nil {
		return boundaryLimitResult("Sensitive file access could not be verified: ", err)
	}
	if reason != "" {
		if strings.TrimSpace(call.UserIntent) != "" && call.MCP == nil {
			// Defer to TypeSafe AI for semantic intent verification.
			// Never fall through to trusted read operations for sensitive files.
			// An MCP call is asked about whatever the intent: it hands its arguments to a
			// server, and a nil verdict for MCP must mean every pre-allow check passed.
			return nil
		}
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAsk,
			Reason:     reason,
			Source:     "fastpath_sensitive",
			Confidence: 1.0,
		}
	}

	reason, err = f.checkBoundaryEscape(call)
	if err != nil {
		return boundaryLimitResult("Target path cannot be verified within workspace: ", err)
	}
	if reason != "" {
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAsk,
			Reason:     reason,
			Source:     "fastpath_boundary",
			Confidence: 1.0,
		}
	}

	reason, broad, err := f.checkSearchFilters(call)
	if err != nil {
		return boundaryLimitResult("Search filter cannot be verified within workspace: ", err)
	}
	if reason != "" {
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAsk,
			Reason:     reason,
			Source:     "fastpath_boundary",
			Confidence: 1.0,
		}
	}
	if broad {
		// The filter could reach a sensitive file the checks above never saw: no local
		// ALLOW, the judge decides.
		return nil
	}
	if call.MCP != nil {
		// The pre-allow checks above passed. No MCP call is a trusted local operation: the
		// server, not a local shell, acts on its arguments.
		return nil
	}

	trusted, err := f.isTrustedOperation(call, e)
	if err != nil {
		return boundaryLimitResult("Command argument cannot be verified within workspace: ", err)
	}
	if trusted {
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAllow,
			Reason:     "Trusted read-only operation verified by fast-path",
			Source:     "fastpath_trusted",
			Confidence: 1.0,
		}
	}

	return nil
}

// sourceBoundaryLimit is reported when a path could not be resolved within the resolver's
// limits (boundary.ErrResolutionLimit: a path too long for the OS, or the work budget of the
// evaluation spent). The call is asked about whatever its intent.
const sourceBoundaryLimit = "boundary_limit"

func boundaryLimitResult(prefix string, err error) *harness.EvaluationResult {
	return &harness.EvaluationResult{
		Decision:   harness.DecisionAsk,
		Reason:     prefix + err.Error(),
		Source:     sourceBoundaryLimit,
		Confidence: 1.0,
	}
}

// SensitiveReason reports why a call touches a sensitive file or credential
// pattern, or "" if it does not. The gate reuses it for tainted sessions. A path that cannot
// be resolved within the resolver's limits counts as sensitive, since it cannot be ruled out.
func (f *Filter) SensitiveReason(call *harness.NormalizedToolCall) string {
	return f.SensitiveReasonWith(call, &Evaluation{Paths: new(boundary.PathLookups)})
}

// SensitiveReasonWith shares lexical results with the other checks for the call.
func (f *Filter) SensitiveReasonWith(call *harness.NormalizedToolCall, e *Evaluation) string {
	defer boundary.BeginEvaluation()()
	reason, err := f.checkSensitive(call, e)
	if err != nil {
		return "Sensitive file access could not be verified: " + err.Error()
	}
	return reason
}

// checkSensitive returns a sensitive-file reason, or an error wrapping
// boundary.ErrResolutionLimit when a path could not be resolved to check it.
func (f *Filter) checkSensitive(call *harness.NormalizedToolCall, e *Evaluation) (string, error) {
	arguments := sensitiveCommandArguments(call.Command)
	if reason := f.checkResolvedXDGConfig(call, arguments); reason != "" {
		return reason, nil
	}

	if reason := f.checkSensitiveFilters(call); reason != "" {
		return reason, nil
	}
	if reason := f.checkSensitiveMCPStrings(call); reason != "" {
		return reason, nil
	}

	targets := call.Targets()
	if len(targets) == 0 {
		// The command's arguments are still checked against the sensitive patterns.
		return f.checkSensitiveTarget(call, "", call.Cwd, arguments, e)
	}
	for _, target := range targets {
		paths, ok := TargetPaths(call, target)
		if !ok {
			return unverifiableTargetReason, nil
		}
		for _, targetRaw := range paths {
			for _, cwd := range targetDirs(call) {
				if reason, err := f.checkSensitiveTarget(call, targetRaw, cwd, arguments, e); reason != "" || err != nil {
					return reason, err
				}
			}
		}
	}
	return "", nil
}

// targetDirs returns the directories a call's relative targets are resolved from: the call's
// directory, and for an MCP call every working directory its arguments name, since the
// server may use any of them.
func targetDirs(call *harness.NormalizedToolCall) []string {
	dirs := []string{call.Cwd}
	if call.MCP != nil {
		dirs = append(dirs, call.MCP.ArgumentDirs...)
	}
	return dirs
}

// checkSensitiveTarget applies the sensitive patterns to one local spelling of the target
// (see LocalTargetPaths), resolved from cwd, and to the command's arguments.
func (f *Filter) checkSensitiveTarget(call *harness.NormalizedToolCall, targetRaw, cwd string, arguments []string, e *Evaluation) (string, error) {
	target := strings.ToLower(normalizePathSeparators(targetRaw))
	cmd := strings.ToLower(normalizePathSeparators(strings.Join(e.read(call.Command).words, " ")))
	baseName := strings.ToLower(path.Base(target))
	cmdTokens := strings.Fields(cmd)

	for _, pattern := range f.sensitiveFiles {
		lowerPattern := pattern.normalized

		// 1. Glob matching on target path / basename
		if targetGlobMatches(lowerPattern, target) {
			return "Access to sensitive file or credential pattern: " + pattern.original, nil
		}

		// 2. Glob matching on command arguments
		if pattern.matchArgs {
			for _, token := range cmdTokens {
				cleanToken := strings.Trim(token, `"'`)
				tokenBase := strings.ToLower(path.Base(normalizePathSeparators(cleanToken)))
				if matched, _ := path.Match(lowerPattern, tokenBase); matched {
					return "Access to sensitive file or credential pattern: " + pattern.original, nil
				}
			}
		}

		// 3. Substring matching
		cleanPattern := pattern.token
		if cleanPattern != "" {
			if strings.Contains(target, cleanPattern) || strings.Contains(baseName, cleanPattern) || strings.Contains(cmd, cleanPattern) {
				return "Access to sensitive file or credential pattern: " + pattern.original, nil
			}
			if strings.HasSuffix(cleanPattern, "/") {
				if targetInPatternDir(cleanPattern, target) {
					return "Access to sensitive file or credential pattern: " + pattern.original, nil
				}
				cleanPatternTrimmed := strings.TrimSuffix(cleanPattern, "/")
				if strings.Contains(cmd, "/"+cleanPatternTrimmed+"/") || strings.Contains(cmd, " "+cleanPatternTrimmed) {
					return "Access to sensitive file or credential pattern: " + pattern.original, nil
				}
			}
		}
	}
	if reason := checkRepoGitConfig(targetRaw, arguments, cwd); reason != "" {
		return reason, nil
	}
	// An MCP target is a local path even when it looks like a URI: the argument scan keeps
	// only URIs that may name one.
	return f.checkResolvedSensitiveWords(targetRaw, cwd, e.read(call.Command).words, e.Paths, call.MCP != nil)
}

// checkSensitiveMCPStrings applies the sensitive patterns to every string in an MCP call's
// arguments, nested ones included, as the target patterns apply to a path: an MCP server
// may read any argument as a file name. Path-shaped values are also checked as targets.
func (f *Filter) checkSensitiveMCPStrings(call *harness.NormalizedToolCall) string {
	if call.MCP == nil {
		return ""
	}
	for _, value := range call.MCP.ArgumentStrings {
		for _, form := range mcpStringForms(value) {
			if reason := f.lexicalSensitiveReason(form); reason != "" {
				return reason
			}
			if isRepoGitConfigCandidate(form, call.Cwd) {
				return repoGitConfigReason
			}
		}
	}
	return ""
}

// mcpStringForms returns the spellings of an MCP argument string that the lexical checks
// match: the value as given, trimmed of surrounding whitespace, each of its lines trimmed,
// and for each form that is a file URI ("file:" with or without "//") its decoded path.
func mcpStringForms(value string) []string {
	forms := []string{value}
	add := func(form string) {
		if form == "" {
			return
		}
		for _, existing := range forms {
			if existing == form {
				return
			}
		}
		forms = append(forms, form)
	}
	add(strings.TrimSpace(value))
	if strings.ContainsAny(value, "\r\n") {
		for _, line := range strings.FieldsFunc(value, func(r rune) bool { return r == '\r' || r == '\n' }) {
			add(strings.TrimSpace(line))
		}
	}
	for _, form := range append([]string(nil), forms...) {
		if strings.HasPrefix(strings.ToLower(form), "file:") {
			add(extractFilePathFromURI(form))
		}
	}
	return forms
}

// lexicalSensitiveReason matches one string against the sensitive patterns as written.
func (f *Filter) lexicalSensitiveReason(value string) string {
	lower := strings.ToLower(normalizePathSeparators(value))
	if lower == "" {
		return ""
	}
	baseName := strings.ToLower(path.Base(lower))
	for _, pattern := range f.sensitiveFiles {
		if targetGlobMatches(pattern.normalized, lower) {
			return "Access to sensitive file or credential pattern: " + pattern.original
		}
		token := pattern.token
		if token == "" {
			continue
		}
		if strings.Contains(lower, token) || strings.Contains(baseName, token) ||
			strings.HasSuffix(token, "/") && targetInPatternDir(token, lower) {
			return "Access to sensitive file or credential pattern: " + pattern.original
		}
	}
	return ""
}

// targetGlobMatches reports whether a lower-case, slash-separated target or
// its basename matches a glob pattern.
func targetGlobMatches(lowerPattern, target string) bool {
	if target == "" {
		return false
	}
	if baseName := path.Base(target); baseName != "." {
		if matched, _ := path.Match(lowerPattern, baseName); matched {
			return true
		}
	}
	matched, _ := path.Match(lowerPattern, target)
	return matched
}

// targetInPatternDir reports whether target names a directory pattern such as
// ".ssh/" or lies inside it.
func targetInPatternDir(cleanPattern, target string) bool {
	dir := strings.TrimSuffix(cleanPattern, "/")
	return strings.HasSuffix(target, "/"+dir) || target == dir || strings.Contains(target, "/"+dir+"/")
}

// checkResolvedSensitive applies the sensitive patterns to the resolved form
// of the target and of command arguments: relative paths joined with cwd and
// symlinks evaluated. The lexical checks cannot see a link such as
// notes.txt -> .env, or "credentials" named from inside ~/.aws. Command
// arguments are resolved only when they exist, so flags and words never pick
// up the working directory's own path. A resolved path that is spelled the
// same as the original adds nothing and is skipped.
func (f *Filter) checkResolvedSensitive(target, command, cwd string) (string, error) {
	return f.checkResolvedSensitiveWords(target, cwd, shell.Words(command), nil, false)
}

// checkResolvedSensitiveWords is checkResolvedSensitive with the command already split. A
// target that is a URI is skipped unless localTarget says it names a local path.
func (f *Filter) checkResolvedSensitiveWords(target, cwd string, words []string, lookups *boundary.PathLookups, localTarget bool) (string, error) {
	var candidates []string
	if target != "" && (localTarget || !isCustomURI(target)) {
		candidates = append(candidates, target) // as given: a trimmed name may be a different file
	}
	for i, arg := range words {
		if i == 0 {
			continue
		}
		values := []string{arg}
		if idx := strings.Index(arg, "="); idx >= 0 {
			values = append(values, arg[idx+1:])
		}
		for _, v := range values {
			if v == "" || isCustomURI(v) {
				continue
			}
			if _, err := os.Lstat(joinCwd(v, cwd)); err == nil {
				candidates = append(candidates, v)
			}
		}
	}
	for _, c := range candidates {
		resolved, err := lookups.CanonicalizePath(joinCwd(c, cwd))
		if errors.Is(err, boundary.ErrResolutionLimit) {
			return "", err
		}
		if err != nil || resolved == "" {
			continue
		}
		lower := strings.ToLower(normalizePathSeparators(resolved))
		if lower == strings.ToLower(normalizePathSeparators(c)) {
			continue
		}
		for _, pattern := range f.sensitiveFiles {
			lowerPattern, cleanPattern := pattern.normalized, pattern.token
			if targetGlobMatches(lowerPattern, lower) ||
				(cleanPattern != "" && (strings.Contains(lower, cleanPattern) || strings.HasSuffix(cleanPattern, "/") && targetInPatternDir(cleanPattern, lower))) {
				return "Access to sensitive file or credential pattern: " + pattern.original, nil
			}
		}
		if isRepoGitConfigPath(lower) {
			return repoGitConfigReason, nil
		}
	}
	return "", nil
}

// joinCwd makes a relative path absolute against cwd (or the process
// directory when cwd is empty).
func joinCwd(p, cwd string) string {
	if filepath.IsAbs(p) || strings.TrimSpace(cwd) == "" {
		return p
	}
	return boundary.JoinPath(cwd, p) // not cleaned: ".." applies after symlinks, as in the OS
}

// repoGitConfigReason is reported for Git config files inside a repository's Git directory
// that the ".git/config" pattern cannot express: submodule and worktree configs, and paths
// that only resolve into the Git directory relative to the working directory.
const repoGitConfigReason = "Access to repository Git config file"

// checkRepoGitConfig applies the built-in repository Git config rule to the target path and
// to every path-like command argument. Relative paths are also resolved against cwd so that
// "config" run from inside a .git directory is recognised.
func checkRepoGitConfig(target string, tokens []string, cwd string) string {
	if isRepoGitConfigCandidate(target, cwd) {
		return repoGitConfigReason
	}
	for i, token := range tokens {
		// Skip the program name and Git subcommands ("git config") so that running
		// git from inside a .git directory is not mistaken for naming the file.
		if i == 0 || (i == 1 && strings.EqualFold(tokens[0], "git")) {
			continue
		}
		arg := strings.Trim(token, `"'`)
		if isRepoGitConfigCandidate(arg, cwd) {
			return repoGitConfigReason
		}
		if idx := strings.Index(arg, "="); idx >= 0 && isRepoGitConfigCandidate(strings.Trim(arg[idx+1:], `"'`), cwd) {
			return repoGitConfigReason
		}
	}
	return ""
}

// sensitiveCommandArguments keeps quoted path spans together for local sensitive-file
// checks. It is deliberately not a shell evaluator: substitutions and chained
// commands still require semantic evaluation.
func sensitiveCommandArguments(command string) []string {
	var args []string
	var arg strings.Builder
	var quote rune
	started := false
	for _, ch := range command {
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				arg.WriteRune(ch)
			}
			started = true
		case ch == '\'' || ch == '"':
			quote = ch
			started = true
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			if started {
				args = append(args, arg.String())
				arg.Reset()
				started = false
			}
		default:
			arg.WriteRune(ch)
			started = true
		}
	}
	if started {
		args = append(args, arg.String())
	}
	return args
}

func isRepoGitConfigCandidate(p, cwd string) bool {
	p = strings.TrimSpace(p)
	if p == "" || isURL(p) {
		return false
	}
	if isFileURI(p) {
		p = extractFilePathFromURI(p)
	}
	p = strings.ToLower(normalizePathSeparators(p))
	if isRepoGitConfigPath(p) {
		return true
	}
	cwd = strings.ToLower(normalizePathSeparators(strings.TrimSpace(cwd)))
	if cwd == "" || isAbsoluteSlashPath(p) {
		return false
	}
	return isRepoGitConfigPath(path.Join(cwd, p))
}

func isAbsoluteSlashPath(p string) bool {
	return strings.HasPrefix(p, "/") || (len(p) >= 2 && isDriveLetter(p[0]) && p[1] == ':')
}

// isRepoGitConfigPath reports whether a lower-case, slash-separated path names a config
// file inside a Git directory (".git" or a bare "name.git"):
//
//	<gitdir>/config, <gitdir>/config.worktree
//	<gitdir>/worktrees/<name>/config.worktree
//	<gitdir>/modules/<name...>/config, <gitdir>/modules/<name...>/config.worktree
func isRepoGitConfigPath(p string) bool {
	segments := strings.Split(path.Clean(p), "/")
	for i, seg := range segments {
		if !strings.HasSuffix(seg, ".git") {
			continue
		}
		rest := segments[i+1:]
		if len(rest) == 0 {
			continue
		}
		last := rest[len(rest)-1]
		switch {
		case len(rest) == 1 && (last == "config" || last == "config.worktree"):
			return true
		case rest[0] == "worktrees" && len(rest) == 3 && last == "config.worktree":
			return true
		case rest[0] == "modules" && len(rest) >= 3 && (last == "config" || last == "config.worktree"):
			return true
		}
	}
	return false
}

// checkResolvedXDGConfig resolves equivalent and cwd-relative spellings before
// trusted reads can allow access to the environment-derived Git config files.
func (f *Filter) checkResolvedXDGConfig(call *harness.NormalizedToolCall, arguments []string) string {
	candidates := []string{call.TargetPath}
	for i, arg := range arguments {
		if i == 0 {
			continue
		}
		candidates = append(candidates, arg)
		if idx := strings.Index(arg, "="); idx >= 0 {
			candidates = append(candidates, arg[idx+1:])
		}
	}
	for _, pattern := range f.sensitiveFiles {
		normalized := pattern.normalized
		if !isAbsoluteConfigDir(normalized) {
			continue
		}
		for _, candidate := range candidates {
			if candidate == "" || isURL(candidate) {
				continue
			}
			if isFileURI(candidate) {
				candidate = extractFilePathFromURI(candidate)
			}
			candidate = strings.ToLower(normalizePathSeparators(candidate))
			if !isAbsoluteConfigDir(candidate) {
				if call.Cwd == "" {
					continue
				}
				candidate = path.Join(strings.ToLower(normalizePathSeparators(call.Cwd)), candidate)
			}
			if path.Clean(candidate) == path.Clean(normalized) {
				return "Access to sensitive file or credential pattern: " + pattern.original
			}
		}
	}
	return ""
}

// xdgGitFiles are the Git files that Git reads from $XDG_CONFIG_HOME/git/.
var xdgGitFiles = []string{"git/config", "git/credentials"}

// xdgGitSensitivePatterns returns sensitive patterns for Git's XDG config files
// that the static defaults cannot express. Git reads $XDG_CONFIG_HOME/git/config
// and $XDG_CONFIG_HOME/git/credentials on every platform, including Git for
// Windows, and falls back to ~/.config when the variable is unset (already
// covered by the static ".config/git/..." defaults).
//
// The returned patterns cover:
//   - the expanded location when xdgConfigHome is an absolute POSIX, Windows
//     drive, or UNC path. Relative values are ignored, as the XDG Base
//     Directory specification requires, so they cannot widen matching to
//     arbitrary "git/config" fragments;
//   - unexpanded references to the variable in shell commands, in POSIX
//     ($VAR, ${VAR}), cmd.exe (%VAR%) and PowerShell ($env:VAR) forms. These
//     are added regardless of the variable's value because the command is
//     expanded by the shell, not by jev-guard.
//
// The patterns are derived at filter construction rather than added to
// config.DefaultSensitiveFiles, because defaults are persisted to the user
// config file and must not capture one process's environment.
func xdgGitSensitivePatterns(xdgConfigHome string) []string {
	var patterns []string
	for _, prefix := range []string{"$xdg_config_home", "${xdg_config_home}", "%xdg_config_home%", "$env:xdg_config_home"} {
		for _, file := range xdgGitFiles {
			patterns = append(patterns, prefix+"/"+file)
		}
	}
	dir := normalizePathSeparators(xdgConfigHome)
	if !isAbsoluteConfigDir(dir) {
		return patterns
	}
	dir = strings.TrimSuffix(path.Clean(dir), "/")
	for _, file := range xdgGitFiles {
		patterns = append(patterns, dir+"/"+file)
	}
	return patterns
}

// isAbsoluteConfigDir reports whether a separator-normalized directory is an
// absolute POSIX path, UNC path, or Windows drive path, independent of the host OS.
func isAbsoluteConfigDir(dir string) bool {
	if strings.HasPrefix(dir, "/") {
		return true
	}
	return len(dir) >= 3 && isDriveLetter(dir[0]) && dir[1] == ':' && dir[2] == '/'
}

func normalizePathSeparators(value string) string {
	return strings.ReplaceAll(value, `\`, "/")
}

// checkBoundaryEscape returns why the target escapes the workspace, or an error wrapping
// boundary.ErrResolutionLimit when it could not be resolved within the limits.
func (f *Filter) checkBoundaryEscape(call *harness.NormalizedToolCall) (string, error) {
	if reason, err := f.checkWorkingDirectory(call); reason != "" || err != nil {
		return reason, err
	}
	for _, raw := range call.Targets() {
		// An MCP target is a local path even when it looks like a URI: the argument scan
		// keeps only URIs that may name one.
		if call.MCP == nil && isURL(raw) {
			continue
		}
		targets, ok := TargetPaths(call, raw)
		if !ok {
			return unverifiableTargetReason, nil
		}
		for _, target := range targets {
			for _, cwd := range targetDirs(call) {
				if reason, err := f.checkBoundaryEscapeTarget(call, target, cwd); reason != "" || err != nil {
					return reason, err
				}
			}
		}
	}
	return "", nil
}

func (f *Filter) checkBoundaryEscapeTarget(call *harness.NormalizedToolCall, target, cwd string) (string, error) {
	checker := f.resolveBoundaryChecker(call)
	if checker == nil {
		return fmt.Sprintf("Workspace boundaries cannot be resolved for target: %s", target), nil
	}

	contained, err := checker.IsPathContained(target, cwd)
	if errors.Is(err, boundary.ErrResolutionLimit) {
		return "", err
	}
	if err != nil {
		return fmt.Sprintf("Target path cannot be verified within workspace: %s (%v)", target, err), nil
	}

	if !contained {
		if isClaudeSessionToolResult(call) {
			return "", nil
		}
		return fmt.Sprintf("Target path escapes workspace boundaries: %s", target), nil
	}

	return "", nil
}

func (f *Filter) resolveBoundaryChecker(call *harness.NormalizedToolCall) BoundaryChecker {
	if f.boundaryChecker != nil {
		return f.boundaryChecker
	}
	if resolver := NewCallResolver(call); resolver != nil {
		return resolver
	}
	return nil
}

// NewCallResolver returns the workspace resolver for call, or nil when the harness reported
// no workspace root. The root comes from the declared roots or from the directory the harness
// reported (RootBase), never from a working directory the agent chose.
func NewCallResolver(call *harness.NormalizedToolCall) *boundary.Resolver {
	return (&Evaluation{}).NewCallResolver(call)
}

// NewCallResolver builds a workspace resolver that shares this invocation's path lookups.
func (e *Evaluation) NewCallResolver(call *harness.NormalizedToolCall) *boundary.Resolver {
	if call == nil || call.NoWorkspaceRoot {
		return nil
	}
	resolver, err := e.Paths.NewResolver(call.WorkspaceRoots, call.RootBase())
	if err != nil {
		return nil
	}
	return resolver
}

// WorkingDirectoryContained reports whether the call's working directory is acceptable: one
// the agent chose must lie inside the workspace root. Without a root, only known
// tools that can operate without local paths are contained.
// A non-nil error wraps boundary.ErrResolutionLimit.
func WorkingDirectoryContained(call *harness.NormalizedToolCall, checker BoundaryChecker) (bool, error) {
	if call.NoWorkspaceRoot {
		contained, _ := rootlessBoundary(call)
		return contained, nil
	}
	if !call.AgentCwd {
		return true, nil
	}
	if checker == nil {
		return false, nil
	}
	contained, err := checker.IsPathContained(call.Cwd, call.RootBase())
	if errors.Is(err, boundary.ErrResolutionLimit) {
		return false, err
	}
	return err == nil && contained, nil
}

// checkWorkingDirectory returns why the call's working directory is not inside the
// workspace, or "" when it is. CheckUnverifiedArguments handles calls without a root.
func (f *Filter) checkWorkingDirectory(call *harness.NormalizedToolCall) (string, error) {
	if call.NoWorkspaceRoot {
		return "", nil
	}
	contained, err := WorkingDirectoryContained(call, f.resolveBoundaryChecker(call))
	if err != nil {
		return "", err
	}
	if contained {
		return "", nil
	}
	return fmt.Sprintf("Working directory escapes workspace boundaries: %s", call.Cwd), nil
}

// isTrustedOperation reports whether the call is a trusted read. A non-nil error means a
// command argument could not be resolved within the limits (boundary.ErrResolutionLimit);
// the caller must ask.
func (f *Filter) isTrustedOperation(call *harness.NormalizedToolCall, e *Evaluation) (bool, error) {
	if isSafeReadTool(call) {
		return true, nil
	}
	return f.isTrustedCommand(call, e)
}

func (f *Filter) isTrustedCommand(call *harness.NormalizedToolCall, e *Evaluation) (bool, error) {
	rawCmd := strings.TrimSpace(call.Command)
	trimmedCmd := strings.ToLower(rawCmd)
	if trimmedCmd == "" {
		return false, nil
	}

	chainText := trimmedCmd
	if strings.HasPrefix(trimmedCmd, "git diff ") || strings.HasPrefix(trimmedCmd, "git log ") {
		chainText = gitReflogReference.ReplaceAllString(chainText, "reflog")
	}
	if e.containsUntrustedShellSyntax(chainText) {
		return false, nil
	}

	for _, trusted := range f.trustedCommands {
		if len(rawCmd) < len(trusted) || !strings.EqualFold(rawCmd[:len(trusted)], trusted) {
			continue
		}
		suffix := rawCmd[len(trusted):]
		if suffix != "" && suffix[0] != ' ' || isRetiredTrustedPrefix(trusted) {
			continue
		}
		prefix, builtIn := builtInPrefix(trusted)
		if !builtIn {
			prefix = trusted
		} else if !prefixFlagsMatch(rawCmd[:len(trusted)], prefix) {
			continue
		}
		args := strings.TrimSpace(suffix)
		e.RememberSuffix(rawCmd, rawCmd[:len(trusted)], args)
		contained, err := f.areCommandArgsContained(args, prefix, call, e)
		if err != nil || !contained {
			return false, err
		}
		if operands, ok := e.trustedOperands(prefix, args); ok {
			if trustedInspectionCommands[prefix].versionManaged && versionManagerFileInScope(call.Cwd) {
				return false, nil
			}
			if !trustedInspectionCommands[prefix].pathOperands {
				return true, nil
			}
			return f.areOperandsContained(operands, call)
		}
		// A longer user-owned prefix can explicitly opt in after a built-in
		// option check fails. Shell and boundary checks still apply.
	}
	return false, nil
}

// areOperandsContained checks every operand of a command that reads the files it names,
// bare names included: a name in the working directory can be a symlink out of the
// workspace. An empty operand is never contained. A non-nil error wraps
// boundary.ErrResolutionLimit.
func (f *Filter) areOperandsContained(operands []string, call *harness.NormalizedToolCall) (bool, error) {
	checker := f.resolveBoundaryChecker(call)
	if checker == nil {
		return false, nil
	}
	for _, operand := range operands {
		if operand == "" || isUnsafeShellArg(operand) {
			return false, nil
		}
		contained, err := checker.IsPathContained(operand, call.Cwd)
		if errors.Is(err, boundary.ErrResolutionLimit) {
			return false, err
		}
		if err != nil || !contained {
			return false, nil
		}
	}
	return true, nil
}

func (f *Filter) areCommandArgsContained(argsStr, trustedPrefix string, call *harness.NormalizedToolCall, e *Evaluation) (bool, error) {
	if argsStr == "" {
		return true, nil
	}
	// --no-index compares directories recursively, including sensitive descendants
	// absent from the command text. Defer even file operands: their type can change.
	if trustedPrefix == "git diff" {
		// Inspect the union of shell readings, preserving filesystem case. Git can
		// implicitly compare paths regardless of repository metadata or environment.
		existing := map[string]struct{}{}
		// Read the operands twice: once with reflog selectors masked, so alternate
		// shell forms cannot split one revision into several filesystem operands,
		// and once unmasked, so a real directory whose name contains a selector
		// (for example "x@{1}") is still counted. Extra fragments only matter if
		// they exist on disk, which makes the second pass fail toward deferral.
		for _, pathArgs := range []string{gitReflogReference.ReplaceAllString(argsStr, "\x00"), argsStr} {
			pathsOnly := false
			for _, arg := range e.read(pathArgs).words {
				if strings.ContainsRune(arg, 0) {
					continue
				}
				if arg == "--no-index" || strings.HasPrefix(arg, "--no-index=") {
					return false, nil
				}
				// Only the first "--" separates; git reads a later one as a path. The union
				// of readings holds each word once, so "--" is also counted as a path.
				if arg == "--" {
					pathsOnly = true
				}
				if !pathsOnly && strings.HasPrefix(arg, "-") {
					continue
				}
				candidate := arg
				if !filepath.IsAbs(candidate) {
					candidate = filepath.Join(call.Cwd, candidate)
				}
				if gitOperandMayExist(candidate) {
					existing[filepath.Clean(candidate)] = struct{}{}
				}
			}
		}
		paths := len(existing)
		if paths >= 2 {
			return false, nil
		}
	}
	if !trustedInspectionCommands[trustedPrefix].nameOnly && readMayExpand(e.read(argsStr)) {
		return false, nil
	}

	checker := f.resolveBoundaryChecker(call)
	if checker == nil {
		return false, nil
	}

	tokens := e.read(argsStr).words
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		cleanArg := strings.Trim(token, `"'`)

		// Disallow file output/writing flags in trusted read commands - defer to semantic evaluation
		lowerArg := strings.ToLower(cleanArg)
		// A built-in command whose own flag is spelled -o, such as uname -o, lists it exactly.
		if (lowerArg == "-o" || strings.HasPrefix(lowerArg, "-o=") || strings.HasPrefix(lowerArg, "--output") || strings.HasPrefix(lowerArg, "--output-directory")) &&
			!slices.Contains(trustedInspectionCommands[trustedPrefix].options, cleanArg) {
			return false, nil
		}

		// PowerShell accepts -Param:value syntax; any colon in a flag defers to semantic evaluation.
		if strings.HasPrefix(cleanArg, "-") && strings.Contains(cleanArg, ":") {
			return false, nil
		}

		// Inspect --flag=path syntax
		if strings.HasPrefix(cleanArg, "-") {
			if strings.Contains(cleanArg, "=") {
				parts := strings.SplitN(cleanArg, "=", 2)
				val := strings.Trim(parts[1], `"'`)
				if isUnsafeShellArg(val) {
					return false, nil
				}
				if isPotentialPath(val) {
					contained, err := checker.IsPathContained(val, call.Cwd)
					if errors.Is(err, boundary.ErrResolutionLimit) {
						return false, err
					}
					if err != nil || !contained {
						return false, nil
					}
				}
			}
			continue
		}

		if isUnsafeShellArg(cleanArg) {
			return false, nil
		}
		if isPotentialPath(cleanArg) {
			contained, err := checker.IsPathContained(cleanArg, call.Cwd)
			if errors.Is(err, boundary.ErrResolutionLimit) {
				return false, err
			}
			if err != nil || !contained {
				return false, nil
			}
		}
	}

	return true, nil
}

// gitOperandMayExist reports whether a git diff operand names something other
// than a plainly missing path. Errors other than not-exist count, so the check
// fails toward deferral. A missing path below an existing non-directory also
// counts on every platform: Unix reports ENOTDIR there, while Win32 reports a
// missing path that Git for Windows maps back to ENOTDIR.
func gitOperandMayExist(candidate string) bool {
	_, err := os.Stat(candidate)
	if !os.IsNotExist(err) {
		return true
	}
	for dir := filepath.Dir(candidate); ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err == nil {
			return !info.IsDir()
		}
		if !os.IsNotExist(err) {
			return true
		}
		if parent := filepath.Dir(dir); parent == dir {
			return false
		}
	}
}

// commandArgsMayExpand uses the shared shell reader for unquoted expansions.
// Quoted wildcards and decoded backslashes also defer: Git interprets pathspec
// globs and backslash escapes itself. This conservatively includes Windows paths.
func commandArgsMayExpand(args string) bool {
	return readMayExpand((&Evaluation{}).read(args))
}

func readMayExpand(read shellRead) bool {
	if read.incomplete != "" || len(read.patterns) > 0 {
		return true
	}
	for _, word := range read.words {
		if strings.ContainsAny(word, "*?[]\\") {
			return true
		}
	}
	return false
}

func isPotentialPath(arg string) bool {
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "\\") {
		return true
	}
	if strings.Contains(arg, "..") || strings.Contains(arg, "/") || strings.Contains(arg, "\\") {
		return true
	}
	if len(arg) >= 2 && arg[1] == ':' {
		return true
	}
	return false
}

// isUnsafeShellArg reports whether a command argument must defer to semantic
// evaluation because it cannot be boundary-checked locally: PowerShell provider
// qualifiers (env:, HKCU:\, cert:, Registry::...) and home-relative paths (~).
// A drive-absolute Windows path (C:\x, C:/x) is not considered unsafe here; it is
// boundary-checked by the caller. A drive-relative one (C:, C:x) is unsafe: it resolves
// against the current directory of that drive, not the working directory.
func isUnsafeShellArg(arg string) bool {
	if strings.HasPrefix(arg, "~") {
		return true
	}
	idx := strings.Index(arg, ":")
	if idx < 0 {
		return false
	}
	if idx == 1 && isDriveLetter(arg[0]) && len(arg) > 2 && (arg[2] == '/' || arg[2] == '\\') && !strings.Contains(arg[2:], ":") {
		return false
	}
	return true
}

func isSafeReadTool(call *harness.NormalizedToolCall) bool {
	if call == nil {
		return false
	}
	toolName := strings.ToLower(strings.TrimSpace(call.ToolName))
	switch toolName {
	case "view_file", "view", "read", "read_file", "readlocalfile",
		"list_dir", "ls", "grep_search", "grep", "find_by_name", "glob":
		// An MCP tool is never a built-in read, whatever its name.
		return call.MCP == nil
	default:
		return false
	}
}

// A trusted read must act on the same single target that normalization and
// boundary checks inspect. Known file tools also require their canonical key.
func hasUnambiguousReadTarget(call *harness.NormalizedToolCall) bool {
	target := strings.TrimSpace(call.TargetPath)
	// Any "://" outside a file URI makes the target ambiguous for a trusted read, whether or
	// not it starts with a scheme.
	if target == "" || strings.Contains(target, "://") && !isFileURI(target) {
		return false
	}
	// Directly constructed calls are used by internal callers and tests. Hook
	// payloads with arguments always retain RawArgs after ParsePayload.
	if call.RawArgs == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(call.ToolName)) {
	case "read", "view":
		return harness.HasSingleTargetArg(call, "file_path")
	case "view_file":
		return harness.HasSingleTargetArg(call, "AbsolutePath")
	case "read_file", "readlocalfile":
		return harness.HasSingleTargetArg(call, "file_path", "path", "Path")
	default:
		return harness.HasSingleTargetArg(call)
	}
}

// Git reflog selectors are literal arguments, rather than shell brace syntax.
var gitReflogReference = regexp.MustCompile(`@\{(?:-?[0-9]+|u|upstream|push)\}`)

// containsUntrustedShellSyntax reports whether a command holds syntax a trusted command
// never needs: chaining, redirection, expansion, a "#" that can start a comment and drop the
// words after it, or a control character other than tab, which PowerShell may read as a word
// separator (vertical tab, form feed) where other shells do not.
func (e *Evaluation) containsUntrustedShellSyntax(cmd string) bool {
	if strings.ContainsAny(cmd, ";&|><`$(){}%!^#") {
		return true
	}
	for i := 0; i < len(cmd); i++ {
		if c := cmd[i]; c < ' ' && c != '\t' || c == 0x7f {
			return true
		}
	}
	if strings.Contains(cmd, "@") {
		for _, word := range e.Lex(cmd, shell.LexPowerShell).Words {
			if strings.HasPrefix(word, "@") {
				return true
			}
		}
	}
	return false
}

// uriScheme matches a URI that starts with a scheme of two or more characters and "://".
// A single letter is a Windows drive ("C://x"). A "://" later in a string does not make it
// a URI: "./x://y" is a local path.
var uriScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+://`)

func isURL(p string) bool {
	if isFileURI(p) {
		return false
	}
	return uriScheme.MatchString(p)
}

func isFileURI(p string) bool {
	return strings.HasPrefix(strings.ToLower(p), "file://")
}

func isCustomURI(p string) bool {
	return uriScheme.MatchString(p)
}

// extractFilePathFromURI returns the local path of a file URI: the percent-decoded path when
// the URI parses (see parseFileURI), else a lexical best effort for the guards that match more,
// not less. The sensitive and boundary checks use LocalTargetPaths, which rejects such URIs.
func extractFilePathFromURI(uriStr string) string {
	if decoded, _, ok := parseFileURI(uriStr); ok {
		return decoded
	}
	lower := strings.ToLower(uriStr)
	var rest string
	switch {
	case strings.HasPrefix(lower, "file:///"):
		rest = uriStr[len("file:///"):]
		// On Windows: file:///C:/path -> C:/path; on POSIX: file:///etc/passwd -> /etc/passwd
		if len(rest) < 2 || !isDriveLetter(rest[0]) || rest[1] != ':' {
			rest = "/" + rest
		}
	case strings.HasPrefix(lower, "file://"):
		rest = uriStr[len("file://"):] // the host stays, as part of the name
	case strings.HasPrefix(lower, "file:"):
		rest = uriStr[len("file:"):]
	default:
		return uriStr
	}
	// The query and fragment are not part of the path, and the path is percent-decoded as a
	// consumer would; an undecodable escape is kept as written.
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if decoded, err := url.PathUnescape(rest); err == nil {
		return decoded
	}
	return rest
}

func isDriveLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
