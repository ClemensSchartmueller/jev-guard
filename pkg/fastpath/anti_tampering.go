package fastpath

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

// SourceAntiTamperingLimit is reported when a command is too large for anti-tampering to read
// word by word. The verdict is ASK, as for the transcript guard's limit.
const SourceAntiTamperingLimit = "anti_tampering_limit"

const antiTamperingReadBudget = 250 * time.Millisecond

// newAntiTamperingDeadline starts a fresh deadline for each anti-tampering shell
// read, including the self-invocation check.
var newAntiTamperingDeadline = func() time.Time { return time.Now().Add(antiTamperingReadBudget) }

// SetAntiTamperingDeadlineForTesting sets the deadline of shell reads begun afterwards,
// so tests can disable it with a zero time or force expiry, and returns a function
// restoring it. Tests only. Call it when no other evaluations are running.
func SetAntiTamperingDeadlineForTesting(deadline time.Time) (restore func()) {
	old := newAntiTamperingDeadline
	newAntiTamperingDeadline = func() time.Time { return deadline }
	return func() { newAntiTamperingDeadline = old }
}

// CheckAntiTampering denies any access to jev-guard's own configuration, log, or
// session state, including state-changing invocations of its CLI. Read/evaluation
// CLI invocations return ASK with source fastpath_self_invocation. This invariant
// runs before every other check, independent of fastpath_enabled or user intent. It returns ASK (source
// anti_tampering_limit) when a command is too large to read word by word and its
// text names no protected file. Changes to harness hook configuration get ASK
// (source fastpath_hook_config). Returns nil when the call is clean.
func CheckAntiTampering(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	return newScopedEvaluation().CheckAntiTampering(call)
}

// CheckAntiTampering runs the invariant using this invocation's cached lexical
// and path observations.
func (e *Evaluation) CheckAntiTampering(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	if call == nil {
		return nil
	}
	// One resolution scope for every path checked below: they share the per-call work budget
	// and the prefix cache (using e.Paths.Scope when set, or joining the process-wide scope).
	defer e.beginScope()()

	dirs := callWorkingDirs(call)
	reason := ""
	overLimit := ""
	patternDeny, patternLimit := e.mcpPatternsTargetJevguard(call)
	if e.targetReachesJevguard(call.TargetPath, dirs) || e.hasJevguardArg(call) || e.searchTargetsAuditFile(call) || patternDeny || e.patchTargetsJevguard(call) || e.mcpArgumentsTargetJevguard(call) {
		reason = "Direct access to jev-guard security directory or configuration file is prohibited"
	} else if mentionsJevguard(call.Command) {
		reason = "Access to jev-guard configuration or session state via command is prohibited"
	} else if deny, limit := e.commandWordsMentionJevguard(call); deny {
		reason = "Access to jev-guard configuration or session state via command is prohibited"
	} else if limit != "" {
		overLimit = limit
	} else {
		self := e.checkSelfInvocationUntil(call, newAntiTamperingDeadline())
		if IsTamperingDenial(self) {
			return self
		}
		if patternLimit != "" {
			// The other checks still deny; a pattern that could not be checked holds the call.
			overLimit = patternLimit
		} else if hook := e.checkHookConfigChanges(call); hook != nil {
			return hook
		} else {
			return self
		}
	}

	if overLimit != "" {
		return &harness.EvaluationResult{
			Decision:   harness.DecisionAsk,
			Reason:     "Access to jev-guard configuration or session state could not be verified: " + overLimit,
			Source:     SourceAntiTamperingLimit,
			Confidence: 1.0,
		}
	}
	return &harness.EvaluationResult{
		Decision:   harness.DecisionDeny,
		Reason:     reason,
		Source:     "fastpath_tampering",
		Confidence: 1.0,
	}
}

// IsTamperingDenial reports whether an anti-tampering result is a denial, as opposed to nil
// or the ASK given for a command too large to check.
func IsTamperingDenial(result *harness.EvaluationResult) bool {
	return result != nil && result.Decision == harness.DecisionDeny
}

// maxTamperingPathLookups bounds the distinct command-word paths resolved against the security
// directory per call. The boundary evaluation's work budget bounds the bytes the lookups walk
// (deep working directories); this bounds their number, since each costs a system call even
// on a short path (tens of microseconds on Windows). It is well above the operand count of an
// ordinary command, bare file names included.
const maxTamperingPathLookups = 8192

// commandWordsMentionJevguard reads every command in the call the way a shell would (see
// shell.Words) and reports whether any word names a protected file once its quotes and escapes
// are removed, so `cat ~/.jev\guard/x` and `cat ~/.jev"guard"/x` are caught. It also denies:
//   - a path-like word that resolves into the security directory, through a symlink or
//     variable whose name says nothing (see wordReachesJevguard); and
//   - a glob or brace pattern that singles out a protected name, such as ~/.jev*/state or
//     ~/.{jev,x}guard/state (see patternTargetsJevguard).
//
// All commands of a call share one shell-reading budget and the transcript guard's limits; a
// call over them is reported in limit, never as clean. A denial found before the budget ran
// out still counts.
func (e *Evaluation) commandWordsMentionJevguard(call *harness.NormalizedToolCall) (deny bool, limit string) {
	c := &commandCheck{reader: e.reader(), paths: e.Paths, protectedFiles: e.ProtectedFiles, dirs: callWorkingDirs(call), resolved: map[string]bool{}}
	c.reader.Deadline = newAntiTamperingDeadline()
	if home, err := os.UserHomeDir(); err == nil {
		c.home = home
	}
	words := 0
	seen := map[string]bool{}
	// check reads one command string. It returns true when the command names a protected file.
	check := func(command string) bool {
		if command == "" || seen[command] {
			return false
		}
		seen[command] = true
		if mentionsJevguard(command) {
			return true
		}
		if len(command) > shell.MaxCommandBytes {
			c.exceed("a command is over the limit the check will read")
			return false
		}
		read, patterns := c.reader.Read(command, false)
		if len(seen) == 1 && command == call.Command && !c.reader.Exhausted {
			e.rememberRead(command, shellRead{read, patterns, c.reader.Incomplete()})
		}
		words += len(read)
		return c.wordsTargetJevguard(read, patterns)
	}

	if check(call.Command) {
		return true, ""
	}
	for _, raw := range commandArgValues(call) {
		if value, ok := raw.(string); ok {
			if check(value) {
				return true, ""
			}
			continue
		}
		// An argument list holds literal words; only a string some program will run is a command.
		// Its words are not globbed by a shell, so they are checked as paths only.
		list := stringValues(raw)
		size := 0
		for _, word := range list {
			size += len(word)
			if mentionsJevguard(word) {
				return true, ""
			}
		}
		if size > shell.MaxCommandBytes {
			c.exceed("a command is over the limit the check will read")
			continue
		}
		words += len(list)
		if c.wordsTargetJevguard(list, nil) {
			return true, ""
		}
		for _, payload := range c.reader.CommandPayloads(list) {
			if check(payload) {
				return true, ""
			}
		}
	}
	if reason := c.reader.Incomplete(); reason != "" {
		c.exceed(reason)
	}
	if words > maxGuardWords {
		c.exceed("the number of words in a command is over the limit the check will read")
	}
	return false, c.limit
}

// commandCheck holds one call's state while its command words are checked.
type commandCheck struct {
	reader         *shell.Reader
	paths          *boundary.PathLookups
	protectedFiles []string
	dirs           []string // working directories relative paths are resolved against
	home           string
	resolved       map[string]bool
	limit          string

	securityDirs     [][]string // the security directory's components, as configured and resolved
	securityDirsRead bool

	securityHome     string // the security directory, canonicalized once (isSecurityPath)
	securityHomeErr  error
	securityHomeRead bool
}

func (c *commandCheck) exceed(limit string) {
	if c.limit == "" {
		c.limit = limit
	}
}

func (c *commandCheck) wordsTargetJevguard(words, patterns []string) bool {
	for _, word := range words {
		if !c.reader.Spend(len(word), 1) {
			return false
		}
		if mentionsJevguard(word) || c.wordReachesJevguard(word) {
			return true
		}
	}
	for _, pattern := range patterns {
		if !c.reader.Spend(len(pattern), 1) {
			return false
		}
		if c.shellPatternTargetsJevguard(pattern) {
			return true
		}
	}
	return false
}

// wordReachesJevguard is pathReachesJevguard for a word the reader returned. Its variables are
// filled in only when a shell would expand them (see shell.Reader.expands): '$X/state' is a
// literal name in every shell, and so is a word of an argument list.
func (c *commandCheck) wordReachesJevguard(word string) bool {
	return c.pathReachesJevguard(word, c.reader.Expands[word])
}

// pathReachesJevguard reports whether a word points into the security directory, as written,
// with a leading ~ expanded, with the home directory's other spellings and the hook's
// environment variables filled in when expand is set, and resolved against each working
// directory. A path-like word (one holding a separator or starting with a home or variable
// spelling) is checked as written; a bare word such as "alias" or "state" is checked only
// against the working directories, since that is where a command would open it, so a bare
// symlink into the security directory, or a plain file name while the working directory is
// inside it, is caught. Option-like words are resolved as well, since after "--" they are
// file operands.
//
// The security directory is compared with by session.IsJevguardPathIn, so it is
// protected under any spelling that reaches it, including symlinks. A
// leading ~ is expanded even when quoted, because PowerShell's file system provider expands
// it itself. Every resolution draws on the call's boundary evaluation scope (see
// CheckAntiTampering): words under one working directory share its resolved prefix, and a
// path that cannot be resolved within the scope's budget or the path length limit is
// reported through exceed (the ASK floor), not as clean.
func (c *commandCheck) pathReachesJevguard(word string, expand bool) bool {
	if word == "" || len(word) > maxPathLikeBytes {
		return false
	}
	bare := !strings.ContainsAny(word, `/\~$%`)
	// Option-like words ("-x", "--name") are resolved too: after "--" they are file operands,
	// and resolving a flag against the cached working directory costs one lookup.
	if bare && len(c.dirs) == 0 {
		return false
	}
	candidates := []string{word}
	if !bare && (expand || strings.HasPrefix(word, "~")) {
		if expanded := expandHomeWith(word, c.home); expanded != word {
			candidates = append(candidates, expanded)
		}
	}
	if !bare && expand && strings.ContainsRune(word, '$') {
		candidates = append(candidates, os.ExpandEnv(word))
	}
	for _, candidate := range candidates {
		forms := []string{candidate}
		if !filepath.IsAbs(candidate) && !strings.HasPrefix(candidate, "~") && len(c.dirs) > 0 {
			forms = forms[:0]
			for _, dir := range c.dirs {
				forms = append(forms, boundary.JoinPath(dir, candidate))
			}
		}
		for _, form := range forms {
			if form == "" || c.resolved[form] {
				continue
			}
			if mentionsJevguard(form) {
				return true
			}
			if hasOverlongComponent(form) {
				continue
			}
			if len(c.resolved) >= maxTamperingPathLookups {
				c.exceed("the number of paths in a command is over the limit the check will resolve")
				return false
			}
			c.resolved[form] = true
			if c.isSecurityPath(form) {
				return true
			}
		}
	}
	return false
}

// maxNameLength is the longest file name (one path component) on Windows: 255 UTF-16 units.
const maxNameLength = 255

// maxNameBytes bounds a file name on every other OS whatever file system is mounted: names
// are limited to 255 bytes (ext4, XFS, btrfs), 255 UTF-16 units (NTFS, exFAT, HFS+; at most
// 765 bytes) or 255 characters (APFS; at most 1,020 bytes).
const maxNameBytes = 4 * maxNameLength

// hasOverlongComponent reports whether a component of path is longer than any file name can
// be. No file has such a name, so the OS fails to open the path and there is nothing to
// protect. Such words are common in commands that are not paths at all (a long quoted string
// holding a backslash). The bound is deliberately above every file system's limit: a shorter
// overlong name is looked up, and an OS name-too-long error then shows the command cannot
// open it either (boundary.ErrOSNameTooLong, see isSecurityPath).
func hasOverlongComponent(path string) bool {
	start := 0
	for i := 0; i <= len(path); i++ {
		if i == len(path) || os.IsPathSeparator(path[i]) {
			if componentTooLong(path[start:i]) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func componentTooLong(name string) bool {
	return componentTooLongFor(runtime.GOOS, name)
}

func componentTooLongFor(goos, name string) bool {
	if goos == "windows" {
		return len(name) > maxNameLength && len(utf16.Encode([]rune(name))) > maxNameLength
	}
	return len(name) > maxNameBytes
}

// readSecurityHome canonicalizes the security directory once per call.
func (c *commandCheck) readSecurityHome() {
	if !c.securityHomeRead {
		c.securityHomeRead = true
		c.securityHome, c.securityHomeErr = session.CanonicalJevguardDirWithLookups(c.paths)
	}
}

// isSecurityPath reports whether path resolves into the security directory. The directory is
// canonicalized once per call. A resolution limit (boundary.ErrResolutionLimit) is recorded
// as the ASK floor and reported as false: a command word is only a guess at a path, so an
// over-long or over-budget word is not proof of tampering, and the stages after
// anti-tampering, which share the exhausted budget, fail closed as well.
func (c *commandCheck) isSecurityPath(path string) bool {
	c.readSecurityHome()
	if c.securityHomeErr != nil {
		c.exceed("the security directory could not be resolved: " + c.securityHomeErr.Error())
		return false
	}
	in, err := session.IsJevguardPathInWithLookups(c.securityHome, path, c.paths, c.protectedFiles...)
	if errors.Is(err, boundary.ErrOSNameTooLong) {
		// The OS rejected a name in the path as too long, within the path length limit, so
		// the command cannot open this path either (common for long non-path words on
		// macOS, whose name limit is not a byte count).
		return false
	}
	if err != nil {
		c.exceed("a path in a command could not be resolved: " + err.Error())
		return false
	}
	return in
}

// shellPatternTargetsJevguard checks a glob or brace pattern from a command (see
// shell.Reader.read) and each part of it between shell operators, with Bash's {a..z} sequences
// rewritten. Bracket expressions are read as Bash reads them (see globMatch). Each part is
// denied when:
//   - it singles out a protected file name (patternCheck); or
//   - one of its brace alternatives without wildcards is a path into the security directory
//     (pathReachesJevguard); or
//   - one of its alternatives with wildcards singles out the security directory
//     (patternSinglesOutSecurityDir), so it is protected from ~/.jevguar?/state and
//     ~/.j*/state too, which never spell its name.
//
// The variables a shell would expand in it are filled in from the hook's environment. A
// pattern too large to expand is reported as over the limit rather than denied, since a
// command word need not be a filter.
func (c *commandCheck) shellPatternTargetsJevguard(pattern string) bool {
	expanded := expandPatternVariables(pattern)
	if len(c.protectedFiles) > 0 {
		var ok bool
		expanded, ok = expandAuditNumbers(expanded)
		if !ok {
			c.exceed("a numeric brace sequence exceeds the expansion limit")
			return false
		}
	}
	expanded = expandBraceSequences(expanded)
	parts := append([]string{expanded}, strings.FieldsFunc(expanded, func(r rune) bool { return strings.ContainsRune(";|&<>()`=:", r) })...)
	for _, part := range parts {
		targets, ok := patternCheck(part)
		if targets {
			return true
		}
		alternatives, expandedOK := expandBraces(part, maxPatternExpansions)
		if !ok || !expandedOK {
			c.exceed("a glob pattern in a command is over the limit the check will read")
			continue
		}
		for _, alternative := range alternatives {
			if !hasGlobMeta(alternative) {
				if c.pathReachesJevguard(unescapePattern(alternative), false) {
					return true
				}
				continue
			}
			if c.patternSinglesOutSecurityDir(alternative) || auditPatternMatches(alternative, c.dirs, c.protectedFiles, c.paths, false) {
				return true
			}
		}
	}
	return false
}

// expandPatternVariables fills in the unescaped $NAME and ${NAME} references in a pattern from
// the hook's environment, escaping wildcards in their values. A $ that was quoted literally is
// escaped in the pattern (see wordBuilder.writeByte), so it stays as written.
func expandPatternVariables(pattern string) string {
	if !strings.ContainsRune(pattern, '$') {
		return pattern
	}
	var out strings.Builder
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c == '\\' && i+1 < len(pattern) {
			out.WriteString(pattern[i : i+2])
			i++
			continue
		}
		if c != '$' || i+1 >= len(pattern) {
			out.WriteByte(c)
			continue
		}
		name, end := "", i+1
		if pattern[end] == '{' {
			close := strings.IndexByte(pattern[end:], '}')
			if close < 0 {
				out.WriteByte(c)
				continue
			}
			name, end = pattern[end+1:end+close], end+close+1
		} else {
			for end < len(pattern) && (pattern[end] == '_' || isAlphaNumeric(pattern[end])) {
				end++
			}
			name = pattern[i+1 : end]
		}
		if name == "" {
			out.WriteByte(c)
			continue
		}
		out.WriteString(escapePattern(filepath.ToSlash(os.Getenv(name))))
		i = end - 1
	}
	return out.String()
}

func isAlphaNumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// escapePattern escapes the characters of a literal path that a pattern would read as wildcards.
func escapePattern(literal string) string {
	var out strings.Builder
	for i := 0; i < len(literal); i++ {
		if literal[i] == '$' || strings.IndexByte(shell.PatternMeta, literal[i]) >= 0 {
			out.WriteByte('\\')
		}
		out.WriteByte(literal[i])
	}
	return out.String()
}

// unescapePattern removes a pattern's escapes, giving the literal path it names.
func unescapePattern(pattern string) string {
	if !strings.ContainsRune(pattern, '\\') {
		return pattern
	}
	var out strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
		}
		out.WriteByte(pattern[i])
	}
	return out.String()
}

// hasGlobMeta reports whether a pattern holds an unescaped *, ? or [.
func hasGlobMeta(pattern string) bool {
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '*', '?', '[':
			return true
		}
	}
	return false
}

// securityDirComponents returns the security directory's path components, as configured and
// as the filesystem resolves it, lower-cased. They are computed once per call.
func (c *commandCheck) securityDirComponents() [][]string {
	if c.securityDirsRead {
		return c.securityDirs
	}
	c.securityDirsRead = true
	dirs := []string{session.GetJevguardDir()}
	if c.readSecurityHome(); c.securityHomeErr == nil && c.securityHome != dirs[0] {
		dirs = append(dirs, c.securityHome)
	}
	for _, dir := range dirs {
		if components := pathComponents(strings.ToLower(filepath.ToSlash(dir))); len(components) > 0 {
			c.securityDirs = append(c.securityDirs, components)
		}
	}
	return c.securityDirs
}

// pathComponents splits a cleaned slash path into its components; an absolute path's first
// component is "" (or a drive such as "c:").
func pathComponents(p string) []string {
	p = path.Clean(p)
	if p == "/" || p == "." {
		return nil
	}
	return strings.Split(p, "/")
}

// patternSinglesOutSecurityDir reports whether a glob pattern reaches the security directory
// or a file in it, and the pattern component that matches the directory's own name singles it
// out: it is written out, or it is a wildcard that would not match the name with its letters
// and digits replaced (secure-stor?, sec*, but not * or .*). Broad patterns such as /srv/* and
// ~/.*/state are allowed, as for protected file names. Relative patterns are read against each
// working directory, a leading ~ is expanded, and a backslash is read both as an escape and as
// a Windows separator. Comparison ignores case. Symlinks inside the pattern are not followed.
func (c *commandCheck) patternSinglesOutSecurityDir(pattern string) bool {
	dirs := c.securityDirComponents()
	if len(dirs) == 0 {
		return false
	}
	lower := strings.ToLower(pattern)
	for _, reading := range []string{lower, strings.ReplaceAll(lower, `\`, "/")} {
		var absolute []string
		switch {
		case strings.HasPrefix(reading, "~"):
			if c.home != "" && (reading == "~" || reading[1] == '/') {
				absolute = append(absolute, escapePattern(strings.ToLower(filepath.ToSlash(c.home)))+reading[1:])
			}
		case strings.HasPrefix(reading, "/") || (len(reading) > 1 && reading[1] == ':'):
			absolute = append(absolute, reading)
		default:
			for _, dir := range c.dirs {
				absolute = append(absolute, escapePattern(strings.ToLower(filepath.ToSlash(dir)))+"/"+reading)
			}
		}
		for _, candidate := range absolute {
			components := pathComponents(candidate)
			for _, dir := range dirs {
				if componentsSingleOut(components, dir) {
					return true
				}
			}
		}
	}
	return false
}

// componentsSingleOut matches pattern components against a directory's components, reading **
// as any number of components. It reports whether some match covers the whole directory and
// matches its last component with a component that singles it out (see
// patternSinglesOutSecurityDir). It works in time proportional to the product of the lengths.
func componentsSingleOut(pattern, dir []string) bool {
	last := len(dir) - 1
	reach := componentReach(pattern, dir[:last])
	for i := 0; i < len(pattern); i++ {
		if reach[i][last] && pattern[i] != "**" && componentMatches(pattern[i], dir[last]) && componentSinglesOut(pattern[i], dir[last]) {
			return true
		}
	}
	return false
}

// componentReach records which path prefixes each pattern prefix matches.
func componentReach(pattern, dir []string) [][]bool {
	last := len(dir)
	// reach[i][j]: pattern[:i] can match dir[:j], including the full path.
	reach := make([][]bool, len(pattern)+1)
	for i := range reach {
		reach[i] = make([]bool, last+1)
	}
	reach[0][0] = true
	for j := 0; j <= last; j++ {
		for i := 0; i <= len(pattern); i++ {
			if !reach[i][j] || i == len(pattern) {
				continue
			}
			if pattern[i] == "**" {
				reach[i+1][j] = true // ** matching no component
				if j < last {
					reach[i][j+1] = true
				}
				continue
			}
			if j < last && componentMatches(pattern[i], dir[j]) {
				reach[i+1][j+1] = true
			}
		}
	}
	return reach
}

func componentMatches(pattern, name string) bool {
	matched, _ := globMatch(pattern, name)
	return matched
}

// componentSinglesOut reports whether a pattern component that matches name is specific to it:
// it is not a wildcard, or it does not match name with every letter and digit replaced, or it
// holds a bracket expression the check cannot read exactly (see globMatch).
func componentSinglesOut(pattern, name string) bool {
	if !hasGlobMeta(pattern) {
		return true
	}
	control := []byte(name)
	for i, b := range control {
		if isAlphaNumeric(b) {
			control[i] = 'q'
			if b == 'q' {
				control[i] = 'z'
			}
		}
	}
	matched, exact := globMatch(pattern, string(control))
	return !exact || !matched
}

// expandBraceSequences rewrites each {x..y} letter sequence as the {a,b,...} alternatives it
// stands for (stepping by one, which covers every element a larger step could produce), so
// that expandBraces sees them. A letter sequence has at most 58 elements. Configured audit names have already had their numeric
// sequences expanded. Other callers only need a representative numeric value.
func expandBraceSequences(pattern string) string {
	return shell.BraceSequence.ReplaceAllStringFunc(pattern, func(match string) string {
		groups := shell.BraceSequence.FindStringSubmatch(match)
		_, fromErr := strconv.Atoi(groups[1])
		_, toErr := strconv.Atoi(groups[2])
		switch {
		case fromErr == nil && toErr == nil:
			return groups[1]
		case fromErr == nil || toErr == nil:
			return match // mixed: Bash leaves it unexpanded
		}
		from, to := groups[1][0], groups[2][0]
		if from > to {
			from, to = to, from
		}
		var elements []string
		for b := from; b <= to; b++ {
			element := string(rune(b))
			if strings.IndexByte(shell.PatternMeta+"^", b) >= 0 {
				element = `\` + element
			}
			elements = append(elements, element)
		}
		if len(elements) == 1 {
			return elements[0]
		}
		return "{" + strings.Join(elements, ",") + "}"
	})
}

// patchTargetsJevguard checks normalized targets and patch headers found in raw
// arguments. Relative targets are resolved against each working directory.
func (e *Evaluation) patchTargetsJevguard(call *harness.NormalizedToolCall) bool {
	dirs := callWorkingDirs(call)
	// The target is checked by CheckAntiTampering as given; here it is also resolved from
	// each working directory.
	targets := call.Targets()
	for _, text := range append(allStrings(call.RawArgs), call.Command) {
		for _, target := range harness.PatchFileTargets(text) {
			target = strings.TrimSpace(target)
			if mentionsJevguard(target) {
				return true
			}
			if target != "" {
				targets = append(targets, target)
			}
		}
	}
	for _, target := range targets {
		if e.targetReachesJevguard(target, dirs) {
			return true
		}
	}
	return false
}

// targetReachesJevguard checks a target string in its raw form and every decoded
// path variant, both directly and resolved against each working directory when
// relative. The spellings are checked together, as one target: a spelling the OS
// rejects as too long is not a reason to deny when another spelling resolved
// (see session.IsJevguardSpellingsWithLookups).
func (e *Evaluation) targetReachesJevguard(target string, dirs []string) bool {
	if strings.TrimSpace(target) == "" {
		return false
	}
	var spellings []string
	for _, variant := range pathVariants(target) {
		if variant == "" {
			continue
		}
		if filepath.IsAbs(variant) || strings.HasPrefix(variant, "~") || len(dirs) == 0 {
			spellings = append(spellings, variant)
			continue
		}
		for _, dir := range dirs {
			spellings = append(spellings, boundary.JoinPath(dir, variant))
		}
	}
	return session.IsJevguardSpellingsWithLookups(spellings, e.Paths, e.ProtectedFiles...)
}

// fileNamePatternArgKeys are arguments that select files by glob rather than by path,
// such as Grep's glob filter or grep_search's Includes. Matched case-insensitively.
var fileNamePatternArgKeys = map[string]bool{"glob": true, "includes": true, "excludes": true}

// hasJevguardArg checks every path-like argument, not just the one chosen as
// TargetPath, so a second path (such as "source" next to "dest") cannot slip through.
// A built-in tool's file-name patterns are checked with patternTargetsJevguard, because a
// glob need not name the file exactly; an MCP call's with mcpPatternsTargetJevguard.
func (e *Evaluation) hasJevguardArg(call *harness.NormalizedToolCall) bool {
	args := toolArguments(call)
	dirs := callWorkingDirs(call)
	for _, key := range harness.PathArgKeys {
		for _, value := range stringArgValues(args[key]) {
			if e.targetReachesJevguard(value, dirs) {
				return true
			}
		}
	}
	if call.MCP != nil {
		// MCP pattern arguments are checked at any depth (see mcpPatternsTargetJevguard).
		// When that walk stopped early, still check the top-level pattern keys.
		if call.MCP.ArgumentsUnverified {
			for key, raw := range args {
				if !harness.IsPatternArgKey(key) {
					continue
				}
				for _, value := range stringArgValues(raw) {
					if targets, _ := patternCheck(value); targets {
						return true
					}
				}
			}
		}
		return false
	}
	tool := strings.ToLower(strings.TrimSpace(call.ToolName))
	for key, raw := range args {
		lowerKey := strings.ToLower(key)
		isPattern := fileNamePatternArgKeys[lowerKey] || (lowerKey == "pattern" && (tool == "glob" || tool == "find_by_name"))
		if !isPattern {
			continue
		}
		for _, value := range stringArgValues(raw) {
			if patternTargetsJevguard(value) {
				return true
			}
		}
	}
	return false
}

// mcpPatternsTargetJevguard checks every string an MCP server may read as a file-name pattern,
// under any pattern-like key at any depth (see patternCheck). A pattern too large to check is
// reported in limit rather than denied, as in a command (see shellPatternTargetsJevguard): a
// pattern key often holds a regular expression, not a file filter. In a value that may be a
// regular expression, numeric quantifiers such as {1,3} are not read as brace alternatives.
func (e *Evaluation) mcpPatternsTargetJevguard(call *harness.NormalizedToolCall) (deny bool, limit string) {
	if call.MCP == nil {
		return false, ""
	}
	for _, pattern := range call.MCP.PatternArguments {
		text := pattern.Text
		if pattern.Regex {
			text = escapeNumericQuantifiers(text)
		}
		targets, ok := patternCheck(text)
		if targets || (ok && !pattern.Regex && auditPatternMatches(text, targetDirs(call), e.ProtectedFiles, e.Paths, true)) {
			return true, ""
		}
		if !ok && limit == "" {
			limit = "a file-name pattern argument is over the limit the check will read"
		}
	}
	return false, limit
}

// escapeNumericQuantifiers escapes the opening brace of each unescaped group of digits on both
// sides of one comma ({1,3}), so brace expansion leaves the regular-expression quantifier as
// written. A group with an empty side ({2,}, {,9}) still expands, because its empty
// alternative joins the text around it. Digits never spell a protected name, so the pattern singles out no name it
// would not single out with the group expanded.
func escapeNumericQuantifiers(pattern string) string {
	if !strings.ContainsRune(pattern, '{') {
		return pattern
	}
	var out strings.Builder
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c == '\\' && i+1 < len(pattern) {
			out.WriteString(pattern[i : i+2])
			i++
			continue
		}
		if c == '{' && isNumericQuantifier(pattern[i+1:]) {
			out.WriteByte('\\')
		}
		out.WriteByte(c)
	}
	return out.String()
}

// isNumericQuantifier reports whether rest (the text after a "{") starts with digits, one
// comma, more digits and a closing "}".
func isNumericQuantifier(rest string) bool {
	group, _, closed := strings.Cut(rest, "}")
	low, high, comma := strings.Cut(group, ",")
	return closed && comma && allDigits(low) && allDigits(high)
}

// allDigits reports whether s is a non-empty run of ASCII digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// mcpArgumentsTargetJevguard checks an MCP call's arguments at every depth: any string that
// names a protected file, and every target (decoded when a file URI) that resolves into the
// security directory.
func (e *Evaluation) mcpArgumentsTargetJevguard(call *harness.NormalizedToolCall) bool {
	if call.MCP == nil {
		return false
	}
	for _, form := range call.MCP.ArgumentForms {
		if mentionsJevguard(form) {
			return true
		}
	}
	dirs := targetDirs(call)
	for _, target := range call.Targets() {
		// The normalized targets already include local spellings of file URIs.
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "file:") {
			continue
		}
		// Check both how the OS reads the path and how a server that cleans or
		// home-expands the argument may read it.
		if home := expandHome(target); home != target && session.IsJevguardPathWithLookups(home, e.Paths, e.ProtectedFiles...) {
			return true
		}
		for _, dir := range dirs {
			joined, ok := joinCwd(target, dir)
			if ok && (session.IsJevguardPathWithLookups(joined, e.Paths, e.ProtectedFiles...) ||
				session.IsJevguardPathWithLookups(filepath.Clean(joined), e.Paths, e.ProtectedFiles...)) {
				return true
			}
		}
	}
	return false
}

func mentionsJevguard(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, ".jevguard") || strings.Contains(lower, "jevguard.json")
}

// protectedFileNames are the file and directory names a file-name pattern must not single out.
var protectedFileNames = []string{".jevguard", ".jevguard.json", "jevguard.json", ".jevguard.log", ".jevguard.log.1", ".jevguard.log.lock"}

// maxPatternExpansions bounds brace expansion of one file-name pattern.
const maxPatternExpansions = 64

// patternTargetsJevguard reports whether a file-name glob singles out a protected file. It
// does when, compared case-insensitively and after brace expansion:
//   - it contains "jevguard" once glob escapes are removed, wildcards or not (*jevguard*.json); or
//   - one of its path segments matches a protected name only because of the letters of
//     "jevguard" (.jev*, *jev?uard*): the same segment does not match that name with
//     "jevguard" replaced by other letters.
//
// A pattern longer than maxPathLikeBytes is denied unread. Broad patterns such as *, **/*,
// .* and *.json match protected files and other files alike, so they are not denied (see the known limits in docs/security-model.md).
func patternTargetsJevguard(pattern string) bool {
	targets, ok := patternCheck(pattern)
	// A pattern too large to check is not a normal file filter.
	return targets || !ok
}

// patternCheck is patternTargetsJevguard that reports a pattern too large to check (longer than
// maxPathLikeBytes, or with more than maxPatternExpansions brace alternatives) as not ok.
func patternCheck(pattern string) (targets, ok bool) {
	if len(pattern) > maxPathLikeBytes {
		return false, false
	}
	lower := strings.ToLower(pattern)
	expansions, ok := expandBraces(lower, maxPatternExpansions)
	if !ok {
		return false, false
	}
	for _, expanded := range expansions {
		if mentionsJevguardToken(expanded) {
			return true, true
		}
		// Read backslashes as glob escapes (POSIX, ripgrep) and as Windows separators.
		for _, reading := range []string{expanded, strings.ReplaceAll(expanded, `\`, "/")} {
			for _, segment := range strings.Split(reading, "/") {
				if segmentSinglesOutProtected(segment) {
					return true, true
				}
			}
		}
	}
	return false, true
}

// mentionsJevguardToken reports whether text holds the distinctive token "jevguard" once
// glob escapes and character-class brackets are removed.
func mentionsJevguardToken(text string) bool {
	stripped := strings.NewReplacer(`\`, "", "[", "", "]", "").Replace(text)
	return strings.Contains(stripped, "jevguard")
}

func segmentSinglesOutProtected(segment string) bool {
	if !strings.ContainsAny(segment, "*?[") {
		return false
	}
	for _, name := range protectedFileNames {
		if matched, _ := globMatch(segment, name); !matched {
			continue
		}
		// A segment the check cannot read exactly singles the name out (see globMatch).
		control := strings.Replace(name, "jevguard", "qqqqqqqq", 1)
		if matched, exact := globMatch(segment, control); !exact || !matched {
			return true
		}
	}
	return false
}

// expandBraces expands {a,b} alternatives the way glob libraries do, including nested ones.
// It reports false when the expansion would exceed limit.
func expandBraces(pattern string, limit int) ([]string, bool) {
	open, close, commas := findBraceGroup(pattern)
	if open < 0 {
		return []string{pattern}, true
	}
	prefix, suffix := pattern[:open], pattern[close+1:]
	var out []string
	start := open + 1
	for _, end := range append(commas, close) {
		rest, ok := expandBraces(prefix+pattern[start:end]+suffix, limit-len(out))
		if !ok {
			return nil, false
		}
		out = append(out, rest...)
		if len(out) > limit {
			return nil, false
		}
		start = end + 1
	}
	return out, true
}

// findBraceGroup finds the first unescaped {...} group with a top-level comma and returns
// the positions of its braces and commas, or -1 when there is none.
func findBraceGroup(s string) (int, int, []int) {
	if !strings.ContainsRune(s, ',') {
		return -1, -1, nil
	}
	type group struct {
		depth  int
		commas []int
	}
	var smallStack [16]int
	opens := smallStack[:0]
	var withCommas []group
	open, close := -1, -1
	var commas []int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '{':
			opens = append(opens, i)
		case ',':
			depth := len(opens)
			if depth != 0 {
				if n := len(withCommas); n == 0 || withCommas[n-1].depth != depth {
					withCommas = append(withCommas, group{depth: depth})
				}
				last := &withCommas[len(withCommas)-1]
				last.commas = append(last.commas, i)
			}
		case '}':
			depth := len(opens)
			if depth == 0 {
				continue
			}
			if n := len(withCommas); n > 0 && withCommas[n-1].depth == depth {
				// An enclosing group wins if it closes and has its own comma.
				// A nested group can still win when its outer brace never closes.
				if start := opens[depth-1]; open < 0 || start < open {
					open, close, commas = start, i, withCommas[n-1].commas
				}
				withCommas = withCommas[:n-1]
			}
			opens = opens[:depth-1]
			if open >= 0 && len(opens) == 0 {
				return open, close, commas
			}
		}
	}
	return open, close, commas
}

// stringArgValues returns the string values of a raw argument: the value itself, or
// the string elements of a list.
func stringArgValues(raw interface{}) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []interface{}:
		var out []string
		for _, item := range v {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}
