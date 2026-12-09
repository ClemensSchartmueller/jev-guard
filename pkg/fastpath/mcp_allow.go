package fastpath

import (
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"unicode"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/hookconfig"
)

// MCPAllowEligibility reports whether a normalized call has the argument shape required for
// a user allow rule. It is an allowlist: every argument key and string value must be plain
// text or a plain web URL (see mcpAllowCheck), so anything that could name a local file
// beyond a plain word is ineligible. The caller must enforce the deterministic floors
// separately. An ineligible allow rule leaves the decision to ordinary evaluation.
func (f *Filter) MCPAllowEligibility(call *harness.NormalizedToolCall) (eligible bool, reason string) {
	if call == nil || call.MCP == nil || !call.MCP.IdentityVerified {
		return false, "MCP identity is not verified"
	}
	if call.MCP.ArgumentsUnverified || call.MCP.ArgumentLookupsSkipped {
		return false, "MCP argument scan is incomplete"
	}
	if reason := f.checkSensitiveMCPStrings(call); reason != "" {
		return false, reason
	}
	check := mcpAllowCheck{protected: f.mcpProtectedNames(), dirs: targetDirs(call), entries: map[string]bool{}}
	for _, arg := range call.MCP.ArgumentStrings {
		if reason := check.argument(arg); reason != "" {
			return false, reason
		}
	}
	return true, ""
}

// Bounds of the local-name probes of one eligibility check. A token longer than a file name
// can be, or a probe beyond the budget, makes the call ineligible.
const (
	maxMCPAllowProbes    = 8192
	maxMCPAllowNameBytes = 255
)

// mcpAllowCheck holds the protected names and the directories whose entries an argument
// must not name.
type mcpAllowCheck struct {
	protected []string
	dirs      []string
	entries   map[string]bool
	probes    int
}

// argument returns why one key or value is not plain, or "". A value under a path-like or
// directory-like key is never plain, except a web URL under a URL or URI key.
func (c *mcpAllowCheck) argument(arg harness.MCPArgumentString) string {
	u, isURL := plainWebURL(arg.Text)
	switch {
	case arg.PathKey && !(arg.URLKey && isURL):
		return "an MCP argument is a path or directory argument"
	case isURL:
		return c.urlReason(u)
	case !isPlainText(arg.Text):
		return "an MCP argument is not plain text"
	}
	return c.tokensReason(arg.Text, !arg.Envelope)
}

// plainArgChars are the characters of plain text: letters, digits, space and punctuation that
// is neither path, glob, variable nor quoting syntax of a shell.
const plainArgChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.,:;!'\"()+=#@-"

var (
	// ownerRepoForm is the one shape of plain text with a slash: "owner/repo".
	ownerRepoForm = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*/[A-Za-z0-9_-][A-Za-z0-9._-]*$`)
	// driveForm is a Windows drive prefix such as "D:".
	driveForm = regexp.MustCompile(`(^|[^A-Za-z0-9_])[A-Za-z]:`)
	// schemeForm is a URI scheme followed by more text, as in "file:notes.txt".
	schemeForm = regexp.MustCompile(`(^|[^A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*:[^ ]`)
)

// isPlainText reports whether text is plain: only plainArgChars, a slash only in the form
// "owner/repo", no ".." or "::", no drive or URI scheme prefix, and no word starting with ".".
func isPlainText(text string) bool {
	for i := 0; i < len(text); i++ {
		if !strings.ContainsRune(plainArgChars, rune(text[i])) && !(text[i] == '/' && ownerRepoForm.MatchString(text)) {
			return false
		}
	}
	if strings.Contains(text, "..") || strings.Contains(text, "::") || driveForm.MatchString(text) || schemeForm.MatchString(text) {
		return false
	}
	for _, token := range plainTokens(text) {
		if strings.HasPrefix(token, ".") {
			return false
		}
	}
	return true
}

// plainTokens splits text into the words a file name could be made of. A word followed by a
// colon is also returned with it, since "name:" can be a file name too.
func plainTokens(text string) []string {
	var tokens []string
	for _, word := range strings.FieldsFunc(text, func(r rune) bool { return !isNameRune(r) && r != ':' }) {
		parts := strings.Split(word, ":")
		for i, part := range parts {
			if part == "" {
				continue
			}
			tokens = append(tokens, part)
			if i < len(parts)-1 {
				tokens = append(tokens, part+":")
			}
		}
	}
	return tokens
}

func isNameRune(r rune) bool {
	return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-')
}

// plainWebURL parses a plain http or https URL: printable ASCII without spaces or
// backslashes, a dotted DNS host name, an optional numeric port, no user information, an
// explicit path, and no encoded dot.
func plainWebURL(text string) (*url.URL, bool) {
	lower := strings.ToLower(text)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") ||
		strings.Contains(lower, "%2e") || strings.ContainsFunc(text, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' }) {
		return nil, false
	}
	u, err := url.Parse(text)
	if err != nil || u.Opaque != "" || u.User != nil || !strings.HasPrefix(u.Path, "/") || !isDNSName(u.Hostname()) {
		return nil, false
	}
	for _, r := range u.Port() {
		if r < '0' || r > '9' {
			return nil, false
		}
	}
	return u, true
}

// isDNSName reports whether host is a dotted DNS name, not an address, a single label or a drive.
func isDNSName(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-')) {
				return false
			}
		}
	}
	return true
}

// urlReason checks a web URL piece by piece: the scheme and host, and each decoded path
// segment, query parameter and the fragment, which must be plain text without spaces.
func (c *mcpAllowCheck) urlReason(u *url.URL) string {
	if reason := c.tokensReason(u.Scheme+": "+u.Hostname(), true); reason != "" {
		return reason
	}
	pieces := strings.Split(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		pieces = append(pieces, strings.Split(u.RawQuery, "&")...)
	}
	pieces = append(pieces, u.EscapedFragment())
	for _, piece := range pieces {
		decoded, err := url.PathUnescape(piece)
		if err != nil || strings.Contains(decoded, " ") || !isPlainText(decoded) {
			return "an MCP argument URL is not plain"
		}
		if reason := c.tokensReason(decoded, true); reason != "" {
			return reason
		}
	}
	return ""
}

// tokensReason returns why a word of plain text names a protected file or, when local is
// set, an existing entry of a directory the server may resolve it from.
func (c *mcpAllowCheck) tokensReason(text string, local bool) string {
	for _, token := range plainTokens(text) {
		if len(token) > maxMCPAllowNameBytes {
			return "an MCP argument word is too long to check"
		}
		lower := strings.ToLower(token)
		if strings.Contains(lower, "jevguard") {
			return "an MCP argument names protected Jev Guard state"
		}
		for _, name := range c.protected {
			if matched, _ := path.Match(name, lower); matched || name == lower {
				return "an MCP argument names a protected file"
			}
		}
		if !local {
			continue
		}
		exists, ok := c.exists(token)
		if !ok {
			return "MCP argument names could not be checked"
		}
		if exists {
			return "an MCP argument names an existing local entry"
		}
	}
	return ""
}

// exists reports whether name is an entry of any directory, within the probe budget.
func (c *mcpAllowCheck) exists(name string) (exists, ok bool) {
	if exists, seen := c.entries[name]; seen {
		return exists, true
	}
	for _, dir := range c.dirs {
		if c.probes >= maxMCPAllowProbes {
			return false, false
		}
		c.probes++
		if _, err := os.Lstat(boundary.JoinPath(dir, name)); err == nil {
			c.entries[name] = true
			return true, true
		}
	}
	c.entries[name] = false
	return false, true
}

// mcpProtectedNames returns the lower-case file and directory names, some of them globs,
// that a plain argument word must not name: each name in a hook configuration path, the
// execution-sensitive names, Jev Guard's own files, and the names in the sensitive patterns
// (every segment of a relative pattern, the last segment of an absolute one).
func (f *Filter) mcpProtectedNames() []string {
	var names []string
	add := func(pattern string, all bool) {
		segments := strings.FieldsFunc(strings.ToLower(normalizePathSeparators(pattern)), func(r rune) bool { return r == '/' })
		if !all && len(segments) > 0 {
			segments = segments[len(segments)-1:]
		}
		for _, segment := range segments {
			// A segment of wildcards alone, as in "secrets/*", names no file by itself.
			if strings.Trim(segment, "*") != "" {
				names = append(names, segment)
			}
		}
	}
	for _, file := range hookconfig.Files() {
		add(file.Project, true)
		add(file.User, true)
	}
	for name := range ExecutionSensitiveDirs {
		add(name, true)
	}
	for name := range ExecutionSensitiveFiles {
		add(name, true)
	}
	for _, name := range protectedFileNames {
		add(name, true)
	}
	for _, pattern := range f.sensitiveFiles {
		add(pattern.normalized, !isAbsoluteConfigDir(pattern.normalized))
	}
	return names
}

// ExecutionSensitiveDirs are directories whose contents execute code or configure agents
// and hooks.
var ExecutionSensitiveDirs = map[string]bool{
	".git": true, ".github": true, ".husky": true, ".devcontainer": true,
	".claude": true, ".codex": true, ".cursor": true, ".gemini": true, ".agent": true,
	".agents": true, ".windsurf": true, ".vscode": true, ".idea": true, ".jevguard": true,
}

// ExecutionSensitiveFiles are lower-case base names of agent instruction and configuration files.
var ExecutionSensitiveFiles = map[string]bool{
	"claude.md": true, "agents.md": true, "gemini.md": true, ".mcp.json": true, ".envrc": true,
}
