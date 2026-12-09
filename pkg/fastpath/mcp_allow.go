package fastpath

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/hookconfig"
)

// MCPAllowEligibility reports whether a normalized call has the argument shape required for
// a user allow rule. It is an allowlist: every argument key and string value must be plain
// text or a plain https URL (see mcpAllowCheck), so anything that could name a local file
// beyond a plain word is ineligible. The caller must enforce the deterministic floors
// separately. An ineligible allow rule leaves the decision to ordinary evaluation.
//
// It is a best-effort syntactic guard over local names, not a semantic safety proof: a
// server may still interpret a plain word or a web URL in ways no syntax shows (as a query,
// a name relative to its own directory, or a host that resolves to a local address).
func (f *Filter) MCPAllowEligibility(call *harness.NormalizedToolCall) (eligible bool, reason string) {
	if call == nil || call.MCP == nil || !call.MCP.IdentityVerified {
		return false, "MCP identity is not verified"
	}
	if !reportsWorkingDirectory(call) {
		// No directory to check local names against; the hook process directory is not one.
		return false, "the harness reported no workspace root"
	}
	if !isPlainIdentityName(call.MCP.Server) || !isPlainIdentityName(call.MCP.Tool) {
		return false, "an MCP server or tool name is not plain"
	}
	if call.MCP.ArgumentsUnverified || call.MCP.ArgumentLookupsSkipped {
		return false, "MCP argument scan is incomplete"
	}
	if call.MCP.ArgumentsNotObject {
		return false, "MCP arguments are not an object"
	}
	if call.MCP.HasCommandKey || len(call.MCP.CommandArguments) > 0 {
		return false, "an MCP argument may hold a command"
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
// can be, a probe beyond the budget, or a directory with more entries than the check reads
// makes the call ineligible.
const (
	maxMCPAllowProbes    = 8192
	maxMCPAllowNameBytes = 255
	maxMCPAllowDirNames  = 8192
)

// mcpAllowCheck holds the protected names and the directories whose entries an argument
// must not name.
type mcpAllowCheck struct {
	protected []string
	dirs      []string
	entries   map[string]bool
	probes    int

	// otherNames are the lower-case entry names of dirs that contain a character other than
	// a letter, digit, ".", "_" or "-": the tokens of plain text cannot spell them, so the
	// text is searched for them instead. otherErr is set when the entries could not be read.
	otherNames []string
	otherRead  bool
	otherErr   bool
}

// argument returns why one key or value is not plain, or "". A value under a path-like or
// directory-like key is never plain, except a web URL under a URL or URI key. A verified
// envelope field names the server or the tool: it needs only a name's characters.
func (c *mcpAllowCheck) argument(arg harness.MCPArgumentString) string {
	if arg.Envelope {
		if arg.Text == "" || strings.ContainsFunc(arg.Text, func(r rune) bool { return !isNameRune(r) }) ||
			!isPlainIdentityName(arg.Text) {
			return "an MCP server or tool name is not plain"
		}
		return ""
	}
	u, isURL := plainWebURL(arg.Text)
	switch {
	case arg.PathKey && !(arg.URLKey && isURL):
		return "an MCP argument is a path or directory argument"
	case isURL:
		return c.urlReason(u)
	case !isPlainText(arg.Text):
		return "an MCP argument is not plain text"
	}
	if reason := c.otherNamesReason(arg.Text); reason != "" {
		return reason
	}
	return c.tokensReason(arg.Text, true)
}

// reportsWorkingDirectory reports whether the harness named a directory or a workspace root
// for the call.
func reportsWorkingDirectory(call *harness.NormalizedToolCall) bool {
	if call.NoWorkspaceRoot {
		return false
	}
	if strings.TrimSpace(call.Cwd) != "" {
		return true
	}
	for _, root := range call.WorkspaceRoots {
		if strings.TrimSpace(root) != "" {
			return true
		}
	}
	return false
}

// isPlainIdentityName reports whether a server or tool name cannot read as a relative path
// step: it is not "..", has no "..", and neither starts nor ends with ".".
func isPlainIdentityName(name string) bool {
	return !strings.Contains(name, "..") && !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".")
}

// plainArgChars are the characters of plain text: letters, digits, space and punctuation that
// is neither path, glob, variable, quoting nor command syntax of a shell.
const plainArgChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.,:+=#@-"

var (
	// ownerRepoForm is the one shape of plain text with a slash: "owner/repo".
	ownerRepoForm = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*/[A-Za-z0-9_-][A-Za-z0-9._-]*$`)
	// driveForm is a Windows drive prefix such as "D:".
	driveForm = regexp.MustCompile(`(^|[^A-Za-z0-9_])[A-Za-z]:`)
	// schemeForm is a URI scheme followed by more text, as in "file:notes.txt".
	schemeForm = regexp.MustCompile(`(^|[^A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*:[^ ]`)
)

// isPlainText reports whether text is plain: only plainArgChars, a slash only in the form
// "owner/repo", no ".." or "::", no drive or URI scheme prefix, and no word starting or
// ending with "." (Windows drops a trailing dot from a file name).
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
		if strings.HasPrefix(token, ".") || strings.HasSuffix(strings.TrimSuffix(token, ":"), ".") {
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

// plainWebURL parses a plain https URL: printable ASCII without spaces or backslashes, a
// public DNS host name (not an address or a local-network name), an optional port from 1 to
// 65535 in canonical form, no user information, an explicit path without empty segments or
// encoded separators, and no encoded dot.
func plainWebURL(text string) (*url.URL, bool) {
	lower := strings.ToLower(text)
	if !strings.HasPrefix(lower, "https://") || strings.Contains(lower, "%2e") ||
		strings.ContainsFunc(text, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' }) {
		return nil, false
	}
	u, err := url.Parse(text)
	if err != nil || u.Opaque != "" || u.User != nil || !strings.HasPrefix(u.Path, "/") ||
		strings.ContainsAny(u.Host, "[]") || !isDNSName(u.Hostname()) || isLocalNetworkHost(u.Hostname()) {
		return nil, false
	}
	escapedPath := strings.ToLower(u.EscapedPath())
	if strings.Contains(escapedPath, "//") || strings.Contains(escapedPath, "%2f") || strings.Contains(escapedPath, "%5c") {
		return nil, false
	}
	if u.Host != u.Hostname() {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 || u.Port() != strconv.Itoa(port) || u.Host != u.Hostname()+":"+u.Port() {
			return nil, false
		}
	}
	return u, true
}

// localNetworkLabels are top-level names reserved for, or commonly used on, local networks.
var localNetworkLabels = map[string]bool{
	"localhost": true, "localdomain": true, "local": true, "internal": true,
	"home": true, "arpa": true, "lan": true, "corp": true,
}

// isLocalNetworkHost reports whether a host's last label, or the whole host, is a
// local-network name such as "localhost" or "internal", in any letter case.
func isLocalNetworkHost(host string) bool {
	lower := strings.ToLower(host)
	labels := strings.Split(lower, ".")
	return localNetworkLabels[lower] || localNetworkLabels[labels[len(labels)-1]]
}

// isDNSName reports whether host is a dotted DNS name whose last label has a letter, not an
// address in any notation (dotted, numeric, octal or hex labels), a single label or a drive.
func isDNSName(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 2 || net.ParseIP(host) != nil {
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
	last := labels[len(labels)-1]
	return strings.ContainsFunc(last, isASCIILetter) && !isNumericLabel(last)
}

// isNumericLabel reports whether a host label reads as a number: decimal, octal or "0x" hex.
func isNumericLabel(label string) bool {
	lower := strings.ToLower(label)
	if hex, ok := strings.CutPrefix(lower, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return strings.Trim(lower, "0123456789") == ""
}

func isASCIILetter(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'
}

// urlReason checks a web URL piece by piece: the scheme and host, and each decoded path
// segment, query parameter and the fragment, which must be plain text without spaces. A
// query is decoded as a form ("+" is a space).
func (c *mcpAllowCheck) urlReason(u *url.URL) string {
	if reason := c.tokensReason(u.Scheme+": "+u.Hostname(), true); reason != "" {
		return reason
	}
	if reason := c.otherNamesReason(u.Host); reason != "" {
		return reason
	}
	var decoded []string
	for _, piece := range append(strings.Split(u.EscapedPath(), "/"), u.EscapedFragment()) {
		text, err := url.PathUnescape(piece)
		if err != nil {
			return "an MCP argument URL is not plain"
		}
		decoded = append(decoded, text)
	}
	if u.RawQuery != "" {
		for _, piece := range strings.Split(u.RawQuery, "&") {
			text, err := url.QueryUnescape(piece)
			if err != nil {
				return "an MCP argument URL is not plain"
			}
			decoded = append(decoded, text)
		}
	}
	for _, text := range decoded {
		if strings.Contains(text, " ") || !isPlainText(text) {
			return "an MCP argument URL is not plain"
		}
		if reason := c.otherNamesReason(text); reason != "" {
			return reason
		}
		if reason := c.tokensReason(text, true); reason != "" {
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
		if strings.Contains(guardNameReplacer.Replace(lower), "jevguard") {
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

// guardNameReplacer removes the separators of "jev-guard", "jev_guard" and "jev.guard".
var guardNameReplacer = strings.NewReplacer("-", "", "_", "", ".", "")

// otherNamesReason returns why text contains, in any letter case, the name of a local entry
// that has characters plain tokens cannot spell, such as "my notes" or "a+b".
func (c *mcpAllowCheck) otherNamesReason(text string) string {
	if !c.otherRead {
		c.otherRead = true
		c.readOtherNames()
	}
	if c.otherErr {
		return "MCP argument names could not be checked"
	}
	lower := strings.ToLower(text)
	for _, name := range c.otherNames {
		if strings.Contains(lower, name) {
			return "an MCP argument names an existing local entry"
		}
	}
	return ""
}

// readOtherNames lists each directory once, within maxMCPAllowDirNames names in all.
func (c *mcpAllowCheck) readOtherNames() {
	budget := maxMCPAllowDirNames
	for _, dir := range c.dirs {
		names, err := readDirNames(dir, budget+1)
		if err != nil || len(names) > budget {
			c.otherErr = true
			return
		}
		budget -= len(names)
		for _, name := range names {
			if strings.ContainsFunc(name, func(r rune) bool { return !isNameRune(r) }) {
				c.otherNames = append(c.otherNames, strings.ToLower(name))
			}
		}
	}
}

func readDirNames(dir string, limit int) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(limit)
	if err == io.EOF {
		err = nil
	}
	return names, err
}

// exists reports whether name is an entry of any directory, within the probe budget. A
// lookup that fails for any reason other than a missing entry is not ok.
func (c *mcpAllowCheck) exists(name string) (exists, ok bool) {
	// The scanner also emits the base word. On Windows a trailing colon is
	// stream syntax and cannot be a separate directory entry.
	if runtime.GOOS == "windows" && strings.HasSuffix(name, ":") {
		return false, true
	}
	if exists, seen := c.entries[name]; seen {
		return exists, true
	}
	for _, dir := range c.dirs {
		if c.probes >= maxMCPAllowProbes {
			return false, false
		}
		c.probes++
		_, err := os.Lstat(boundary.JoinPath(dir, name))
		if err == nil {
			c.entries[name] = true
			return true, true
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, false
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
	// Repository Git config files beyond ".git/config" (see isRepoGitConfigPath).
	add("config.worktree", true)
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
