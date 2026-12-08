package harness

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// MCPKind says whether an MCP call invokes a tool or reads resources.
type MCPKind string

const (
	MCPKindTool     MCPKind = "tool"
	MCPKindResource MCPKind = "resource"
)

// MCPCall is the harness-independent form of an MCP tool or resource call.
//
// Server and Tool are set only when IdentityVerified: the harness itself named the server
// and the tool, so a tool name cannot pass for another server's. An unverified call has
// only RawToolName and must never match a rule written for a server or tool.
//
// For Antigravity resource operations Tool is "list_resources" or "read_resource".
type MCPCall struct {
	Client           HarnessType
	Server           string
	Tool             string
	Arguments        map[string]interface{}
	RawToolName      string
	Kind             MCPKind
	IdentityVerified bool
	// ArgumentsUnverified means the arguments are nested deeper or hold more values than
	// the argument walk reads, so the checks on them are incomplete.
	ArgumentsUnverified bool
	// ArgumentStrings holds every string value and object key the walk read, for the checks
	// that apply to all of them (anti-tampering, sensitive files).
	ArgumentStrings []string
	// ArgumentDirs are the working directories named in the arguments at any depth, made
	// absolute against the call's directory. Relative targets are checked from each of them
	// as well as from the call's directory, since the server may use either.
	ArgumentDirs []string
}

// MCPMetadata is the MCP block reported outside the gate: in the TypeSafe request state and
// in `eval --json`. Server and tool are empty unless the harness verified them.
type MCPMetadata struct {
	Client           string `json:"client"`
	Server           string `json:"server,omitempty"`
	Tool             string `json:"tool,omitempty"`
	Kind             string `json:"kind"`
	IdentityVerified bool   `json:"identity_verified"`
}

// Metadata returns the reportable MCP block, or nil for a call that is not MCP.
func (m *MCPCall) Metadata() *MCPMetadata {
	if m == nil {
		return nil
	}
	return &MCPMetadata{
		Client:           string(m.Client),
		Server:           m.Server,
		Tool:             m.Tool,
		Kind:             string(m.Kind),
		IdentityVerified: m.IdentityVerified,
	}
}

// Bounds of the recursive MCP argument walk. Arguments beyond them are not read, and the
// call is marked ArgumentsUnverified.
const (
	maxMCPArgumentDepth = 32
	maxMCPArgumentNodes = 4096
)

// claudeMCPServer is Claude Code's mcp_server envelope field.
type claudeMCPServer struct {
	Name string
}

// normalizeClaudeMCP returns the MCP block of a Claude Code or Codex call, or nil when the
// tool is not an MCP tool. Claude Code names the server in mcp_server; Codex only in the
// tool name, so a Codex name is trusted only when it splits one way.
func normalizeClaudeMCP(h HarnessType, toolName string, args map[string]interface{}, server *claudeMCPServer) *MCPCall {
	if !IsMCPTool(toolName) {
		return nil
	}
	mcp := &MCPCall{Client: h, RawToolName: toolName, Kind: MCPKindTool, Arguments: argumentsOrEmpty(args)}
	rest, exact := strings.CutPrefix(toolName, "mcp__")
	if !exact {
		return mcp
	}
	switch h {
	case HarnessClaudeCode:
		if server == nil || !isIdentityName(server.Name) {
			return mcp
		}
		if tool, ok := strings.CutPrefix(rest, server.Name+"__"); ok && isIdentityName(tool) {
			mcp.Server, mcp.Tool, mcp.IdentityVerified = server.Name, tool, true
		}
	case HarnessCodex:
		name, tool, ok := strings.Cut(rest, "__")
		// Exactly one separator, and no underscore run around it that could split another way.
		if ok && isIdentityName(name) && isIdentityName(tool) && !strings.Contains(tool, "__") &&
			!strings.HasSuffix(name, "_") && !strings.HasPrefix(tool, "_") {
			mcp.Server, mcp.Tool, mcp.IdentityVerified = name, tool, true
		}
	}
	return mcp
}

// normalizeAntigravityMCP returns the MCP block of an Antigravity call, or nil when the tool
// is not an MCP tool. The lazy call_mcp_tool and the resource tools name the server in their
// arguments; an eager mcp_<server>_<tool> name cannot be split reliably.
func normalizeAntigravityMCP(toolName string, args map[string]interface{}) *MCPCall {
	mcp := &MCPCall{Client: HarnessAntigravity, RawToolName: toolName, Kind: MCPKindTool}
	server, serverOK := args["ServerName"].(string)
	serverOK = serverOK && isIdentityName(server)
	switch toolName {
	case "call_mcp_tool":
		tool, toolOK := args["ToolName"].(string)
		if inner, ok := args["Arguments"].(map[string]interface{}); ok {
			mcp.Arguments = inner
		} else {
			mcp.Arguments = map[string]interface{}{}
		}
		if serverOK && toolOK && isIdentityName(tool) {
			mcp.Server, mcp.Tool, mcp.IdentityVerified = server, tool, true
		}
		return mcp
	case "list_resources", "read_resource":
		mcp.Kind = MCPKindResource
		mcp.Arguments = withoutKey(args, "ServerName")
		if serverOK {
			mcp.Server, mcp.Tool, mcp.IdentityVerified = server, toolName, true
		}
		return mcp
	}
	if strings.HasPrefix(strings.ToLower(toolName), "mcp_") {
		mcp.Arguments = argumentsOrEmpty(args)
		return mcp
	}
	lower := strings.ToLower(toolName)
	if lower == "call_mcp_tool" || lower == "list_resources" || lower == "read_resource" {
		// Another spelling of an MCP tool: governed as MCP, never verified.
		mcp.Arguments = argumentsOrEmpty(args)
		if lower != "call_mcp_tool" {
			mcp.Kind = MCPKindResource
		}
		return mcp
	}
	return nil
}

// isIdentityName reports whether a server or tool name can identify one: it is not empty and
// has no surrounding whitespace, which a harness or a rule could read as another name.
func isIdentityName(name string) bool {
	return name != "" && name == strings.TrimSpace(name)
}

func argumentsOrEmpty(args map[string]interface{}) map[string]interface{} {
	if args == nil {
		return map[string]interface{}{}
	}
	return args
}

func withoutKey(args map[string]interface{}, key string) map[string]interface{} {
	out := make(map[string]interface{}, len(args))
	for k, v := range args {
		if k != key {
			out[k] = v
		}
	}
	return out
}

// mcpArgumentScan is the result of walking every argument of an MCP call.
type mcpArgumentScan struct {
	// Strings holds every string value (and object key) in walk order.
	Strings []string
	// Targets are the values that may name a local path, as a tool would open them.
	Targets []string
	// Dirs are the working directories named in the arguments, at any depth, made absolute
	// against the call's directory without cleaning.
	Dirs       []string
	Unverified bool
}

// pathArgKeySet holds PathArgKeys and CwdArgKeys, lower-cased.
var pathArgKeySet = func() map[string]bool {
	set := map[string]bool{}
	for _, key := range append(append([]string{}, PathArgKeys...), CwdArgKeys...) {
		set[strings.ToLower(key)] = true
	}
	return set
}()

// cwdArgKeySet holds CwdArgKeys, lower-cased.
var cwdArgKeySet = func() map[string]bool {
	set := map[string]bool{}
	for _, key := range CwdArgKeys {
		set[strings.ToLower(key)] = true
	}
	return set
}()

// pathKeySuffixes mark further path-like keys, such as "output_path" or "configFile".
var pathKeySuffixes = []string{"path", "paths", "file", "files", "dir", "directory", "folder", "uri", "filename"}

func isPathLikeKey(key string) bool {
	lower := strings.ToLower(key)
	if pathArgKeySet[lower] {
		return true
	}
	for _, suffix := range pathKeySuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// mcpArgumentString is one string the walk read, with whether it sits under a path-like key.
type mcpArgumentString struct {
	value   string
	pathKey bool
}

// scanMCPArguments walks args up to maxMCPArgumentDepth levels and maxMCPArgumentNodes
// values. It collects every string, object keys included, and as targets every one that may
// name a local path (see localPathTarget). Relative names are looked up from cwd and from
// every working directory the arguments name.
func scanMCPArguments(args map[string]interface{}, cwd string) mcpArgumentScan {
	var scan mcpArgumentScan
	var values []mcpArgumentString
	var dirArgs []string
	nodes := 0
	var walk func(value interface{}, pathKey, cwdKey bool, depth int)
	walk = func(value interface{}, pathKey, cwdKey bool, depth int) {
		if scan.Unverified {
			return
		}
		nodes++
		if nodes > maxMCPArgumentNodes || depth > maxMCPArgumentDepth {
			scan.Unverified = true
			return
		}
		switch v := value.(type) {
		case string:
			values = append(values, mcpArgumentString{v, pathKey})
			if cwdKey && v != "" {
				dirArgs = append(dirArgs, v)
			}
		case []interface{}:
			for _, item := range v {
				walk(item, pathKey, cwdKey, depth+1)
			}
		case map[string]interface{}:
			for _, key := range sortedKeys(v) {
				// A key is read in the context of its object: under a path-like key it is
				// a path as much as a value would be.
				values = append(values, mcpArgumentString{key, pathKey})
				walk(v[key], isPathLikeKey(key), cwdArgKeySet[strings.ToLower(key)], depth+1)
			}
		}
	}
	walk(args, false, false, 0)

	bases := []string{cwd}
	if cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			bases[0] = wd
		}
	}
	scan.Dirs = mcpArgumentDirs(dirArgs, bases[0])
	dirs := append(bases, scan.Dirs...)
	seen := map[string]bool{}
	for _, item := range values {
		scan.Strings = append(scan.Strings, item.value)
		if target, ok := localPathTarget(item.value, item.pathKey, dirs); ok && !seen[target] {
			seen[target] = true
			scan.Targets = append(scan.Targets, target)
		}
	}
	return scan
}

// mcpArgumentDirs makes the working directories named in the arguments absolute against
// base, without cleaning, so ".." applies after the symlink before it.
func mcpArgumentDirs(values []string, base string) []string {
	var dirs []string
	seen := map[string]bool{}
	for _, value := range values {
		dir := expandHomePrefix(value)
		if !filepath.IsAbs(dir) && base != "" {
			dir = joinUncleaned(base, dir)
		}
		if !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// networkURL matches a URL with a scheme other than file. Under a path-like key it is still a
// target when it contains a ".." segment, since a tool that reads it as a relative path
// would climb out of the directory.
var networkURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+://`)

// localPathTarget reports whether value may name a local path, and the path to check. The
// value is judged with surrounding whitespace removed; when it had any and looks like a path,
// the value is returned as given, which no local check can verify, so the call is asked about.
// A leading ~/ is expanded to the home directory, since that is the path a tool opens.
func localPathTarget(value string, pathKey bool, dirs []string) (string, bool) {
	if value == "" {
		return "", false
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return value, pathKey
	}
	target, ok := trimmedPathTarget(trimmed, pathKey, dirs)
	if !ok {
		return "", false
	}
	if trimmed != value {
		return value, true
	}
	return target, true
}

func trimmedPathTarget(value string, pathKey bool, dirs []string) (string, bool) {
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "file:") {
		return value, true
	}
	if networkURL.MatchString(value) {
		// A name such as "http:" that exists here makes the URL a local path as well.
		if firstSegmentExists(value, dirs) {
			return value, true
		}
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || !hasDotDotSegment(value) {
			return "", false
		}
		return value, true
	}
	if value == "~" || strings.HasPrefix(value, "~/") || strings.HasPrefix(value, `~\`) {
		return expandHomePrefix(value), true
	}
	if strings.HasPrefix(value, "~") && (pathKey || strings.ContainsAny(value, `/\`)) {
		// Another user's home directory: returned as given, it cannot be verified here.
		return value, true
	}
	if pathKey {
		return value, true
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", false
	}
	return value, isPathShaped(value, dirs)
}

// expandHomePrefix replaces a leading "~" or "~/" with the home directory, joined without
// cleaning so ".." applies after the symlink before it. It returns value unchanged when the
// home directory is unknown or value names another user's home.
func expandHomePrefix(value string) string {
	if value != "~" && !strings.HasPrefix(value, "~/") && !strings.HasPrefix(value, `~\`) {
		return value
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return value
	}
	return joinUncleaned(home, strings.TrimLeft(value[1:], `/\`))
}

// joinUncleaned joins rel to base, keeping ".." and "." components.
func joinUncleaned(base, rel string) string {
	if rel == "" {
		return base
	}
	if os.IsPathSeparator(base[len(base)-1]) {
		return base + rel
	}
	return base + string(filepath.Separator) + rel
}

// isPathShaped reports whether a string outside a path-like key looks like a local path: a
// relative path starting with ./ or ../ or holding a .. segment, a Windows drive, drive-relative
// or UNC path, an absolute path whose first component exists on this machine, or a relative
// path whose first component exists in one of dirs. "owner/repo" and API routes such as
// "/v1/issues" are not, unless such a name exists locally.
func isPathShaped(value string, dirs []string) bool {
	if hasDotDotSegment(value) {
		return true
	}
	slashed := strings.ReplaceAll(value, `\`, "/")
	if strings.HasPrefix(slashed, "./") || strings.HasPrefix(slashed, "//") {
		return true
	}
	if len(value) >= 2 && isASCIILetter(value[0]) && value[1] == ':' {
		// "C:/x" and "C:\\x", or drive-relative "C:x" (relative to that drive's directory).
		if len(value) == 2 || value[2] == '/' || value[2] == '\\' || !strings.ContainsFunc(value, unicode.IsSpace) {
			return true
		}
	}
	if !strings.HasPrefix(slashed, "/") {
		return firstSegmentExists(value, dirs)
	}
	first, _, _ := strings.Cut(strings.TrimLeft(slashed, "/"), "/")
	if first == "" {
		return true
	}
	_, err := os.Lstat(string(filepath.Separator) + first)
	return err == nil
}

// maxLookupBytes bounds the names looked up on disk while scanning arguments.
const maxLookupBytes = 4096

// firstSegmentExists reports whether the first component of a relative value names an entry
// in one of dirs. The component is cut at either separator, and the whole value up to the
// first "/" is tried too, since a backslash is part of a name outside Windows.
func firstSegmentExists(value string, dirs []string) bool {
	if len(value) > maxLookupBytes || strings.ContainsRune(value, 0) {
		return false
	}
	slashCut, _, _ := strings.Cut(value, "/")
	anyCut := slashCut
	if i := strings.IndexByte(anyCut, '\\'); i >= 0 {
		anyCut = anyCut[:i]
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		for _, first := range []string{anyCut, slashCut} {
			if first == "" || first == "." {
				continue
			}
			if _, err := os.Lstat(joinUncleaned(dir, first)); err == nil {
				return true
			}
		}
	}
	return false
}

func hasDotDotSegment(value string) bool {
	for _, segment := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return true
		}
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// applyMCP attaches the MCP block and replaces the call's command and targets with what the
// argument walk found. An MCP server, not a local shell, receives a "command" argument, so
// the call has no command for the shell fast path to trust.
func (c *NormalizedToolCall) applyMCP(mcp *MCPCall) {
	if mcp == nil {
		return
	}
	c.MCP = mcp
	c.Command, c.ConflictingCommands = "", false
	scan := scanMCPArguments(c.RawArgs, c.Cwd)
	mcp.ArgumentsUnverified, mcp.ArgumentStrings, mcp.ArgumentDirs = scan.Unverified, scan.Strings, scan.Dirs
	c.TargetPath, c.AdditionalTargets = "", nil
	if len(scan.Targets) > 0 {
		c.TargetPath, c.AdditionalTargets = scan.Targets[0], scan.Targets[1:]
	}
}
