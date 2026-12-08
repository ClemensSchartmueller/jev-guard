package harness

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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
		if server == nil || server.Name == "" {
			return mcp
		}
		if tool, ok := strings.CutPrefix(rest, server.Name+"__"); ok && tool != "" {
			mcp.Server, mcp.Tool, mcp.IdentityVerified = server.Name, tool, true
		}
	case HarnessCodex:
		name, tool, ok := strings.Cut(rest, "__")
		// Exactly one separator, and no underscore run around it that could split another way.
		if ok && name != "" && tool != "" && !strings.Contains(tool, "__") &&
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
	serverOK = serverOK && server != ""
	switch toolName {
	case "call_mcp_tool":
		tool, toolOK := args["ToolName"].(string)
		if inner, ok := args["Arguments"].(map[string]interface{}); ok {
			mcp.Arguments = inner
		} else {
			mcp.Arguments = map[string]interface{}{}
		}
		if serverOK && toolOK && tool != "" {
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
	Targets    []string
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

// scanMCPArguments walks args up to maxMCPArgumentDepth levels and maxMCPArgumentNodes
// values. It collects every string, and as targets: every string under a path-like key
// (except network URLs), every path-shaped local string, and every file URI.
func scanMCPArguments(args map[string]interface{}) mcpArgumentScan {
	var scan mcpArgumentScan
	nodes := 0
	seen := map[string]bool{}
	addTarget := func(target string) {
		if target != "" && !seen[target] {
			seen[target] = true
			scan.Targets = append(scan.Targets, target)
		}
	}
	var walk func(value interface{}, pathKey bool, depth int)
	walk = func(value interface{}, pathKey bool, depth int) {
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
			scan.Strings = append(scan.Strings, v)
			if target, ok := localPathTarget(v, pathKey); ok {
				addTarget(target)
			}
		case []interface{}:
			for _, item := range v {
				walk(item, pathKey, depth+1)
			}
		case map[string]interface{}:
			for _, key := range sortedKeys(v) {
				scan.Strings = append(scan.Strings, key)
				walk(v[key], isPathLikeKey(key), depth+1)
			}
		}
	}
	walk(args, false, 0)
	return scan
}

// networkURL matches a URL with a scheme other than file. Under a path-like key it is still a
// target when it contains a ".." segment, since a tool that reads it as a relative path
// would climb out of the directory.
var networkURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+://`)

// localPathTarget reports whether value may name a local path, and the path to check.
// A leading ~ is expanded to the home directory, since that is the path a tool opens.
func localPathTarget(value string, pathKey bool) (string, bool) {
	if value == "" {
		return "", false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "file:") {
		return value, true
	}
	if networkURL.MatchString(value) {
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || !hasDotDotSegment(value) {
			return "", false
		}
		return value, true
	}
	if value == "~" || strings.HasPrefix(value, "~/") || strings.HasPrefix(value, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return value, true
		}
		return filepath.Join(home, value[1:]), true
	}
	if pathKey {
		return value, true
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", false
	}
	return value, isPathShaped(value)
}

// isPathShaped reports whether a string outside a path-like key looks like a local path:
// a relative path starting with ./ or ../ or holding a .. segment, a Windows drive or UNC
// path, or an absolute path whose first component exists on this machine. "owner/repo"
// and API routes such as "/v1/issues" are not.
func isPathShaped(value string) bool {
	if hasDotDotSegment(value) {
		return true
	}
	slashed := strings.ReplaceAll(value, `\`, "/")
	if strings.HasPrefix(slashed, "./") || strings.HasPrefix(slashed, "//") {
		return true
	}
	if len(value) >= 3 && isASCIILetter(value[0]) && value[1] == ':' && (value[2] == '/' || value[2] == '\\') {
		return true
	}
	if !strings.HasPrefix(slashed, "/") {
		return false
	}
	first, _, _ := strings.Cut(strings.TrimLeft(slashed, "/"), "/")
	if first == "" {
		return true
	}
	_, err := os.Lstat(string(filepath.Separator) + first)
	return err == nil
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
	scan := scanMCPArguments(c.RawArgs)
	mcp.ArgumentsUnverified, mcp.ArgumentStrings = scan.Unverified, scan.Strings
	c.TargetPath, c.AdditionalTargets = "", nil
	if len(scan.Targets) > 0 {
		c.TargetPath, c.AdditionalTargets = scan.Targets[0], scan.Targets[1:]
	}
}
