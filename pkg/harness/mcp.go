package harness

import "strings"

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
	// Claude Code reports the scope or provider of the resolved server definition.
	ServerSource  string
	ServerBuiltIn bool
	// ServerProvenancePresent includes malformed or ambiguous mcp_server fields.
	ServerProvenancePresent bool
	// ArgumentsUnverified means the argument scan reached one of its work limits.
	ArgumentsUnverified bool
	// ArgumentForms holds the original strings and candidate spellings of every argument
	// key and value the walk read. Guards share these forms.
	ArgumentForms []string
	// ArgumentDirs are additional bases named by the arguments.
	ArgumentDirs []string
	// ArgumentStrings holds every key and leaf value as written, with its key context.
	ArgumentStrings []MCPArgumentString
	// CommandArguments holds the command material of the arguments, Antigravity envelope
	// included: below a command-like key (see IsCommandArgKey), at any depth, every string
	// and object key as a command, and every list of strings as an argument list; and a
	// command-like key's string or list joined with a sibling "args", "argv" or "arguments"
	// list as one argument list. Each item is a string or a []interface{} of strings.
	CommandArguments []interface{}
	// HasCommandKey means some argument key, at any depth, is command-like, whatever its
	// value.
	HasCommandKey bool
	// PatternArguments holds every string below a file-name pattern key (see
	// IsPatternArgKey), at any depth.
	PatternArguments []MCPPatternArgument
	// ArgumentsNotObject means the harness envelope's server arguments are missing or are not
	// an object.
	ArgumentsNotObject bool
	// ArgumentLookupsSkipped means a local-name probe was skipped because the name was too
	// long to exist.
	ArgumentLookupsSkipped bool
}

// MCPPatternArgument is a string read below a file-name pattern key. Regex means the nearest
// pattern key is "pattern" or "patterns" (or ends in that word), which servers often read as a
// regular expression rather than a glob.
type MCPPatternArgument struct {
	Text  string
	Regex bool
}

// MCPMetadata is the MCP block reported outside the gate: in the TypeSafe request state and
// in `eval --json`. Server and tool are empty unless the harness verified them.
type MCPMetadata struct {
	Client           string `json:"client"`
	Server           string `json:"server,omitempty"`
	Tool             string `json:"tool,omitempty"`
	Kind             string `json:"kind"`
	IdentityVerified bool   `json:"identity_verified"`
	ServerSource     string `json:"server_source,omitempty"`
	ServerBuiltIn    bool   `json:"server_built_in,omitempty"`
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
		ServerSource:     m.ServerSource,
		ServerBuiltIn:    m.ServerBuiltIn,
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
	Name    string
	Source  string
	BuiltIn bool
}

func (mcp *MCPCall) setServerProvenance(server *claudeMCPServer) {
	if mcp == nil || server == nil {
		return
	}
	mcp.ServerProvenancePresent = true
	if mcp.IdentityVerified && mcp.Server == server.Name {
		mcp.ServerSource, mcp.ServerBuiltIn = server.Source, server.BuiltIn
	}
}

// normalizeClaudeMCP returns the MCP block of a Claude Code or Codex call, or nil when the
// tool is not an MCP tool. Claude Code names the server in mcp_server; Codex only in the
// tool name, so a Codex name is trusted only when it splits one way.
func normalizeClaudeMCP(h HarnessType, toolName string, args map[string]interface{}, server *claudeMCPServer) *MCPCall {
	if !IsMCPTool(toolName) {
		return nil
	}
	mcp := &MCPCall{
		Client:             h,
		RawToolName:        toolName,
		Kind:               MCPKindTool,
		Arguments:          argumentsOrEmpty(args),
		ArgumentsNotObject: args == nil,
	}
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
			mcp.Arguments, mcp.ArgumentsNotObject = map[string]interface{}{}, true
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

// IsAntigravityMCPTool reports whether an Antigravity tool name is an MCP tool or
// resource call in any spelling: call_mcp_tool, list_resources, read_resource or
// an eager mcp_<server>_<tool> name. It matches normalizeAntigravityMCP.
func IsAntigravityMCPTool(toolName string) bool {
	lower := strings.ToLower(toolName)
	return strings.HasPrefix(lower, "mcp_") || lower == "call_mcp_tool" || lower == "list_resources" || lower == "read_resource"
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
