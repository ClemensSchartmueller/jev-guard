package harness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Payloads recorded from agy 1.5.26 hooks for MCP calls (#164).
// docs/research/antigravity-mcp-hooks.md says how they were made.
const antigravityMCPFixtures = "testdata/antigravity-mcp"

func parseFixture(t *testing.T, dir, name string, expected HarnessType) *NormalizedToolCall {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	call, post, err := ParseGatePayload(raw, expected)
	if err != nil || post {
		t.Fatalf("parse %s: post=%v err=%v", name, post, err)
	}
	return call
}

func requireMCP(t *testing.T, call *NormalizedToolCall, want MCPCall) {
	t.Helper()
	if call.MCP == nil {
		t.Fatalf("%s: no MCP block", call.ToolName)
	}
	got := *call.MCP
	got.ArgumentForms = nil
	got.ArgumentDirs = nil
	got.ArgumentStrings = nil
	got.ArgumentLookupsSkipped = false
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: MCP = %+v, want %+v", call.ToolName, got, want)
	}
}

func TestAntigravityMCPFixturesNormalize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file string
		want MCPCall
	}{
		{"call_mcp_tool_pre_tool_use.json", MCPCall{
			Client: HarnessAntigravity, Server: "probe", Tool: "lookup", RawToolName: "call_mcp_tool",
			Kind: MCPKindTool, IdentityVerified: true, Arguments: map[string]interface{}{"id": "a1"},
		}},
		{"list_resources_pre_tool_use.json", MCPCall{
			Client: HarnessAntigravity, Server: "probe", Tool: "list_resources", RawToolName: "list_resources",
			Kind: MCPKindResource, IdentityVerified: true, Arguments: map[string]interface{}{},
		}},
		{"read_resource_pre_tool_use.json", MCPCall{
			Client: HarnessAntigravity, Server: "probe", Tool: "read_resource", RawToolName: "read_resource",
			Kind: MCPKindResource, IdentityVerified: true, Arguments: map[string]interface{}{"Uri": "probe://notes/a1"},
		}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			call := parseFixture(t, antigravityMCPFixtures, tc.file, HarnessAntigravity)
			requireMCP(t, call, tc.want)
			if call.Command != "" {
				t.Errorf("command = %q, want none for an MCP call", call.Command)
			}
		})
	}
}

// A custom resource URI is not a local path, so it is not a target.
func TestAntigravityReadResourceCustomURIIsNotALocalTarget(t *testing.T) {
	t.Parallel()
	call := parseFixture(t, antigravityMCPFixtures, "read_resource_pre_tool_use.json", HarnessAntigravity)
	if got := call.Targets(); len(got) != 0 {
		t.Fatalf("targets = %q, want none", got)
	}
}

func TestClaudeMCPFixtureNormalizesVerified(t *testing.T) {
	t.Parallel()
	call := parseFixture(t, claudeMCPFixtures, "direct_pre_tool_use.json", HarnessUnknown)
	requireMCP(t, call, MCPCall{
		Client: HarnessClaudeCode, Server: "probe", Tool: "delete_record", RawToolName: "mcp__probe__delete_record",
		Kind: MCPKindTool, IdentityVerified: true, ServerProvenancePresent: true, ServerSource: "dynamic", Arguments: map[string]interface{}{"id": "a1"},
	})
}

func mcpPayload(t *testing.T, fields map[string]interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMCPIdentityVerification(t *testing.T) {
	t.Parallel()
	args := map[string]interface{}{"q": "x"}
	claude := func(tool string, server interface{}) []byte {
		fields := map[string]interface{}{"hook_event_name": "PreToolUse", "cwd": "/w", "tool_name": tool, "tool_input": args}
		if server != nil {
			fields["mcp_server"] = server
		}
		return mcpPayload(t, fields)
	}
	codex := func(tool string) []byte {
		return mcpPayload(t, map[string]interface{}{"hook_event_name": "PreToolUse", "cwd": "/w", "turn_id": "t1", "tool_name": tool, "tool_input": args})
	}
	antigravity := func(tool string, toolArgs map[string]interface{}) []byte {
		return mcpPayload(t, map[string]interface{}{"toolCall": map[string]interface{}{"name": tool, "args": toolArgs}, "workspacePaths": []string{"/w"}})
	}
	for _, tc := range []struct {
		name             string
		raw              []byte
		expected         HarnessType
		verified         bool
		server, toolName string
	}{
		{"claude matching server", claude("mcp__gh__get_issue", map[string]interface{}{"name": "gh"}), HarnessClaudeCode, true, "gh", "get_issue"},
		{"claude server name with separator", claude("mcp__a__b__c", map[string]interface{}{"name": "a__b"}), HarnessClaudeCode, true, "a__b", "c"},
		{"claude missing server", claude("mcp__gh__get_issue", nil), HarnessClaudeCode, false, "", ""},
		{"claude mismatched server", claude("mcp__gh__get_issue", map[string]interface{}{"name": "other"}), HarnessClaudeCode, false, "", ""},
		{"claude server prefix only", claude("mcp__gh__", map[string]interface{}{"name": "gh"}), HarnessClaudeCode, false, "", ""},
		{"claude server name of wrong type", claude("mcp__gh__get_issue", map[string]interface{}{"name": 7}), HarnessClaudeCode, false, "", ""},
		{"claude server object of wrong type", claude("mcp__gh__get_issue", "gh"), HarnessClaudeCode, false, "", ""},
		{"codex single separator", codex("mcp__gh__get_issue"), HarnessCodex, true, "gh", "get_issue"},
		{"codex second separator", codex("mcp__gh__get__issue"), HarnessCodex, false, "", ""},
		{"codex ambiguous underscore run", codex("mcp__gh___issue"), HarnessCodex, false, "", ""},
		{"codex empty tool", codex("mcp__gh__"), HarnessCodex, false, "", ""},
		{"codex no tool", codex("mcp__gh"), HarnessCodex, false, "", ""},
		{"antigravity lazy tool", antigravity("call_mcp_tool", map[string]interface{}{"ServerName": "gh", "ToolName": "get_issue", "Arguments": args}), HarnessAntigravity, true, "gh", "get_issue"},
		{"antigravity lazy tool without server", antigravity("call_mcp_tool", map[string]interface{}{"ToolName": "get_issue"}), HarnessAntigravity, false, "", ""},
		{"antigravity lazy tool with server of wrong type", antigravity("call_mcp_tool", map[string]interface{}{"ServerName": 1, "ToolName": "get_issue"}), HarnessAntigravity, false, "", ""},
		{"antigravity eager tool", antigravity("mcp_gh_get_issue", args), HarnessAntigravity, false, "", ""},
		{"antigravity resource list", antigravity("list_resources", map[string]interface{}{"ServerName": "gh"}), HarnessAntigravity, true, "gh", "list_resources"},
		{"antigravity resource read without server", antigravity("read_resource", map[string]interface{}{"Uri": "gh://x"}), HarnessAntigravity, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call, _, err := ParseGatePayload(tc.raw, tc.expected)
			if err != nil {
				t.Fatal(err)
			}
			if call.MCP == nil {
				t.Fatalf("no MCP block for %s", call.ToolName)
			}
			if call.MCP.IdentityVerified != tc.verified || call.MCP.Server != tc.server || call.MCP.Tool != tc.toolName {
				t.Fatalf("MCP = %+v, want verified=%v server=%q tool=%q", *call.MCP, tc.verified, tc.server, tc.toolName)
			}
			if call.MCP.Client != tc.expected || call.MCP.RawToolName != call.ToolName {
				t.Fatalf("MCP client/raw = %s/%q, want %s/%q", call.MCP.Client, call.MCP.RawToolName, tc.expected, call.ToolName)
			}
		})
	}
}

func TestBuiltInToolsHaveNoMCPBlock(t *testing.T) {
	t.Parallel()
	for _, raw := range [][]byte{
		mcpPayload(t, map[string]interface{}{"cwd": "/w", "tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"}}),
		mcpPayload(t, map[string]interface{}{"toolCall": map[string]interface{}{"name": "view_file", "args": map[string]interface{}{"AbsolutePath": "/w/a"}}}),
	} {
		call, err := ParsePayload(raw)
		if err != nil {
			t.Fatal(err)
		}
		if call.MCP != nil {
			t.Fatalf("%s: unexpected MCP block %+v", call.ToolName, *call.MCP)
		}
	}
}

// MCP arguments are walked recursively. Values under path-like keys at any depth,
// local path-shaped strings and file URIs are targets; API identifiers are not. A
// home-relative name is kept as written: a server may or may not expand "~".
func TestMCPArgumentTargets(t *testing.T) {
	t.Parallel()
	outside := t.TempDir() // an absolute path whose first component exists
	args := map[string]interface{}{
		"repo":     "owner/repo",
		"endpoint": "/v1/issues",
		"title":    "plain text",
		"link":     "https://example.com/a",
		"options": map[string]interface{}{
			"nested": []interface{}{map[string]interface{}{"path": "src/main.go"}},
			"note":   outside + "/notes.txt",
		},
		"items":    []interface{}{"../up.txt", "file:///etc/hosts", "./here.txt"},
		"home_ref": "~/notes.txt",
		"uri":      "https://example.com/b",
	}
	call, _, err := ParseGatePayload(mcpPayload(t, map[string]interface{}{
		"cwd": "/w", "tool_name": "mcp__s__t", "tool_input": args, "mcp_server": map[string]interface{}{"name": "s"},
	}), HarnessUnknown)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, target := range call.Targets() {
		got[target] = true
	}
	for _, want := range []string{
		"src/main.go", outside + "/notes.txt", "../up.txt", "file:///etc/hosts", "./here.txt", "~/notes.txt",
	} {
		if !got[want] {
			t.Errorf("missing target %q in %q", want, call.Targets())
		}
	}
	for _, unwanted := range []string{"owner/repo", "/v1/issues", "plain text", "https://example.com/a", "https://example.com/b"} {
		if got[unwanted] {
			t.Errorf("unexpected target %q", unwanted)
		}
	}
	if call.MCP.ArgumentsUnverified {
		t.Errorf("small arguments marked unverified")
	}
}

// Arguments deeper or larger than the walk reads are marked unverified.
func TestMCPArgumentWalkLimits(t *testing.T) {
	t.Parallel()
	deep := interface{}("leaf")
	for i := 0; i < maxMCPArgumentDepth+2; i++ {
		deep = map[string]interface{}{"k": deep}
	}
	wide := make([]interface{}, maxMCPArgumentNodes+1)
	for i := range wide {
		wide[i] = "v"
	}
	for name, value := range map[string]interface{}{"deep": deep, "wide": wide} {
		t.Run(name, func(t *testing.T) {
			call, _, err := ParseGatePayload(mcpPayload(t, map[string]interface{}{
				"cwd": "/w", "tool_name": "mcp__s__t", "tool_input": map[string]interface{}{"a": value},
			}), HarnessUnknown)
			if err != nil {
				t.Fatal(err)
			}
			if !call.MCP.ArgumentsUnverified {
				t.Fatalf("arguments over the walk limits not marked unverified")
			}
		})
	}
}

// Past the node limit the walk reads nothing more, object keys included.
func TestMCPArgumentWalkStopsAtNodeLimit(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]interface{}{
		"wide object": func() interface{} {
			wide := map[string]interface{}{}
			for i := 0; i < 2*maxMCPArgumentNodes; i++ {
				wide[fmt.Sprintf("k%05d", i)] = 1
			}
			return wide
		}(),
		"many small objects": func() interface{} {
			list := make([]interface{}, 0, maxMCPArgumentNodes)
			for i := 0; i < maxMCPArgumentNodes; i++ {
				list = append(list, map[string]interface{}{fmt.Sprintf("a%d", i): 1, fmt.Sprintf("b%d", i): 2})
			}
			return list
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			scan := scanMCPArguments(map[string]interface{}{"a": value}, []string{t.TempDir()}, nil)
			if !scan.Unverified {
				t.Fatal("arguments over the node limit not marked unverified")
			}
			if len(scan.Forms) > maxMCPArgumentNodes {
				t.Fatalf("read %d strings past the node limit", len(scan.Forms))
			}
		})
	}
}

// Keys are split into words, so a path-like last word marks a path key and a word that only
// ends in "path" or "file" does not.
func TestMCPPathLikeKeys(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"path", "output_path", "configFile", "source-dirs", "directories", "folders", "uris", "filenames", "workingDirectory", "repo_path", "rootDir"} {
		if !isPathLikeKey(key) {
			t.Errorf("%q is not a path key", key)
		}
	}
	for _, key := range []string{"profile", "dockerfile", "xpath", "jsonpath", "body", "text"} {
		if isPathLikeKey(key) {
			t.Errorf("%q is a path key", key)
		}
	}
	for _, key := range []string{"cwd", "base_dir", "working_directory", "repo_path", "rootDir", "dir"} {
		if !isDirKey(key) {
			t.Errorf("%q is not a directory key", key)
		}
	}
}

// Converting argument lists and joining commands with their sibling arguments is charged to
// one word and byte budget before it allocates. Once that budget is spent the walk builds no
// more derived commands and marks the arguments unverified, so the call is held.
func TestMCPDerivedCommandsStayWithinBudget(t *testing.T) {
	t.Parallel()
	word := strings.Repeat("w", 300)
	longText := strings.Repeat("x", 200<<10)
	for name, object := range map[string]map[string]interface{}{
		"argument lists": func() map[string]interface{} {
			object := map[string]interface{}{}
			for i := 0; i < 16; i++ {
				list := make([]interface{}, 200)
				for j := range list {
					list[j] = word
				}
				object[fmt.Sprintf("k%02d_command", i)] = "git"
				object[fmt.Sprintf("k%02d_args", i)] = list
			}
			return object
		}(),
		"argument strings": func() map[string]interface{} {
			object := map[string]interface{}{"args": longText}
			for i := 0; i < 16; i++ {
				object[fmt.Sprintf("k%02d_command", i)] = []interface{}{"git", "log"}
			}
			return object
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			scan := scanMCPArguments(map[string]interface{}{"a": object}, []string{t.TempDir()}, nil)
			if !scan.Unverified {
				t.Fatal("arguments over the derived-command budget not marked unverified")
			}
			words, bytes := 0, 0
			for _, command := range scan.Commands {
				switch c := command.(type) {
				case []interface{}:
					words += len(c)
					for _, w := range c {
						bytes += len(w.(string))
					}
				case string:
					// Strings read from the input are not copies; joined strings are longer.
					if len(c) > len(longText) {
						words++
						bytes += len(c)
					}
				}
			}
			if words > maxMCPCommandWords || bytes > maxMCPCommandBytes {
				t.Fatalf("derived commands hold %d words and %d bytes, over the budget of %d words and %d bytes",
					words, bytes, maxMCPCommandWords, maxMCPCommandBytes)
			}
		})
	}
}

// Outside a command-like key a list is not converted into words, and a list longer than the
// nodes left is not read. Neither charges the derived-command budget, so no conversion ran.
func TestMCPArgumentListsOutsideCommandsAreNotConverted(t *testing.T) {
	t.Parallel()
	untouched := func(t *testing.T, scan mcpArgumentScan) {
		t.Helper()
		left, full := *scan.derived, *newMCPCommandBudget()
		left.keysClassified = 0
		if left != full {
			t.Fatalf("derived-command budget charged: %+v", left)
		}
	}
	scan := scanMCPArguments(map[string]interface{}{"items": []interface{}{"git", "status"}}, []string{t.TempDir()}, nil)
	if len(scan.Commands) != 0 || scan.Unverified {
		t.Fatalf("plain list read as a command: %v, unverified %t", scan.Commands, scan.Unverified)
	}
	untouched(t, scan)
	wide := make([]interface{}, maxMCPArgumentNodes)
	for i := range wide {
		wide[i] = "v"
	}
	scan = scanMCPArguments(map[string]interface{}{"command": wide}, []string{t.TempDir()}, nil)
	if !scan.Unverified || len(scan.Commands) != 0 {
		t.Fatalf("list longer than the nodes left was read: %d commands, unverified %t", len(scan.Commands), scan.Unverified)
	}
	untouched(t, scan)
}

// Pairing commands with sibling argument lists classifies each key of an object once, so a
// wide object costs linear work even when no pair can be joined.
func TestMCPCommandPairingClassifiesEachKeyOnce(t *testing.T) {
	t.Parallel()
	wide := func(argsKeys int) map[string]interface{} {
		object := map[string]interface{}{}
		for i := 0; i < maxMCPArgumentNodes-argsKeys; i++ {
			object[fmt.Sprintf("k%04d_command", i)] = "git"
		}
		for i := 0; i < argsKeys; i++ {
			object[fmt.Sprintf("k%04d_args", i)] = []interface{}{"status"}
		}
		return object
	}
	for name, object := range map[string]map[string]interface{}{
		"commands without arguments":      wide(0),
		"commands with one argument list": wide(1),
		"arguments without commands": func() map[string]interface{} {
			object := map[string]interface{}{}
			for i := 0; i < maxMCPArgumentNodes; i++ {
				object[fmt.Sprintf("k%04d_args", i)] = []interface{}{"status"}
			}
			return object
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			budget := newMCPCommandBudget()
			keys := sortedKeys(object)
			commandWithArgs(object, keys, budget)
			if budget.keysClassified != len(keys) {
				t.Fatalf("classified %d keys of an object with %d", budget.keysClassified, len(keys))
			}
		})
	}
}
