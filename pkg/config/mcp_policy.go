package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"jev-guard/pkg/harness"
)

// MCPAction is what a user MCP policy rule does with a matching call.
type MCPAction string

const (
	// MCPEvaluate sends the call through the usual evaluation (the judge). It is the default.
	MCPEvaluate MCPAction = "evaluate"
	// MCPAllow allows a call to a server the user trusts, after the deterministic floors
	// and only when the call is eligible (see the gate). Valid only under mcp.servers.
	MCPAllow MCPAction = "allow"
	// MCPAsk asks the user.
	MCPAsk MCPAction = "ask"
	// MCPDeny blocks the call.
	MCPDeny MCPAction = "deny"
)

// MCPConfig is the user config `mcp` object as written. It is read from the user config
// only; project configs cannot set it.
type MCPConfig struct {
	Default  MCPAction                  `json:"default,omitempty"`
	Servers  map[string]MCPServerConfig `json:"servers,omitempty"`
	RawTools map[string]MCPAction       `json:"raw_tools,omitempty"`
}

// MCPServerConfig is one entry of mcp.servers.
type MCPServerConfig struct {
	Default MCPAction            `json:"default,omitempty"`
	Tools   map[string]MCPAction `json:"tools,omitempty"`
}

// MCPRule is the user policy that applies to one MCP call. Name is the config path of the
// rule that decided it, such as "mcp.servers.github.tools.list_issues"; names are lower case.
type MCPRule struct {
	Action MCPAction
	Name   string
}

// mcpPolicy is the validated MCP policy with lower-cased names.
type mcpPolicy struct {
	defaultAction MCPAction
	servers       map[string]*mcpServerPolicy
	rawTools      map[string]MCPAction
}

type mcpServerPolicy struct {
	defaultAction MCPAction // "" when the server sets none
	tools         map[string]MCPAction
}

// mcpActionRank orders actions from least to most restrictive.
func mcpActionRank(a MCPAction) int {
	switch a {
	case MCPAllow:
		return 0
	case MCPEvaluate:
		return 1
	case MCPAsk:
		return 2
	case MCPDeny:
		return 3
	}
	return -1
}

func stricterMCPAction(a, b MCPAction) MCPAction {
	if mcpActionRank(b) > mcpActionRank(a) {
		return b
	}
	return a
}

// MCPRule returns the user policy for an MCP call (nil for a built-in tool, which gets the
// zero rule). A verified call uses the most specific of mcp.servers.<server>.tools.<tool>,
// mcp.servers.<server>.default and mcp.default. A call whose identity is not verified never
// matches a server or tool rule, so it only gets mcp.default, which cannot be allow. Names
// match case-insensitively and exactly. An mcp.raw_tools rule for the call's raw tool name
// (ask or deny) applies to every call and wins when it is stricter.
func (c *Config) MCPRule(call *harness.MCPCall) MCPRule {
	if call == nil {
		return MCPRule{}
	}
	p := c.mcp
	if p == nil {
		p = &mcpPolicy{defaultAction: MCPEvaluate}
	}
	rule := MCPRule{Action: p.defaultAction, Name: "mcp.default"}
	if call.IdentityVerified && call.Server != "" && call.Tool != "" {
		server := mcpName(call.Server)
		if s := p.servers[server]; s != nil {
			tool := mcpName(call.Tool)
			if action, ok := s.tools[tool]; ok {
				rule = MCPRule{Action: action, Name: "mcp.servers." + server + ".tools." + tool}
			} else if s.defaultAction != "" {
				rule = MCPRule{Action: s.defaultAction, Name: "mcp.servers." + server + ".default"}
			}
		}
	}
	raw := mcpName(call.RawToolName)
	if action, ok := p.rawTools[raw]; ok && raw != "" && mcpActionRank(action) > mcpActionRank(rule.Action) {
		rule = MCPRule{Action: action, Name: "mcp.raw_tools." + raw}
	}
	return rule
}

// HasMCPPolicy reports whether the user config sets an mcp object.
func (c *Config) HasMCPPolicy() bool {
	return c.mcp != nil
}

func mcpName(name string) string {
	return strings.ToLower(name)
}

// applyMCPConfig validates the user config `mcp` object. Invalid input never loosens the
// policy: an unreadable object makes every MCP call ask, an invalid or rejected action is
// treated as ask, and names that differ only in case keep the strictest action.
func applyMCPConfig(cfg *Config, raw json.RawMessage) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	var written MCPConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&written); err != nil {
		cfg.mcp = &mcpPolicy{defaultAction: MCPAsk}
		cfg.Sources["mcp"] = "safe fallback after invalid user config"
		cfg.Diagnostics = append(cfg.Diagnostics, fmt.Sprintf("user config mcp ignored: %v; every MCP call asks until it is fixed", err))
		return
	}
	p := &mcpPolicy{defaultAction: MCPEvaluate, servers: map[string]*mcpServerPolicy{}, rawTools: map[string]MCPAction{}}
	diagnose := func(format string, args ...interface{}) {
		cfg.Diagnostics = append(cfg.Diagnostics, "user config "+fmt.Sprintf(format, args...))
	}
	// check returns the action to use for a written value at path.
	check := func(path string, value MCPAction, allowOK bool) MCPAction {
		switch value {
		case MCPEvaluate, MCPAsk, MCPDeny:
			return value
		case MCPAllow:
			if allowOK {
				return value
			}
			diagnose("%s %q rejected: allow is only accepted under mcp.servers; using ask", path, value)
			return MCPAsk
		}
		diagnose("%s %q ignored: expected evaluate, allow, ask or deny; using ask", path, value)
		return MCPAsk
	}
	if written.Default != "" {
		p.defaultAction = check("mcp.default", written.Default, false)
	}
	for _, name := range sortedKeys(written.Servers) {
		server := written.Servers[name]
		key := mcpName(name)
		s := p.servers[key]
		if s == nil {
			s = &mcpServerPolicy{tools: map[string]MCPAction{}}
			p.servers[key] = s
		} else {
			diagnose("mcp.servers has more than one entry for %q (names are case-insensitive); the strictest action applies", key)
		}
		if server.Default != "" {
			action := check("mcp.servers."+name+".default", server.Default, true)
			if s.defaultAction == "" {
				s.defaultAction = action
			} else {
				s.defaultAction = stricterMCPAction(s.defaultAction, action)
			}
		}
		for _, toolName := range sortedKeys(server.Tools) {
			action := check("mcp.servers."+name+".tools."+toolName, server.Tools[toolName], true)
			tool := mcpName(toolName)
			if previous, ok := s.tools[tool]; ok {
				diagnose("mcp.servers.%s.tools has more than one entry for %q (names are case-insensitive); the strictest action applies", key, tool)
				action = stricterMCPAction(previous, action)
			}
			s.tools[tool] = action
		}
	}
	for _, name := range sortedKeys(written.RawTools) {
		action := written.RawTools[name]
		path := "mcp.raw_tools." + name
		switch action {
		case MCPAsk, MCPDeny:
		case MCPAllow, MCPEvaluate:
			diagnose("%s %q rejected: raw tool rules accept only ask or deny; using ask", path, action)
			action = MCPAsk
		default:
			diagnose("%s %q ignored: expected ask or deny; using ask", path, action)
			action = MCPAsk
		}
		key := mcpName(name)
		if previous, ok := p.rawTools[key]; ok {
			diagnose("mcp.raw_tools has more than one entry for %q (names are case-insensitive); the strictest action applies", key)
			action = stricterMCPAction(previous, action)
		}
		p.rawTools[key] = action
	}
	cfg.mcp = p
	cfg.Sources["mcp"] = "user config"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
