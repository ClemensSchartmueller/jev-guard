package config

import (
	"bytes"
	"encoding/json"
	"fmt"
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
// mcp.servers.<server>.default and mcp.default. A tool rule for a different kind
// applies only when it tightens the fallback. A call whose identity is not verified never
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
			serverPath := "mcp.servers." + server
			if s.defaultAction != "" {
				rule = MCPRule{Action: s.defaultAction, Name: serverPath + ".default"}
			}
			tool := mcpName(call.Tool)
			if action, ok := s.tools[tool]; ok && (mcpToolRuleKind(tool) == call.Kind || mcpActionRank(action) > mcpActionRank(rule.Action)) {
				rule = MCPRule{Action: action, Name: serverPath + ".tools." + tool}
			}
		}
	}
	raw := mcpName(call.RawToolName)
	if action, ok := p.rawTools[raw]; ok && raw != "" && mcpActionRank(action) > mcpActionRank(rule.Action) {
		rule = MCPRule{Action: action, Name: "mcp.raw_tools." + raw}
	}
	return rule
}

// The resource operation names in tools select Antigravity resource calls.
func mcpToolRuleKind(name string) harness.MCPKind {
	switch name {
	case "list_resources", "read_resource":
		return harness.MCPKindResource
	default:
		return harness.MCPKindTool
	}
}

// HasMCPPolicy reports whether the user config sets an mcp object.
func (c *Config) HasMCPPolicy() bool {
	return c.mcp != nil
}

func mcpName(name string) string {
	return strings.ToLower(name)
}

// mcpConfigEntries captures each mcp member of the user config in its original form.
type mcpConfigEntries []json.RawMessage

func (entries *mcpConfigEntries) UnmarshalJSON(raw []byte) error {
	*entries = append(*entries, bytes.Clone(raw))
	return nil
}

// applyMCPConfig validates the user policy. Repeated objects merge their rules, and
// repeated actions on the same rule use the strictest validated action.
func applyMCPConfig(cfg *Config, entries mcpConfigEntries) {
	if len(entries) == 0 {
		return
	}
	d := mcpPolicyDecoder{cfg: cfg}
	if len(entries) > 1 {
		d.duplicate("mcp", false)
	}
	p := &mcpPolicy{defaultAction: MCPEvaluate, servers: map[string]*mcpServerPolicy{}, rawTools: map[string]MCPAction{}}
	for _, raw := range entries {
		if err := d.object(raw, "mcp", func(field string, value json.RawMessage) error {
			switch field {
			case "default":
				action, err := d.action(value, "mcp.default", MCPEvaluate)
				p.defaultAction = stricterMCPAction(p.defaultAction, action)
				return err
			case "servers":
				return d.servers(value, p.servers)
			case "raw_tools":
				return d.rules(value, "mcp.raw_tools", p.rawTools, MCPAsk)
			default:
				return fmt.Errorf("unknown key %q in mcp", field)
			}
		}); err != nil {
			cfg.mcp = &mcpPolicy{defaultAction: MCPAsk}
			cfg.Sources["mcp"] = "safe fallback after invalid user config"
			d.diagnose("mcp ignored: %v; every MCP call asks until it is fixed", err)
			return
		}
	}
	cfg.mcp = p
	cfg.Sources["mcp"] = "user config"
}

type mcpPolicyDecoder struct {
	cfg *Config
}

func (d mcpPolicyDecoder) diagnose(format string, args ...interface{}) {
	d.cfg.Diagnostics = append(d.cfg.Diagnostics, "user config "+fmt.Sprintf(format, args...))
}

func (d mcpPolicyDecoder) duplicate(path string, caseVariant bool) {
	if caseVariant {
		d.diagnose("duplicate key %s (names are case-insensitive); the strictest action applies", path)
		return
	}
	d.diagnose("duplicate key %s in MCP policy; the strictest action applies", path)
}

// object reads each JSON member in order, preserving repeated names before validation.
func (d mcpPolicyDecoder) object(raw json.RawMessage, path string, visit func(string, json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("%s must be an object", path)
	}
	seen := map[string]string{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		name := token.(string)
		key := mcpName(name)
		if previous, ok := seen[key]; ok {
			d.duplicate(path+"."+key, previous != name)
		}
		seen[key] = name
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		if err := visit(key, value); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func (d mcpPolicyDecoder) servers(raw json.RawMessage, servers map[string]*mcpServerPolicy) error {
	const path = "mcp.servers"
	return d.object(raw, path, func(name string, value json.RawMessage) error {
		serverPath := path + "." + name
		s := servers[name]
		if s == nil {
			s = &mcpServerPolicy{tools: map[string]MCPAction{}}
			servers[name] = s
		}
		return d.object(value, serverPath, func(field string, value json.RawMessage) error {
			switch field {
			case "default":
				action, err := d.action(value, serverPath+".default", MCPAllow)
				s.defaultAction = stricterMCPAction(s.defaultAction, action)
				return err
			case "tools":
				return d.rules(value, serverPath+".tools", s.tools, MCPAllow)
			default:
				return fmt.Errorf("unknown key %q in %s", field, serverPath)
			}
		})
	})
}

func (d mcpPolicyDecoder) rules(raw json.RawMessage, path string, rules map[string]MCPAction, leastAllowed MCPAction) error {
	return d.object(raw, path, func(name string, value json.RawMessage) error {
		action, err := d.action(value, path+"."+name, leastAllowed)
		rules[name] = stricterMCPAction(rules[name], action)
		return err
	})
}

func (d mcpPolicyDecoder) action(raw json.RawMessage, path string, leastAllowed MCPAction) (MCPAction, error) {
	var action MCPAction
	if err := json.Unmarshal(raw, &action); err != nil {
		return "", fmt.Errorf("%s must be a string", path)
	}
	if mcpActionRank(action) >= mcpActionRank(leastAllowed) {
		return action, nil
	}
	switch {
	case leastAllowed == MCPAsk && (action == MCPAllow || action == MCPEvaluate):
		d.diagnose("%s %q rejected: raw tool rules accept only ask or deny; using ask", path, action)
	case action == MCPAllow:
		d.diagnose("%s %q rejected: allow is only accepted under mcp.servers; using ask", path, action)
	default:
		d.diagnose("%s %s ignored: invalid MCP action; using ask", path, raw)
	}
	return MCPAsk, nil
}
