package cli

import (
	"regexp"
	"slices"
	"strings"
)

// shippedMatchers are the matchers earlier jev-guard versions wrote with init
// or showed in their manual setup docs, per agent and event. init replaces
// these with managedMatchers. A jev-guard hook under any other matcher was
// set up by hand, so init leaves its matcher alone.
var shippedMatchers = map[string]map[string][]string{
	"claude": {
		"PreToolUse": {
			"Bash|Edit|Write|View|ReadLocalFile|LS|Grep|Glob",
			"Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|WebFetch|WebSearch|View|ReadLocalFile|LS",
		},
		"PostToolUse": {"WebFetch|WebSearch|mcp__.*"},
	},
	"codex": {
		"PreToolUse": {"Bash|exec_command|apply_patch|view_file|read_file|list_dir"},
	},
	"antigravity": {
		"PreToolUse": {
			"run_command|write_to_file|replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource",
			"run_command|write_to_file|replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content",
			"run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content",
			"run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file|list_dir|grep_search|find_by_name|read_resource|read_url_content|read_file|write_file|edit_file",
		},
	},
}

// isShippedMatcher reports whether an earlier jev-guard version installed
// matcher for agent's event.
func isShippedMatcher(agent, event, matcher string) bool {
	return slices.Contains(shippedMatchers[agent][event], matcher)
}

// exactListMatcher is, per agent, the form of matcher the client reads as an
// exact list of tool names rather than a regular expression, and the
// characters that separate the names. Claude Code also allows commas, spaces
// and hyphens in such a list; Codex allows only "|". Antigravity documents a
// regular expression only.
var exactListMatcher = map[string]struct {
	form       *regexp.Regexp
	separators string
}{
	"claude": {regexp.MustCompile(`^[A-Za-z0-9_|, -]+$`), "|,"},
	"codex":  {regexp.MustCompile(`^[A-Za-z0-9_|]+$`), "|"},
}

// matcherSelects reports whether agent's client runs a hook with matcher for
// a tool named name. Empty and "*" select every tool; a matcher in the
// client's exact-list form selects the listed names; anything else is an
// unanchored regular expression. An expression Go cannot compile selects
// nothing.
func matcherSelects(agent, matcher, name string) bool {
	if matcher == "" || matcher == "*" {
		return true
	}
	if list, ok := exactListMatcher[agent]; ok && list.form.MatchString(matcher) {
		for _, listed := range strings.FieldsFunc(matcher, func(r rune) bool { return strings.ContainsRune(list.separators, r) }) {
			if strings.TrimSpace(listed) == name {
				return true
			}
		}
		return false
	}
	re, err := regexp.Compile(matcher)
	return err == nil && re.MatchString(name)
}

// matcherCoversAll reports whether matcher selects every name for agent.
func matcherCoversAll(agent, matcher string, names []string) bool {
	for _, name := range names {
		if !matcherSelects(agent, matcher, name) {
			return false
		}
	}
	return true
}

// mcpProbeNames are tool names a matcher must select to cover each agent's
// MCP calls.
var mcpProbeNames = map[string][]string{
	"claude":      {"mcp__server__tool"},
	"codex":       {"mcp__server__tool"},
	"antigravity": {"call_mcp_tool", "list_resources", "read_resource", "mcp_server_tool"},
}

// missingFromMatcher lists the alternatives of the matcher init installs for
// agent's event that matcher does not select, as they are written there
// (such as "mcp__.*"). A pattern alternative is probed with a sample name.
func missingFromMatcher(agent, event, matcher string) []string {
	canonical := managedMatchers[agent][event]
	inner := strings.TrimSuffix(strings.TrimPrefix(canonical, "^("), ")$")
	if inner == canonical || canonical == "" {
		return nil
	}
	var missing []string
	for _, alternative := range strings.Split(inner, "|") {
		probe := alternative
		if prefix, ok := strings.CutSuffix(alternative, ".*"); ok {
			probe = prefix + "server_tool"
			if strings.HasSuffix(prefix, "__") {
				probe = prefix + "server__tool"
			}
		}
		if !matcherSelects(agent, matcher, probe) {
			missing = append(missing, alternative)
		}
	}
	return missing
}

// missesMCP reports whether matcher skips some of agent's MCP calls.
func missesMCP(agent, matcher string) bool {
	return !matcherCoversAll(agent, matcher, mcpProbeNames[agent])
}
