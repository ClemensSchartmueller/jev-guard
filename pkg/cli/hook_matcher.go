package cli

import (
	"encoding/json"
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

// maxMalformedMatcherText bounds how much of a malformed matcher a message quotes.
const maxMalformedMatcherText = 80

// readMatcher returns the matcher of a hook group. An omitted matcher is ""
// and selects every tool. malformed is the JSON text of a matcher field that
// is present but not a string, such as a number, boolean, null, list or
// object: the client may reject it or read it in a way init and doctor cannot
// check, so what it selects is unknown (see malformedMatcherCoverage).
func readMatcher(item map[string]interface{}) (matcher, malformed string) {
	value, present := item["matcher"]
	if !present {
		return "", ""
	}
	if text, ok := value.(string); ok {
		return text, ""
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 {
		return "", "(unreadable)"
	}
	if len(raw) > maxMalformedMatcherText {
		return "", string(raw[:maxMalformedMatcherText]) + "..."
	}
	return "", string(raw)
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

// matcherSelector returns a function that reports whether agent's client runs
// a hook with matcher for a tool named name. Empty and "*" select every tool;
// a matcher in the client's exact-list form selects the listed names;
// anything else is an unanchored regular expression. ok is false for an
// expression Go's regexp package cannot compile: the client may still read
// it (Claude Code uses JavaScript regular expressions, which allow lookahead,
// for example), so what it selects is unknown here.
func matcherSelector(agent, matcher string) (selects func(name string) bool, ok bool) {
	if matcher == "" || matcher == "*" {
		return func(string) bool { return true }, true
	}
	if list, isList := exactListMatcher[agent]; isList && list.form.MatchString(matcher) {
		names := map[string]bool{}
		for _, listed := range strings.FieldsFunc(matcher, func(r rune) bool { return strings.ContainsRune(list.separators, r) }) {
			names[strings.TrimSpace(listed)] = true
		}
		return func(name string) bool { return names[name] }, true
	}
	re, err := regexp.Compile(matcher)
	if err != nil {
		return nil, false
	}
	return re.MatchString, true
}

// isExactList reports whether agent's client reads matcher as a list of
// literal tool names, which cannot cover a family of names such as mcp__.*.
func isExactList(agent, matcher string) bool {
	list, ok := exactListMatcher[agent]
	return ok && matcher != "" && matcher != "*" && list.form.MatchString(matcher)
}

// familySamples are, per agent, server and tool name parts a matcher must
// accept for a pattern alternative such as mcp__.* that it does not contain
// verbatim: different servers and tools, with underscores, digits and
// capitals in both parts. Codex builds MCP hook names from characters in
// [A-Za-z0-9_] only, so its samples have no dashes. A sample the matcher
// skips shows a gap; selecting all of them does not establish coverage.
var familySamples = map[string][][2]string{
	"claude": {
		{"server", "tool"},
		{"github", "create_issue"},
		{"my-server", "get-item"},
		{"srv2", "tool_3"},
		{"Context7", "resolve-library-id"},
		{"jev_guard_probe", "GetItem_X9"},
	},
	"codex": {
		{"server", "tool"},
		{"github", "create_issue"},
		{"my_server", "get_item"},
		{"srv2", "tool_3"},
		{"Context7", "resolve_library_id"},
		{"jev_guard_probe", "GetItem_X9"},
	},
	"antigravity": {
		{"server", "tool"},
		{"github", "create_issue"},
		{"my-server", "get-item"},
		{"srv2", "tool_3"},
		{"Context7", "resolve-library-id"},
		{"jev_guard_probe", "GetItem_X9"},
	},
}

// hookCoverage is what a matcher selects of the matcher init installs for
// the same event.
type hookCoverage struct {
	// missing lists the alternatives of the installed matcher, as written
	// there (such as "mcp__.*"), that the matcher does not select.
	missing []string
	// unverified lists the alternatives whose coverage cannot be
	// established: a pattern alternative the matcher neither contains nor
	// shows a gap in, or any alternative when uncompilable is set.
	unverified []string
	// uncompilable is set when the matcher is an expression Go cannot
	// compile, so which tools it selects is unknown.
	uncompilable bool
	// malformed is set when the matcher field is not a string, so which
	// tools it selects is unknown.
	malformed bool
	// alternatives are the installed matcher's alternatives.
	alternatives []string
}

func (c hookCoverage) complete() bool { return len(c.missing) == 0 && len(c.unverified) == 0 }

// matcherCoverage checks matcher against each alternative of the matcher
// init installs for agent's event. A literal alternative must be selected.
// A pattern alternative (prefix.*) is covered when the matcher selects every
// tool or has the pattern as a top-level alternative; otherwise it is missing
// if the matcher skips a name built from familySamples (an exact list of
// names always does), and unverified if it selects them all.
func matcherCoverage(agent, event, matcher string) hookCoverage {
	canonical := managedMatchers[agent][event]
	inner := strings.TrimSuffix(strings.TrimPrefix(canonical, "^("), ")$")
	if inner == canonical || canonical == "" {
		return hookCoverage{}
	}
	coverage := hookCoverage{alternatives: strings.Split(inner, "|")}
	selects, ok := matcherSelector(agent, matcher)
	coverage.uncompilable = !ok
	top := topLevelAlternatives(matcher)
	universal := matcher == "" || matcher == "*" || slices.Contains(top, ".*")
	for _, alternative := range coverage.alternatives {
		prefix, isFamily := strings.CutSuffix(alternative, ".*")
		switch {
		case universal, isFamily && slices.Contains(top, alternative):
		case !ok:
			coverage.unverified = append(coverage.unverified, alternative)
		case !isFamily:
			if !selects(alternative) {
				coverage.missing = append(coverage.missing, alternative)
			}
		case isExactList(agent, matcher) || !selectsSamples(agent, prefix, selects):
			coverage.missing = append(coverage.missing, alternative)
		default:
			coverage.unverified = append(coverage.unverified, alternative)
		}
	}
	return coverage
}

// malformedMatcherCoverage is the coverage of a matcher field that is not a
// string (see readMatcher): every alternative of the matcher init installs
// for agent's event, MCP alternatives included, is unverified.
func malformedMatcherCoverage(agent, event string) hookCoverage {
	coverage := matcherCoverage(agent, event, managedMatchers[agent][event])
	coverage.malformed = true
	coverage.unverified = slices.Clone(coverage.alternatives)
	return coverage
}

// selectsSamples reports whether selects accepts a name built from each of
// agent's familySamples after prefix.
func selectsSamples(agent, prefix string, selects func(string) bool) bool {
	separator := "_"
	if strings.HasSuffix(prefix, "__") {
		separator = "__"
	}
	for _, sample := range familySamples[agent] {
		if !selects(prefix + sample[0] + separator + sample[1]) {
			return false
		}
	}
	return true
}

// topLevelAlternatives splits a regular expression matcher into its
// top-level alternatives, without an enclosing group or the ^ and $ anchors
// around the whole expression or around each alternative. "^(a|b.*)$",
// "a|b.*" and "^a$|^b.*$" all give a and b.*. It does not interpret the
// alternatives; matcherCoverage compares them with init's text.
func topLevelAlternatives(matcher string) []string {
	m := trimAnchors(matcher)
	for isWholeGroup(m) {
		m = trimAnchors(strings.TrimPrefix(m[1:len(m)-1], "?:"))
	}
	var out []string
	depth, inClass, start := 0, false, 0
	for i := 0; i < len(m); i++ {
		switch c := m[i]; {
		case c == '\\':
			i++
		case inClass:
			inClass = c != ']'
		case c == '[':
			inClass = true
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			out = append(out, trimAnchors(m[start:i]))
			start = i + 1
		}
	}
	return append(out, trimAnchors(m[start:]))
}

// trimAnchors removes a leading ^ and a trailing unescaped $.
func trimAnchors(s string) string {
	s = strings.TrimPrefix(s, "^")
	if strings.HasSuffix(s, "$") && !strings.HasSuffix(s, `\$`) {
		s = s[:len(s)-1]
	}
	return s
}

// isWholeGroup reports whether s is one parenthesised group from its first
// to its last character.
func isWholeGroup(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth, inClass := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case inClass:
			inClass = c != ']'
		case c == '[':
			inClass = true
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

// mcpAlternatives are, per agent, the alternatives of the installed matchers
// that select MCP calls.
var mcpAlternatives = map[string][]string{
	"claude":      {"mcp__.*"},
	"codex":       {"mcp__.*"},
	"antigravity": {"call_mcp_tool", "mcp_.*", "list_resources", "read_resource"},
}

// missesMCP reports whether coverage shows that the matcher skips some of
// agent's MCP calls.
func (c hookCoverage) missesMCP(agent string) bool {
	return slices.ContainsFunc(c.missing, func(alternative string) bool {
		return slices.Contains(mcpAlternatives[agent], alternative)
	})
}

// unverifiedMCP returns the MCP alternatives whose coverage the matcher
// neither establishes nor shows a gap in.
func (c hookCoverage) unverifiedMCP(agent string) []string {
	var out []string
	for _, alternative := range c.unverified {
		if slices.Contains(mcpAlternatives[agent], alternative) {
			out = append(out, alternative)
		}
	}
	return out
}
