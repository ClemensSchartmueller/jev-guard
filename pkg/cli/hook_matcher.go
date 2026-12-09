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

// familySamples are server and tool name parts a matcher must accept for a
// pattern alternative such as mcp__.* to count as selected: different
// servers and tools, with underscores, dashes, digits and capitals. A sample
// the matcher skips shows a gap; selecting all of them is evidence, not
// proof, that the matcher selects the whole family.
var familySamples = [][2]string{
	{"server", "tool"},
	{"github", "create_issue"},
	{"my-server", "get-item"},
	{"srv2", "tool_3"},
	{"Context7", "resolve-library-id"},
	{"jev_guard_probe", "x9-y"},
}

// hookCoverage is what a matcher selects of the matcher init installs for
// the same event.
type hookCoverage struct {
	// missing lists the alternatives of the installed matcher, as written
	// there (such as "mcp__.*"), that the matcher does not select.
	missing []string
	// unverified is set when the matcher is an expression Go cannot
	// compile, so which tools it selects is unknown.
	unverified bool
	// alternatives are the installed matcher's alternatives.
	alternatives []string
}

func (c hookCoverage) complete() bool { return len(c.missing) == 0 && !c.unverified }

// matcherCoverage checks matcher against each alternative of the matcher
// init installs for agent's event. A literal alternative must be selected;
// a pattern alternative (prefix.*) must select a name built from each of
// familySamples, and an exact list of names never covers one.
func matcherCoverage(agent, event, matcher string) hookCoverage {
	canonical := managedMatchers[agent][event]
	inner := strings.TrimSuffix(strings.TrimPrefix(canonical, "^("), ")$")
	if inner == canonical || canonical == "" {
		return hookCoverage{}
	}
	coverage := hookCoverage{alternatives: strings.Split(inner, "|")}
	selects, ok := matcherSelector(agent, matcher)
	if !ok {
		coverage.unverified = true
		return coverage
	}
	for _, alternative := range coverage.alternatives {
		if !selectsAlternative(agent, matcher, selects, alternative) {
			coverage.missing = append(coverage.missing, alternative)
		}
	}
	return coverage
}

func selectsAlternative(agent, matcher string, selects func(string) bool, alternative string) bool {
	prefix, isFamily := strings.CutSuffix(alternative, ".*")
	if !isFamily {
		return selects(alternative)
	}
	if isExactList(agent, matcher) {
		return false
	}
	separator := "_"
	if strings.HasSuffix(prefix, "__") {
		separator = "__"
	}
	for _, sample := range familySamples {
		if !selects(prefix + sample[0] + separator + sample[1]) {
			return false
		}
	}
	return true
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
