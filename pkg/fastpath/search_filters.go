package fastpath

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
)

// Search and list tools select files with filter arguments as well as with their directory
// argument: Grep's glob and type, Glob's pattern, grep_search's Includes, and find_by_name's
// Pattern and Extensions. The sensitive and boundary checks only see the directory, so these
// filters are checked here before a safe read tool gets its trusted ALLOW:
//
//   - a filter that names a sensitive pattern (".env*", "*.pem") is a sensitive access;
//   - a filter that leaves the searched directory (absolute, "..", "~", or a relative static
//     prefix through a symlink) is boundary-checked;
//   - any other filter that could still match a sensitive file name ("*", ".en?", "*.json")
//     gets no fast-path verdict, so the judge decides. So does a content search over a
//     directory with no file filter at all.
//
// Exclusion filters (Excludes, LS ignore) only narrow a search and are not checked. Content
// patterns (Grep pattern, grep_search Query) select lines, not files, and are not checked.

// searchFilter is one file-selecting argument value. ok is false for a value that is not a string.
// Filters in different groups apply together (find_by_name's Pattern and Extensions); a file
// must pass every group.
type searchFilter struct {
	key   string
	value string
	ok    bool
	group string
}

// searchFilters returns the file-selecting filter values of a safe read tool.
func searchFilters(call *harness.NormalizedToolCall) []searchFilter {
	if call == nil || !isSafeReadTool(call) {
		return nil
	}
	tool := strings.ToLower(strings.TrimSpace(call.ToolName))
	var out []searchFilter
	for key, raw := range call.RawArgs {
		lowerKey := strings.ToLower(key)
		var kind string
		group := "name"
		switch {
		case lowerKey == "glob" || lowerKey == "includes":
			kind = "glob"
		case lowerKey == "pattern" && (tool == "glob" || tool == "find_by_name"):
			kind = "glob"
		case lowerKey == "extensions" && tool == "find_by_name":
			kind = "extension"
			group = "extension"
		case lowerKey == "type" && tool == "grep":
			kind = "type"
		default:
			continue
		}
		values, ok := filterArgValues(raw)
		if !ok {
			out = append(out, searchFilter{key: key, group: group})
			continue
		}
		if kind == "glob" {
			values = splitGlobList(values)
		}
		for _, value := range values {
			if kind == "glob" && strings.HasPrefix(value, "!") {
				continue // a negated glob excludes files; it selects none
			}
			switch kind {
			case "extension":
				ext := strings.TrimPrefix(strings.TrimSpace(value), ".")
				if ext == "" {
					out = append(out, searchFilter{key: key, group: group})
					continue
				}
				value = "*." + ext
			case "type":
				globs, known := narrowRipgrepTypes[strings.ToLower(value)]
				if !known {
					out = append(out, searchFilter{key: key, group: group})
					continue
				}
				for _, glob := range globs {
					out = append(out, searchFilter{key: key, value: glob, ok: true, group: group})
				}
				continue
			}
			out = append(out, searchFilter{key: key, value: value, ok: true, group: group})
		}
	}
	return out
}

// filterArgValues returns the string values of a filter argument, and false when any of them is
// not a string, since the tool's reading of such a value is unknown.
func filterArgValues(raw interface{}) ([]string, bool) {
	switch v := raw.(type) {
	case nil:
		return nil, true
	case string:
		return []string{v}, true
	case []string:
		return v, true
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			str, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	}
	return nil, false
}

// narrowRipgrepTypes are ripgrep file types (Grep's "type") whose built-in globs cannot match a
// default sensitive name, with those globs (ripgrep 14 --type-list). Any other type, json and sh
// among them (credentials.json, .env-style shell files), gets no fast-path ALLOW. A type that
// a user's ripgrep config redefines is outside what the gate can see.
var narrowRipgrepTypes = map[string][]string{
	"c":        {"*.[chh]", "*.[chh].in", "*.cats"},
	"cpp":      {"*.[chh]", "*.[chh].in", "*.[ch]pp", "*.[ch]pp.in", "*.[ch]xx", "*.[ch]xx.in", "*.cc", "*.cc.in", "*.hh", "*.hh.in", "*.inl"},
	"cs":       {"*.cs"},
	"csharp":   {"*.cs"},
	"css":      {"*.css", "*.scss"},
	"dart":     {"*.dart"},
	"go":       {"*.go"},
	"graphql":  {"*.graphql", "*.graphqls"},
	"html":     {"*.ejs", "*.htm", "*.html"},
	"java":     {"*.java", "*.jsp", "*.jspx", "*.properties"},
	"js":       {"*.cjs", "*.js", "*.jsx", "*.mjs", "*.vue"},
	"kotlin":   {"*.kt", "*.kts"},
	"lua":      {"*.lua"},
	"markdown": {"*.markdown", "*.md", "*.mdown", "*.mdwn", "*.mdx", "*.mkd", "*.mkdn"},
	"md":       {"*.markdown", "*.md", "*.mdown", "*.mdwn", "*.mdx", "*.mkd", "*.mkdn"},
	"php":      {"*.php", "*.php3", "*.php4", "*.php5", "*.php7", "*.php8", "*.pht", "*.phtml"},
	"protobuf": {"*.proto"},
	"py":       {"*.py", "*.pyi"},
	"ruby":     {"*.gemspec", "*.rb", "*.rbw", ".irbrc", "gemfile", "rakefile", "config.ru"},
	"rust":     {"*.rs"},
	"scala":    {"*.sbt", "*.scala"},
	"sql":      {"*.psql", "*.sql"},
	"swift":    {"*.swift"},
	"toml":     {"*.toml", "cargo.lock"},
	"ts":       {"*.cts", "*.mts", "*.ts", "*.tsx"},
	"txt":      {"*.txt"},
	"xml":      {"*.dtd", "*.rng", "*.sch", "*.xhtml", "*.xjb", "*.xml", "*.xml.dist", "*.xsd", "*.xsl", "*.xslt"},
	"yaml":     {"*.yaml", "*.yml"},
	"zig":      {"*.zig"},
}

// checkSensitiveFilters returns a sensitive-file reason when a search filter names a sensitive
// pattern, compared case-insensitively after {a,b} alternatives are expanded and glob escapes
// and brackets are removed (".env*", "*.{env,go}", ".[e]nv", "**/*.pem").
func (f *Filter) checkSensitiveFilters(call *harness.NormalizedToolCall) string {
	for _, filter := range searchFilters(call) {
		if !filter.ok {
			continue // judged as unverifiable by checkSearchFilters
		}
		expansions, ok := expandBraces(strings.ToLower(filter.value), maxPatternExpansions)
		if !ok || len(filter.value) > maxPathLikeBytes {
			continue
		}
		for _, expanded := range expansions {
			stripped := normalizePathSeparators(strings.NewReplacer(`\`, "", "[", "", "]", "").Replace(expanded))
			// "\" is an escape in a glob and a separator on Windows: read it both ways.
			for _, reading := range []string{stripped, normalizePathSeparators(expanded)} {
				for _, s := range f.sensitiveFiles {
					token := s.token
					if token == "" {
						continue
					}
					dirToken := strings.TrimSuffix(token, "/")
					if strings.Contains(reading, token) ||
						(dirToken != token && containsSegment(reading, dirToken)) {
						return fmt.Sprintf("Search filter %s %q selects sensitive file or credential pattern: %s", filter.key, filter.value, s.original)
					}
				}
			}
		}
	}
	return ""
}

func containsSegment(p, segment string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == segment {
			return true
		}
	}
	return false
}

// checkSearchFilters checks the search filters that checkSensitiveFilters let through. It returns
// a boundary reason for a filter that leaves the searched directory, and broad=true for one that
// could still match a sensitive file name or cannot be read, which must not get a local ALLOW.
// A non-nil error wraps boundary.ErrResolutionLimit.
func (f *Filter) checkSearchFilters(call *harness.NormalizedToolCall, e *Evaluation) (reason string, broad bool, err error) {
	filters := searchFilters(call)
	if !hasNameFilter(filters) && searchesDirectoryContents(call) {
		// Without a file filter a content search reads every file under the directory.
		return "", true, nil
	}
	if len(filters) == 0 {
		return "", false, nil
	}
	samples, dirSamples := f.sensitiveSampleNames()
	// A group is broad when any of its values is; groups apply together, so the call is broad
	// only when every group is. Unverifiable filters (non-string, overlong, or too many brace
	// alternatives to boundary-check) cannot be overruled by another narrow group.
	// Only relative static prefixes need a base. Share its lookup across filters and alternatives.
	bases := sync.OnceValues(func() ([]string, error) { return searchFilterBaseDirs(call, e.pathLookups()) })
	groupBroad := map[string]bool{}
	unverifiable := false
	for _, filter := range filters {
		if !filter.ok || len(filter.value) > maxPathLikeBytes {
			unverifiable = true
			groupBroad[filter.group] = true
			continue
		}
		reason, expandedOK, err := f.checkFilterBoundary(call, filter, e, bases)
		if reason != "" || err != nil {
			return reason, false, err
		}
		if !expandedOK {
			unverifiable = true
			groupBroad[filter.group] = true
			continue
		}
		groupBroad[filter.group] = groupBroad[filter.group] || filterMayMatchSensitive(filter.value, samples, dirSamples)
	}
	if unverifiable {
		return "", true, nil
	}
	for _, b := range groupBroad {
		if !b {
			return "", false, nil
		}
	}
	return "", true, nil
}

// checkFilterBoundary boundary-checks a filter (including its {a,b} brace alternatives) that is
// absolute, starts with "~", has a ".." segment, or begins with a static relative path prefix.
// expandedOK is false when brace expansion exceeds maxPatternExpansions and the filter cannot
// be fully verified.
func (f *Filter) checkFilterBoundary(call *harness.NormalizedToolCall, filter searchFilter, e *Evaluation, bases func() ([]string, error)) (reason string, expandedOK bool, err error) {
	expansions, ok := expandBraces(filter.value, maxPatternExpansions)
	candidates := []string{filter.value}
	if ok {
		for _, expanded := range expansions {
			if expanded != filter.value {
				candidates = append(candidates, expanded)
			}
		}
	}
	for _, value := range candidates {
		reason, err := f.checkSingleFilterBoundary(call, filter.key, value, e, bases)
		if reason != "" || err != nil {
			return reason, ok, err
		}
	}
	return "", ok, nil
}

func (f *Filter) checkSingleFilterBoundary(call *harness.NormalizedToolCall, key, value string, e *Evaluation, bases func() ([]string, error)) (string, error) {
	outside := fmt.Sprintf("Search filter %s escapes workspace boundaries: %s", key, value)
	if strings.HasPrefix(value, "~") {
		return outside, nil
	}
	// "\" is a separator on Windows and an escape elsewhere; for "..", read it both ways.
	for _, segment := range strings.Split(normalizePathSeparators(value), "/") {
		if segment == ".." {
			return outside, nil
		}
	}
	slashed := value
	if runtime.GOOS == "windows" {
		slashed = normalizePathSeparators(value)
	}
	isAbs := strings.HasPrefix(slashed, "/") || (runtime.GOOS == "windows" && isAbsoluteSlashPath(slashed))
	prefix := staticRelativeGlobPrefix(slashed)
	if isAbs {
		prefix = staticGlobPrefix(slashed)
	} else if prefix == "" {
		return "", nil
	}
	checker := f.resolveBoundaryChecker(call, e)
	if checker == nil {
		return fmt.Sprintf("Workspace boundaries cannot be resolved for search filter %s: %s", key, value), nil
	}
	baseDirs := []string{call.Cwd}
	if !isAbs {
		var err error
		baseDirs, err = bases()
		if err != nil {
			return "", err
		}
		if len(baseDirs) == 0 {
			return outside, nil
		}
	}
	nativePrefix := filepath.FromSlash(prefix)
	for _, baseDir := range baseDirs {
		contained, err := checker.IsPathContained(nativePrefix, baseDir)
		if errors.Is(err, boundary.ErrResolutionLimit) {
			return "", err
		}
		if err != nil || !contained {
			return outside, nil
		}
	}
	return "", nil
}

// searchFilterBaseDirs returns the local directories relative search filters resolve from:
// each local spelling of call.TargetPath resolved against call.Cwd (or its parent directory
// when the target is an existing regular file), falling back to call.Cwd when no target is set.
func searchFilterBaseDirs(call *harness.NormalizedToolCall, paths *boundary.PathLookups) ([]string, error) {
	if call == nil {
		return []string{""}, nil
	}
	if call.TargetPath == "" {
		return []string{call.Cwd}, nil
	}
	targets, ok := LocalTargetPaths(call.TargetPath)
	if !ok {
		return nil, nil
	}
	dirs := make([]string, 0, len(targets))
	for _, target := range targets {
		if target == "" {
			continue
		}
		dir, ok := joinCwd(target, call.Cwd)
		if !ok {
			return nil, nil
		}
		n := boundary.ResolvePathLength(dir)
		if n > boundary.MaxResolvePathLength() {
			return nil, boundary.ErrPathTooLong
		}
		if err := paths.ChargeWork(n); err != nil {
			return nil, err
		}
		info, err := os.Stat(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err == nil && info.Mode().IsRegular() {
			// Dir cleans link/.. before the filesystem can follow the link.
			dir, _ = filepath.Split(dir)
		}
		dirs = append(dirs, dir)
	}
	if len(dirs) == 0 {
		dirs = append(dirs, call.Cwd)
	}
	return dirs, nil
}

// staticRelativeGlobPrefix returns the leading literal segments of a slash-separated glob before
// the first segment containing glob syntax, or "" when the first segment already uses glob syntax.
func staticRelativeGlobPrefix(p string) string {
	segments := strings.Split(p, "/")
	end := 0
	for end < len(segments) && !strings.ContainsAny(segments[end], `*?[]{}\`) {
		end++
	}
	return strings.Join(segments[:end], "/")
}

// staticGlobPrefix returns the leading segments of a slash-separated absolute glob that hold no
// glob syntax: the directory the glob cannot leave. "/" and "C:/" are kept as roots.
func staticGlobPrefix(p string) string {
	prefix := staticRelativeGlobPrefix(p)
	if prefix == "" || (len(prefix) == 2 && prefix[1] == ':') {
		prefix += "/"
	}
	return prefix
}

// filterMayMatchSensitive reports whether a glob could match a sensitive name: its last segment
// matches a sample file name, or a directory segment other than a bare "*" or "**" matches a
// sample directory name. A wildcard-only directory level is allowed because the file name must
// still pass, so "src/**/*.ts" stays narrow while "*", ".en?" and "*.json" do not.
func filterMayMatchSensitive(value string, samples, dirSamples []string) bool {
	expansions, ok := expandBraces(strings.ToLower(value), maxPatternExpansions)
	if !ok {
		return true
	}
	for _, expanded := range expansions {
		// Read "\" as a glob escape and as a Windows separator.
		for _, reading := range []string{expanded, normalizePathSeparators(expanded)} {
			segments := strings.Split(strings.TrimRight(reading, "/"), "/")
			last := len(segments) - 1
			for i, segment := range segments {
				names := dirSamples
				if i == last {
					names = samples
				} else if segment == "*" || segment == "**" {
					continue
				}
				for _, name := range names {
					// An inexact match is a possible match (see globMatch).
					if matched, exact := globMatch(segment, name); matched || !exact {
						return true
					}
				}
			}
		}
	}
	return false
}

// sensitiveSampleNames returns file and directory names that the sensitive patterns match, for
// testing whether a glob could reach one. Sensitive patterns match as substrings, so each
// file token is also tried with text around it (".env.a", "a.env").
func (f *Filter) sensitiveSampleNames() (samples, dirSamples []string) {
	for _, s := range f.sensitiveFiles {
		token := s.token
		token = strings.NewReplacer("*", "a", "?", "a").Replace(token)
		if token == "" {
			continue
		}
		segments := strings.Split(strings.TrimSuffix(token, "/"), "/")
		if strings.HasSuffix(token, "/") {
			dirSamples = append(dirSamples, segments...)
			// Any file inside a sensitive directory is sensitive.
			samples = append(samples, path.Base(strings.TrimSuffix(token, "/")))
			continue
		}
		dirSamples = append(dirSamples, segments[:len(segments)-1]...)
		base := segments[len(segments)-1]
		samples = append(samples, base, "a"+base, base+".a", "a"+base+".a")
	}
	return samples, dirSamples
}

// hasNameFilter reports whether a file-name filter (not only find_by_name's Extensions) is present.
func hasNameFilter(filters []searchFilter) bool {
	for _, filter := range filters {
		if filter.group == "name" {
			return true
		}
	}
	return false
}

// searchesDirectoryContents reports whether a content search tool (Grep, grep_search) may read
// more than the one file its path names: the path is a directory, or cannot be shown to be a
// regular file. A single named file is covered by the sensitive check on the target.
func searchesDirectoryContents(call *harness.NormalizedToolCall) bool {
	switch strings.ToLower(strings.TrimSpace(call.ToolName)) {
	case "grep", "grep_search":
	default:
		return false
	}
	targets, ok := LocalTargetPaths(call.TargetPath)
	if !ok || len(targets) == 0 {
		return true
	}
	for _, target := range targets {
		info, err := os.Stat(boundary.JoinPath(call.Cwd, target))
		if err != nil || !info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// splitGlobList returns each value's globs as a list: tools accept several globs in one argument,
// separated by whitespace or by commas outside braces ("*.go .env", "*.go,*.md"). Values that hold
// no non-empty glob or only "!" exclusions are skipped so they never count as a positive filter.
// When multiple globs are present, the whole value is kept too so nothing is checked less.
func splitGlobList(values []string) []string {
	var out []string
	for _, value := range values {
		depth, start := 0, 0
		var parts []string
		for i := 0; i <= len(value); i++ {
			if i < len(value) {
				switch c := value[i]; {
				case c == '{':
					depth++
					continue
				case c == '}':
					if depth > 0 {
						depth--
					}
					continue
				case c == ',' && depth > 0:
					continue
				case c != ',' && c != ' ' && c != '\t' && c != '\n' && c != '\r':
					continue
				}
			}
			if i > start {
				parts = append(parts, value[start:i])
			}
			start = i + 1
		}
		if len(parts) == 0 {
			continue
		}
		hasPositive := false
		for _, part := range parts {
			if !strings.HasPrefix(part, "!") {
				hasPositive = true
				break
			}
		}
		if !hasPositive {
			continue
		}
		if len(parts) > 1 && !strings.HasPrefix(strings.TrimLeft(value, " \t\r\n,"), "!") {
			out = append(out, value)
		}
		out = append(out, parts...)
	}
	return out
}
