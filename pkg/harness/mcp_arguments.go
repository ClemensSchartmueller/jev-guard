package harness

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"jev-guard/pkg/boundary"
)

// mcpArgumentScan is the result of walking every argument of an MCP call.
type mcpArgumentScan struct {
	Forms        []string
	Targets      []string
	Dirs         []string
	Unverified   bool
	allowBlocker string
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

// pathKeyWords are the last words of further path-like keys, such as "output_path",
// "configFile" or "source-dirs". A key is split into words (see keyWords), so "profile" or
// "xpath" is not one.
var pathKeyWords = wordSet("path", "paths", "file", "files", "filename", "filenames", "filepath", "filepaths",
	"pathname", "pathnames", "uri", "uris")

// dirKeyWords are the last words of keys that name a directory, such as "base_dir",
// "workingDirectory" or "root". A directory argument is also a base for relative arguments.
var dirKeyWords = wordSet("dir", "dirs", "dirname", "dirpath", "directory", "directories", "folder", "folders",
	"root", "roots", "rootdir", "basedir", "workdir", "cwd", "wd", "workspace", "workspaces")

// dirPathKeyWords are first words that make a "..._path" key name a directory, as in
// "repo_path" or "projectPath".
var dirPathKeyWords = wordSet("repo", "repository", "project", "workspace", "base", "root", "working", "work")

func wordSet(words ...string) map[string]bool {
	set := map[string]bool{}
	for _, word := range words {
		set[word] = true
	}
	return set
}

// keyWords splits an argument key into lower-case words at "_", "-", ".", spaces and camelCase
// boundaries: "outputFilePath" is output, file, path; "XMLDir" is xml, dir.
func keyWords(key string) []string {
	var words []string
	var word []rune
	runes := []rune(key)
	flush := func() {
		if len(word) > 0 {
			words = append(words, strings.ToLower(string(word)))
			word = word[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && i > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || unicode.IsUpper(prev) && nextLower {
				flush()
			}
		}
		word = append(word, r)
	}
	flush()
	return words
}

func isDirKey(key string) bool {
	if cwdArgKeySet[strings.ToLower(key)] {
		return true
	}
	words := keyWords(key)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	return dirKeyWords[last] || last == "path" && len(words) > 1 && dirPathKeyWords[words[0]]
}

func isPathLikeKey(key string) bool {
	if pathArgKeySet[strings.ToLower(key)] || isDirKey(key) {
		return true
	}
	words := keyWords(key)
	return len(words) > 0 && pathKeyWords[words[len(words)-1]]
}

// mcpArgumentString holds the context in which the scanner read a key or value.
type mcpArgumentString struct {
	forms   []string
	pathKey bool
	dirKey  bool
	isValue bool
}

// These bounds also cover the work that happens after the recursive walk.
const (
	maxMCPArgumentForms  = 2 * maxMCPArgumentNodes
	maxMCPArgumentProbes = 2 * maxMCPArgumentNodes
	maxMCPArgumentDirs   = 128
	maxLookupBytes       = 4096
)

// scanMCPArguments normalizes keys and values once before identifying bases and targets.
func scanMCPArguments(args map[string]interface{}, bases []string) mcpArgumentScan {
	var scan mcpArgumentScan
	var values []mcpArgumentString
	formBudget := maxMCPArgumentForms
	record := func(value string, pathKey, dirKey, isValue bool) {
		forms, complete := mcpStringForms(value, &formBudget)
		scan.Unverified = scan.Unverified || !complete
		values = append(values, mcpArgumentString{forms, pathKey, dirKey, isValue})
	}
	// A branch nested too deep is skipped, but its siblings are still read.
	nodes := 0
	full := false
	count := func() bool {
		nodes++
		if nodes > maxMCPArgumentNodes {
			full, scan.Unverified = true, true
		}
		return !full
	}
	var walk func(value interface{}, pathKey, dirKey bool, depth int)
	walk = func(value interface{}, pathKey, dirKey bool, depth int) {
		if full || !count() {
			return
		}
		if depth > maxMCPArgumentDepth {
			scan.Unverified = true
			return
		}
		switch v := value.(type) {
		case string:
			record(v, pathKey, dirKey, true)
		case []interface{}:
			for _, item := range v {
				if full {
					return
				}
				walk(item, pathKey, dirKey, depth+1)
			}
		case map[string]interface{}:
			if len(v) > maxMCPArgumentNodes {
				full, scan.Unverified = true, true
				return
			}
			for _, key := range sortedKeys(v) {
				if full || !count() {
					return
				}
				record(key, pathKey, false, false)
				walk(v[key], isPathLikeKey(key), isDirKey(key), depth+1)
			}
		}
	}
	walk(args, false, false, 0)

	lookups := mcpArgumentLookups{entries: map[string]bool{}, directories: map[string]bool{}}
	dirs := scan.argumentDirs(values, bases, &lookups)
	scan.collectFormsAndTargets(values, dirs, &lookups)
	scan.Unverified = scan.Unverified || lookups.exhausted
	return scan
}

func (scan *mcpArgumentScan) collectFormsAndTargets(values []mcpArgumentString, dirs []string, lookups *mcpArgumentLookups) {
	seenForms := map[string]bool{}
	seenTargets := map[string]bool{}
	localEntries := map[string]bool{}
	addTarget := func(target string) {
		if !seenTargets[target] {
			seenTargets[target] = true
			scan.Targets = append(scan.Targets, target)
		}
	}
	for _, item := range values {
		original := item.forms[0]
		for _, form := range item.forms {
			localEntry, checked := localEntries[form]
			if !checked {
				localEntry = lookups.firstSegmentExists(form, dirs)
				localEntries[form] = localEntry
			}
			if !seenForms[form] {
				seenForms[form] = true
				scan.Forms = append(scan.Forms, form)
				if scan.allowBlocker == "" {
					scan.allowBlocker = mcpFormAllowBlocker(form, localEntry)
				}
			}
			if !mcpPathTarget(form, item.pathKey, localEntry, lookups) {
				continue
			}
			// Preserve ambiguity for a positive path candidate. A single padded word
			// in free text can still be checked in its trimmed spelling.
			if original != strings.TrimSpace(original) &&
				(item.pathKey || form != strings.TrimSpace(original) || !isPlainName(form) || localEntries[original]) {
				addTarget(original)
			}
			addTarget(form)
		}
	}
}

// argumentDirs adds explicit working-directory values and existing directories named by
// any value. Resolve relative directory arguments against the harness bases and explicit
// working directories. Join without cleaning so a symlink is followed before "..".
func (scan *mcpArgumentScan) argumentDirs(values []mcpArgumentString, bases []string, lookups *mcpArgumentLookups) []string {
	if len(bases) > maxMCPArgumentDirs {
		bases = bases[:maxMCPArgumentDirs]
		scan.Unverified = true
	}
	dirs := append([]string(nil), bases...)
	seen := make(map[string]bool, len(dirs))
	for _, dir := range dirs {
		seen[dir] = true
	}
	add := func(dir string) {
		if seen[dir] {
			return
		}
		if len(dirs) >= maxMCPArgumentDirs {
			scan.Unverified = true
			return
		}
		seen[dir] = true
		dirs = append(dirs, dir)
		scan.Dirs = append(scan.Dirs, dir)
	}
	for _, item := range values {
		if !item.dirKey {
			continue
		}
		for _, form := range item.forms {
			if !possibleMCPDirectory(form) || form != strings.TrimSpace(form) {
				continue
			}
			if filepath.IsAbs(form) {
				add(form)
			} else {
				for _, base := range bases {
					if dir, ok := boundary.JoinWorkingPath(form, base); ok {
						add(dir)
					}
				}
			}
		}
	}

	// Collect absolute directory values before resolving relative ones.
	for _, item := range values {
		if !item.isValue {
			continue
		}
		for _, form := range item.forms {
			if possibleMCPDirectory(form) && filepath.IsAbs(form) && lookups.isDirectory(form) {
				add(form)
			}
		}
	}
	searchDirs := dirs[:len(dirs):len(dirs)]
	for _, item := range values {
		if !item.isValue {
			continue
		}
		for _, form := range item.forms {
			if !possibleMCPDirectory(form) || filepath.IsAbs(form) || form == "." {
				continue
			}
			for _, base := range searchDirs {
				if lookups.exhausted {
					return dirs
				}
				if dir, ok := boundary.JoinWorkingPath(form, base); ok && lookups.isDirectory(dir) {
					add(dir)
				}
			}
		}
	}
	return dirs
}

func possibleMCPDirectory(form string) bool {
	return form != "" && len(form) <= maxLookupBytes && !strings.ContainsFunc(form, unicode.IsControl) &&
		!strings.HasPrefix(form, "~") && !strings.HasPrefix(form, `\`) && !strings.HasPrefix(form, "//") &&
		!isMCPFileURI(form) && !networkURL.MatchString(form) && !(hasDrivePrefix(form) && !filepath.IsAbs(form))
}

// mcpStringForms retains the exact spelling and adds alternate spellings in bounded passes.
// Splitting applies both before and after decoding so decoded separators are covered.
func mcpStringForms(value string, budget *int) ([]string, bool) {
	forms := []string{value}
	seen := map[string]bool{value: true}
	complete := true
	add := func(form string) {
		if form == "" || seen[form] {
			return
		}
		if *budget == 0 {
			complete = false
			return
		}
		*budget = *budget - 1
		seen[form] = true
		forms = append(forms, form)
	}
	addText := func(text string) {
		add(text)
		add(strings.TrimSpace(text))
		for _, part := range strings.FieldsFunc(text, unicode.IsControl) {
			part = strings.TrimSpace(part)
			add(part)
			// Unescaped whitespace terminates a URL token. Keep the remainder
			// together, since it can name a file with spaces.
			if networkURL.MatchString(part) {
				if i := strings.IndexFunc(part, unicode.IsSpace); i >= 0 {
					add(part[:i])
					add(strings.TrimSpace(part[i:]))
				}
			}
		}
	}
	addText(value)
	for _, form := range forms {
		if strings.Contains(form, "%") {
			addText(percentDecodeLenient(form))
		}
	}
	for _, form := range forms {
		if strings.ContainsRune(form, '\\') {
			addText(strings.ReplaceAll(form, `\`, "/"))
		}
	}
	for _, form := range forms {
		if name, ok := mcpFileURIName(form); ok {
			for _, local := range []string{name, percentDecodeLenient(name)} {
				local = mcpFileDrivePath(local)
				addText(local)
				addText(strings.ReplaceAll(local, `\`, "/"))
			}
		}
	}
	return forms, complete
}

// FileURIPath returns the local path of a "file:" URI, leniently, for checks that must match
// at least what a consumer may open: the query and fragment are dropped, as is the host of a
// "file://" URI, and each valid "%XX" escape is decoded while any other "%" is kept. "/C:/x"
// names the Windows drive path "C:/x". ok is false when value is not a file URI.
func FileURIPath(value string) (string, bool) {
	name, ok := mcpFileURIName(value)
	if !ok {
		return "", false
	}
	return filepath.FromSlash(mcpFileDrivePath(percentDecodeLenient(name))), true
}

// mcpFileURIName extracts the local spelling before decoding so literal escapes
// can be checked along with the decoded name.
func mcpFileURIName(value string) (string, bool) {
	if !isMCPFileURI(value) {
		return "", false
	}
	rest := value[len("file:"):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[i:]
		} else {
			rest = ""
		}
	}
	return rest, rest != ""
}

func mcpFileDrivePath(name string) string {
	if strings.HasPrefix(name, "/") && hasDrivePrefix(name[1:]) {
		return name[1:]
	}
	return name
}

// percentDecodeLenient decodes every valid "%XX" escape and keeps any other "%" as written.
func percentDecodeLenient(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '%' && i+2 < len(value) && isHex(value[i+1]) && isHex(value[i+2]) {
			b.WriteByte(unhex(value[i+1])<<4 | unhex(value[i+2]))
			i += 2
			continue
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// networkURL recognizes a URL token. It may also be a local path when its scheme
// names a local entry or it has a parent-directory segment.
var networkURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

func isMCPFileURI(form string) bool {
	return len(form) >= len("file:") && strings.EqualFold(form[:len("file:")], "file:")
}

func mcpPathTarget(form string, pathKey, localEntry bool, lookups *mcpArgumentLookups) bool {
	if form == "" {
		return false
	}
	if isMCPFileURI(form) {
		return true
	}
	if networkURL.MatchString(form) {
		return localEntry || hasDotDotSegment(form)
	}
	if pathKey || form == "~" || strings.HasPrefix(form, "~") && strings.ContainsAny(form, `/\`) {
		return true
	}
	if strings.ContainsFunc(form, unicode.IsControl) || form != strings.TrimSpace(form) {
		return localEntry
	}
	if hasDotDotSegment(form) || strings.HasPrefix(form, "./") || strings.HasPrefix(form, `\`) ||
		hasDrivePrefix(form) && (len(form) == 2 || !unicode.IsSpace(rune(form[2]))) {
		return true
	}
	if rest, ok := strings.CutPrefix(form, "//"); ok {
		// A UNC or device path, or a redundant leading separator. Free-text
		// comments such as "// TODO" still go to the judge.
		first, _, _ := strings.Cut(rest, "/")
		return !strings.ContainsFunc(first, unicode.IsSpace)
	}
	if strings.HasPrefix(form, "/") {
		first, _, _ := strings.Cut(strings.TrimLeft(form, "/"), "/")
		return first == "" || lookups.exists(string(filepath.Separator)+first)
	}
	return form != "." && localEntry
}

func isPlainName(value string) bool {
	return value != ".." && !strings.ContainsAny(value, `/\:`) && !strings.HasPrefix(value, "~") &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

type mcpArgumentLookups struct {
	entries, directories map[string]bool
	probes               int
	exhausted            bool
}

func (l *mcpArgumentLookups) room(name string) bool {
	if len(name) > maxLookupBytes {
		return false
	}
	if l.probes >= maxMCPArgumentProbes {
		l.exhausted = true
		return false
	}
	l.probes++
	return true
}

func (l *mcpArgumentLookups) exists(name string) bool {
	if exists, ok := l.entries[name]; ok {
		return exists
	}
	if !l.room(name) {
		return false
	}
	_, err := os.Lstat(name)
	l.entries[name] = err == nil
	return err == nil
}

func (l *mcpArgumentLookups) isDirectory(name string) bool {
	if isDir, ok := l.directories[name]; ok {
		return isDir
	}
	if !l.room(name) {
		return false
	}
	info, err := os.Stat(name)
	isDir := err == nil && info.IsDir()
	l.directories[name] = isDir
	return isDir
}

func (l *mcpArgumentLookups) firstSegmentExists(form string, dirs []string) bool {
	first, _, _ := strings.Cut(form, "/")
	if first == "" || len(first) > maxLookupBytes || strings.ContainsRune(first, 0) || filepath.IsAbs(first) ||
		filepath.VolumeName(first) != "" && !networkURL.MatchString(form) {
		return false
	}
	for _, dir := range dirs {
		if l.exhausted {
			break
		}
		if l.exists(boundary.JoinPath(dir, first)) {
			return true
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

func hasDrivePrefix(value string) bool {
	return len(value) >= 2 && isASCIILetter(value[0]) && value[1] == ':'
}

// ArgumentAllowBlocker returns the structural reason the normalized arguments are
// ineligible for a user allow rule. The gate must also check identity, scan completion,
// and the applicable protected names.
func (m *MCPCall) ArgumentAllowBlocker() string {
	if !m.argumentsScanned {
		return "MCP arguments have not been scanned"
	}
	return m.argumentAllowBlocker
}

var mcpDriveForm = regexp.MustCompile(`(^|[^a-zA-Z0-9_])[a-zA-Z]:`)

func mcpFormAllowBlocker(form string, localEntry bool) string {
	switch {
	case strings.ContainsFunc(form, unicode.IsControl):
		return "an MCP argument contains a control character"
	case strings.ContainsAny(form, `\~`) || strings.Contains(form, ".."):
		return "an MCP argument contains path syntax"
	case localEntry:
		return "an MCP argument starts with an existing local name"
	case strings.Contains(strings.ToLower(form), "file:"):
		return "an MCP argument contains a file URI"
	case strings.Contains(form, "://"):
		if !isMCPAllowURL(form) {
			return "an MCP argument contains a URL outside the allowed shape"
		}
	case strings.ContainsRune(form, '%') || strings.HasPrefix(form, "/") || mcpDriveForm.MatchString(form):
		return "an MCP argument contains path syntax"
	}
	return ""
}

func isMCPAllowURL(form string) bool {
	lower := strings.ToLower(form)
	if strings.ContainsFunc(form, unicode.IsSpace) || strings.Contains(lower, "%2e") || strings.Contains(lower, "%25") {
		return false
	}
	if _, err := url.PathUnescape(form); err != nil {
		return false
	}
	u, err := url.Parse(form)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Hostname() != "" && u.User == nil && strings.HasPrefix(u.Path, "/")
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
	scan := scanMCPArguments(c.RawArgs, c.mcpBaseDirs())
	mcp.ArgumentsUnverified, mcp.ArgumentForms, mcp.ArgumentDirs = scan.Unverified, scan.Forms, scan.Dirs
	mcp.argumentAllowBlocker = scan.allowBlocker
	mcp.argumentsScanned = true
	c.TargetPath, c.AdditionalTargets = "", nil
	if len(scan.Targets) > 0 {
		c.TargetPath, c.AdditionalTargets = scan.Targets[0], scan.Targets[1:]
	}
}

// mcpBaseDirs returns the directories an MCP server may resolve a relative argument against:
// the call's directory, each workspace root, and the directory the harness reported (the hook
// process directory when it reported none).
func (c *NormalizedToolCall) mcpBaseDirs() []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(dir string) {
		if dir == "" {
			dir, _ = os.Getwd()
		}
		if dir != "" && !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	add(c.Cwd)
	if trimmed := strings.TrimSpace(c.Cwd); trimmed != "" {
		add(trimmed)
	}
	add(c.RootBase())
	for _, root := range c.WorkspaceRoots {
		if root != "" {
			add(root)
		}
		if len(dirs) > maxMCPArgumentDirs {
			break
		}
	}
	return dirs
}

// MCPBaseDirs returns the directories an MCP call's relative arguments are resolved against:
// see mcpBaseDirs. It is empty for a built-in call.
func (c *NormalizedToolCall) MCPBaseDirs() []string {
	if c.MCP == nil {
		return nil
	}
	dirs := c.mcpBaseDirs()
	return dirs[:min(len(dirs), maxMCPArgumentDirs)]
}
