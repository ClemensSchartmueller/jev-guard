package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"jev-guard/pkg/boundary"
)

// mcpArgumentScan is the result of walking every argument of an MCP call.
type mcpArgumentScan struct {
	Forms          []string
	Commands       []interface{}
	Patterns       []MCPPatternArgument
	CommandKey     bool
	Strings        []MCPArgumentString
	Targets        []string
	Dirs           []string
	Unverified     bool
	LookupsSkipped bool
	// derived is what the scan left of its derived-command budget.
	derived *mcpCommandBudget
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
// "configFile", "source-dirs" or "file_url". A key is split into words (see keyWords), so
// "profile" or "xpath" is not one. A URL or URI key counts: its value may be a file URI.
var pathKeyWords = wordSet("path", "paths", "file", "files", "filename", "filenames", "filepath", "filepaths",
	"pathname", "pathnames", "uri", "uris", "url", "urls")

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

// urlKeyWords are the last words of keys that name a URL or URI.
var urlKeyWords = wordSet("url", "urls", "uri", "uris")

func isURLKey(key string) bool {
	words := keyWords(key)
	return len(words) > 0 && urlKeyWords[words[len(words)-1]]
}

func isPathLikeKey(key string) bool {
	if pathArgKeySet[strings.ToLower(key)] || isDirKey(key) {
		return true
	}
	words := keyWords(key)
	return len(words) > 0 && pathKeyWords[words[len(words)-1]]
}

// commandKeyWords are command-like keys and the last words of keys such as "run_command" or
// "shellScript". "CommandLine" is matched as a whole.
var commandKeyWords = wordSet("command", "commands", "commandline", "cmd", "cmds", "cmdline", "script", "scripts",
	"shell", "exec", "code", "args", "argv")

// IsCommandArgKey reports whether an MCP argument key may hold a command or its words:
// command, cmd, script, shell, exec, code, args, argv or CommandLine, in any letter case,
// as the whole key or its last word.
func IsCommandArgKey(key string) bool {
	if commandKeyWords[strings.ToLower(key)] {
		return true
	}
	words := keyWords(key)
	n := len(words)
	return n > 0 && commandKeyWords[words[n-1]] || n > 1 && commandKeyWords[words[n-2]+words[n-1]]
}

// argsKeyWords are keys, or last words of keys, that hold the argument list of a command
// named by a sibling key, as in {"command": "git", "args": ["status"]}.
var argsKeyWords = wordSet("args", "argv", "arguments")

func isArgsKey(key string) bool {
	if argsKeyWords[strings.ToLower(key)] {
		return true
	}
	words := keyWords(key)
	return len(words) > 0 && argsKeyWords[words[len(words)-1]]
}

// patternKeyWords are keys, or last words of keys, that hold file-name patterns, such as
// "glob", "includes" or "filePattern".
var patternKeyWords = wordSet("glob", "globs", "pattern", "patterns", "include", "includes", "exclude", "excludes")

// IsPatternArgKey reports whether an MCP argument key may hold a file-name pattern: glob,
// pattern, include or exclude (and plurals), in any letter case, as the whole key or its
// last word.
func IsPatternArgKey(key string) bool {
	if patternKeyWords[strings.ToLower(key)] {
		return true
	}
	words := keyWords(key)
	return len(words) > 0 && patternKeyWords[words[len(words)-1]]
}

// isRegexPatternKey reports whether a pattern key may hold a regular expression rather than
// a glob. File and path filters use glob syntax, unlike content search patterns.
func isRegexPatternKey(key string) bool {
	words := keyWords(key)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	for _, word := range words[:len(words)-1] {
		switch word {
		case "file", "files", "filename", "path", "paths", "glob", "include", "exclude":
			return false
		}
	}
	return last == "pattern" || last == "patterns"
}

// These bound the derived commands the walk builds: argument lists converted under a
// command-like key and commands joined with a sibling argument list (see commandWithArgs).
// maxMCPCommandCombinations bounds the joined commands, and maxMCPCommandWords and
// maxMCPCommandBytes the words and bytes all derived commands copy together. A call over any
// of them is marked ArgumentsUnverified.
const (
	maxMCPCommandCombinations = 256
	maxMCPCommandWords        = 4 * maxMCPArgumentNodes
	maxMCPCommandBytes        = 1 << 20
)

// mcpCommandBudget is what is left of the derived-command bounds for one scan. Work is
// charged before it allocates. Once a charge does not fit, the budget stays spent.
type mcpCommandBudget struct {
	combinations, words, bytes int
	spent                      bool
	// keysClassified counts the object keys commandWithArgs classified; it is not a bound.
	keysClassified int
}

func newMCPCommandBudget() *mcpCommandBudget {
	return &mcpCommandBudget{combinations: maxMCPCommandCombinations, words: maxMCPCommandWords, bytes: maxMCPCommandBytes}
}

// charge takes the joined commands, words and bytes from the budget and reports whether they fit.
func (b *mcpCommandBudget) charge(combinations, words, bytes int) bool {
	if b.spent || combinations > b.combinations || words > b.words || bytes > b.bytes {
		b.spent = true
		return false
	}
	b.combinations -= combinations
	b.words -= words
	b.bytes -= bytes
	return true
}

// listSize returns the number and total length of the words stringList would return for
// value, without keeping them. ok is false when stringList would.
func listSize(value interface{}) (words, bytes int, ok bool) {
	list, ok := value.([]interface{})
	if !ok || len(list) == 0 {
		return 0, 0, false
	}
	var scratch [32]byte
	for _, item := range list {
		switch v := item.(type) {
		case string:
			bytes += len(v)
		case float64:
			bytes += len(strconv.AppendFloat(scratch[:0], v, 'f', -1, 64))
		case json.Number:
			bytes += len(v)
		case bool:
			bytes += len(strconv.AppendBool(scratch[:0], v))
		default:
			return 0, 0, false
		}
	}
	return len(list), bytes, true
}

// fieldCount returns len(strings.Fields(s)) without allocating.
func fieldCount(s string) int {
	n, inField := 0, false
	for _, r := range s {
		space := unicode.IsSpace(r)
		if !space && !inField {
			n++
		}
		inField = !space
	}
	return n
}

// stringList returns the words of a non-empty list of strings. A number or boolean in the list
// is the word a server passes for it ("1", "true"); any other item makes it not a list of words.
func stringList(value interface{}) ([]string, bool) {
	list, ok := value.([]interface{})
	if !ok || len(list) == 0 {
		return nil, false
	}
	words := make([]string, 0, len(list))
	for _, item := range list {
		switch v := item.(type) {
		case string:
			words = append(words, v)
		case float64:
			words = append(words, strconv.FormatFloat(v, 'f', -1, 64))
		case json.Number:
			words = append(words, v.String())
		case bool:
			words = append(words, strconv.FormatBool(v))
		default:
			return nil, false
		}
	}
	return words, true
}

// mcpArgumentString holds the context in which the scanner read a key or value.
type mcpArgumentString struct {
	forms   []string
	pathKey bool
	dirKey  bool
	// regex: read under a pattern key that may hold a regular expression.
	regex bool
}

// MCPArgumentString is one argument key or leaf value as the walk read it, with the context
// of the key it was read under. Under a path-like key, at any depth, a number, boolean, null,
// object or empty list is also recorded, with empty Text.
type MCPArgumentString struct {
	Text string
	// PathKey: read under a path-like, directory-like or URL key, at any depth.
	PathKey bool
	// URLKey: that key names a URL or URI ("url", "resource_uri").
	URLKey bool
	// Envelope: a field of an Antigravity envelope that the harness verified (ServerName,
	// ToolName and the Arguments key), not an argument the server receives.
	Envelope bool
}

// mcpKeyContext is what the key above a value says about it. inPath means a key further up
// was path-like, directory-like or a URL key; it is reported to allow eligibility only.
//
// inCommand means a key further up was command-like: every string below it is a command a
// server may run and every list of strings an argument list. inPattern means a key further
// up holds file-name patterns, and inRegex that the nearest such key may hold a regular
// expression (see isRegexPatternKey).
type mcpKeyContext struct {
	pathKey, dirKey, urlKey, envelope, inPath bool
	inCommand, inPattern, inRegex             bool
}

func (ctx mcpKeyContext) pathLike() bool {
	return ctx.pathKey || ctx.dirKey || ctx.inPath
}

// These bounds also cover the work that happens after the recursive walk.
const (
	maxMCPArgumentForms  = 2 * maxMCPArgumentNodes
	maxMCPArgumentProbes = 2 * maxMCPArgumentNodes
	maxMCPArgumentDirs   = 128
	maxLookupBytes       = 4096
)

// scanMCPArguments normalizes keys and values once before identifying bases and targets.
// envelope names top-level keys of a verified harness envelope; true marks a key whose
// value is an envelope field too.
func scanMCPArguments(args map[string]interface{}, bases []string, envelope map[string]bool) mcpArgumentScan {
	var scan mcpArgumentScan
	var values []mcpArgumentString
	formBudget := maxMCPArgumentForms
	commands := newMCPCommandBudget()
	scan.derived = commands
	record := func(value string, ctx mcpKeyContext) {
		scan.Strings = append(scan.Strings, MCPArgumentString{Text: value, PathKey: ctx.pathLike(), URLKey: ctx.urlKey, Envelope: ctx.envelope})
		if ctx.inCommand {
			scan.Commands = append(scan.Commands, value)
		}
		if ctx.inPattern {
			scan.Patterns = append(scan.Patterns, MCPPatternArgument{Text: value, Regex: ctx.inRegex})
		}
		forms, complete := mcpStringForms(value, &formBudget)
		scan.Unverified = scan.Unverified || !complete
		values = append(values, mcpArgumentString{forms, ctx.pathKey, ctx.dirKey, ctx.inRegex})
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
	var walk func(value interface{}, ctx mcpKeyContext, depth int)
	walk = func(value interface{}, ctx mcpKeyContext, depth int) {
		if full || !count() {
			return
		}
		if depth > maxMCPArgumentDepth {
			scan.Unverified = true
			return
		}
		switch v := value.(type) {
		case string:
			record(v, ctx)
		case []interface{}:
			// An empty list under a path-like key still names a path argument.
			if len(v) == 0 && ctx.pathLike() {
				scan.Strings = append(scan.Strings, MCPArgumentString{PathKey: true})
			}
			// Each item is a node, so a list longer than the nodes left is not read at all.
			if len(v) > maxMCPArgumentNodes-nodes {
				full, scan.Unverified = true, true
				return
			}
			if wordCount, wordBytes, ok := listSize(v); ok && ctx.inCommand {
				if !commands.charge(0, wordCount, wordBytes) {
					full, scan.Unverified = true, true
					return
				}
				// Record the words with numbers and booleans as text, so each keeps its place.
				words, _ := stringList(v)
				argv := make([]interface{}, len(words))
				for i, word := range words {
					argv[i] = word
				}
				scan.Commands = append(scan.Commands, argv)
			}
			for _, item := range v {
				if full {
					return
				}
				walk(item, ctx, depth+1)
			}
		case map[string]interface{}:
			if len(v) > maxMCPArgumentNodes {
				full, scan.Unverified = true, true
				return
			}
			// An object under a path-like or URL key is not a plain path or URL.
			if ctx.pathLike() {
				scan.Strings = append(scan.Strings, MCPArgumentString{PathKey: true})
			}
			keys := sortedKeys(v)
			joined, commandSibling := commandWithArgs(v, keys, commands)
			scan.Commands = append(scan.Commands, joined...)
			if commands.spent {
				full, scan.Unverified = true, true
				return
			}
			for _, key := range keys {
				if full || !count() {
					return
				}
				envelopeValue, envelopeKey := envelope[key]
				envelopeKey = envelopeKey && depth == 0
				record(key, mcpKeyContext{
					pathKey: ctx.pathKey || ctx.dirKey, urlKey: ctx.urlKey, envelope: envelopeKey, inPath: ctx.inPath,
					inCommand: ctx.inCommand, inPattern: ctx.inPattern, inRegex: ctx.inRegex,
				})
				commandKey := IsCommandArgKey(key)
				scan.CommandKey = scan.CommandKey || commandKey
				// The argument list of a sibling command is command material too.
				commandKey = commandKey || commandSibling && isArgsKey(key) && !envelopeKey
				patternKey := IsPatternArgKey(key)
				regex := ctx.inRegex
				if patternKey {
					regex = isRegexPatternKey(key)
				}
				walk(v[key], mcpKeyContext{
					pathKey: isPathLikeKey(key), dirKey: isDirKey(key), urlKey: isURLKey(key),
					envelope: envelopeKey && envelopeValue, inPath: ctx.pathLike(),
					inCommand: ctx.inCommand || commandKey, inPattern: ctx.inPattern || patternKey, inRegex: regex,
				}, depth+1)
			}
		default:
			if ctx.pathLike() {
				scan.Strings = append(scan.Strings, MCPArgumentString{PathKey: true, URLKey: ctx.urlKey})
			}
		}
	}
	walk(args, mcpKeyContext{}, 0)

	lookups := mcpArgumentLookups{entries: map[string]bool{}, directories: map[string]bool{}}
	dirs := scan.argumentDirs(values, bases, &lookups)
	scan.collectFormsAndTargets(values, dirs, &lookups)
	scan.Unverified = scan.Unverified || lookups.exhausted
	scan.LookupsSkipped = lookups.skipped
	return scan
}

// mcpCommandPart is a command or argument value of an object that holds a string or a list of
// words, with the number and total length of its words.
type mcpCommandPart struct {
	value        interface{}
	text         string
	isText       bool
	words, bytes int
}

func newMCPCommandPart(value interface{}) (mcpCommandPart, bool) {
	if text, ok := value.(string); ok {
		return mcpCommandPart{value: value, text: text, isText: true, words: fieldCount(text), bytes: len(text)}, true
	}
	words, bytes, ok := listSize(value)
	return mcpCommandPart{value: value, words: words, bytes: bytes}, ok
}

// commandParts classifies each key of an object once. It returns the values of command-like
// keys other than argument lists and the values of argument keys ("args", "argv",
// "arguments") that hold a string or a list of words, and whether the object has a
// command-like key other than an argument list.
func commandParts(object map[string]interface{}, keys []string, budget *mcpCommandBudget) (commands, args []mcpCommandPart, commandKey bool) {
	for _, key := range keys {
		budget.keysClassified++
		argsKey := isArgsKey(key)
		command := !argsKey && IsCommandArgKey(key)
		if !argsKey && !command {
			continue
		}
		commandKey = commandKey || command
		part, ok := newMCPCommandPart(object[key])
		switch {
		case !ok:
		case argsKey:
			args = append(args, part)
		default:
			commands = append(commands, part)
		}
	}
	return commands, args, commandKey
}

// commandWithArgs joins each command-like value of an object that holds a string or a list of
// words with each sibling argument value ("args", "argv", "arguments"): a server may run them
// as one command. A string of arguments joins the command as one command string; a list of
// arguments joins it as one argument list, a command string split into its words. Each
// conversion and join is charged to budget before it allocates; when one does not fit, the
// budget is spent and the commands joined so far are returned. Each key is classified once,
// and commandKey reports whether the object has a command-like key other than an argument list.
func commandWithArgs(object map[string]interface{}, keys []string, budget *mcpCommandBudget) (joined []interface{}, commandKey bool) {
	commands, args, commandKey := commandParts(object, keys, budget)
	if len(commands) == 0 || len(args) == 0 {
		return nil, commandKey
	}
	for _, command := range commands {
		// Built once, on first use: the command as one quoted string and as its readings.
		quoted, haveQuoted := command.text, command.isText
		var readings [][]string
		for _, arg := range args {
			if arg.isText {
				if !haveQuoted {
					// Quoting wraps each word in quotes and spells each quote in five bytes.
					if !budget.charge(0, command.words, 5*command.bytes+3*command.words) {
						return joined, commandKey
					}
					words, _ := stringList(command.value)
					quoted, haveQuoted = QuoteArgv(words), true
				}
				if !budget.charge(1, 1, len(quoted)+1+len(arg.text)) {
					return joined, commandKey
				}
				joined = append(joined, quoted+" "+arg.text)
				continue
			}
			if readings == nil {
				// A command string is read both as its words and, when that differs, as one
				// program path that may contain spaces.
				if !budget.charge(0, command.words, command.bytes) {
					return joined, commandKey
				}
				if command.isText {
					readings = [][]string{strings.Fields(command.text)}
					if len(readings[0]) != 1 || readings[0][0] != command.text {
						readings = append(readings, []string{command.text})
					}
				} else {
					words, _ := stringList(command.value)
					readings = [][]string{words}
				}
			}
			if !budget.charge(0, arg.words, arg.bytes) {
				return joined, commandKey
			}
			argList, _ := stringList(arg.value)
			for _, words := range readings {
				wordBytes := 0
				for _, word := range words {
					wordBytes += len(word)
				}
				if !budget.charge(1, len(words)+len(argList), wordBytes+arg.bytes) {
					return joined, commandKey
				}
				argv := make([]interface{}, 0, len(words)+len(argList))
				for _, word := range words {
					argv = append(argv, word)
				}
				for _, word := range argList {
					argv = append(argv, word)
				}
				joined = append(joined, argv)
			}
		}
	}
	return joined, commandKey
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
			}
			if !mcpPathTarget(form, item.pathKey, item.regex, localEntry, lookups) {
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

	// Collect absolute directory names, keys included, before resolving relative ones.
	for _, item := range values {
		for _, form := range item.forms {
			if possibleMCPDirectory(form) && filepath.IsAbs(form) && lookups.isDirectory(form) {
				add(form)
			}
		}
	}
	searchDirs := dirs[:len(dirs):len(dirs)]
	for _, item := range values {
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
// Control characters split a form both before and after decoding so decoded separators are
// covered. A URL is split only at whitespace written as such: a server sends "%20" on as part
// of the URL.
func mcpStringForms(value string, budget *int) ([]string, bool) {
	forms := []string{value}
	seen := map[string]bool{value: true}
	// decoded holds the forms that came from percent-decoding, and the forms derived from them.
	decoded := map[string]bool{}
	complete := true
	add := func(form string, fromDecoded bool) {
		if form == "" || seen[form] {
			return
		}
		if *budget == 0 {
			complete = false
			return
		}
		*budget = *budget - 1
		seen[form] = true
		decoded[form] = fromDecoded
		forms = append(forms, form)
	}
	addText := func(text string, fromDecoded bool) {
		add(text, fromDecoded)
		add(strings.TrimSpace(text), fromDecoded)
		for _, part := range strings.FieldsFunc(text, unicode.IsControl) {
			part = strings.TrimSpace(part)
			add(part, fromDecoded)
			// Unescaped whitespace terminates a URL token. Keep the remainder
			// together, since it can name a file with spaces.
			if !fromDecoded && networkURL.MatchString(part) {
				if i := strings.IndexFunc(part, unicode.IsSpace); i >= 0 {
					add(part[:i], false)
					add(strings.TrimSpace(part[i:]), false)
				}
			}
		}
	}
	addText(value, false)
	for _, form := range forms {
		if strings.Contains(form, "%") {
			addText(percentDecodeLenient(form), true)
		}
	}
	for _, form := range forms {
		if strings.ContainsRune(form, '\\') {
			addText(strings.ReplaceAll(form, `\`, "/"), decoded[form])
		}
	}
	// Windows drops trailing dots and spaces from each component of a name.
	for _, form := range forms {
		addText(boundary.TrimComponentSuffixes(form), decoded[form])
	}
	for _, form := range forms {
		if name, ok := mcpFileURIName(form); ok {
			for _, local := range []string{name, percentDecodeLenient(name)} {
				local = mcpFileDrivePath(local)
				for _, spelling := range []string{local, strings.ReplaceAll(local, `\`, "/")} {
					addText(spelling, decoded[form])
					addText(boundary.TrimComponentSuffixes(spelling), decoded[form])
				}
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
// rootedBackslashPath reports whether a value under a regex pattern key that starts with a
// backslash still reads as a rooted path: an NT namespace prefix (\??\), or a first
// component of plain file-name characters followed by another separator (\Users\x).
// A regex escape such as \.go$ or \s+\w+ is not one.
func rootedBackslashPath(form string) bool {
	if strings.HasPrefix(form, `\??\`) || strings.HasPrefix(form, `\\`) {
		return true
	}
	first, _, more := strings.Cut(form[1:], `\`)
	if !more {
		first, _, more = strings.Cut(form[1:], "/")
	}
	if !more || first == "" {
		return false
	}
	for _, r := range first {
		if !(r == '.' || r == '_' || r == '-' || r == ' ' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

var networkURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

func isMCPFileURI(form string) bool {
	return len(form) >= len("file:") && strings.EqualFold(form[:len("file:")], "file:")
}

func mcpPathTarget(form string, pathKey, regex, localEntry bool, lookups *mcpArgumentLookups) bool {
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
	// A regular expression often starts with an escape (\.go$), which is not a rooted path.
	if hasDotDotSegment(form) || strings.HasPrefix(form, "./") || strings.HasPrefix(form, `\`) && (!regex || rootedBackslashPath(form)) ||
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

// mcpArgumentLookups bounds the filesystem probes of one scan. exhausted means the probe
// budget ran out, which leaves the scan incomplete. skipped means a name was too long to
// probe: no file system holds such a name, but allow eligibility still fails closed.
type mcpArgumentLookups struct {
	entries, directories map[string]bool
	probes               int
	exhausted, skipped   bool
}

func (l *mcpArgumentLookups) room(name string) bool {
	if len(name) > maxLookupBytes {
		l.skipped = true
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
	if len(first) > maxLookupBytes {
		l.skipped = true
		return false
	}
	if first == "" || strings.ContainsRune(first, 0) || filepath.IsAbs(first) ||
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
	scan := scanMCPArguments(c.RawArgs, c.mcpBaseDirs(), mcp.envelopeFields())
	mcp.ArgumentsUnverified, mcp.ArgumentForms, mcp.ArgumentDirs = scan.Unverified, scan.Forms, scan.Dirs
	mcp.ArgumentStrings, mcp.ArgumentLookupsSkipped = scan.Strings, scan.LookupsSkipped
	mcp.CommandArguments, mcp.PatternArguments, mcp.HasCommandKey = scan.Commands, scan.Patterns, scan.CommandKey
	c.TargetPath, c.AdditionalTargets = "", nil
	if len(scan.Targets) > 0 {
		c.TargetPath, c.AdditionalTargets = scan.Targets[0], scan.Targets[1:]
	}
}

// envelopeFields names the top-level fields of a verified Antigravity envelope: the server
// and tool names, and the key that holds the server's arguments (its value is an argument).
func (m *MCPCall) envelopeFields() map[string]bool {
	if m.Client != HarnessAntigravity || !m.IdentityVerified {
		return nil
	}
	fields := map[string]bool{"ServerName": true}
	if m.RawToolName == "call_mcp_tool" {
		fields["ToolName"], fields["Arguments"] = true, false
	}
	return fields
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
