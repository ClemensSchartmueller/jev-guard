package fastpath

import (
	"regexp"
	"strings"
)

// gitPrettyFormats are the built-in git log formats. A pretty.<name> alias in git config
// cannot override them, and custom format strings are not accepted.
var gitPrettyFormats = []string{"oneline", "short", "medium", "full", "fuller", "reference", "raw"}

// gitLogValues are the git log options that take a value. Git takes the value of each as
// the next word too, except for --format and --pretty, whose value is optional.
var gitLogValues = append(
	[]valueOption{
		{name: "-n", kind: valueUint},
		{name: "--max-count", kind: valueUint},
		{name: "--format", kind: valueEnum, enum: gitPrettyFormats, forms: formEquals},
		{name: "--pretty", kind: valueEnum, enum: gitPrettyFormats, forms: formEquals},
	},
	valueOptions(valueSafeString, "--since", "--after", "--until", "--before")...,
)

// gitDiffValues are the git diff options that take a value. Each value is optional, so git
// takes it only attached to the option: in "-U 3" the 3 is a revision or path.
var gitDiffValues = []valueOption{
	{name: "-U", kind: valueUint, forms: formAttached},
	{name: "--unified", kind: valueUint, forms: formEquals},
	{name: "--word-diff", kind: valueEnum, enum: []string{"plain", "color", "porcelain", "none"}, forms: formEquals},
	{name: "--color", kind: valueEnum, enum: []string{"never", "auto", "always"}, forms: formEquals},
}

// gitSortKey is a git for-each-ref field name, optionally reversed with "-". Keys with a
// modifier such as version:refname, or a "*" dereference, are not accepted.
var gitSortKey = regexp.MustCompile(`^-?[a-z][a-z0-9-]*$`)

func gitTagSortOption(word string) bool {
	key, ok := strings.CutPrefix(word, "--sort=")
	return ok && gitSortKey.MatchString(key)
}

// gitTagArguments admits a single tag pattern operand, and only after -l or --list: git tag
// with a name operand and no list flag creates a tag.
func gitTagArguments(spec trustedCommandSpec, words []string) bool {
	listing, patterns := false, 0
	for i := 0; i < len(words); i++ {
		switch word := words[i]; {
		case word == "-l" || word == "--list":
			listing = true
		case !looksLikeOption(word):
			if patterns++; !listing || patterns > 1 {
				return false
			}
		default:
			n := spec.optionWords(words, i)
			if n == 0 {
				return false
			}
			i += n - 1
		}
	}
	return true
}

// gitBlameValues are the git blame options that take a value. -L takes only numeric lines:
// a range such as 10,20, or a start line that runs to the end of the file. The --abbrev value
// is optional, so git takes it only attached.
var gitBlameValues = []valueOption{
	{name: "-L", kind: valueLineRange},
	{name: "-L", kind: valueUint},
	{name: "--abbrev", kind: valueUint, forms: formEquals},
	{name: "--date", kind: valueEnum, enum: []string{"short", "iso", "iso-strict", "relative", "unix", "raw"}},
}

// gitBlameArguments admits one file, optionally preceded by a revision and "--": "<file>",
// "-- <file>" or "<rev> -- <file>". Git also reads a file before a revision, so the spec
// checks every positional word as a path. Without "--", a number may precede the file:
// PowerShell passes an unquoted "-L 10,20" to git as "-L 10 20", and git then reads 20 as a
// revision.
func gitBlameArguments(spec trustedCommandSpec, words []string) bool {
	var positionals []string
	separator := -1
	for i := 0; i < len(words); i++ {
		switch word := words[i]; {
		case separator < 0 && word == "--":
			separator = len(positionals)
		case !looksLikeOption(word):
			positionals = append(positionals, word)
		case separator >= 0:
			return false
		default:
			n := spec.optionWords(words, i)
			if n == 0 {
				return false
			}
			i += n - 1
		}
	}
	switch {
	case separator >= 0:
		return separator <= 1 && len(positionals) == separator+1
	case len(positionals) == 2:
		return isUint(positionals[0])
	}
	return len(positionals) == 1
}
