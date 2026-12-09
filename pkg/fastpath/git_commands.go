package fastpath

import (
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

// gitTagSortKeys are plain metadata sort keys, each optionally reversed with "-". Other
// for-each-ref fields are not accepted: "signature" runs the configured signature verifier,
// and future fields may have side effects. Modifiers such as version:refname and "*"
// dereferences are not accepted either.
var gitTagSortKeys = map[string]bool{
	"refname": true, "creatordate": true, "taggerdate": true, "authordate": true,
	"committerdate": true, "objectname": true, "objecttype": true, "objectsize": true,
	"subject": true, "tag": true,
}

func gitTagSortOption(word string) bool {
	key, ok := strings.CutPrefix(word, "--sort=")
	return ok && gitTagSortKeys[strings.TrimPrefix(key, "-")]
}

// gitTagArguments admits a single tag pattern operand, and only after -l or --list: git tag
// with a name operand and no list flag creates a tag. All allowed tag options use one word.
func gitTagArguments(_ trustedCommandSpec, words []string) bool {
	listing, hasPattern := false, false
	for _, word := range words {
		switch {
		case word == "-l" || word == "--list":
			listing = true
		case !strings.HasPrefix(word, "-"):
			if !listing || hasPattern {
				return false
			}
			hasPattern = true
		}
	}
	return true
}

// The optional --abbrev value must be attached. Numeric -L ranges defer under the
// raw comma rule.
var gitBlameValues = []valueOption{
	{name: "--abbrev", kind: valueUint, forms: formEquals},
	{name: "--date", kind: valueEnum, enum: []string{"short", "iso", "iso-strict", "relative", "unix", "raw"}},
}

// gitBlameArguments accepts options followed by one file, "-- <file>", or
// "<rev> -- <file>". The operand checks cover both the file and any revision.
func gitBlameArguments(spec trustedCommandSpec, words []string) bool {
	for len(words) > 0 {
		n := spec.optionWords(words, 0)
		if n == 0 {
			break
		}
		words = words[n:]
	}
	if len(words) == 0 || strings.HasPrefix(words[len(words)-1], "-") {
		return false
	}
	switch len(words) {
	case 1:
		return true
	case 2:
		return words[0] == "--"
	case 3:
		return !strings.HasPrefix(words[0], "-") && words[1] == "--"
	default:
		return false
	}
}
