package fastpath

import (
	"slices"
	"strings"

	"jev-guard/internal/shell"
	"jev-guard/pkg/config"
)

// trustedCommandSpec is the argument policy of a built-in trusted command. A word that starts
// with "-" must be an allowed option; any other word is an operand.
type trustedCommandSpec struct {
	// options are flags taken exactly as spelled.
	options []string
	// bundle lists the short flags that may also be combined in one word, such as -nb.
	bundle string
	// values are the options that take a typed value.
	values []valueOption
	// allowOperands admits words that do not start with "-".
	allowOperands bool
	// minOperands is the number of operands every shell reading must contain.
	minOperands int
	// pathOperands checks every operand, bare names included, for workspace containment.
	pathOperands bool
	// allowSeparator admits "--". Every word after it is also checked as an operand.
	allowSeparator bool
	// nameOnly commands print names, not file contents, so shell patterns need not defer.
	nameOnly    bool
	extraOption func(string) bool
}

var defaultTrustedPrefixes = config.DefaultTrustedCommands()

var trustedInspectionCommands = map[string]trustedCommandSpec{
	"git status": {
		options:       []string{"-s", "--short", "-b", "--branch", "--porcelain", "--porcelain=v1", "--porcelain=v2"},
		allowOperands: true, allowSeparator: true,
	},
	"git diff": {
		options:       []string{"-p", "--patch", "--stat", "--numstat", "--shortstat", "--name-only", "--name-status", "--cached", "--staged", "--no-ext-diff", "--no-textconv"},
		allowOperands: true, allowSeparator: true, pathOperands: true,
	},
	"git log": {
		options:       []string{"-p", "--patch", "--oneline", "--stat", "--name-only", "--name-status", "--graph", "--decorate", "--no-decorate", "--all", "--no-ext-diff", "--no-textconv"},
		allowOperands: true, allowSeparator: true, pathOperands: true, extraOption: dashCountOption,
	},
	"git branch": {
		// A bare operand can create a branch without any options.
		options: []string{"--list", "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose"},
	},
	"git show": {
		options:       []string{"-p", "--patch", "--oneline", "--stat", "--name-only", "--name-status", "--no-ext-diff", "--no-textconv"},
		allowOperands: true, allowSeparator: true, pathOperands: true,
	},
	"cat": fileReader(trustedCommandSpec{
		options: []string{"--number", "--number-nonblank", "--squeeze-blank", "--show-all", "--show-ends", "--show-tabs", "--show-nonprinting"},
		bundle:  "nbsAETvetu",
	}),
	"head": headTailReader(),
	"tail": headTailReader(),
	"wc": fileReader(trustedCommandSpec{
		options: []string{"--lines", "--words", "--bytes", "--chars", "--max-line-length"},
		bundle:  "lwcmL",
	}),
	"stat": fileReader(trustedCommandSpec{
		options: []string{"-L", "--dereference", "-t", "--terse", "-x"},
	}),
	"file": fileReader(trustedCommandSpec{
		options: []string{"-b", "--brief", "-i", "--mime", "--mime-type", "--mime-encoding", "-L", "--dereference", "-h", "--no-dereference"},
	}),
	"ls":        {allowOperands: true, nameOnly: true, extraOption: listingOption},
	"dir":       {allowOperands: true, nameOnly: true, extraOption: listingOption},
	"pwd":       {nameOnly: true, options: []string{"-L", "-P"}},
	"echo":      {allowOperands: true, nameOnly: true, options: []string{"-n"}},
	"whoami":    {nameOnly: true},
	"which":     {allowOperands: true, nameOnly: true, options: []string{"-a"}},
	"where.exe": {allowOperands: true, nameOnly: true},
	"uname": {
		nameOnly: true, bundle: "asnrvmpio",
		options: []string{"-a", "--all", "-s", "-n", "-r", "-v", "-m", "-p", "-i", "-o"},
	},
	"node -v":          {nameOnly: true},
	"go version":       {nameOnly: true},
	"python --version": {nameOnly: true},
	// Exact version checks take no options or operands.
	"git --version":     {nameOnly: true},
	"git -v":            {nameOnly: true},
	"npm -v":            {nameOnly: true},
	"npm --version":     {nameOnly: true},
	"node --version":    {nameOnly: true},
	"cargo --version":   {nameOnly: true},
	"cargo -V":          {nameOnly: true},
	"rustc --version":   {nameOnly: true},
	"rustc -V":          {nameOnly: true},
	"python3 --version": {nameOnly: true},
	"python3 -V":        {nameOnly: true},
	"python -V":         {nameOnly: true},
}

// fileReader completes the spec of a command that reads or inspects the files it names: it
// needs at least one operand, and every operand must lie inside the workspace. Shell
// patterns and escapes defer because nameOnly is false.
func fileReader(spec trustedCommandSpec) trustedCommandSpec {
	spec.allowOperands, spec.minOperands, spec.pathOperands = true, 1, true
	return spec
}

// headTailReader is the spec shared by head and tail. tail's follow, retry, pid and sleep
// options are not allowed.
func headTailReader() trustedCommandSpec {
	return fileReader(trustedCommandSpec{
		options:     []string{"-q", "--quiet", "--silent", "-v", "--verbose"},
		values:      valueOptions(valueInt, "-n", "--lines", "-c", "--bytes"),
		extraOption: dashCountOption,
	})
}

// trustedSpecKeys maps each lower-case built-in prefix to its key in trustedInspectionCommands.
var trustedSpecKeys = func() map[string]string {
	keys := make(map[string]string, len(trustedInspectionCommands))
	for key := range trustedInspectionCommands {
		keys[strings.ToLower(key)] = key
	}
	return keys
}()

// builtInPrefix returns the built-in key that a configured trusted prefix names, matching
// case-insensitively like the prefix match itself. ok is false for user-only prefixes.
func builtInPrefix(trusted string) (key string, ok bool) {
	key, ok = trustedSpecKeys[strings.ToLower(trusted)]
	return key, ok
}

// prefixFlagsMatch reports whether the option words of a matched command prefix are spelled
// exactly as in the built-in key. Program and subcommand names match in any case, but
// options are case-sensitive: "python -v" is not "python -V".
func prefixFlagsMatch(spelled, key string) bool {
	got, want := strings.Fields(spelled), strings.Fields(key)
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if strings.HasPrefix(want[i], "-") && got[i] != want[i] {
			return false
		}
	}
	return true
}

// trustedOperands checks a built-in command's arguments under every shell reading and
// returns the operands found in any of them. ok is false when a reading has a word the spec
// does not allow or too few operands. A user-only prefix has no spec: its arguments are
// accepted and no operands are returned.
func (e *Evaluation) trustedOperands(key, args string) (operands []string, ok bool) {
	spec, builtIn := trustedInspectionCommands[key]
	if !builtIn {
		// Preserve user opt-ins, and require an explicit policy for every default.
		return nil, !slices.Contains(defaultTrustedPrefixes, key)
	}
	for _, mode := range []shell.LexMode{shell.LexPOSIX, shell.LexPowerShell, shell.LexCmd} {
		found, ok := spec.operands(e.Lex(args, mode).Words)
		if !ok {
			return nil, false
		}
		for _, operand := range found {
			if !slices.Contains(operands, operand) {
				operands = append(operands, operand)
			}
		}
	}
	return operands, true
}

// operands reads one shell reading of the arguments. Every word after a "--" separator is
// returned as an operand, and must still pass as an option if it looks like one, since some
// shells consume the separator.
func (s trustedCommandSpec) operands(words []string) (operands []string, ok bool) {
	separated := false
	for i := 0; i < len(words); i++ {
		word := words[i]
		switch {
		case s.allowSeparator && word == "--":
			separated = true
			continue
		case !strings.HasPrefix(word, "-"):
			if !s.allowOperands {
				return nil, false
			}
			operands = append(operands, word)
			continue
		}
		n := s.optionWords(words, i)
		if n == 0 {
			return nil, false
		}
		if separated {
			operands = append(operands, words[i:i+n]...)
		}
		i += n - 1
	}
	return operands, len(operands) >= s.minOperands
}

// optionWords returns how many words, starting at words[i], spell one allowed option and
// its value: 1 or 2, or 0 when words[i] is not an allowed option.
func (s trustedCommandSpec) optionWords(words []string, i int) int {
	word := words[i]
	if slices.Contains(s.options, word) || s.extraOption != nil && s.extraOption(word) {
		return 1
	}
	if s.bundle != "" && len(word) > 1 && word[1] != '-' && strings.Trim(word[1:], s.bundle) == "" {
		return 1
	}
	for _, option := range s.values {
		if n := option.words(words, i); n > 0 {
			return n
		}
	}
	return 0
}

// dashCountOption accepts a count spelled as an option, such as -20.
func dashCountOption(word string) bool {
	return strings.HasPrefix(word, "-") && len(word) > 1 && strings.Trim(word[1:], "0123456789") == ""
}

func listingOption(word string) bool {
	switch word {
	case "--all", "--almost-all", "--human-readable", "--color", "--color=auto", "--color=always", "--color=never":
		return true
	}
	// Accept bundles of short flags for listing format, sorting, and visibility.
	const shortListingOptions = "aAdFhilrSt"
	return strings.HasPrefix(word, "-") && len(word) > 1 && strings.Trim(word[1:], shortListingOptions) == ""
}
