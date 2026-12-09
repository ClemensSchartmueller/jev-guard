package fastpath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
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
	nameOnly bool
	// versionManaged programs may be shims of a version manager that picks the program to
	// run from files in the working directory or its ancestors (see versionManagerFiles).
	versionManaged bool
	extraOption    func(string) bool
	// arguments, when set, checks the order and number of the words of one shell reading
	// whose options the spec allows.
	arguments func(spec trustedCommandSpec, words []string) bool
}

var defaultTrustedPrefixes = config.DefaultTrustedCommands()

// retiredTrustedPrefixes were built in before and are no longer trusted. A user config written
// by an earlier release lists the defaults of that release, so an entry naming one of these
// never fast-paths: as a user prefix it would admit any arguments. "go version" can switch to,
// and download, the toolchain that go.mod or go.work names.
var retiredTrustedPrefixes = []string{"go version"}

func isRetiredTrustedPrefix(trusted string) bool {
	return slices.ContainsFunc(retiredTrustedPrefixes, func(retired string) bool {
		return strings.EqualFold(strings.Join(strings.Fields(trusted), " "), retired)
	})
}

var trustedInspectionCommands = map[string]trustedCommandSpec{
	"git status": {
		options: []string{
			"-s", "--short", "-b", "--branch", "--porcelain", "--porcelain=v1", "--porcelain=v2", "--long",
			"-u", "-uno", "-unormal", "-uall", "--untracked-files", "--untracked-files=no", "--untracked-files=normal", "--untracked-files=all",
		},
		allowOperands: true, allowSeparator: true, pathOperands: true,
	},
	"git diff": {
		options: []string{
			"-p", "--patch", "--stat", "--numstat", "--shortstat", "--name-only", "--name-status", "--cached", "--staged", "--no-ext-diff",
			"--no-textconv", "-w", "--ignore-all-space", "-b", "--ignore-space-change", "-U", "--word-diff", "--summary", "--no-color", "--check",
		},
		values:        gitDiffValues,
		allowOperands: true, allowSeparator: true, pathOperands: true,
	},
	"git log": {
		options: []string{
			"-p", "--patch", "--oneline", "--stat", "--name-only", "--name-status", "--graph", "--decorate", "--no-decorate", "--all",
			"--no-ext-diff", "--no-textconv", "--reverse", "--no-merges", "--merges", "--first-parent",
		},
		values:        gitLogValues,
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
	"git rev-parse": {
		options: []string{
			"--abbrev-ref", "--short", "--show-toplevel", "--show-prefix", "--show-cdup", "--is-inside-work-tree", "--is-bare-repository",
			"--git-dir", "--git-common-dir", "--verify", "-q", "--quiet", "--symbolic", "--symbolic-full-name",
		},
		values:        []valueOption{{name: "--short", kind: valueUint, forms: formEquals}},
		allowOperands: true, pathOperands: true,
	},
	"git describe": {
		// --dirty and --broken can update the index.
		options: []string{
			"--tags", "--all", "--long", "--always", "--exact-match", "--contains", "--first-parent",
		},
		values: []valueOption{
			{name: "--abbrev", kind: valueUint, forms: formEquals},
			{name: "--candidates", kind: valueUint},
		},
		allowOperands: true, pathOperands: true,
	},
	"git merge-base": {
		options:       []string{"--is-ancestor", "--fork-point", "--all", "--octopus", "--independent"},
		allowOperands: true, pathOperands: true,
	},
	"git ls-files": {
		// Exclude files (--exclude-from, -X, --exclude-per-directory) are not allowed.
		options: []string{
			"-c", "--cached", "-m", "--modified", "-d", "--deleted", "-o", "--others", "-u", "--unmerged", "-s", "--stage",
			"--exclude-standard", "-z", "--error-unmatch", "--full-name",
		},
		bundle:        "cmdousz",
		allowOperands: true, allowSeparator: true, pathOperands: true,
	},
	"git tag": {
		// A tag name operand creates a tag, so operands need an explicit list flag.
		options:       []string{"-l", "--list", "-n"},
		values:        []valueOption{{name: "-n", kind: valueUint, forms: formAttached}},
		allowOperands: true, pathOperands: true, extraOption: gitTagSortOption, arguments: gitTagArguments,
	},
	"git blame": {
		// Revision lists (-S), other contents (--contents) and ignore lists (--ignore-revs-file)
		// are not allowed.
		options: []string{
			"-n", "--show-number", "-e", "--show-email", "-w", "-s", "-f", "--show-name", "-c", "-l", "-t", "--line-porcelain", "--porcelain",
		},
		values:        gitBlameValues,
		allowOperands: true, allowSeparator: true, pathOperands: true, arguments: gitBlameArguments,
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
	// Exact version checks take no options or operands.
	"git --version":     {nameOnly: true},
	"git -v":            {nameOnly: true},
	"node -v":           {nameOnly: true, versionManaged: true},
	"node --version":    {nameOnly: true, versionManaged: true},
	"npm -v":            {nameOnly: true, versionManaged: true},
	"npm --version":     {nameOnly: true, versionManaged: true},
	"python --version":  {nameOnly: true, versionManaged: true},
	"python -V":         {nameOnly: true, versionManaged: true},
	"python3 --version": {nameOnly: true, versionManaged: true},
	"python3 -V":        {nameOnly: true, versionManaged: true},
}

// versionManagerFiles are the files version managers such as asdf, mise (formerly rtx),
// proto, vfox, pyenv, nodenv, goenv, nvm, volta (package.json) and rustup read to select the
// program a shim runs. Such a file can name a program inside the workspace, so a version
// query defers when one exists in the working directory or an ancestor. Paths use "/" and
// are converted for the OS.
var versionManagerFiles = []string{
	".tool-versions", ".python-version", ".node-version", ".nvmrc", ".go-version",
	"rust-toolchain", "rust-toolchain.toml", "package.json", ".prototools", ".vfox.toml",
	"mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml", ".rtx.toml", ".rtx.local.toml",
	".mise/config.toml", "mise/config.toml", ".config/mise.toml", ".config/mise/config.toml",
}

// maxVersionManagerDirs bounds the directories versionManagerFileInScope looks in.
const maxVersionManagerDirs = 256

// versionManagerFileInScope reports whether any versionManagerFiles entry exists in cwd or an
// ancestor, following cwd both as spelled and with symlinks resolved. Only directory
// entries are looked up, never read. Anything it cannot rule out counts as present: an
// empty or relative cwd, a lookup error other than not-exist, a resolution the evaluation's
// work budget cannot cover, or a walk past the bound.
func versionManagerFileInScope(cwd string) bool {
	if cwd == "" || !filepath.IsAbs(cwd) {
		return true
	}
	resolved, err := boundary.EvalSymlinks(cwd)
	if err != nil {
		return true
	}
	if versionManagerFileAbove(resolved) {
		return true
	}
	spelled := filepath.Clean(cwd)
	return spelled != resolved && versionManagerFileAbove(spelled)
}

func versionManagerFileAbove(dir string) bool {
	for range maxVersionManagerDirs {
		for _, name := range versionManagerFiles {
			if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(name))); !errors.Is(err, fs.ErrNotExist) {
				return true
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	return true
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
	var readings [][]string
	for _, mode := range []shell.LexMode{shell.LexPOSIX, shell.LexPowerShell, shell.LexCmd} {
		words := e.Lex(args, mode).Words
		readings = append(readings, words)
		if mode == shell.LexPowerShell {
			readings = append(readings, powerShellArrayElements(words))
		}
	}
	for _, words := range readings {
		found, ok := spec.operands(words)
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

// powerShellArrayElements splits words at commas. PowerShell reads an unquoted comma as an
// array separator and passes each element to a native program as its own argument. The
// lexed words no longer show which commas were quoted, so the PowerShell reading is checked
// both split at every comma and unsplit: a quoted comma keeps the whole word one argument.
func powerShellArrayElements(words []string) []string {
	var elements []string
	for _, word := range words {
		elements = append(elements, strings.Split(word, ",")...)
	}
	return elements
}

// operands reads one shell reading of the arguments. Every word after a "--" separator or
// after the first operand is also returned as an operand, and must still pass as an option
// if it looks like one: some shells consume the separator, and a getopt that stops at the
// first operand (BSD, or GNU with POSIXLY_CORRECT) reads every later word as a file name.
func (s trustedCommandSpec) operands(words []string) (operands []string, ok bool) {
	separated := false
	for i := 0; i < len(words); i++ {
		word := words[i]
		switch {
		case s.allowSeparator && !separated && word == "--":
			// Only the first "--" separates; a later one is a path to git.
			separated = true
			continue
		case !looksLikeOption(word):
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
		if separated || len(operands) > 0 {
			operands = append(operands, words[i:i+n]...)
		}
		i += n - 1
	}
	if s.arguments != nil && !s.arguments(s, words) {
		return nil, false
	}
	return operands, len(operands) >= s.minOperands
}

// looksLikeOption reports whether a word starts with "-" or with a dash PowerShell also
// takes as a parameter prefix: an en dash, em dash or horizontal bar. Only ASCII options are
// ever allowed, so the others defer.
func looksLikeOption(word string) bool {
	for _, dash := range []string{"-", "\u2013", "\u2014", "\u2015"} {
		if strings.HasPrefix(word, dash) {
			return true
		}
	}
	return false
}

// optionWords returns how many words, starting at words[i], spell one allowed option and
// its value: 1 or 2, or 0 when words[i] is not an allowed option. Only options spelled with
// an ASCII "-" are ever allowed; the other dashes looksLikeOption admits always defer.
func (s trustedCommandSpec) optionWords(words []string, i int) int {
	word := words[i]
	if len(word) < 2 || word[0] != '-' {
		return 0
	}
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
