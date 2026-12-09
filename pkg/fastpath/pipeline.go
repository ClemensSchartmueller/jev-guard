package fastpath

import (
	"os"
	"runtime"
	"slices"
	"strings"

	"jev-guard/internal/shell"
	"jev-guard/pkg/harness"
)

// A read-only pipeline is a built-in trusted command (the producer) followed by one to
// three stdin-only filters, such as "git log -n 20 | grep fix | wc -l". It fast-paths only
// when POSIX shells, PowerShell and cmd.exe all split it into the same stages and every
// stage passes on its own.
const maxPipelineStages = 4

// isTrustedPipeline reports whether rawCmd is a trusted read-only pipeline. A non-nil error
// wraps boundary.ErrResolutionLimit.
func (f *Filter) isTrustedPipeline(rawCmd string, call *harness.NormalizedToolCall, e *Evaluation) (bool, error) {
	stages, ok := e.pipelineStages(rawCmd)
	if !ok {
		return false, nil
	}
	// A user-only trusted prefix admits any arguments, so only a built-in spec can produce.
	if trusted, err := f.isTrustedSimpleCommand(stages[0], call, e, true); err != nil || !trusted {
		return false, err
	}
	for _, stage := range stages[1:] {
		if trusted, err := f.isTrustedFilterStage(stage, call, e); err != nil || !trusted {
			return false, err
		}
	}
	return true, nil
}

// pipelineLexModes pairs each shell's command reader, which splits at control operators,
// with its word reader.
var pipelineLexModes = [...][2]shell.LexMode{
	{shell.LexPOSIXCommands, shell.LexPOSIX},
	{shell.LexPowerShellCommands, shell.LexPowerShell},
	{shell.LexCmdCommands, shell.LexCmd},
}

// pipelineStages splits text at every "|" and returns the stage texts, trimmed of spaces and
// tabs. ok is false unless there are 2 to maxPipelineStages stages, none of them empty, and
// every shell reads each "|" as a pipe: its command reader must find exactly these stages,
// each holding the words its word reader finds in the stage text alone. A quoted or escaped
// "|", "||", or any other control operator therefore fails.
func (e *Evaluation) pipelineStages(text string) (stages []string, ok bool) {
	// A backslash escapes in POSIX shells, is literal in PowerShell, and changes which
	// quotes a Windows program reads after cmd.exe has read them its own way. Where a
	// stage ends must not depend on it.
	if len(text) > shell.MaxCommandBytes || containsUntrustedShellBytes(text) || strings.ContainsRune(text, '\\') {
		return nil, false
	}
	stages = strings.SplitN(text, "|", maxPipelineStages+1)
	if len(stages) < 2 || len(stages) > maxPipelineStages {
		return nil, false
	}
	for i, stage := range stages {
		stages[i] = strings.Trim(stage, " \t")
		if stages[i] == "" || !pipelineQuotesBalanced(stages[i]) {
			return nil, false
		}
	}
	for _, modes := range pipelineLexModes {
		read, ok := shell.PipelineStages(e.Lex(text, modes[0]).Words)
		if !ok || len(read) != len(stages) {
			return nil, false
		}
		for i, words := range read {
			if len(words) == 0 || !slices.Equal(words, e.Lex(stages[i], modes[1]).Words) {
				return nil, false
			}
		}
	}
	return stages, true
}

// POSIX and PowerShell honor both quote kinds. cmd.exe only honors double quotes.
// The lexers retain words from unterminated quotes for the invariant checks, so check
// explicitly that each raw stage closes its quotes before trusting it.
func pipelineQuotesBalanced(stage string) bool {
	if strings.Count(stage, `"`)%2 != 0 {
		return false
	}
	var quote byte
	for i := 0; i < len(stage); i++ {
		if c := stage[i]; c == quote {
			quote = 0
		} else if quote == 0 && (c == '\'' || c == '"') {
			quote = c
		}
	}
	return quote == 0
}

// stdinFilter is the argument policy of a filter stage. Its file operands are never
// allowed: every operand is a pattern or character set.
type stdinFilter struct {
	trustedCommandSpec
	minOperands, maxOperands int
	// patternOptions take the pattern as a value; when one is given, no operand is.
	patternOptions []string
}

// stdinFilters are the programs a pipeline stage after the producer may run.
var stdinFilters = map[string]stdinFilter{
	"head": {trustedCommandSpec: headTailFilter()},
	"tail": {trustedCommandSpec: headTailFilter()},
	"wc": {trustedCommandSpec: trustedCommandSpec{
		options: []string{"--lines", "--words", "--bytes", "--chars", "--max-line-length"},
		bundle:  "lwcmL",
	}},
	"sort": {trustedCommandSpec: trustedCommandSpec{
		options: []string{"--reverse", "--numeric-sort", "--unique", "--ignore-case", "--version-sort",
			"--human-numeric-sort", "--stable", "--ignore-leading-blanks", "--check"},
		bundle: "rnufVhsbc",
		values: []valueOption{{name: "-k", kind: valueSortKey}, {name: "-t", kind: valueFilterChar}},
	}},
	"uniq": {trustedCommandSpec: trustedCommandSpec{
		options: []string{"--count", "--repeated", "--unique", "--ignore-case"},
		bundle:  "cdDui",
		values:  valueOptions(valueUint, "-f", "-s", "-w"),
	}},
	"cut": {trustedCommandSpec: trustedCommandSpec{
		options: []string{"-s", "--only-delimited", "--complement"},
		values: append(append(
			valueOptions(valueFilterChar, "-d", "--delimiter"),
			valueOptions(valueFieldList, "-f", "--fields", "-c", "--characters", "-b", "--bytes")...),
			valueOption{name: "--output-delimiter", kind: valueFilterText}),
	}},
	"tr": {
		trustedCommandSpec: trustedCommandSpec{
			options:       []string{"--delete", "--squeeze-repeats", "--complement", "--truncate-set1"},
			bundle:        "dscCt",
			allowOperands: true,
		},
		minOperands: 1, maxOperands: 2,
	},
	"grep": grepFilter("ivcnowxFEq", "--extended-regexp"),
	"rg":   grepFilter("ivcnowxFqSNI", "--smart-case", "--no-line-number", "--no-filename", "--no-config"),
}

// headTailFilter is head and tail reading stdin: their file-reader options without operands.
func headTailFilter() trustedCommandSpec {
	spec := headTailReader()
	spec.allowOperands, spec.minOperands, spec.pathOperands = false, 0, false
	return spec
}

// grepFilter is the policy shared by grep and rg: exactly one pattern operand, or none when
// the pattern is given with -e or --regexp. Recursive, file-list, preprocessor and glob
// options are not allowed.
func grepFilter(bundle string, options ...string) stdinFilter {
	return stdinFilter{
		trustedCommandSpec: trustedCommandSpec{
			options: append([]string{"--ignore-case", "--invert-match", "--count", "--line-number", "--only-matching",
				"--word-regexp", "--line-regexp", "--fixed-strings", "--quiet", "--color=never", "--no-color"}, options...),
			bundle: bundle,
			values: append(valueOptions(valueUint, "-m", "--max-count", "-A", "-B", "-C"),
				valueOptions(valueFilterText, "-e", "--regexp")...),
			allowOperands: true,
		},
		minOperands: 1, maxOperands: 1,
		patternOptions: []string{"-e", "--regexp"},
	}
}

// accepts checks one shell reading of a filter's arguments.
func (s stdinFilter) accepts(words []string) bool {
	operands, ok := s.operands(words)
	if !ok {
		return false
	}
	minOperands, maxOperands := s.minOperands, s.maxOperands
	if s.givesPatternOption(words) {
		minOperands, maxOperands = 0, 0
	}
	if len(operands) < minOperands || len(operands) > maxOperands {
		return false
	}
	for _, operand := range operands {
		if !isFilterText(operand) {
			return false
		}
	}
	return true
}

// givesPatternOption reports whether a word spells a pattern option, in any form. A value
// never starts with "-", so it is not mistaken for one.
func (s stdinFilter) givesPatternOption(words []string) bool {
	for _, word := range words {
		for _, name := range s.patternOptions {
			if strings.HasPrefix(word, name) {
				return true
			}
		}
	}
	return false
}

// isTrustedFilterStage reports whether a pipeline stage runs an allowed stdin filter with
// allowed arguments under every shell reading. A non-nil error wraps
// boundary.ErrResolutionLimit.
func (f *Filter) isTrustedFilterStage(stage string, call *harness.NormalizedToolCall, e *Evaluation) (bool, error) {
	if e.containsUntrustedShellSyntax(stage) {
		return false, nil
	}
	end := strings.IndexAny(stage, " \t")
	if end < 0 {
		end = len(stage)
	}
	name, args := stage[:end], strings.Trim(stage[end:], " \t")
	filter, ok := stdinFilters[name]
	if !ok {
		return false, nil
	}
	// Windows sort uses slash options and can take a bare argument as an input file.
	if runtime.GOOS == "windows" && name == "sort" && args != "" {
		return false, nil
	}
	if readMayExpand(e.read(args)) || optionHoldsQuote(args) {
		return false, nil
	}
	// Some grep versions read additional options from GREP_OPTIONS.
	if name == "grep" && os.Getenv("GREP_OPTIONS") != "" {
		return false, nil
	}
	usesRGConfig := name == "rg" && os.Getenv("RIPGREP_CONFIG_PATH") != ""
	seen := make(map[string]bool)
	var arguments []string
	for _, modes := range pipelineLexModes {
		words := e.Lex(stage, modes[1]).Words
		if len(words) == 0 || words[0] != name {
			return false, nil
		}
		argv := words[1:]
		if !filter.accepts(argv) {
			return false, nil
		}
		// Ripgrep can load additional arguments from a configuration file.
		if usesRGConfig && !slices.Contains(argv, "--no-config") {
			return false, nil
		}
		for _, word := range argv {
			// PowerShell may split a parameter at punctuation or bind it with a colon.
			if strings.HasPrefix(word, "-") && strings.ContainsAny(word, ".: ") {
				return false, nil
			}
			// A validated string made of spaces is filter data. Keep every other word
			// as each shell passes it, including spaces within a quoted word.
			if !seen[word] && strings.Trim(word, " ") != "" {
				seen[word] = true
				arguments = append(arguments, word)
			}
		}
	}
	if len(arguments) == 0 {
		return true, nil
	}
	// Check actual argument spellings for paths or provider qualifiers that have
	// different meanings across platforms.
	return f.areOperandsContained(arguments, call)
}

// optionHoldsQuote reports whether a field of the raw text that starts like an option holds
// a quote. PowerShell may split such a word where the quote starts.
func optionHoldsQuote(args string) bool {
	for _, field := range strings.Fields(args) {
		if strings.HasPrefix(field, "-") && strings.ContainsAny(field, `"'`) {
			return true
		}
	}
	return false
}

// isFilterText reports whether a filter pattern or character set is printable ASCII,
// spaces allowed, without quotes, escapes, shell metacharacters, pattern characters or
// commas, and does not start with "-" or "=". Such text reads the same in every shell; a
// quoted space keeps its word whole there, and every shell reading still has to agree on
// the number of words.
func isFilterText(value string) bool {
	if value == "" || value[0] == '-' || value[0] == '=' {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == ' ' || c == '=' {
			continue
		}
		if c < ' ' || c > '~' || strings.IndexByte(unsafeOptionStringBytes, c) >= 0 {
			return false
		}
	}
	return true
}

// isSortKey reports whether value is a sort key field, with an optional character
// position after ".", followed by ordering letters: 2, 2n, 1.3r. A comma, which would
// end the key at a second field, is not allowed: PowerShell reads it as an array separator.
func isSortKey(value string) bool {
	field := strings.TrimRight(value, "bdfgiMhnRrV")
	field, char, dotted := strings.Cut(field, ".")
	return isUint(field) && (!dotted || isUint(char))
}

// sensitiveCommandSegments retains each shell's arguments for every command it reads,
// split at pipes and command separators, so that names glued to an operator, as in
// "cat name|wc" or "cat name;true", are still checked one by one. The sensitive-file
// checks also inspect the whole command.
func (e *Evaluation) sensitiveCommandSegments(command string) (segments [][]string) {
	if len(command) > shell.MaxCommandBytes {
		return nil
	}
	var readings [][]string
	for _, modes := range pipelineLexModes {
		words := e.Lex(command, modes[0]).Words
		if slices.ContainsFunc(readings, func(previous []string) bool { return slices.Equal(previous, words) }) {
			continue
		}
		readings = append(readings, words)
		// A reading without control operators is one segment: the whole command.
		if read := shell.CommandSegments(words); len(read) > 1 || len(read) == 1 && len(read[0]) < len(words) {
			segments = append(segments, read...)
		}
	}
	return segments
}

// sensitiveWords combines the whole command and segment words for lexical and resolved checks.
func (e *Evaluation) sensitiveWords(command string, segments [][]string) []string {
	words := e.read(command).words
	if len(segments) == 0 {
		return words
	}
	seen := make(map[string]bool, len(words))
	for _, word := range words {
		seen[word] = true
	}
	words = slices.Clone(words)
	for _, segment := range segments {
		for _, word := range segment {
			if !seen[word] {
				seen[word] = true
				words = append(words, word)
			}
		}
	}
	return words
}
