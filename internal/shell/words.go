package shell

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxNesting bounds how deep strings that a program will run are read as commands.
const MaxNesting = 3

// MaxCommandBytes bounds the size of one input command.
const MaxCommandBytes = 2 << 20

// The shell reader's cumulative work budget for one tool call, across every command, reading
// and nested payload. It is checked before text is read, copied or recursed into, so hostile
// input such as "eval eval eval ..." (each eval runs the rest of the line) stops early instead
// of growing with the square or cube of its length. A reader over budget stops reading; its
// caller reports the call as too large to check, never as clean.
const (
	maxShellReadBytes = 16 * MaxCommandBytes // text read and payload text copied
	maxShellTokens    = 8 << 20              // words, word forms and scan steps
	maxShellPayloads  = 4096                 // nested commands read
)

// Reader reads commands under one work budget. The zero value is not ready; use
// NewReader.
type Reader struct {
	*LexCache
	bytes, tokens, payloads int
	Deadline                time.Time
	Exhausted               bool
	// TooDeep is set when a command a program will run was not read because it is nested
	// deeper than MaxNesting. Reading goes on, so a protected name found elsewhere is
	// still reported, but the caller must not report the call as clean.
	TooDeep bool
	// Expands holds the words (and word forms) holding a $ or % that some shell would expand:
	// one that was not single-quoted or escaped (see wordBuilder.expands). Only these words get
	// the hook's environment variables filled in, so '$X/state' stays the literal name it is.
	Expands map[string]bool
}

// NewReader starts a fresh shell analysis budget.
func NewReader() *Reader { return &Reader{Expands: map[string]bool{}} }

// Incomplete reports why part of what the reader was given was not read, or "" when all of it was.
func (r *Reader) Incomplete() string {
	switch {
	case r.Exhausted:
		return "a command needs more work to read than the check will do"
	case r.TooDeep:
		return "a command nests commands a program will run deeper than the check will read"
	}
	return ""
}

// Spend charges work to the budget and reports whether it is still within it.
func (r *Reader) Spend(bytes, tokens int) bool {
	if !r.Deadline.IsZero() && time.Now().After(r.Deadline) {
		r.Exhausted = true
	}
	if r.Exhausted {
		return false
	}
	r.bytes += bytes
	r.tokens += tokens
	if r.bytes > maxShellReadBytes || r.tokens > maxShellTokens {
		r.Exhausted = true
	}
	return !r.Exhausted
}

// SpendPayload charges one nested command of the given size before it is built.
func (r *Reader) SpendPayload(size int) bool {
	r.payloads++
	if r.payloads > maxShellPayloads {
		r.Exhausted = true
	}
	return r.Spend(size, 1)
}

// Words lists what a command's words may mean. The shell that will run the command is
// unknown and the shells disagree: a backslash escapes in POSIX shells and separates paths on
// Windows, while PowerShell escapes with a backtick and cmd.exe with a caret. So the command is
// read under each set of rules and all results are kept. This is deliberately not a shell
// parser: it adds spellings and never decides between them. Quoted text stays text unless a
// recognized program will run it (see Reader.CommandPayloads) or it is a substitution. It cannot see
// variables or anything else the shell computes; globs and brace expansion are reported
// separately as patterns (see Reader.Read). It reads with a fresh budget; callers that
// must report an exhausted budget use a Reader.
func Words(command string) []string {
	words, _ := NewReader().Read(command, false)
	return words
}

// rawWordState records the form count and expansion state of a raw word already
// processed by Read. A repeat that was only seen unexpanded can still add r.Expands
// entries if a later dialect reading expands its $ or %; once expanded (or when the
// word contains no $ or %), repeats only need their form-count budget charged.
type rawWordState struct {
	forms    int
	expanded bool
}

// Read returns a command's words (see Words) and its glob patterns: the words a POSIX
// shell or PowerShell would expand as a glob or brace pattern because they hold an unquoted
// *, ?, [ or (POSIX only) {. In a pattern, quoted and escaped characters are escaped with a
// backslash, so a quoted '*' stays literal. Reading stops once the budget is spent; check
// r.Incomplete. A command a program will run that is nested deeper than MaxNesting is
// not read and sets r.TooDeep. The rest is still read. With skipHeredocs set, heredoc bodies are left out
// because they are data unless a shell reads them. Only the transcript guard's spelled-out-name rule uses that; path resolution still
// sees those words, so a heredoc that a shell runs, or a marker misread as a heredoc, cannot
// hide a real path.
func (r *Reader) Read(command string, skipHeredocs bool) (words, patterns []string) {
	seen := map[string]bool{}
	seenRaw := map[string]rawWordState{}
	seenPatterns := map[string]bool{}
	nested := map[string]bool{}
	var visit func(text string, depth int)
	visit = func(text string, depth int) {
		if !r.Spend(len(text), 0) {
			return
		}
		if skipHeredocs {
			text = stripHeredocBodies(text)
		}
		nest := func(payload string) {
			if nested[payload] {
				return
			}
			if depth >= MaxNesting {
				r.TooDeep = true
				return
			}
			nested[payload] = true
			visit(payload, depth+1)
		}
		posix := r.Lex(text, LexPOSIX)
		ps := r.Lex(text, LexPowerShell)
		cmd := r.Lex(text, LexCmd)
		fields := strings.Fields(text)
		// Raw text: a $ in it is unquoted unless the word also holds a single quote.
		fieldExpands := make([]bool, len(fields))
		for i, word := range fields {
			fieldExpands[i] = !strings.Contains(word, "'")
		}
		// An apostrophe is not a quote in cmd.exe, so a word holding one came from text that
		// the other shells read as quoted. Its quotes would be removed wrongly here.
		kept, keptExpands := cmd.Words, cmd.Expands
		for i, word := range cmd.Words {
			if strings.ContainsRune(word, '\'') {
				// The cached command words are also used by command-position checks.
				kept = append([]string(nil), cmd.Words[:i]...)
				keptExpands = append([]bool(nil), cmd.Expands[:i]...)
				for j := i + 1; j < len(cmd.Words); j++ {
					if !strings.ContainsRune(cmd.Words[j], '\'') {
						kept = append(kept, cmd.Words[j])
						keptExpands = append(keptExpands, cmd.Expands[j])
					}
				}
				break
			}
		}
		readings := [][]string{posix.Words, ps.Words, kept, fields}
		expands := [][]bool{posix.Expands, ps.Expands, keptExpands, fieldExpands}
		for _, reading := range []LexedWords{posix, ps} {
			for _, pattern := range reading.Patterns {
				if !seenPatterns[pattern] {
					seenPatterns[pattern] = true
					patterns = append(patterns, pattern)
				}
			}
		}
		if !r.Spend(0, len(posix.Patterns)+len(ps.Patterns)) {
			return
		}
		var formsBuf []string
		for n, reading := range readings {
			if !r.Spend(0, len(reading)) {
				return
			}
			for k, word := range reading {
				exp := expands[n][k]
				if state, ok := seenRaw[word]; ok && (state.expanded || !exp) {
					if !r.Spend(0, state.forms) {
						return
					}
					continue
				}
				formsBuf = appendWordForms(formsBuf[:0], word)
				if !r.Spend(0, len(formsBuf)) {
					return
				}
				hasVar := strings.IndexAny(word, "$%") >= 0
				for _, form := range formsBuf {
					if exp && hasVar && strings.IndexAny(form, "$%") >= 0 {
						r.Expands[form] = true
					}
					if !seen[form] {
						seen[form] = true
						words = append(words, form)
					}
				}
				seenRaw[word] = rawWordState{
					forms:    len(formsBuf),
					expanded: exp || !hasVar,
				}
			}
			for _, payload := range r.CommandPayloads(reading) {
				nest(payload)
			}
			if r.Exhausted {
				return
			}
		}
		for _, substitution := range CommandSubstitutions(text) {
			nest(substitution)
		}
		// The scanners for substitutions, comments and heredocs know only ASCII quotes. Read
		// PowerShell's quoting of the same text as well.
		if respelled := PowerShellSpelling(text); respelled != text {
			visit(respelled, depth)
		}
	}
	visit(command, 0)
	return words, patterns
}

// shellPrograms take a command string after a flag holding a "c", such as -c or -lc.
var shellPrograms = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "mksh": true, "ash": true, "fish": true, "su": true}

// interpreterFlags are the flags that make an interpreter run a string from the command line.
var interpreterFlags = map[string][]string{
	"python": {"-c"}, "pypy": {"-c"}, "node": {"-e", "--eval", "-p", "--print"}, "nodejs": {"-e", "--eval", "-p", "--print"},
	"bun": {"-e", "--eval"}, "perl": {"-e", "-E", "-ne", "-pe"}, "ruby": {"-e", "-ne", "-pe"}, "php": {"-r"}, "lua": {"-e"},
}

// CommandPayloads returns the strings in a command's words that a recognized program will run.
// Every scan and every payload is charged to the budget before it happens; once the budget is
// spent, the payloads found so far are returned.
func (r *Reader) CommandPayloads(words []string) []string {
	var payloads []string
	// Charge the per-word scan budget up front before any lazy index allocation.
	for i := len(words) - 1; i >= 0; i-- {
		if !r.Spend(len(words[i]), 1) {
			return payloads
		}
	}
	// Index the next shell command flag lazily, only when a shell program is seen.
	var next, argument []int
	ensureShellIndex := func() {
		if next != nil {
			return
		}
		next = make([]int, len(words)+1)
		argument = make([]int, len(words)+1)
		argument[len(words)] = len(words)
		next[len(words)] = len(words)
		for i := len(words) - 1; i >= 0; i-- {
			argument[i] = argument[i+1]
			if !strings.HasPrefix(words[i], "-") {
				argument[i] = i
			}
			next[i] = next[i+1]
			if words[i] == "--command" || strings.HasPrefix(words[i], "--command=") || shortCommandFlag(words[i]) || oversizedShortFlag(words[i]) {
				next[i] = i
			}
		}
	}
	// suffix[i] is the length of strings.Join(words[i:], " "), so sizes are known before joining.
	var suffix []int
	joinedSize := func(i int) int {
		if suffix == nil {
			suffix = make([]int, len(words)+1)
			for j := len(words) - 1; j >= 0; j-- {
				suffix[j] = suffix[j+1] + len(words[j])
				if j < len(words)-1 {
					suffix[j]++
				}
			}
		}
		return suffix[i]
	}
	add := func(size int, build func() string) bool {
		if !r.SpendPayload(size) {
			return false
		}
		payloads = append(payloads, build())
		return true
	}
	for i, word := range words {
		trimmed := strings.TrimLeft(word, "{")
		name := ProgramName(trimmed)
		rest := words[i+1:]
		// PowerShell also runs a parenthesized argument: iex('git push') reads as the one
		// word iex(git push), and compact script blocks can attach a leading '{'.
		if open := strings.IndexByte(trimmed, '('); open > 0 {
			if callee := ProgramName(trimmed[:open]); callee == "iex" || callee == "invoke-expression" {
				inner := strings.TrimSuffix(strings.TrimRight(trimmed[open+1:], "}"), ")")
				if !add(len(inner)+1+joinedSize(i+1), func() string { return strings.TrimSpace(inner + " " + strings.Join(rest, " ")) }) {
					return payloads
				}
				continue
			}
		}
		switch {
		case name == "eval" || name == "iex" || name == "invoke-expression":
			if !add(joinedSize(i+1), func() string { return strings.Join(rest, " ") }) {
				return payloads
			}
		case shellPrograms[name] || name == "script":
			if !r.Spend(joinedSize(i+1), 2*len(rest)) {
				return payloads
			}
			ensureShellIndex()
			j := next[i+1]
			if j < len(words) {
				if oversizedShortFlag(words[j]) {
					r.Exhausted = true
					return payloads
				}
				value, attached := strings.CutPrefix(words[j], "--command=")
				if !attached {
					j = argument[j+1]
					if j == len(words) {
						continue
					}
					value = words[j]
				}
				if !add(len(value), func() string { return value }) {
					return payloads
				}
			}
		case name == "cmd":
			if !r.Spend(joinedSize(i+1), 2*len(rest)) {
				return payloads
			}
			for j, flag := range rest {
				lower := strings.ToLower(flag)
				if len(lower) >= 2 && lower[0] == '/' && strings.IndexByte("ckr", lower[1]) >= 0 {
					tail := rest[j+1:]
					if !add(len(flag)+joinedSize(i+j+2), func() string { return strings.TrimSpace(flag[2:] + " " + strings.Join(tail, " ")) }) {
						return payloads
					}
					break
				}
			}
		case name == "powershell" || name == "pwsh":
			if !r.Spend(joinedSize(i+1), 2*len(rest)) {
				return payloads
			}
			// PowerShell runs its arguments as a command, with or without -Command.
			start := i + 1
			for j, flag := range rest {
				lower := strings.ToLower(flag)
				if len(lower) >= 2 && (lower[0] == '-' || lower[0] == '/') && strings.HasPrefix("command", lower[1:]) {
					start = i + j + 2
					break
				}
			}
			tail := words[start:]
			if !add(joinedSize(start), func() string { return strings.Join(tail, " ") }) {
				return payloads
			}
		default:
			flags := interpreterFlags[interpreterName(name)]
			if len(flags) == 0 {
				continue
			}
			if !r.Spend(len(flags)*joinedSize(i+1), len(flags)*len(rest)) {
				return payloads
			}
			for _, known := range flags {
				for j, flag := range rest {
					if flag == known && j+1 < len(rest) {
						value := rest[j+1]
						if !add(len(value), func() string { return value }) {
							return payloads
						}
					}
				}
			}
		}
	}
	return payloads
}

// ProgramName reduces /usr/bin/Python3.exe to python3.
func ProgramName(word string) string {
	if i := strings.LastIndexAny(word, `/\`); i >= 0 {
		word = word[i+1:]
	}
	return strings.TrimSuffix(strings.ToLower(word), ".exe")
}

// interpreterName reduces versioned names such as python3.11 to python.
func interpreterName(name string) string {
	return strings.TrimRight(name, "0123456789.")
}

// CommandSubstitutions returns the outermost $(...) and `...` spans a POSIX shell would run,
// in one pass. Single-quoted text is skipped except in unquoted heredoc bodies,
// where quote characters are data and substitutions still execute. Inside double quotes a
// single quote is an ordinary character, and substitutions still run. Inside a $(...) span,
// quoted parentheses do not end the span.
//
// Bash reads $'...' with backslash escapes, so an escaped quote does not end it, while
// other shells (PowerShell) read the same text as $ and an ordinary single-quoted string.
// The text is scanned both ways and the spans are combined, so either reading can only
// add spans.
func CommandSubstitutions(s string, heredoc ...bool) []string {
	inHeredoc := len(heredoc) > 0 && heredoc[0]
	spans := commandSubstitutions(s, inHeredoc, false)
	if strings.Contains(s, "$'") {
		seen := make(map[string]bool, len(spans))
		for _, span := range spans {
			seen[span] = true
		}
		for _, span := range commandSubstitutions(s, inHeredoc, true) {
			if !seen[span] {
				seen[span] = true
				spans = append(spans, span)
			}
		}
	}
	return spans
}

func commandSubstitutions(s string, inHeredoc, ansiC bool) []string {
	var spans []string
	depth, start := 0, 0
	double := false // at depth 0: inside a double-quoted string
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"' && depth == 0 && !inHeredoc:
			double = !double
		case c == '"' && depth > 0:
			// Quoted text within the span is kept in it; its own substitutions are found
			// when the span is read.
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case c == '\'' && (depth > 0 || !double && !inHeredoc):
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				i = len(s)
				break
			}
			i += end + 1
		case c == '`' && depth == 0:
			end := i + 1
			for end < len(s) && s[end] != '`' {
				if s[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(s) {
				return append(spans, s[i+1:])
			}
			spans = append(spans, s[i+1:end])
			i = end
		case ansiC && c == '$' && i+1 < len(s) && s[i+1] == '\'' && (depth > 0 || !double && !inHeredoc):
			for i += 2; i < len(s) && s[i] != '\''; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			if depth == 0 {
				start = i + 2
			}
			depth++
			i++
		case c == '(' && depth > 0:
			depth++
		case c == ')' && depth > 0:
			depth--
			if depth == 0 {
				spans = append(spans, s[start:i])
			}
		}
	}
	if depth > 0 {
		spans = append(spans, s[start:])
	}
	return spans
}

// stripHeredocBodies removes heredoc bodies the way a POSIX shell finds them. It tracks quotes
// and comments, because a marker inside either one is not a heredoc and the lines after it
// are commands. Unterminated bodies run to the end of the text, as in a shell.
func stripHeredocBodies(s string) string { return readHeredocs(s, nil) }

// readHeredocs associates each body with a marker at its redirection position.
// A nil capture strips bodies only. Otherwise capture("", false) allocates a
// marker, and capture(marker+"\\x00"+body, quoted) delivers its body. Markers
// replace stdin redirections so a single command reading associates each input
// with its receiver, including inputs on later commands and pipeline stages.
func readHeredocs(s string, capture func(string, bool) string, readers ...*Reader) string {
	charge := func(n int) bool { return len(readers) == 0 || readers[0].Spend(n, 1) }
	if !strings.Contains(s, "<<") {
		return s
	}
	type heredoc struct {
		delimiter string
		tabs      bool
		marker    string
		quoted    bool
	}
	var out strings.Builder
	var pending []heredoc
	atWordStart := true
	for i := 0; i < len(s); i++ {
		if !charge(0) {
			return out.String()
		}
		c := s[i]
		switch {
		case c == '\\':
			end := min(i+2, len(s))
			out.WriteString(s[i:end])
			i = end - 1
			atWordStart = false
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				out.WriteString(s[i:])
				return out.String()
			}
			out.WriteString(s[i : i+end+2])
			i += end + 1
			atWordStart = false
		case c == '"':
			end := i + 1
			for end < len(s) && s[end] != '"' {
				if s[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(s) {
				out.WriteString(s[i:])
				return out.String()
			}
			out.WriteString(s[i : end+1])
			i = end
			atWordStart = false
		case c == '#' && atWordStart:
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				return out.String()
			}
			i += end - 1
		case strings.HasPrefix(s[i:], "$((") || strings.HasPrefix(s[i:], "(("):
			end := strings.Index(s[i:], "))")
			if end < 0 {
				out.WriteString(s[i:])
				return out.String()
			}
			out.WriteString(s[i : i+end+2])
			i += end + 1
			atWordStart = false
		case strings.HasPrefix(s[i:], "<<<"):
			if capture != nil {
				j := i + 3
				for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
					j++
				}
				end := j
				var q byte
				for end < len(s) {
					c := s[end]
					if q != 0 {
						if c == q {
							q = 0
						}
						end++
						continue
					}
					if c == '\'' || c == '"' {
						q = c
						end++
						continue
					}
					if c == '\\' && end+1 < len(s) {
						end += 2
						continue
					}
					if IsSpace(c) || strings.ContainsRune(";&|()<>", rune(c)) {
						break
					}
					end++
				}
				marker := capture("", false)
				if !charge(end - j) {
					return out.String()
				}
				args := POSIXWords(s[j:end])
				capture(marker+"\x00"+strings.Join(args, " "), true)
				out.WriteString(" " + marker + " ")
				i = end - 1
			} else {
				out.WriteString("<<<")
				i += 2
			}
			atWordStart = false
		case strings.HasPrefix(s[i:], "<<"):
			j := i + 2
			tabs := j < len(s) && s[j] == '-'
			if tabs {
				j++
			}
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			end := j
			for end < len(s) && !IsSpace(s[end]) && strings.IndexByte(";&|<>()", s[end]) < 0 {
				end++
			}
			if !charge(end - j) {
				return out.String()
			}
			if words := POSIXWords(s[j:end]); len(words) == 1 && words[0] != "" {
				marker := ""
				if capture != nil {
					marker = capture("", false)
				}
				pending = append(pending, heredoc{delimiter: words[0], tabs: tabs, marker: marker, quoted: strings.ContainsAny(s[j:end], "\\\"'")})
			}
			if capture != nil && len(pending) > 0 {
				out.WriteString(" " + pending[len(pending)-1].marker + " ")
			} else {
				out.WriteString(s[i:end])
			}
			i = end - 1
			atWordStart = false
		case c == '\n':
			out.WriteByte(c)
			atWordStart = true
			for _, doc := range pending {
				bodyStart := i + 1
				bodyEnd := bodyStart
				for i+1 < len(s) {
					if !charge(0) {
						return out.String()
					}
					lineStart := i + 1
					lineEnd := strings.IndexByte(s[i+1:], '\n')
					line := s[i+1:]
					next := len(s) - 1
					if lineEnd >= 0 {
						line = s[i+1 : i+1+lineEnd]
						next = i + 1 + lineEnd
					}
					i = next
					if doc.tabs {
						line = strings.TrimLeft(line, "\t")
					}
					if line == doc.delimiter {
						bodyEnd = lineStart
						break
					}
					bodyEnd = i + 1
				}
				if capture != nil {
					capture(doc.marker+"\x00"+s[bodyStart:bodyEnd], doc.quoted)
				}
			}
			pending = nil
		default:
			out.WriteByte(c)
			atWordStart = IsSpace(c) || strings.IndexByte(";&|(", c) >= 0
		}
	}
	return out.String()
}

var wordFormOp = [256]bool{
	';': true, '|': true, '&': true, '<': true, '>': true,
	'(': true, ')': true, '`': true, '=': true, ',': true,
}

func hasShortFlagValue(s string) bool {
	return len(s) > 2 && s[0] == '-' && s[1] != '-'
}

func hasAtPrefix(s string) bool {
	return len(s) > 1 && s[0] == '@'
}

// appendWordForms appends a word and the paths it may carry to dst: parts split at
// operators and separators, and values attached to a short flag or an @.
func appendWordForms(dst []string, word string) []string {
	base := len(dst)
	dst = append(dst, word)
	hasOp := false
	hasColon := false
	for i := 0; i < len(word); i++ {
		c := word[i]
		if wordFormOp[c] {
			hasOp = true
		} else if c == ':' {
			hasColon = true
		}
	}
	if !hasOp && !hasColon && !hasShortFlagValue(word) && !hasAtPrefix(word) {
		return dst
	}
	// Operators first, so a drive-letter path after one (x>>C:/a) survives whole. Splitting at
	// colons is a second pass, because a colon is also part of that path.
	if hasOp {
		opStart := len(dst)
		dst = appendOperatorParts(dst, word)
		opEnd := len(dst)
		if hasColon {
			for i := opStart; i < opEnd; i++ {
				part := dst[i]
				if strings.IndexByte(part, ':') >= 0 {
					dst = appendColonParts(dst, part)
				}
			}
		}
	} else if hasColon {
		dst = appendColonParts(dst, word)
	}
	end := len(dst)
	for i := base; i < end; i++ {
		form := dst[i]
		if hasShortFlagValue(form) {
			dst = append(dst, form[2:])
		}
		if hasAtPrefix(form) {
			dst = append(dst, form[1:])
		}
	}
	return dst
}

// appendOperatorParts appends non-empty substrings of word separated by wordFormOp
// bytes (matching strings.FieldsFunc semantics).
func appendOperatorParts(dst []string, word string) []string {
	start := -1
	for i := 0; i < len(word); i++ {
		if wordFormOp[word[i]] {
			if start >= 0 {
				dst = append(dst, word[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		dst = append(dst, word[start:])
	}
	return dst
}

// appendColonParts appends substrings of part separated by ':' (matching strings.Split
// semantics, including empty segments).
func appendColonParts(dst []string, part string) []string {
	start := 0
	for i := 0; i < len(part); i++ {
		if part[i] == ':' {
			dst = append(dst, part[start:i])
			start = i + 1
		}
	}
	return append(dst, part[start:])
}

// IsSpace reports whether c is shell whitespace.
func IsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// wordBuilder collects words, keeping an empty quoted word distinct from no word. With track
// set, it also collects the words a shell would expand as glob patterns (see Reader.Read).
// When a word consists solely of contiguous unmodified bytes from src, it slices src directly
// in flush() to avoid per-word heap allocations.
type wordBuilder struct {
	src      string
	raw      bool
	rawStart int
	rawEnd   int

	words   []string
	current []byte
	started bool
	// expanded[i] is set when words[i] holds a variable reference the shell expands: a $
	// (POSIX, PowerShell) or % (cmd.exe) that was not quoted literally or escaped.
	expanded []bool
	expands  bool

	track    bool // collect patterns
	braces   bool // an unquoted { starts a brace expansion
	hasBrace bool // a { (raw or literal) was seen in the current word's pattern
	patterns []string
	pattern  []byte
	glob     bool
}

// PatternMeta are the characters escaped when they are literal in a pattern.
const PatternMeta = `*?[]{},\`

func (b *wordBuilder) materialize() {
	if !b.raw {
		return
	}
	chunk := b.src[b.rawStart:b.rawEnd]
	b.current = append(b.current, chunk...)
	if b.track {
		b.pattern = append(b.pattern, chunk...)
	}
	b.raw = false
}

func (b *wordBuilder) startQuoted() {
	b.materialize()
	b.started = true
}

// writeByte adds a literal character: one that was quoted or escaped. A literal $ is also
// escaped in a pattern, so that only a variable the shell expands is filled in.
func (b *wordBuilder) writeByte(c byte) {
	b.materialize()
	b.current = append(b.current, c)
	b.started = true
	if b.track {
		if c == '{' {
			b.hasBrace = true
		}
		if c == '$' || strings.IndexByte(PatternMeta, c) >= 0 {
			b.pattern = append(b.pattern, '\\')
		}
		b.pattern = append(b.pattern, c)
	}
}

// writeExpanding adds a character that is quoted but where the shell still expands
// variables, as in double quotes. A $ there starts a variable reference.
func (b *wordBuilder) writeExpanding(c byte) {
	if c != '$' {
		b.writeByte(c)
		return
	}
	b.materialize()
	b.current = append(b.current, c)
	b.started = true
	b.expands = true
	if b.track {
		b.pattern = append(b.pattern, c)
	}
}

func (b *wordBuilder) writeString(s string) {
	b.materialize()
	if !b.track {
		b.current = append(b.current, s...)
		b.started = true
		return
	}
	b.started = true
	for i := 0; i < len(s); i++ {
		b.writeByte(s[i])
	}
}

// writeRawAt adds an unquoted character at b.src[i], which the shell may expand as part of a pattern.
func (b *wordBuilder) writeRawAt(i int) {
	c := b.src[i]
	if !b.extendRaw(i) {
		b.current = append(b.current, c)
		if b.track {
			b.pattern = append(b.pattern, c)
		}
	}
	if c == '$' {
		b.expands = true
	}
	if b.track {
		if c == '*' || c == '?' || c == '[' {
			b.glob = true
		} else if c == '{' {
			b.hasBrace = true
		}
	}
}

// writeLiteralAt adds an unmodified literal byte at b.src[i] when track is false.
func (b *wordBuilder) writeLiteralAt(i int) {
	if !b.extendRaw(i) {
		b.current = append(b.current, b.src[i])
	}
}

// extendRaw keeps the current word a slice of src when b.src[i] starts it or directly
// follows its raw span. Otherwise it copies the span into current (and pattern) and
// returns false, so the caller appends the byte itself.
func (b *wordBuilder) extendRaw(i int) bool {
	if !b.started {
		b.started = true
		b.raw = true
		b.rawStart = i
		b.rawEnd = i + 1
		return true
	}
	if b.raw && b.rawEnd == i {
		b.rawEnd = i + 1
		return true
	}
	b.materialize()
	return false
}

// patternText returns the current word's pattern, sliced from src while the word is raw.
func (b *wordBuilder) patternText() string {
	if b.raw {
		return b.src[b.rawStart:b.rawEnd]
	}
	return string(b.pattern)
}

func (b *wordBuilder) flush() {
	if b.started {
		var word string
		if b.raw {
			word = b.src[b.rawStart:b.rawEnd]
		} else {
			word = string(b.current)
			b.current = b.current[:0]
		}
		b.words = append(b.words, word)
		b.expanded = append(b.expanded, b.expands)
		b.started = false
	}
	b.expands = false
	if b.glob {
		b.patterns = append(b.patterns, b.patternText())
	} else if b.braces && b.hasBrace {
		if pat := b.patternText(); hasBraceExpansion(pat) {
			b.patterns = append(b.patterns, pat)
		}
	}
	b.raw = false
	b.hasBrace = false
	b.pattern = b.pattern[:0]
	b.glob = false
}

// hasBraceExpansion ignores literal braces and scans nested groups in linear time.
// BraceSequence matches Bash's {x..y} and {x..y..step} sequence expressions.
var BraceSequence = regexp.MustCompile(`\{([+-]?[0-9]+|[A-Za-z])\.\.([+-]?[0-9]+|[A-Za-z])(?:\.\.[+-]?[0-9]+)?\}`)

func hasBraceExpansion(pattern string) bool {
	var commas []bool
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '{':
			commas = append(commas, false)
		case ',':
			if len(commas) > 0 {
				commas[len(commas)-1] = true
			}
		case '}':
			if len(commas) > 0 {
				last := len(commas) - 1
				if commas[last] {
					return true
				}
				commas = commas[:last]
			}
		}
	}
	return BraceSequence.MatchString(pattern)
}

// commentMayStart reports whether a '#' at i can begin a comment: only at the start of
// input or after whitespace or an operator that ends a word. After ')' (the end of $(...),
// $((...)), <(...) or an array) the shell keeps '#' in the word, so it is not a comment
// there; reading it as a word only over-scans, which fails safe.
func commentMayStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	return strings.IndexByte(" \t\r\n;&|(<>", s[i-1]) >= 0
}

// POSIXWords splits like sh and bash: backslash escapes, single and double quotes, adjacent
// segments, line continuations, and the $'...' and $"..." forms.
func POSIXWords(s string) []string {
	words, _, _ := posixRead(s, false)
	return words
}

// posixRead is POSIXWords that, with track set, also returns the glob and brace patterns. It
// also reports which words hold a variable the shell expands (see wordBuilder.expanded).
// Optional commands mode preserves unquoted control operators as commandSeparator tokens.
func posixRead(s string, track bool, commands ...bool) (words, patterns []string, expanded []bool) {
	b := wordBuilder{src: s, track: track, braces: true}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case len(commands) > 0 && commands[0] && c == '#' && !b.started && commentMayStart(s, i):
			if end := strings.IndexByte(s[i:], '\n'); end >= 0 {
				i += end - 1
			} else {
				i = len(s)
			}
		case len(commands) > 0 && commands[0] && (strings.HasPrefix(s[i:], "$((") || strings.HasPrefix(s[i:], "((")):
			if end := strings.Index(s[i:], "))"); end >= 0 {
				i += end + 1
			} else {
				i = len(s)
			}

		case len(commands) > 0 && commands[0] && strings.ContainsRune(";&|()\n", rune(c)):
			b.flush()
			if c == '|' && (i+1 == len(s) || s[i+1] != '|') && (i == 0 || s[i-1] != '|') {
				b.writeString(pipelineSeparator)
				if i+1 < len(s) && s[i+1] == '&' {
					i++
				}
			} else {
				b.writeString(commandSeparator)
			}
			b.flush()
		case len(commands) > 0 && commands[0] && (c == '<' || c == '>'):
			// Redirections are syntax, never command arguments. Drop an adjacent fd.
			b.flush()
			if len(b.words) > 0 {
				last := b.words[len(b.words)-1]
				if last != "" && (strings.Trim(last, "0123456789") == "" || (strings.HasPrefix(last, "{") && strings.HasSuffix(last, "}"))) {
					b.words = b.words[:len(b.words)-1]
				}
			}
			j := i + 1
			for j < len(s) && strings.ContainsRune("<>&|", rune(s[j])) {
				j++
			}
			for j < len(s) && IsSpace(s[j]) && s[j] != '\n' {
				j++
			}
			var quote byte
			for j < len(s) {
				if quote != 0 {
					if s[j] == quote {
						quote = 0
					}
					j++
					continue
				}
				if s[j] == '\'' || s[j] == '"' {
					quote = s[j]
					j++
					continue
				}
				if s[j] == '\\' && j+1 < len(s) {
					j += 2
					continue
				}
				if IsSpace(s[j]) || strings.ContainsRune(";&|()<>", rune(s[j])) {
					break
				}
				j++
			}
			i = j - 1
		case IsSpace(c):
			b.flush()
		case c == '\\':
			i++
			if i < len(s) && s[i] != '\n' {
				b.writeByte(s[i])
			}
		case c == '\'':
			b.startQuoted()
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				b.writeString(s[i+1:])
				i = len(s)
				break
			}
			b.writeString(s[i+1 : i+1+end])
			i += end + 1
		case c == '$' && i+1 < len(s) && s[i+1] == '\'':
			decoded, next := ansiQuoted(s, i+2)
			b.writeString(decoded)
			i = next
		case c == '"' || (c == '$' && i+1 < len(s) && s[i+1] == '"'):
			if c == '$' {
				i++
			}
			b.startQuoted()
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
					i++
					if s[i] == '\n' {
						continue
					}
					b.writeByte(s[i])
					continue
				}
				b.writeExpanding(s[i])
			}
		default:
			b.writeRawAt(i)
		}
	}
	b.flush()
	return b.words, b.patterns, b.expanded
}

var ansiEscapes = map[byte]byte{'a': 7, 'b': 8, 'e': 27, 'E': 27, 'f': 12, 'n': 10, 'r': 13, 't': 9, 'v': 11, '\\': '\\', '\'': '\'', '"': '"', '?': '?'}

// ansiQuoted decodes the body of $'...' starting at i, returning it and the closing quote's index.
// Like Bash, it drops the rest of the body after the first decoded NUL (\0, \x00, \u0000,
// \c@): `.jev$'\0x'guard` is the word ".jevguard". Escapes are still read to find the end.
func ansiQuoted(s string, i int) (string, int) {
	var decoded strings.Builder
	out := &nulTruncator{out: &decoded}
	for ; i < len(s) && s[i] != '\''; i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out.writeByte(s[i])
			continue
		}
		i++
		c := s[i]
		if value, ok := ansiEscapes[c]; ok {
			out.writeByte(value)
			continue
		}
		switch {
		case c == 'x':
			value, used := parseDigits(s[i+1:], 16, 2)
			if used == 0 {
				out.writeString(`\x`)
				continue
			}
			out.writeByte(byte(value))
			i += used
		case c == 'u' || c == 'U':
			width := 4
			if c == 'U' {
				width = 8
			}
			value, used := parseDigits(s[i+1:], 16, width)
			if used == 0 {
				out.writeByte('\\')
				out.writeByte(c)
				continue
			}
			if value == 0 {
				out.truncated = true
			} else {
				out.writeRune(rune(value))
			}
			i += used
		case c >= '0' && c <= '7':
			value, used := parseDigits(s[i:], 8, 3)
			out.writeByte(byte(value))
			i += used - 1
		case c == 'c' && i+1 < len(s):
			i++
			out.writeByte(s[i] & 0x1f)
		default:
			out.writeByte('\\')
			out.writeByte(c)
		}
	}
	return decoded.String(), i
}

// nulTruncator writes to out until a NUL byte is written, then drops everything.
type nulTruncator struct {
	out       *strings.Builder
	truncated bool
}

func (w *nulTruncator) writeByte(c byte) {
	if c == 0 {
		w.truncated = true
	}
	if !w.truncated {
		w.out.WriteByte(c)
	}
}

func (w *nulTruncator) writeString(s string) {
	for i := 0; i < len(s); i++ {
		w.writeByte(s[i])
	}
}

func (w *nulTruncator) writeRune(r rune) {
	if !w.truncated {
		w.out.WriteRune(r)
	}
}

// parseDigits reads up to width digits of a base, returning the value and the count read.
func parseDigits(s string, base, width int) (uint64, int) {
	used := 0
	for used < len(s) && used < width {
		if _, err := strconv.ParseUint(s[used:used+1], base, 8); err != nil {
			break
		}
		used++
	}
	if used == 0 {
		return 0, 0
	}
	value, err := strconv.ParseUint(s[:used], base, 64)
	if err != nil {
		return 0, 0
	}
	return value, used
}

// PowerShellWords splits like PowerShell: a backtick escapes outside single quotes, a doubled
// quote is a literal quote, and a backslash is an ordinary character. A word that begins
// with a quote ends when the quote closes. The escape is read as
// removing the backtick, so control escapes such as `n give the plain letter. PowerShell also
// reads the typographic quotes (see PowerShellQuoteChars) as quotes, any single quote closing
// a string any other opened, and Unicode space separators as whitespace.
func PowerShellWords(s string) []string {
	words, _, _ := PowerShellRead(s, false)
	return words
}

// PowerShellRead is PowerShellWords that, with track set, also returns the wildcard patterns,
// which cmdlets such as Get-Content expand themselves. PowerShell has no brace expansion. It
// also reports which words hold a variable PowerShell expands (see wordBuilder.expanded).
func PowerShellRead(s string, track bool, commands ...bool) (words, patterns []string, expanded []bool) {
	b, _ := powerShellLex(s, track, len(commands) > 0 && commands[0])
	return b.words, b.patterns, b.expanded
}

// PowerShellRejects reports whether PowerShell refuses to parse s because it holds a '<'
// outside strings and comments: PowerShell reserves that operator, so none of s runs. A
// POSIX heredoc operator that PowerShell would see makes the whole text fail under it.
func PowerShellRejects(s string) bool {
	_, lessThan := powerShellLex(s, false, true)
	return lessThan
}

// powerShellLex reads s as PowerShellRead does. It also reports whether an unquoted '<'
// outside comments was seen; that is only meaningful when commands is set.
func powerShellLex(s string, track, command bool) (b wordBuilder, lessThan bool) {
	b = wordBuilder{src: s, track: track}
	var noHereEnd [2]bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '@' {
			// A here-string: @' or @" ends its line, and the string runs to a line that
			// starts with a quote of the same kind followed by @.
			if quote, body, end := powerShellHereString(s, i, &noHereEnd); end > 0 {
				b.startQuoted()
				for j := 0; j < len(body); j++ {
					if quote == '"' && body[j] == '`' && j+1 < len(body) {
						j++
						b.writeByte(body[j])
					} else if quote == '"' {
						b.writeExpanding(body[j])
					} else {
						b.writeByte(body[j])
					}
				}
				i = end
				continue
			}
		}
		switch {
		case command && (c == '(' || c == ')'):
			b.flush()

		case command && strings.HasPrefix(s[i:], "<#"):
			if end := strings.Index(s[i+2:], "#>"); end >= 0 {
				i += end + 3
			} else {
				i = len(s)
			}

		case command && c == '#' && !b.started && commentMayStart(s, i):
			if end := strings.IndexByte(s[i:], '\n'); end >= 0 {
				i += end - 1
			} else {
				i = len(s)
			}
		case command && (strings.HasPrefix(s[i:], "$((") || strings.HasPrefix(s[i:], "((")):
			if end := strings.Index(s[i:], "))"); end >= 0 {
				i += end + 1
			} else {
				i = len(s)
			}

		case command && strings.ContainsRune(";&|()\n", rune(c)):
			b.flush()
			if c == '|' && (i+1 == len(s) || s[i+1] != '|') && (i == 0 || s[i-1] != '|') {
				b.writeString(pipelineSeparator)
				if i+1 < len(s) && s[i+1] == '&' {
					i++
				}
			} else {
				b.writeString(commandSeparator)
			}
			b.flush()
		case IsSpace(c):
			b.flush()
		case powerShellSpace(s, i) > 0:
			b.flush()
			i += powerShellSpace(s, i) - 1
		case c == '`' && i+1 < len(s) && s[i+1] == '\n':
			// A line continuation separates words.
			b.flush()
			i++
		case c == '`':
			i++
			if i < len(s) {
				b.writeByte(s[i])
			}
		case strings.IndexByte("'\"\xe2", c) >= 0 && powerShellQuoteAt(s, i):
			// A doubled quote of the same kind is one literal quote: the second one.
			quote, width := powerShellQuote(s, i)
			startsWord := !b.started
			b.startQuoted()
			for i += width; i < len(s); i++ {
				if quote == '"' && s[i] == '`' && i+1 < len(s) {
					i++
					b.writeByte(s[i])
					continue
				}
				if q, w := powerShellQuote(s, i); q == quote {
					next, _ := powerShellQuote(s, i+w)
					if next != quote {
						i += w - 1
						break
					}
					i += w
				}
				if quote == '"' {
					b.writeExpanding(s[i])
				} else {
					b.writeByte(s[i])
				}
			}
			if startsWord {
				b.flush()
			}
		default:
			lessThan = lessThan || c == '<'
			b.writeRawAt(i)
		}
	}
	b.flush()
	return b, lessThan
}

// powerShellHereString reads a here-string whose @ is at s[i]. It returns the quote kind,
// the string's text and the index of the closing @, or end 0 when none starts at s[i].
// noEnd records the quote kinds (single, double) with no closing line after a failed search,
// so that a later search does not scan the rest of the text again.
func powerShellHereString(s string, i int, noEnd *[2]bool) (quote byte, body string, end int) {
	quote, width := powerShellQuote(s, i+1)
	if quote == 0 {
		return 0, "", 0
	}
	kind := 0
	if quote == '"' {
		kind = 1
	}
	if noEnd[kind] {
		return 0, "", 0
	}
	start := i + 1 + width
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r') {
		start++
	}
	if start >= len(s) || s[start] != '\n' {
		return 0, "", 0
	}
	start++
	for pos := start - 1; pos < len(s); {
		nl := strings.IndexByte(s[pos:], '\n')
		if nl < 0 {
			break
		}
		line := pos + nl + 1
		if q, w := powerShellQuote(s, line); q == quote && line+w < len(s) && s[line+w] == '@' {
			if line-1 < start {
				return quote, "", line + w
			}
			return quote, strings.TrimSuffix(s[start:line-1], "\r"), line + w
		}
		pos = line
	}
	noEnd[kind] = true
	return 0, "", 0
}

// PowerShellQuoteChars are the typographic characters PowerShell reads as single quotes
// (U+2018, U+2019, U+201A, U+201B) or double quotes (U+201C, U+201D, U+201E). Other shells
// read them as ordinary text.
const PowerShellQuoteChars = "\u2018\u2019\u201a\u201b\u201c\u201d\u201e"

var powerShellQuoteReplacer = strings.NewReplacer(
	"\u2018", "'", "\u2019", "'", "\u201a", "'", "\u201b", "'",
	"\u201c", `"`, "\u201d", `"`, "\u201e", `"`,
)

// PowerShellSpelling respells the quoting that only PowerShell reads, so that scanners which
// know only ASCII quotes see PowerShell's strings: each typographic quote becomes its ASCII
// counterpart, a line continuation (a backtick before a line end) a space, and each here-string (@'...'@, @"..."@) a
// one-line string of the same kind with its quotes removed. Literal text inside strings may change; the result is an extra
// reading, never a replacement for the text. Text without such quoting is returned as is.
func PowerShellSpelling(s string) string {
	if strings.ContainsAny(s, PowerShellQuoteChars) {
		s = powerShellQuoteReplacer.Replace(s)
	}
	if strings.Contains(s, "`\n") || strings.Contains(s, "`\r\n") {
		// Line continuations; Windows PowerShell may also continue a line ended by CR LF.
		s = strings.NewReplacer("`\r\n", " ", "`\n", " ").Replace(s)
	}
	if !strings.Contains(s, "@'") && !strings.Contains(s, `@"`) {
		return s
	}
	var out strings.Builder
	var noEnd [2]bool
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '@' {
			continue
		}
		quote, body, end := powerShellHereString(s, i, &noEnd)
		if end == 0 {
			continue
		}
		body = strings.ReplaceAll(body, string(quote), "")
		if strings.HasSuffix(body, "\\") {
			body += " "
		}
		out.WriteString(s[last:i])
		out.WriteByte(quote)
		out.WriteString(body)
		out.WriteByte(quote)
		last, i = end+1, end
	}
	out.WriteString(s[last:])
	return out.String()
}

// powerShellQuote returns the quote kind (' or ") PowerShell reads at s[i] and its width in
// bytes, or 0 when s[i] starts no quote.
func powerShellQuote(s string, i int) (byte, int) {
	if i >= len(s) {
		return 0, 0
	}
	switch s[i] {
	case '\'', '"':
		return s[i], 1
	case 0xe2:
		if i+2 < len(s) && s[i+1] == 0x80 {
			switch s[i+2] {
			case 0x98, 0x99, 0x9a, 0x9b:
				return '\'', 3
			case 0x9c, 0x9d, 0x9e:
				return '"', 3
			}
		}
	}
	return 0, 0
}

func powerShellQuoteAt(s string, i int) bool {
	quote, _ := powerShellQuote(s, i)
	return quote != 0
}

// powerShellSpace returns the width of the non-ASCII whitespace character PowerShell
// separates words with at s[i] (U+0085, U+00A0 and the Unicode separators), or 0.
func powerShellSpace(s string, i int) int {
	if s[i] < utf8.RuneSelf {
		return 0
	}
	r, width := utf8.DecodeRuneInString(s[i:])
	if r == '\u0085' || r == '\u00a0' || unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp) {
		return width
	}
	return 0
}

// CmdWords reads cmd.exe escaping followed by Windows program argument splitting.
func CmdWords(s string) []string {
	words, _ := CmdRead(s)
	return words
}

// CmdRead first removes cmd.exe carets outside quotes, then reads the command
// line as the target program's Windows argv parser does. An escaped quote still
// reaches that parser as syntax, rather than as a literal filename character.
// It also reports which words hold a %, which cmd.exe expands as a variable
// before it reads quotes and carets. With commands set, unquoted ; & | ( ) and
// newline split the line into commands unless a caret escaped them.
func CmdRead(s string, commands ...bool) (words []string, expanded []bool) {
	cmdMode := len(commands) > 0 && commands[0]
	var escaped []bool
	if strings.IndexByte(s, '^') >= 0 {
		var line strings.Builder
		line.Grow(len(s))
		if cmdMode {
			escaped = make([]bool, 0, len(s))
		}
		quoted := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c == '^' && !quoted && i+1 < len(s) {
				i++
				line.WriteByte(s[i])
				if cmdMode {
					escaped = append(escaped, true)
				}
				continue
			}
			if c == '"' {
				quoted = !quoted
			}
			line.WriteByte(c)
			if cmdMode {
				escaped = append(escaped, false)
			}
		}
		s = line.String()
	}
	b := wordBuilder{src: s}
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			b.expands = true
		}
		if c == '\\' {
			start := i
			for i < len(s) && s[i] == '\\' {
				i++
			}
			count := i - start
			if i < len(s) && s[i] == '"' {
				for n := 0; n < count/2; n++ {
					b.writeByte('\\')
				}
				if count%2 != 0 {
					b.writeByte('"')
					continue
				}
				c = '"'
			} else {
				for n := 0; n < count; n++ {
					b.writeByte('\\')
				}
				i--
				continue
			}
		}
		switch {
		case c == '"':
			b.startQuoted()
			if quoted && i+1 < len(s) && s[i+1] == '"' {
				b.writeByte('"')
				i++
			} else {
				quoted = !quoted
			}
		case cmdMode && !quoted && (escaped == nil || !escaped[i]) && strings.ContainsRune(";&|()\n", rune(c)):
			b.flush()
			if c == '|' && (i+1 == len(s) || s[i+1] != '|') && (i == 0 || s[i-1] != '|') {
				b.writeString(pipelineSeparator)
				if i+1 < len(s) && s[i+1] == '&' {
					i++
				}
			} else {
				b.writeString(commandSeparator)
			}
			b.flush()
		case IsSpace(c) && !quoted:
			b.flush()
		default:
			b.writeLiteralAt(i)
		}
	}
	b.flush()
	return b.words, b.expanded
}

// ReadHeredocBodies adapts hook analysis to the shared marker-based reader.
func ReadHeredocBodies(s string, body func(string, bool, string)) string {
	type doc struct {
		marker, text string
		quoted       bool
	}
	var docs []doc
	clean := readHeredocs(s, func(value string, quoted bool) string {
		if value == "" {
			marker := "__hook_stdin_" + strconv.Itoa(len(docs)) + "__"
			docs = append(docs, doc{marker: marker})
			return marker
		}
		marker, text, _ := strings.Cut(value, "\x00")
		for i := range docs {
			if docs[i].marker == marker {
				docs[i].text, docs[i].quoted = text, quoted
			}
		}
		return ""
	})
	for _, d := range docs {
		for _, segment := range strings.Split(clean, "\n") {
			if strings.Contains(segment, d.marker) {
				body(d.text, d.quoted, strings.ReplaceAll(segment, d.marker, ""))
			}
		}
	}
	for _, d := range docs {
		clean = strings.ReplaceAll(clean, d.marker, " ")
	}
	return clean
}

// IsShellProgram reports whether a normalized program name names a shell.
func IsShellProgram(name string) bool { return shellPrograms[name] }

// IsCommandRunner reports whether CommandPayloads reads the command string that a program with
// this normalized name runs: eval, iex/Invoke-Expression, script, a shell, cmd, PowerShell, or an
// interpreter with an inline code flag.
func IsCommandRunner(name string) bool {
	return name == "eval" || name == "iex" || name == "invoke-expression" || name == "script" ||
		name == "cmd" || name == "powershell" || name == "pwsh" ||
		shellPrograms[name] || len(interpreterFlags[interpreterName(name)]) > 0
}
