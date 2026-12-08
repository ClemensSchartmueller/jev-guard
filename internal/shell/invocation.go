package shell

import (
	"strconv"
	"strings"
)

const pipelineSeparator = "\x00pipeline-boundary\x00"
const commandSeparator = "\x00command-boundary\x00"

// VisitInvocations visits the command words at each executable position, including
// commands run by a shell wrapper, substitution, or shell reading stdin. It returns
// whether substitutions ran in an unquoted heredoc. Check Incomplete for scan limits.
func (r *Reader) VisitInvocations(text string, depth int, posixOnlyTool bool, record func([]string)) bool {
	unquotedSubstitution := false
	var visit func(string, int, bool)
	visit = func(text string, depth int, windows bool) {
		if len(text) > MaxCommandBytes || !r.Spend(len(text), 0) {
			r.Exhausted = true
			return
		}
		bodies := map[string]string{}
		var substitutions []string
		count := 0
		if !r.Spend(len(text), 0) {
			return
		}
		clean := readHeredocs(text, func(body string, quoted bool) string {
			if body == "" {
				count++
				marker := "__guard_stdin_" + strconv.Itoa(count) + "__"
				bodies[marker] = ""
				return marker
			}
			marker, value, _ := strings.Cut(body, "\x00")
			bodies[marker] = value
			if !quoted && r.Spend(len(value), 0) {
				found := CommandSubstitutions(value, true)
				unquotedSubstitution = unquotedSubstitution || len(found) > 0
				substitutions = append(substitutions, found...)
			}
			return ""
		}, r)
		if !r.Spend(2*len(clean), 0) {
			return
		}
		clean = groupStdin(clean)
		readings := [][]string{r.Lex(clean, LexPOSIXCommands).Words}
		// Claude Code's Bash tool always runs bash (Git Bash on Windows), so its
		// top-level text gets only the POSIX reading: a PowerShell reading would split
		// a backslash-newline continuation into separate commands. Every other tool,
		// and every nested payload, is read both ways because its shell is unknown.
		if !(posixOnlyTool && depth == 0) {
			readings = append(readings, r.Lex(clean, LexPowerShellCommands).Words)
			// PowerShell has no heredocs. A heredoc operator it does not see, because it is
			// quoted or in a comment for PowerShell, leaves the lines below it to run.
			if clean != text && !PowerShellRejects(text) {
				if !r.Spend(len(text), 0) {
					return
				}
				readings = append(readings, r.Lex(text, LexPowerShellCommands).Words)
			}
		}
		if windows {
			if !r.Spend(len(text), 0) {
				return
			}
			readings = [][]string{r.Lex(text, LexCmdCommands).Words}
		}
		for _, words := range readings {
			if !r.Spend(0, len(words)) {
				return
			}
			start := 0
			var upstream []string
			for i := 0; i <= len(words); i++ {
				if i < len(words) && words[i] != commandSeparator && words[i] != pipelineSeparator {
					continue
				}
				if !r.Spend(0, i-start+1) {
					return
				}
				segment := make([]string, 0, i-start)
				var stdin []string
				for _, word := range words[start:i] {
					if body, ok := bodies[word]; ok {
						stdin = append(stdin, body)
					} else {
						segment = append(segment, word)
					}
				}
				record(segment)
				payloads := InvocationPayloads(r, segment)
				w := UnwrapInvocation(segment, r)
				readsStdin := readsShellStdin(w, r)
				if readsStdin {
					payloads = append(payloads, stdin...)
					payloads = append(payloads, upstream...)
				}
				for _, payload := range payloads {
					if !r.SpendPayload(len(payload)) {
						break
					}
					if depth >= MaxNesting {
						r.TooDeep = true
						continue
					}
					unwrapped := UnwrapInvocation(segment, r)
					visit(payload, depth+1, len(unwrapped) > 0 && ProgramName(unwrapped[0]) == "cmd")
				}
				// Empty segments at a group opener retain the preceding pipeline input.
				if readsStdin || i == len(words) || (words[i] != pipelineSeparator && len(segment) > 0) {
					upstream = nil
				}
				if i < len(words) && words[i] == pipelineSeparator {
					upstream = append(upstream, stdin...)
					size := 0
					for _, word := range segment {
						size += len(word) + 1
					}
					if r.Spend(2*size, len(segment)) {
						upstream = append(upstream, strings.Join(segment, " "))
						if len(segment) > 1 {
							upstream = append(upstream, segment[1:]...)
							upstream = append(upstream, strings.Join(segment[1:], " "))
						}
					}
				}
				start = i + 1
			}
		}
		if !r.Spend(len(clean), 0) {
			return
		}
		substitutionText := clean
		if strings.Contains(clean, "#") {
			substitutionText = MaskComments(clean, false, false)
		}
		for _, payload := range append(substitutions, CommandSubstitutions(substitutionText)...) {
			if depth >= MaxNesting {
				r.TooDeep = true
				continue
			}
			if r.SpendPayload(len(payload)) {
				visit(payload, depth+1, false)
			}
		}
		// The scanners above know only ASCII quoting. Where PowerShell may run the text,
		// also read the quoting only PowerShell has.
		if !windows && !(posixOnlyTool && depth == 0) {
			if respelled := PowerShellSpelling(text); respelled != text {
				visit(respelled, depth, false)
			}
		}
	}
	visit(text, depth, false)
	return unquotedSubstitution
}

// Wrapper option values must not be mistaken for executable names.
var wrapperValues = map[string]string{
	"env":     "-u --unset -C --chdir -S --split-string",
	"command": "",
	"time":    "-o --output -f --format",
	"call":    "",
	"start":   "",
	"builtin": "",
	"exec":    "-a",
	"sudo":    "-u -g -h -C -T -p --user --group --host --chdir",
	"doas":    "-u -C",
	"nohup":   "",
	"timeout": "-s --signal -k --kill-after",
	"nice":    "-n --adjustment",
	"ionice":  "-c --class -n --classdata -p --pid -P --pgid -u --uid",
	"stdbuf":  "-i -o -e --input --output --error",
	"setsid":  "",
	"chrt":    "-p --pid",
	"taskset": "-p --pid",
	"watch":   "-n --interval",
	"strace":  "-o -e -p -s -u -P --output --trace --attach",
	"ltrace":  "-o -e -p -s -u -l",
	"xargs":   "-a -E -I -L -n -P -s --arg-file --eof --replace --max-lines --max-args --max-procs --max-chars",
}

func UnwrapInvocation(words []string, readers ...*Reader) []string {
	r := NewReader()
	if len(readers) > 0 {
		r = readers[0]
	}
	for len(words) > 0 {
		if !r.Spend(0, 1) {
			return nil
		}
		word := words[0]
		if assignment := strings.IndexByte(word, '='); assignment > 0 && !strings.ContainsAny(word[:assignment], `/\-`) {
			words = words[1:]
			continue
		}
		name := ProgramName(word)
		switch name {
		case "function":
			if len(words) > 2 {
				words = words[2:]
				continue
			}
			return nil
		case ".":
			if len(words) > 1 && ProgramName(words[1]) == "jev-guard" {
				words = words[1:]
				continue
			}
			return words
		case "{", "!", "coproc", "if", "then", "elif", "else", "do", "while", "until":
			words = words[1:]
			continue
		case "busybox":
			words = words[1:]
			continue
		case "find":
			for i, w := range words {
				if w == "-exec" || w == "-execdir" {
					return UnwrapInvocation(words[i+1:], r)
				}
			}
			return nil
		}
		values, ok := wrapperValues[name]
		if !ok {
			return words
		}
		words = words[1:]
		for len(words) > 0 && strings.HasPrefix(words[0], "-") {
			flag := words[0]
			words = words[1:]
			if name == "env" && strings.HasPrefix(flag, "-S") && len(flag) > 2 {
				if !r.Spend(len(flag), 0) {
					return nil
				}
				payload, _, _ := posixRead(flag[2:], false)
				words = append(payload, words...)
				break
			}
			if name == "command" && (flag == "-v" || flag == "-V") {
				return nil
			}
			key, _, attached := strings.Cut(flag, "=")
			if strings.Contains(" "+values+" ", " "+key+" ") && !attached && len(words) > 0 {
				if name == "env" && (key == "-S" || key == "--split-string") {
					if !r.Spend(len(words[0]), 0) {
						return nil
					}
					payload, _, _ := posixRead(words[0], false)
					words = append(payload, words[1:]...)
					break
				}
				words = words[1:]
			} else if name == "env" && key == "--split-string" && attached {
				if !r.Spend(len(flag), 0) {
					return nil
				}
				payload, _, _ := posixRead(strings.TrimPrefix(flag, key+"="), false)
				words = append(payload, words...)
				break
			}
		}
		if (name == "timeout" || name == "chrt" || name == "taskset") && len(words) > 0 {
			words = words[1:]
		}
	}
	return nil
}

func oversizedShortFlag(f string) bool {
	return len(f) > 128 && f[0] == '-' && f[1] != '-'
}

// Bound flag inspection even for adversarial megabyte operands.
func shortCommandFlag(f string) bool {
	if len(f) < 2 || len(f) > 128 || f[0] != '-' || f[1] == '-' {
		return false
	}
	found := false
	for i := 1; i < len(f); i++ {
		c := f[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
		found = found || c == 'c'
	}
	return found
}

func hasCommandFlag(args []string) bool {
	for _, a := range args {
		if a == "--command" || strings.HasPrefix(a, "--command=") || shortCommandFlag(a) {
			return true
		}
	}
	return false
}

// Read interpreter payloads only when the interpreter occupies an executable
// position. For example, echo sh -c 'jev-guard ingest' merely prints data.
func InvocationPayloads(r *Reader, words []string) []string {
	if !r.Spend(0, len(words)) {
		return nil
	}
	words = UnwrapInvocation(words, r)
	if len(words) == 0 {
		return nil
	}
	name := ProgramName(words[0])
	if name == "script" {
		for i, a := range words {
			if (a == "-c" || a == "--command") && i+1 < len(words) {
				return []string{words[i+1]}
			}
		}
	}
	if name == "npx" {
		for i, a := range words {
			if strings.HasPrefix(a, "--call=") {
				return []string{strings.TrimPrefix(a, "--call=")}
			}
			if (a == "-c" || a == "--call") && i+1 < len(words) {
				return []string{words[i+1]}
			}
		}
	}
	if !shellPrograms[name] && name != "eval" && name != "iex" && name != "invoke-expression" && name != "cmd" && name != "powershell" && name != "pwsh" {
		return nil
	}
	if name == "iex" || name == "invoke-expression" {
		return words[1:]
	}
	return r.CommandPayloads(words)
}

// A command-string shell can itself launch a shell consuming inherited stdin.
func readsShellStdin(w []string, r *Reader) bool {
	if len(w) == 0 {
		return false
	}
	name := ProgramName(w[0])
	if name == "iex" || name == "invoke-expression" {
		return true
	}
	if (name == "source" || name == ".") && len(w) > 1 && w[1] == "/dev/stdin" {
		return true
	}
	if !shellPrograms[name] {
		return false
	}
	if !hasCommandFlag(w[1:]) {
		args := w[1:]
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "-s" || arg == "-" || arg == "/dev/stdin" {
				return true
			}
			if arg == "--rcfile" || arg == "--init-file" {
				i++ // The value names a startup file, not the script.
				continue
			}
			if strings.HasPrefix(arg, "--") {
				continue
			}
			if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+") {
				// Each o/O in a short cluster (-euo pipefail, +O extglob) takes the
				// following word as its option name, which is not a script operand.
				i += strings.Count(arg[1:], "o") + strings.Count(arg[1:], "O")
				continue
			}
			return false // The first real operand is a script file.
		}
		return true
	}
	for _, payload := range r.CommandPayloads(w) {
		if !r.Spend(len(payload), 1) {
			return false
		}
		args := POSIXWords(payload)
		if len(args) == 1 && shellPrograms[ProgramName(args[0])] {
			return true
		}
	}
	return false
}

// Move stdin markers attached to a group to its first command. Quotes are
// skipped and each byte is visited once; nested groups share the same pass.
func groupStdin(text string) string {
	type insertion struct {
		at     int
		marker string
	}
	var stack []int
	var inserts []insertion
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\\' {
			i++
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			q := c
			for i++; i < len(text); i++ {
				if text[i] == '\\' {
					i++
					continue
				}
				if text[i] == q {
					break
				}
			}
			continue
		}
		if c == '(' || c == '{' {
			stack = append(stack, i+1)
		}
		if (c == ')' || c == '}') && len(stack) > 0 {
			at := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			j := i + 1
			for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
				j++
			}
			if strings.HasPrefix(text[j:], "__guard_stdin_") {
				end := j
				for end < len(text) && !IsSpace(text[end]) {
					end++
				}
				inserts = append(inserts, insertion{at, " " + text[j:end] + " "})
			}
		}
	}
	if len(inserts) == 0 {
		return text
	}
	// Positions can be nested; a map keeps insertion linear without sorting.
	markers := map[int]string{}
	for _, in := range inserts {
		markers[in.at] += in.marker
	}
	for i := 0; i < len(text); i++ {
		out.WriteString(markers[i])
		out.WriteByte(text[i])
	}
	return out.String()
}

// MaskComments blanks shell comments so their text cannot open a quote that
// hides later commands. It preserves offsets used by the segment/scope reader.
// unknownShell means the text may run under bash or
// PowerShell: then only text that is a comment in the reading chosen for each
// backtick is masked, and the choice is made so it never masks text either shell
// would run outside that span.
func MaskComments(command string, powerShell, unknownShell bool) string {
	out := []byte(command)
	// ansi marks a $'...' string, where a backslash escapes the next byte,
	// including a single quote, unlike a plain '...' string.
	var quote byte
	ansi := false
	for i := 0; i < len(command); i++ {
		c := command[i]
		if c == '\\' && (quote != '\'' || ansi) {
			i++
			continue
		}
		if c == '`' && quote == 0 {
			// POSIX: a backtick opens a command substitution, read like a quoted
			// span. PowerShell: it escapes the next byte. For an unknown shell, a
			// backtick with a partner later on the same line is read as a span.
			span := !powerShell
			if powerShell && unknownShell {
				for j := i + 1; j < len(command) && command[j] != '\n'; j++ {
					if command[j] == '`' {
						span = true
						break
					}
				}
			}
			if span {
				quote = '`'
			} else {
				i++
			}
			continue
		}
		if powerShell && !unknownShell && c == '`' && quote == '"' {
			i++ // PowerShell escape inside a double-quoted string.
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
				ansi = false
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			ansi = c == '\'' && i > 0 && command[i-1] == '$'
			continue
		}
		end := i
		if powerShell && strings.HasPrefix(command[i:], "<#") {
			if k := strings.Index(command[i+2:], "#>"); k >= 0 {
				end = i + 2 + k + 2
			} else {
				end = len(command)
			}
		} else if c == '#' && commentMayStart(command, i) {
			for end < len(command) && command[end] != '\n' {
				end++
			}
		}
		if end > i {
			for j := i; j < end; j++ {
				if out[j] != '\n' {
					out[j] = ' '
				}
			}
			i = end - 1
		}
	}
	return string(out)
}
