package shell

import (
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	// PowerShell typographic quotes and Unicode space separators.
	psLeftSingleQuote  = "\u2018"
	psRightSingleQuote = "\u2019"
	psLeftDoubleQuote  = "\u201c"
	psRightDoubleQuote = "\u201d"
	psLow9DoubleQuote  = "\u201e"
	psNoBreakSpace     = "\u00a0"
	psEmSpace          = "\u2003"
	psNextLine         = "\u0085"
	psLineSeparator    = "\u2028"
)

func TestVisitInvocationsNormalizesProgramWords(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command string
		bash          bool
	}{
		{"empty quoted fragment", "sample''_tool notes", true},
		{"quoted word fragment", `s"ample"_tool notes`, true},
		{"POSIX escape", `sample\_tool notes`, true},
		{"PowerShell escape", "sample`_tool notes", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := NewReader()
			var visited bool
			reader.VisitInvocations(tc.command, 0, tc.bash, func(words []string) {
				visited = visited || slices.Equal(words, []string{"sample_tool", "notes"})
			})
			if !visited || reader.Incomplete() != "" {
				t.Fatal("expected a complete scan of the normalized program and argument")
			}
		})
	}
}

func TestShellWordReaders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		read  func(string) []string
		input string
		want  []string
	}{
		{"posix backslash", POSIXWords, `cat d\ata`, []string{"cat", "data"}},
		{"posix escaped space", POSIXWords, `a\ b c`, []string{"a b", "c"}},
		{"posix continuation", POSIXWords, "d\\\nata", []string{"data"}},
		{"posix trailing backslash", POSIXWords, `a\`, []string{"a"}},
		{"posix adjacent", POSIXWords, `d"a"t'a'`, []string{"data"}},
		{"posix empty word", POSIXWords, `a ""`, []string{"a", ""}},
		{"posix double keeps backslash", POSIXWords, `"d\ata"`, []string{`d\ata`}},
		{"posix double escapes", POSIXWords, `"a\"b\\c\$d"`, []string{`a"b\c$d`}},
		{"posix single is literal", POSIXWords, `'a\b"c'`, []string{`a\b"c`}},
		{"posix unterminated single", POSIXWords, `'abc`, []string{"abc"}},
		{"posix unterminated double", POSIXWords, `"abc`, []string{"abc"}},
		{"ansi hex", POSIXWords, `$'d\x61ta'`, []string{"data"}},
		{"ansi octal", POSIXWords, `$'d\141ta'`, []string{"data"}},
		{"ansi unicode", POSIXWords, `$'\u0064\U00000061'`, []string{"da"}},
		{"ansi control", POSIXWords, `$'\ca'`, []string{"\x01"}},
		{"ansi escaped quote", POSIXWords, `$'a\'b' c`, []string{"a'b", "c"}},
		{"ansi unterminated", POSIXWords, `$'ab`, []string{"ab"}},
		{"ansi bad hex", POSIXWords, `$'\xZ'`, []string{`\xZ`}},
		{"locale", POSIXWords, `$"da"ta`, []string{"data"}},
		{"powershell backtick", PowerShellWords, "d`a`t`a", []string{"data"}},
		{"powershell space", PowerShellWords, "a` b c", []string{"a b", "c"}},
		{"powershell keeps backslash", PowerShellWords, `C:\x\y`, []string{`C:\x\y`}},
		{"powershell single", PowerShellWords, "'a`b''c'", []string{"a`b'c"}},
		{"powershell double", PowerShellWords, "\"a`\"b\"\"c\"", []string{`a"b"c`}},
		{"powershell leading double quote", PowerShellWords, `"first"second`, []string{"first", "second"}},
		{"powershell leading single quote", PowerShellWords, `'first'second`, []string{"first", "second"}},
		{"powershell leading empty quote", PowerShellWords, `""second`, []string{"", "second"}},
		{"powershell consecutive spans", PowerShellWords, `"first"'second'`, []string{"first", "second"}},
		{"powershell quoted part of a word", PowerShellWords, `first"second"`, []string{"firstsecond"}},
		{"powershell typographic single", PowerShellWords, "'a" + psRightSingleQuote + " b " + psLeftSingleQuote + "c'", []string{"a", "b", "c"}},
		{"powershell typographic double", PowerShellWords, psLow9DoubleQuote + "a b" + psRightDoubleQuote + " c", []string{"a b", "c"}},
		{"powershell doubled typographic", PowerShellWords, "'a" + psRightSingleQuote + psLeftSingleQuote + "b'", []string{"a" + psLeftSingleQuote + "b"}},
		{"powershell other quote is literal", PowerShellWords, "'a" + psLeftDoubleQuote + "b' \"c" + psRightSingleQuote + "d\"", []string{"a" + psLeftDoubleQuote + "b", "c" + psRightSingleQuote + "d"}},
		{"powershell unicode spaces", PowerShellWords, "a" + psNoBreakSpace + "b" + psEmSpace + "c" + psNextLine + "d" + psLineSeparator + "e", []string{"a", "b", "c", "d", "e"}},
		{"powershell escaped unicode space", PowerShellWords, "a`" + psNoBreakSpace + "b", []string{"a" + psNoBreakSpace + "b"}},
		{"powershell line continuation", PowerShellWords, "a`\nb `\nc", []string{"a", "b", "c"}},
		{"powershell escaped carriage return", PowerShellWords, "a`\r\nb", []string{"a\r", "b"}},
		{"powershell here-string", PowerShellWords, "x @'\nit's \"a\"\n'@ y", []string{"x", "it's \"a\"", "y"}},
		{"powershell double here-string", PowerShellWords, "@\"\r\na`tb\"c\r\n\"@", []string{"atb\"c"}},
		{"powershell here-string needs its own line", PowerShellWords, "@'a\n'@", []string{"@a\n@"}},
		{"cmd caret", CmdWords, "d^a^t^a x", []string{"data", "x"}},
		{"cmd keeps backslash", CmdWords, `C:\x\y`, []string{`C:\x\y`}},
		{"cmd quotes", CmdWords, `"a ^b" c`, []string{"a ^b", "c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.read(tc.input); !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Each shell's reading is kept: applying one shell's rules must not lose another's spelling.
func TestShellWordsKeepEveryReading(t *testing.T) {
	t.Parallel()
	words := Words(`type C:\Users\d^ata x\y`)
	for _, want := range []string{`C:\Users\d^ata`, `C:\Users\data`, "C:Usersd^ata", "x\\y", "xy"} {
		if !slices.Contains(words, want) {
			t.Errorf("missing %q in %q", want, words)
		}
	}
}

func TestShellWordFormsAndNesting(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		`--file=d\ata`:                 "data",
		`-od\ata`:                      "data",
		`@d\ata`:                       "data",
		`a,d\ata`:                      "data",
		`x>>d\ata`:                     "data",
		`sh -c 'cat d\ata'`:            "data",
		`bash -c "sh -c 'cat d\\ata'"`: "data",
		`$(cat d\ata)`:                 "data",
	} {
		if words := Words(input); !slices.Contains(words, want) {
			t.Errorf("%q: missing %q in %q", input, want, words)
		}
	}
}

// Nesting and repetition must not blow up on hostile input.
func TestShellWordsStayBounded(t *testing.T) {
	t.Parallel()
	deep := "x"
	for range 50 {
		deep = `sh -c "` + strings.ReplaceAll(deep, `"`, `\"`) + `"`
		if len(deep) > 1<<16 {
			break
		}
	}
	if words := Words(deep); len(words) == 0 {
		t.Fatal("no words")
	}
}

// A path after an operator survives whole, including a drive letter's colon.
func TestWordFormsKeepDrivePaths(t *testing.T) {
	t.Parallel()
	for input, wants := range map[string][]string{
		"x>>C:/a/b":     {"C:/a/b"},
		"--file=C:/a/b": {"C:/a/b"},
		"PATH=/a:/b":    {"/a:/b", "/a", "/b"},
		"-oC:/a/b":      {"C:/a/b"},
		"host:/a/b":     {"/a/b"},
	} {
		forms := appendWordForms(nil, input)
		for _, want := range wants {
			if !slices.Contains(forms, want) {
				t.Errorf("%q: missing %q in %q", input, want, forms)
			}
		}
	}
}

// Bash truncates an ANSI-C quoted segment at the first decoded NUL and reads on.
func TestANSICNulTruncation(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		`a$'\0'b`:          "ab",
		`a$'\x00ignored'b`: "ab",
		`a$'\u0000x'b`:     "ab",
		`a$'x\000y\'z'b`:   "axb",
		`a$'\c@x'b`:        "ab",
		`a$'\x61\x00'b`:    "aab",
	}
	for input, want := range cases {
		if got := POSIXWords(input); !slices.Equal(got, []string{want}) {
			t.Errorf("POSIXWords(%q) = %q; want [%q]", input, got, want)
		}
	}
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("bash not available for the differential check")
	}
	// Bash before 4.2 (macOS ships 3.2) has no \u escape and keeps it literally. The reader
	// follows newer Bash, which only adds denials, so skip those cases on an old bash.
	probe, _ := exec.Command(bash, "--norc", "--noprofile", "-c", `printf '%s' $'\u0041'`).Output()
	hasUnicodeEscapes := string(probe) == "A"
	for input, want := range cases {
		if strings.Contains(input, `\u`) && !hasUnicodeEscapes {
			continue
		}
		out, err := exec.Command(bash, "--norc", "--noprofile", "-c", "printf '%s' "+input).Output()
		if err != nil {
			t.Fatalf("bash %q: %v", input, err)
		}
		if string(out) != want {
			t.Errorf("bash reads %q as %q; the reader expects %q", input, out, want)
		}
	}
}

func TestShellReaderPatterns(t *testing.T) {
	t.Parallel()
	for input, want := range map[string][]string{
		`cat ~/.jev*/x`:         {"~/.jev*/x"},
		`cat ~/.{jev,x}guard`:   {"~/.{jev,x}guard"},
		`cat '*' "a*"`:          nil,
		`cat a"*"*`:             {`a\**`},
		`ls *.go`:               {"*.go"},
		`echo x`:                nil,
		`Get-Content a*`:        {"a*"},
		"Get-Content 'a*'":      nil,
		`find . -name '*.json'`: nil,
	} {
		_, patterns := NewReader().Read(input, false)
		if !slices.Equal(patterns, want) {
			t.Errorf("%q: patterns %q; want %q", input, patterns, want)
		}
	}
}

func TestShellReaderWorkBudget(t *testing.T) {
	t.Parallel()
	// The budget is charged before work happens: a reader never goes far past it.
	r := NewReader()
	r.Read(strings.Repeat("eval ", 2000), false)
	if !r.Exhausted || r.bytes > maxShellReadBytes+MaxCommandBytes || r.payloads > maxShellPayloads+1 {
		t.Errorf("reader work bytes=%d payloads=%d exhausted=%t; want stopped at the budget", r.bytes, r.payloads, r.Exhausted)
	}
}

func TestCommandSubstitutionsInDoubleQuotes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		input string
		want  []string
	}{
		{"single quote inside a double-quoted string", `echo "x'$(a)'"`, []string{"a"}},
		{"single quote inside a double-quoted string with backticks", "echo \"x'`a`'\"", []string{"a"}},
		{"single-quoted substitution stays literal", `echo '$(a)'`, nil},
		{"escaped double quote before single-quoted substitution", `echo "\"'" '$(a)'`, nil},
		{"quoted closing parenthesis inside a substitution", `echo $(echo ')') $(b) "'"`, []string{"echo ')'", "b"}},
		{"double-quoted closing parenthesis inside a substitution", `echo $(echo "a)b")`, []string{`echo "a)b"`}},
		{"ANSI-C string with an escaped quote", `echo $'\'' "$(a)" $'\''`, []string{"a"}},
		{"unterminated escaped quote in an ANSI-C string", `echo $'\' $(a) '`, []string{"a"}},
		{"escaped dollar before single-quoted string", `echo \$'x\' $(a) '`, []string{"a"}},
		{"substitution inside an ANSI-C string stays literal", `echo $'$(a)'`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CommandSubstitutions(tc.input); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPowerShellOnlySyntax(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, input, want string }{
		{"typographic quotes", "a " + psLeftSingleQuote + "b" + psRightSingleQuote + " " + psLeftDoubleQuote + "c" + psRightDoubleQuote, `a 'b' "c"`},
		{"single-quoted here-string", "x @'\nit's\n'@ y", "x 'its' y"},
		{"double-quoted here-string with substitution", "x @\"\na\"$(b)\\\n\"@", `x "a$(b)\ "`},
		{"backtick line continuation", "a`\nb`\r\nc", "a b c"},
		{"plain text unchanged", "plain 'text'", "plain 'text'"},
	} {
		t.Run("spelling/"+tc.name, func(t *testing.T) {
			if got := PowerShellSpelling(tc.input); got != tc.want {
				t.Errorf("PowerShellSpelling = %q, want %q", got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name    string
		input   string
		rejects bool
	}{
		{"bare heredoc operator", "cat <<EOF\nx\nEOF", true},
		{"heredoc operator inside a block comment", "echo x <# <<EOF #>\nx\nEOF", false},
		{"heredoc operator inside single quotes", "echo '<<EOF'", false},
		{"heredoc operator inside a line comment", "echo x # <<EOF", false},
		{"heredoc operator inside a here-string", "echo @'\n<<EOF\n'@", false},
	} {
		t.Run("rejects/"+tc.name, func(t *testing.T) {
			if got := PowerShellRejects(tc.input); got != tc.rejects {
				t.Errorf("PowerShellRejects = %t, want %t", got, tc.rejects)
			}
		})
	}
}

// referenceWordForms reproduces the pre-optimization wordForms algorithm for
// differential testing against appendWordForms.
func referenceWordForms(word string) []string {
	forms := []string{word}
	add := func(parts []string) {
		if len(parts) > 1 || (len(parts) == 1 && parts[0] != word) {
			forms = append(forms, parts...)
		}
	}
	operatorParts := strings.FieldsFunc(word, func(r rune) bool { return strings.ContainsRune(";|&<>()`=,", r) })
	add(operatorParts)
	for _, part := range operatorParts {
		if colonParts := strings.Split(part, ":"); len(colonParts) > 1 {
			forms = append(forms, colonParts...)
		}
	}
	for _, form := range append([]string(nil), forms...) {
		if len(form) > 2 && form[0] == '-' && form[1] != '-' {
			forms = append(forms, form[2:])
		}
		if len(form) > 1 && form[0] == '@' {
			forms = append(forms, form[1:])
		}
	}
	return forms
}

func TestAppendWordFormsDifferential(t *testing.T) {
	inputs := []string{
		"",
		"plain/path/word",
		"--long-flag",
		"--",
		"-x",
		"@",
		"-ofile",
		"-o-x",
		"@file",
		";;;",
		"a:b",
		":a:",
		"-a:b",
		";a:b",
		"x>>C:/a/b",
		"PATH=/a:/b",
		"a=@b:c",
		"-a=@-b:c;d|@e",
		":::",
		"-:-",
		"@:@",
		"foo=bar,baz`qux`(a)<b&c|d",
		"ümlaut:pfad=-x@y",
	}
	var scratch []string
	for _, word := range inputs {
		want := referenceWordForms(word)
		if got := appendWordForms(nil, word); !slices.Equal(got, want) {
			t.Errorf("appendWordForms(nil, %q) = %q, want %q", word, got, want)
		}
		scratch = appendWordForms(scratch[:0], word)
		if !slices.Equal(scratch, want) {
			t.Errorf("appendWordForms(scratch, %q) = %q, want %q", word, scratch, want)
		}
	}
}

func FuzzAppendWordForms(f *testing.F) {
	for _, seed := range []string{
		"", "plain", "-ofile", "--flag", "@file", "a:b", ":a:", "x>>C:/a/b",
		"a=@b:c", "-a:b", ";;;", "foo=bar,baz",
	} {
		f.Add(seed)
	}
	var scratch []string
	f.Fuzz(func(t *testing.T, word string) {
		want := referenceWordForms(word)
		scratch = appendWordForms(scratch[:0], word)
		if !slices.Equal(scratch, want) {
			t.Fatalf("appendWordForms(%q) = %q, want %q", word, scratch, want)
		}
	})
}

func TestPowerShellReadAndFlushBraceShortcut(t *testing.T) {
	t.Run("PowerShellRead words patterns and expands", func(t *testing.T) {
		words, patterns, expanded := PowerShellRead(`Get-Content $env:HOME\*.txt '$LITERAL' "a $VAR" d`+"`a"+`ta {a,b}`, true)
		wantWords := []string{"Get-Content", `$env:HOME\*.txt`, "$LITERAL", "a $VAR", "data", "{a,b}"}
		if !slices.Equal(words, wantWords) {
			t.Fatalf("words = %q, want %q", words, wantWords)
		}
		// PowerShell tracks globs (*, ?, [) but has no brace expansion.
		wantPatterns := []string{`$env:HOME\*.txt`}
		if !slices.Equal(patterns, wantPatterns) {
			t.Fatalf("patterns = %q, want %q", patterns, wantPatterns)
		}
		wantExpanded := []bool{false, true, false, true, false, false}
		if !slices.Equal(expanded, wantExpanded) {
			t.Fatalf("expanded = %v, want %v", expanded, wantExpanded)
		}
	})
	t.Run("POSIX flush brace shortcut", func(t *testing.T) {
		// Exercises unquoted braces (comma, sequence, non-expanding single),
		// escaped/quoted braces (including escaped opening brace sequence), and plain words without '{'.
		words, patterns, _ := posixRead(`plain {a,b} {1..3} \{1..3} {single} \{a,b\} "{a,b}" pre{x,y}post "pre"{x,y}`, true)
		wantWords := []string{"plain", "{a,b}", "{1..3}", "{1..3}", "{single}", "{a,b}", "{a,b}", "pre{x,y}post", "pre{x,y}"}
		if !slices.Equal(words, wantWords) {
			t.Fatalf("words = %q, want %q", words, wantWords)
		}
		wantPatterns := []string{"{a,b}", "{1..3}", `\{1..3}`, "pre{x,y}post", "pre{x,y}"}
		if !slices.Equal(patterns, wantPatterns) {
			t.Fatalf("patterns = %q, want %q", patterns, wantPatterns)
		}
	})
	t.Run("Reader preserves escaped brace sequence pattern and token count", func(t *testing.T) {
		r := NewReader()
		words, patterns := r.Read(`\{1..3}`, false)
		if r.Exhausted {
			t.Fatalf("unexpected exhaustion: words=%q patterns=%q", words, patterns)
		}
		wantPatterns := []string{`\{1..3}`}
		if !slices.Equal(patterns, wantPatterns) {
			t.Fatalf("patterns = %q, want %q", patterns, wantPatterns)
		}
		// 4 readings * (1 reading + 1 wordForm + 1 CommandPayloads) + 1 pattern = 13 tokens.
		if r.tokens != 13 {
			t.Fatalf("tokens = %d, want 13", r.tokens)
		}
	})
}

func TestReaderBudgetAccounting(t *testing.T) {
	t.Run("repeated words and identical readings charge full budget", func(t *testing.T) {
		// 10 repeated plain words of 4 bytes each, separated by spaces.
		// All 4 readings (posix, ps, cmd, fields) produce the same 10 words.
		cmd := strings.TrimSpace(strings.Repeat("word ", 10))
		r := NewReader()
		words, patterns := r.Read(cmd, false)
		if r.Exhausted || len(patterns) != 0 || !slices.Equal(words, []string{"word"}) {
			t.Fatalf("words=%q patterns=%q exhausted=%t", words, patterns, r.Exhausted)
		}
		// Expected bytes: len(cmd) from visit + 4 readings * 10 words * 4 bytes in CommandPayloads.
		wantBytes := len(cmd) + 4*10*4
		// Expected tokens: 4 readings * (10 reading + 10 wordForms + 10 CommandPayloads).
		wantTokens := 4 * (10 + 10 + 10)
		if r.bytes != wantBytes || r.tokens != wantTokens || r.payloads != 0 {
			t.Fatalf("budget = (bytes=%d tokens=%d payloads=%d), want (bytes=%d tokens=%d payloads=0)",
				r.bytes, r.tokens, r.payloads, wantBytes, wantTokens)
		}
	})
	t.Run("nested shell command charges payload count across readings", func(t *testing.T) {
		cmd := `sh -c "echo hi"`
		r := NewReader()
		words, _ := r.Read(cmd, false)
		if r.Exhausted || !slices.Contains(words, "hi") {
			t.Fatalf("words=%q exhausted=%t", words, r.Exhausted)
		}
		// posix, ps, cmd all extract "echo hi" (3 payloads); fields splits into `"echo` and `hi"` (1 payload).
		if r.payloads != 4 {
			t.Fatalf("payloads = %d, want 4", r.payloads)
		}
	})
}

func TestReader1MiBMemoryAndCompleteness(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("cat > out.txt <<'EOF'\n")
	for i := 0; sb.Len() < 1<<20; i++ {
		sb.WriteString("dir/sub/word")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=val")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(":x ")
	}
	cmd := sb.String()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	r := NewReader()
	words, _ := r.Read(cmd, false)

	runtime.ReadMemStats(&after)
	if r.Exhausted || r.Incomplete() != "" {
		t.Fatalf("1 MiB distinct heredoc did not complete: exhausted=%t incomplete=%q", r.Exhausted, r.Incomplete())
	}
	if len(words) < 50_000 {
		t.Fatalf("expected >= 50000 distinct word forms, got %d", len(words))
	}
	allocBytes := after.TotalAlloc - before.TotalAlloc
	const maxAllowedAlloc = 96 << 20 // well within 128 MiB GOMEMLIMIT
	if allocBytes > maxAllowedAlloc {
		t.Fatalf("1 MiB distinct heredoc allocated %d MiB, want <= %d MiB", allocBytes>>20, maxAllowedAlloc>>20)
	}
}

func TestReaderExpandsParity(t *testing.T) {
	for _, tc := range []struct {
		name        string
		command     string
		wantExpands []string
		wantLiteral []string
	}{
		{
			name:        "single quoted variable stays literal",
			command:     `echo '$VAR'`,
			wantLiteral: []string{"$VAR", "'$VAR'"},
		},
		{
			name:        "unexpanded then expanded updates Expands",
			command:     `echo '$VAR' $VAR`,
			wantExpands: []string{"$VAR"},
		},
		{
			name:        "unexpanded then double quoted updates Expands",
			command:     `echo '$VAR' "$VAR"`,
			wantExpands: []string{"$VAR"},
		},
		{
			name:        "operator form with variable updates Expands",
			command:     `echo a='$VAR' a=$VAR`,
			wantExpands: []string{"a=$VAR", "$VAR"},
			wantLiteral: []string{"a"},
		},
		{
			name:        "cmd percent variable expands",
			command:     `echo %TEMP% plain`,
			wantExpands: []string{"%TEMP%"},
			wantLiteral: []string{"plain"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewReader()
			r.Read(tc.command, false)
			for _, w := range tc.wantExpands {
				if !r.Expands[w] {
					t.Errorf("%q: expected Expands[%q] = true (map: %v)", tc.command, w, r.Expands)
				}
			}
			for _, w := range tc.wantLiteral {
				if r.Expands[w] {
					t.Errorf("%q: expected Expands[%q] = false (map: %v)", tc.command, w, r.Expands)
				}
			}
		})
	}
}

func TestCmdReadCaretModes(t *testing.T) {
	t.Run("no carets normal mode", func(t *testing.T) {
		words, exp := CmdRead("echo %HOME% plain")
		if !slices.Equal(words, []string{"echo", "%HOME%", "plain"}) {
			t.Fatalf("words = %q", words)
		}
		if !slices.Equal(exp, []bool{false, true, false}) {
			t.Fatalf("expanded = %v", exp)
		}
	})
	t.Run("no carets commands mode", func(t *testing.T) {
		words, _ := CmdRead("echo a & echo b | echo c", true)
		want := []string{"echo", "a", commandSeparator, "echo", "b", pipelineSeparator, "echo", "c"}
		if !slices.Equal(words, want) {
			t.Fatalf("words = %q, want %q", words, want)
		}
	})
	t.Run("carets normal mode including quoted and trailing", func(t *testing.T) {
		words, _ := CmdRead(`d^a^t^a "a ^b" tail^`)
		want := []string{"data", "a ^b", "tail^"}
		if !slices.Equal(words, want) {
			t.Fatalf("words = %q, want %q", words, want)
		}
	})
	t.Run("carets commands mode preserve escaped operators", func(t *testing.T) {
		words, _ := CmdRead("echo a^&b & echo c^|d | echo e", true)
		want := []string{"echo", "a&b", commandSeparator, "echo", "c|d", pipelineSeparator, "echo", "e"}
		if !slices.Equal(words, want) {
			t.Fatalf("words = %q, want %q", words, want)
		}
	})
}

func TestCommandPayloadsWithoutAndWithShells(t *testing.T) {
	t.Run("without shell programs charges budget and returns nil", func(t *testing.T) {
		r := NewReader()
		words := []string{"echo", "alpha", "beta"}
		if got := r.CommandPayloads(words); len(got) != 0 {
			t.Fatalf("got %q, want empty", got)
		}
		if r.Exhausted || r.tokens != len(words) || r.bytes != len("echo")+len("alpha")+len("beta") {
			t.Fatalf("budget = (bytes=%d tokens=%d exhausted=%t), want (bytes=13 tokens=3 exhausted=false)", r.bytes, r.tokens, r.Exhausted)
		}
	})
	t.Run("with shell program extracts payload", func(t *testing.T) {
		r := NewReader()
		got := r.CommandPayloads([]string{"sh", "-lc", "echo ok"})
		if !slices.Equal(got, []string{"echo ok"}) || r.Exhausted {
			t.Fatalf("got %q (exhausted=%t), want [\"echo ok\"]", got, r.Exhausted)
		}
	})
	t.Run("oversized short flag exhausts reader", func(t *testing.T) {
		r := NewReader()
		got := r.CommandPayloads([]string{"sh", "-" + strings.Repeat("a", 129), "echo ok"})
		if !r.Exhausted || len(got) != 0 {
			t.Fatalf("got %q (exhausted=%t), want empty with exhausted=true", got, r.Exhausted)
		}
	})
}

func BenchmarkAppendWordFormsFastPath(b *testing.B) {
	buf := make([]string, 0, 8)
	b.ReportAllocs()
	for range b.N {
		buf = appendWordForms(buf[:0], "some/path/item")
	}
}

func BenchmarkCommandPayloadsNoShell(b *testing.B) {
	plainWords := make([]string, 500)
	for i := range plainWords {
		plainWords[i] = "some/path/item"
	}
	b.ReportAllocs()
	for range b.N {
		r := NewReader()
		_ = r.CommandPayloads(plainWords)
	}
}

func BenchmarkReaderReadLargeDistinct(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("cat > out.txt <<'EOF'\n")
	for i := 0; sb.Len() < 1<<20; i++ {
		sb.WriteString("dir/sub/word")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=val")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(":x ")
	}
	cmd := sb.String()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		r := NewReader()
		r.Read(cmd, false)
	}
}
