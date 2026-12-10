package shell

import (
	"os/exec"
	"runtime"
	"slices"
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
	words := Words(`type C:\Users\d^ata x\y`)
	for _, want := range []string{`C:\Users\d^ata`, `C:\Users\data`, "C:Usersd^ata", "x\\y", "xy"} {
		if !slices.Contains(words, want) {
			t.Errorf("missing %q in %q", want, words)
		}
	}
}

func TestShellWordFormsAndNesting(t *testing.T) {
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
	for input, wants := range map[string][]string{
		"x>>C:/a/b":     {"C:/a/b"},
		"--file=C:/a/b": {"C:/a/b"},
		"PATH=/a:/b":    {"/a:/b", "/a", "/b"},
		"-oC:/a/b":      {"C:/a/b"},
		"host:/a/b":     {"/a/b"},
	} {
		forms := wordForms(input)
		for _, want := range wants {
			if !slices.Contains(forms, want) {
				t.Errorf("%q: missing %q in %q", input, want, forms)
			}
		}
	}
}

// Bash truncates an ANSI-C quoted segment at the first decoded NUL and reads on.
func TestANSICNulTruncation(t *testing.T) {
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
	// The budget is charged before work happens: a reader never goes far past it.
	r := NewReader()
	r.Read(strings.Repeat("eval ", 2000), false)
	if !r.Exhausted || r.bytes > maxShellReadBytes+MaxCommandBytes || r.payloads > maxShellPayloads+1 {
		t.Errorf("reader work bytes=%d payloads=%d exhausted=%t; want stopped at the budget", r.bytes, r.payloads, r.Exhausted)
	}
}

func TestCommandSubstitutionsInDoubleQuotes(t *testing.T) {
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

func TestWordFormsFastAndSlowPaths(t *testing.T) {
	cases := []struct {
		word string
		want []string
	}{
		{"", []string{""}},
		{"plain/path/word", []string{"plain/path/word"}},
		{"--long-flag", []string{"--long-flag"}},
		{"--", []string{"--"}},
		{"-x", []string{"-x"}},
		{"@", []string{"@"}},
		{"-ofile", []string{"-ofile", "file"}},
		{"-o-x", []string{"-o-x", "-x"}},
		{"@file", []string{"@file", "file"}},
		{";;;", []string{";;;"}},
		{"a:b", []string{"a:b", "a", "b"}},
		{":a:", []string{":a:", "", "a", ""}},
		{"-a:b", []string{"-a:b", "-a", "b", ":b"}},
		{";a:b", []string{";a:b", "a:b", "a", "b"}},
		{"x>>C:/a/b", []string{"x>>C:/a/b", "x", "C:/a/b", "C", "/a/b"}},
		{"PATH=/a:/b", []string{"PATH=/a:/b", "PATH", "/a:/b", "/a", "/b"}},
		{"a=@b:c", []string{"a=@b:c", "a", "@b:c", "@b", "c", "b:c", "b"}},
	}
	var scratch []string
	for _, tc := range cases {
		if got := wordForms(tc.word); !slices.Equal(got, tc.want) {
			t.Errorf("wordForms(%q) = %q, want %q", tc.word, got, tc.want)
		}
		scratch = appendWordForms(scratch[:0], tc.word)
		if !slices.Equal(scratch, tc.want) {
			t.Errorf("appendWordForms(%q) = %q, want %q", tc.word, scratch, tc.want)
		}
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

func TestShellLexerAllocationRegression(t *testing.T) {
	buf := make([]string, 0, 8)
	if allocs := testing.AllocsPerRun(50, func() {
		buf = appendWordForms(buf[:0], "some/path/item")
	}); allocs != 0 {
		t.Errorf("appendWordForms fast path allocated %.1f times/op, want 0", allocs)
	}

	plainWords := make([]string, 500)
	for i := range plainWords {
		plainWords[i] = "some/path/item"
	}
	if allocs := testing.AllocsPerRun(20, func() {
		r := NewReader()
		_ = r.CommandPayloads(plainWords)
	}); allocs > 3 {
		t.Errorf("CommandPayloads without shells allocated %.1f times/op, want <= 3", allocs)
	}

	command := strings.Repeat("some/path/item1 some/path/item2 some/path/item3 some/path/item4 ", 125)
	if allocs := testing.AllocsPerRun(5, func() {
		r := NewReader()
		r.Read(command, false)
	}); allocs > 2500 {
		t.Errorf("Reader.Read on 500-word command allocated %.1f times/op, want <= 2500", allocs)
	}
}
