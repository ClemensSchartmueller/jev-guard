package shell

import (
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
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
		{"powershell typographic single", PowerShellWords, "'a\u2019 b \u2018c'", []string{"a", "b", "c"}},
		{"powershell typographic double", PowerShellWords, "\u201ea b\u201d c", []string{"a b", "c"}},
		{"powershell doubled typographic", PowerShellWords, "'a\u2019\u2018b'", []string{"a\u2018b"}},
		{"powershell other quote is literal", PowerShellWords, "'a\u201cb' \"c\u2019d\"", []string{"a\u201cb", "c\u2019d"}},
		{"powershell unicode spaces", PowerShellWords, "a\u00a0b\u2003c\u0085d\u2028e", []string{"a", "b", "c", "d", "e"}},
		{"powershell escaped unicode space", PowerShellWords, "a`\u00a0b", []string{"a\u00a0b"}},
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
		input string
		want  []string
	}{
		{`echo "x'$(a)'"`, []string{"a"}},
		{"echo \"x'`a`'\"", []string{"a"}},
		{`echo '$(a)'`, nil},
		{`echo "\"'" '$(a)'`, nil},
		{`echo $(echo ')') $(b) "'"`, []string{"echo ')'", "b"}},
		{`echo $(echo "a)b")`, []string{`echo "a)b"`}},
		{`echo $'\'' "$(a)" $'\''`, []string{"a"}},
		{`echo $'\' $(a) '`, []string{"a"}},
		{`echo \$'x\' $(a) '`, []string{"a"}},
		{`echo $'$(a)'`, nil},
	} {
		if got := CommandSubstitutions(tc.input); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestPowerShellOnlySyntax(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"a \u2018b\u2019 \u201cc\u201d", `a 'b' "c"`},
		{"x @'\nit's\n'@ y", "x 'its' y"},
		{"x @\"\na\"$(b)\\\n\"@", `x "a$(b)\ "`},
		{"a`\nb`\r\nc", "a b c"},
		{"plain 'text'", "plain 'text'"},
	} {
		if got := PowerShellSpelling(tc.input); got != tc.want {
			t.Errorf("PowerShellSpelling(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
	for _, tc := range []struct {
		input   string
		rejects bool
	}{
		{"cat <<EOF\nx\nEOF", true},
		{"echo x <# <<EOF #>\nx\nEOF", false},
		{"echo '<<EOF'", false},
		{"echo x # <<EOF", false},
		{"echo @'\n<<EOF\n'@", false},
	} {
		if got := PowerShellRejects(tc.input); got != tc.rejects {
			t.Errorf("PowerShellRejects(%q) = %t, want %t", tc.input, got, tc.rejects)
		}
	}
}
