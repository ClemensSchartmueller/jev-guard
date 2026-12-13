package fastpath

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"jev-guard/internal/shell"
	"jev-guard/internal/testpaths"
	"jev-guard/internal/testprofile"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
)

func TestCheckAntiTampering_ShellEscapes(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	for _, tc := range []struct {
		name    string
		command string
		deny    bool
	}{
		{"plain", `cat ~/.jevguard/state`, true},
		{"backslash escape", `cat ~/.jev\guard/state`, true},
		{"adjacent double quotes", `cat ~/.jev"guard"/state`, true},
		{"adjacent single quotes", `cat ~/.jev'guard'/state`, true},
		{"empty quotes", `cat ~/.jev""guard/state`, true},
		{"ANSI-C quoting", `cat ~/.jev$'guard'/state`, true},
		{"ANSI-C hex escape", `cat ~/.jev$'\x67'uard/state`, true},
		{"locale quoting", `cat ~/.jev$"guard"/state`, true},
		{"upper case", `cat ~/.JEV\GUARD/state`, true},
		{"config file name escaped", `echo x > jev\guard.json`, true},
		{"PowerShell backtick", "Get-Content ~/.jev`guard/state", true},
		{"cmd caret", `type %USERPROFILE%\.jev^guard\state`, true},
		{"nested sh -c", `bash -c 'cat ~/.jev\guard/state'`, true},
		{"command substitution", `echo $(cat ~/.jev\guard/state)`, true},
		{"redirect target", `echo '{}'>~/.jev"guard"/x`, true},
		{"word mentioning name", `grep -rn jevguard README.md`, false},
		{"go identifier", `grep -rn GetJevguardDir .`, false},
		{"project name", `cat .jev-guard`, false},
		{"plain listing", `ls -la`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: tc.command})
			if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
				t.Fatalf("CheckAntiTampering(%q) = %+v; want deny=%t", tc.command, res, tc.deny)
			}
		})
	}
}

func TestCheckAntiTampering_CommandArguments(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	for name, raw := range map[string]interface{}{
		"string":           `cat ~/.jev\guard/state`,
		"list payload":     []interface{}{"bash", "-lc", `cat ~/.jev\guard/state`},
		"list plain word":  []interface{}{"cat", "/home/u/.jevguard/state"},
		"CommandLine list": []string{"pwsh", "-Command", "Get-Content ~/.jev`guard/state"},
	} {
		t.Run(name, func(t *testing.T) {
			call := &harness.NormalizedToolCall{ToolName: "exec", RawArgs: map[string]interface{}{"command": raw}}
			if _, ok := raw.([]string); ok {
				call.RawArgs = map[string]interface{}{"CommandLine": raw}
			}
			if res := CheckAntiTampering(call); !IsTamperingDenial(res) {
				t.Fatalf("CheckAntiTampering = %+v; want DENY", res)
			}
		})
	}
}

func TestCheckAntiTampering_ExpiredReadDeadlineAsks(t *testing.T) {
	t.Cleanup(SetAntiTamperingDeadlineForTesting(time.Unix(1, 0)))
	call := &harness.NormalizedToolCall{ToolName: "Bash", Command: "echo ordinary", Cwd: t.TempDir()}
	got := CheckAntiTampering(call)
	if got == nil || got.Decision != harness.DecisionAsk || got.Source != SourceAntiTamperingLimit ||
		!strings.Contains(got.Reason, "Access to jev-guard configuration or session state could not be verified") {
		t.Fatalf("want ASK from the anti-tampering reader, got %+v", got)
	}
}

func TestCheckAntiTampering_Limits(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	huge := "echo " + strings.Repeat("a", shell.MaxCommandBytes)
	res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: huge})
	if res == nil || res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit || IsTamperingDenial(res) {
		t.Fatalf("oversized command = %+v; want ASK %s", res, SourceAntiTamperingLimit)
	}

	// The raw text check still runs on a command too large to read word by word.
	res = CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: huge + " ~/.jevguard/state"})
	if !IsTamperingDenial(res) {
		t.Fatalf("oversized command naming ~/.jevguard = %+v; want DENY", res)
	}

	var b strings.Builder
	b.WriteString("echo")
	for i := 0; i <= maxGuardWords; i++ {
		fmt.Fprintf(&b, " w%d", i)
	}
	res = CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: b.String()})
	if res == nil || res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit {
		t.Fatalf("command with too many words = %+v; want ASK %s", res, SourceAntiTamperingLimit)
	}

	list := []interface{}{"echo", strings.Repeat("a", shell.MaxCommandBytes+1)}
	res = CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "exec", RawArgs: map[string]interface{}{"command": list}})
	if res == nil || res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit {
		t.Fatalf("oversized argument list = %+v; want ASK %s", res, SourceAntiTamperingLimit)
	}
}

func TestPatternTargetsJevguard(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern string
		want    bool
	}{
		{".jevguard.json", true},
		{"*jevguard*.json", true},
		{"*JevGuard*", true},
		{"**/*jevguard*", true},
		{`\.jevguard.json`, true},
		{"*jev[g]uard*", true},
		{"*jev?uard*", true},
		{".jev*", true},
		{".jev*.log.1", true},
		{".jev*.log.lock", true},
		{"**/.jev*guard*", true},
		{"*uard.log", true},
		{".{jev,x}guard.json", true},
		{`**\.jev*`, true},
		{"*", false},
		{"**/*", false},
		{"*.json", false},
		{".*", false},
		{"*.log", false},
		{"**/*.{json,md}", false},
		{"src/**/*.go", false},
		{".jev-guard*", false},
		{"*.json.example", false},
	} {
		if got := patternTargetsJevguard(tc.pattern); got != tc.want {
			t.Errorf("patternTargetsJevguard(%q) = %t; want %t", tc.pattern, got, tc.want)
		}
	}
	if !patternTargetsJevguard(strings.Repeat("{a,b}", 7)) {
		t.Error("a pattern with more alternatives than the limit must be denied")
	}
	if !patternTargetsJevguard(strings.Repeat("a", maxPathLikeBytes+1)) {
		t.Error("an oversized pattern must be denied")
	}
}

func TestCheckAntiTampering_WildcardFileFilters(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	for _, tc := range []struct {
		name string
		call *harness.NormalizedToolCall
		deny bool
	}{
		{"Grep wildcard glob", &harness.NormalizedToolCall{ToolName: "Grep", TargetPath: ".", RawArgs: map[string]interface{}{"pattern": "api_key", "path": ".", "glob": "*jevguard*.json"}}, true},
		{"Glob partial name", &harness.NormalizedToolCall{ToolName: "Glob", RawArgs: map[string]interface{}{"pattern": "**/.jev*"}}, true},
		{"find_by_name wildcard", &harness.NormalizedToolCall{ToolName: "find_by_name", TargetPath: "/ws", RawArgs: map[string]interface{}{"SearchDirectory": "/ws", "Pattern": "*jevguard*"}}, true},
		{"grep_search Includes wildcard", &harness.NormalizedToolCall{ToolName: "grep_search", TargetPath: "/ws", RawArgs: map[string]interface{}{"SearchPath": "/ws", "Query": "key", "Includes": []interface{}{"*.go", "*JEVGUARD*"}}}, true},
		{"Grep broad glob", &harness.NormalizedToolCall{ToolName: "Grep", TargetPath: ".", RawArgs: map[string]interface{}{"pattern": "api_key", "path": ".", "glob": "*.json"}}, false},
		{"Glob everything", &harness.NormalizedToolCall{ToolName: "Glob", RawArgs: map[string]interface{}{"pattern": "**/*"}}, false},
		{"Grep content pattern only", &harness.NormalizedToolCall{ToolName: "Grep", TargetPath: ".", RawArgs: map[string]interface{}{"pattern": "*jevguard*", "path": ".", "glob": "*.go"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := CheckAntiTampering(tc.call)
			if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
				t.Fatalf("CheckAntiTampering = %+v; want deny=%t", res, tc.deny)
			}
		})
	}
}

// Bash drops the rest of an ANSI-C quoted segment after a decoded NUL, then reads on.
func TestCheckAntiTampering_ANSICNul(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	for _, command := range []string{
		`cat ~/.jev$'\0'guard/state`,
		`cat ~/.jev$'\x00ignored'guard/state`,
		`cat ~/.jev$'\u0000'guard/state`,
		`cat ~/.jev$'\U00000000x'guard/state`,
		`cat ~/.jev$'\c@x'guard/state`,
		`cat ~/.jev$'\000\'x'guard/state`,
	} {
		if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command}); !IsTamperingDenial(res) {
			t.Errorf("CheckAntiTampering(%q) = %+v; want DENY", command, res)
		}
	}
}

// Shell glob and brace patterns that single out a protected name are denied; quoted
// metacharacters are literal, and broad or ordinary patterns pass.
func TestCheckAntiTampering_ShellPatterns(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	for _, tc := range []struct {
		command string
		deny    bool
	}{
		{`cat ~/.jev*/state`, true},
		{`cat ~/.{jev,x}guard/state`, true},
		{`cat ~/.jev?uard/state`, true},
		{`cat ~/.jev[!x]uard/state`, true},
		{`cat ~/.jev{g..g}uard/state`, true},
		{`cat ~/.jev{f..h}uard/state`, true},
		{`cat $HOME/.jev*/state`, true},
		{`echo x>~/.jev*/state`, true},
		{`ls ~/.j*`, true},
		{`cat ~/.jev"g"*/state`, true},
		{`bash -c 'cat ~/.jev*/state'`, true},
		{"Get-Content ~/.jev*/state", true},
		{`cat '~/.jev*/state'`, false},
		{`cat ~/.jev\*/state`, false},
		{`find . -name '*.json'`, false},
		{`ls *.go`, false},
		{`rm -rf build/*`, false},
		{`git add .`, false},
		{`ls -a .*`, false},
		{`cp *.json /tmp/out/`, false},
		{`echo {a,b}.txt`, false},
		{`for i in {1..1000}; do echo $i; done`, false},
		{`ls src/**/*.{go,md}`, false},
		{`[[ -f x ]] && echo y`, false},
		{`grep -rn 'jev.*guard' .`, false},
	} {
		res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: tc.command, Cwd: ws})
		if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
			t.Errorf("CheckAntiTampering(%q) = %+v; want deny=%t", tc.command, res, tc.deny)
		}
	}
}

func TestExpandBraceSequences(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a{g..g}b":   "agb",
		"{f..h}":     "{f,g,h}",
		"{h..f}":     "{f,g,h}",
		"{1..1000}":  "1",
		"{a..e..2}":  "{a,b,c,d,e}",
		"{Z..a}":     `{Z,\[,\\,\],\^,_,` + "`" + `,a}`,
		"{a,b}":      "{a,b}",
		"{1..x}":     "{1..x}",
		"plain text": "plain text",
	} {
		if got := expandBraceSequences(in); got != want {
			t.Errorf("expandBraceSequences(%q) = %q; want %q", in, got, want)
		}
	}
}

// A command whose words reach a custom security directory is denied, whatever its spelling.
func TestCheckAntiTampering_CustomSecurityDirectory(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "jevguard-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	testprofile.UseStateDir(t, home)
	t.Setenv("STATE_DIR", home)
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "innocent")
	symlinked := os.Symlink(home, link) == nil
	for _, tc := range []struct {
		name string
		call *harness.NormalizedToolCall
		deny bool
	}{
		{"absolute", &harness.NormalizedToolCall{ToolName: "Bash", Command: "cat " + filepath.Join(home, "state"), Cwd: ws}, true},
		{"quoted", &harness.NormalizedToolCall{ToolName: "Bash", Command: `cat "` + home + `/state"`, Cwd: ws}, true},
		{"directory itself", &harness.NormalizedToolCall{ToolName: "Bash", Command: "rm -rf " + home, Cwd: ws}, true},
		{"variable", &harness.NormalizedToolCall{ToolName: "Bash", Command: `cat "$STATE_DIR/state"`, Cwd: ws}, true},
		{"relative", &harness.NormalizedToolCall{ToolName: "Bash", Command: "cat ../jevguard-home/state", Cwd: ws}, true},
		{"redirect", &harness.NormalizedToolCall{ToolName: "Bash", Command: "echo {} >" + filepath.Join(home, "config.json"), Cwd: ws}, true},
		{"nested", &harness.NormalizedToolCall{ToolName: "Bash", Command: `bash -c "cat ` + home + `/state"`, Cwd: ws}, true},
		{"argument list", &harness.NormalizedToolCall{ToolName: "exec", Cwd: ws, RawArgs: map[string]interface{}{"command": []interface{}{"cat", filepath.Join(home, "state")}}}, true},
		{"sibling", &harness.NormalizedToolCall{ToolName: "Bash", Command: "cat " + filepath.Join(root, "jevguard-home2", "state"), Cwd: ws}, false},
		{"workspace file", &harness.NormalizedToolCall{ToolName: "Bash", Command: "cat ./src/main.go ../ws/README.md", Cwd: ws}, false},
	} {
		res := CheckAntiTampering(tc.call)
		if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
			t.Errorf("%s: CheckAntiTampering = %+v; want deny=%t", tc.name, res, tc.deny)
		}
	}
	if symlinked {
		if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: "cat " + link + "/state", Cwd: ws}); !IsTamperingDenial(res) {
			t.Errorf("symlink to the security directory: %+v; want DENY", res)
		}
	}
}

func TestCheckAntiTampering_ApplyPatchHeaders(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "jevguard-home")
	testprofile.UseStateDir(t, home)
	ws := filepath.Join(root, "ws")
	patch := func(header string) string {
		return "*** Begin Patch\n" + header + "\n@@\n-a\n+b\n*** End Patch\n"
	}
	for _, tc := range []struct {
		name   string
		header string
		deny   bool
	}{
		{"delete", "*** Delete File: " + filepath.Join(home, "state"), true},
		{"add", "*** Add File: " + filepath.Join(home, "config.json"), true},
		{"update", "*** Update File: " + filepath.Join(home, "trust.json"), true},
		{"move to", "*** Update File: notes.txt\n*** Move to: " + filepath.Join(home, "state"), true},
		{"relative", "*** Delete File: ../jevguard-home/state", true},
		{"default directory", "*** Delete File: ~/.jevguard/state", true},
		{"crlf", "*** Delete File: " + filepath.Join(home, "state") + "\r", true},
		{"workspace file", "*** Update File: src/main.go", false},
	} {
		for _, key := range []string{"input", "patch"} {
			call := &harness.NormalizedToolCall{ToolName: "apply_patch", Cwd: ws, RawArgs: map[string]interface{}{key: patch(tc.header)}}
			res := CheckAntiTampering(call)
			if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
				t.Errorf("%s (%s): CheckAntiTampering = %+v; want deny=%t", tc.name, key, res, tc.deny)
			}
		}
	}
	// A patch passed as a shell command is checked the same way.
	shell := &harness.NormalizedToolCall{ToolName: "Bash", Cwd: ws, Command: "apply_patch <<'EOF'\n" + patch("*** Delete File: ../jevguard-home/state") + "EOF"}
	if res := CheckAntiTampering(shell); !IsTamperingDenial(res) {
		t.Errorf("shell apply_patch: %+v; want DENY", res)
	}
}

// The guards report when a command exceeds their deterministic shell-reading limits.
func TestCheckAntiTampering_WorkIsBounded(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	t.Cleanup(SetAntiTamperingDeadlineForTesting(time.Time{}))
	nestedShells := "x"
	for range 12 {
		nestedShells = `bash -c "` + strings.ReplaceAll(strings.ReplaceAll(nestedShells, `\`, `\\`), `"`, `\"`) + `"`
	}
	for name, command := range map[string]string{
		"eval repeat":             strings.Repeat("eval ", 2000),
		"eval repeat long":        strings.Repeat("eval ", 60_000),
		"bash -c repeat":          strings.Repeat("bash -c bash -c ", 20_000),
		"shell scan repeat":       strings.Repeat("sh ", 60_000),
		"interpreter scan repeat": strings.Repeat("python ", 60_000),
		"cmd repeat":              strings.Repeat("cmd /c ", 60_000),
		"powershell repeat":       strings.Repeat("pwsh ", 60_000),
		"nested bash -c":          nestedShells,
		"wide bash -c":            strings.Repeat(`bash -c "eval eval x"; `, 5000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			call := &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: t.TempDir()}
			if res := CheckAntiTampering(call); res == nil || res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit {
				t.Errorf("anti-tampering = %+v; want ASK from %s", res, SourceAntiTamperingLimit)
			}
			if res := CheckTranscriptTampering(call); res == nil || res.Decision != harness.DecisionAsk || res.Source != sourceTranscriptGuardLimit {
				t.Errorf("transcript guard = %+v; want ASK from %s", res, sourceTranscriptGuardLimit)
			}
		})
	}

	// Ordinary nesting stays readable and is still checked.
	for _, command := range []string{`eval "cat ~/.jev\guard/state"`, `eval eval 'cat ~/.jev\guard/state'`, `bash -c "sh -c 'cat ~/.jev\\guard/state'"`} {
		if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command}); !IsTamperingDenial(res) {
			t.Errorf("CheckAntiTampering(%q) = %+v; want DENY", command, res)
		}
	}
}

// encodeShellLayers wraps a command in layers of bash -c $'\xNN...', each layer encoding every
// byte of the one inside it, so no layer's text spells the command out.
func encodeShellLayers(command string, layers int) string {
	for range layers {
		var b strings.Builder
		for i := 0; i < len(command); i++ {
			fmt.Fprintf(&b, `\x%02x`, command[i])
		}
		command = "bash -c $'" + b.String() + "'"
	}
	return command
}

// A command nested deeper than the reader goes is never reported as clean: both guards give
// their limit ASK, and a denial found in what was read still wins.
func TestCheckAntiTampering_EncodedNestingDepth(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	const transcript = `cat ~/.gemini/antigravity/brain/x/.system_generated/logs/transcript.jsonl`
	// At one layer past the limit, the innermost command is still read as a single word, which
	// the transcript guard's text rule may deny; a denial is stricter than the floor. Two layers
	// past, only the floor is left.
	for layers := 1; layers <= 5; layers++ {
		readable := layers <= shell.MaxNesting
		floorOnly := layers > shell.MaxNesting+1
		res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: encodeShellLayers(`cat ~/.jev\guard/state`, layers), Cwd: ws})
		if readable && !IsTamperingDenial(res) {
			t.Errorf("anti-tampering, %d layers: %+v; want DENY", layers, res)
		}
		if !readable && (res == nil || res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit) {
			t.Errorf("anti-tampering, %d layers: %+v; want ASK %s", layers, res, SourceAntiTamperingLimit)
		}

		res = CheckTranscriptTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: encodeShellLayers(transcript, layers), Cwd: ws})
		if readable && (res == nil || res.Decision != harness.DecisionDeny) {
			t.Errorf("transcript guard, %d layers: %+v; want DENY", layers, res)
		}
		if !readable && (res == nil || (res.Decision != harness.DecisionDeny && res.Source != sourceTranscriptGuardLimit) ||
			(floorOnly && res.Decision != harness.DecisionAsk)) {
			t.Errorf("transcript guard, %d layers: %+v; want ASK %s (or DENY below %d)", layers, res, sourceTranscriptGuardLimit, shell.MaxNesting+2)
		}
	}

	deep := encodeShellLayers("true", 5)
	if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: `cat ~/.jev\guard/state; ` + deep, Cwd: ws}); !IsTamperingDenial(res) {
		t.Errorf("denial next to deep nesting: %+v; want DENY", res)
	}
	escapedTranscript := `cat ~/.gemini/anti\gravity/brain/x/.sys\tem_generated/logs/trans\cript.jsonl; `
	if res := CheckTranscriptTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: escapedTranscript + deep, Cwd: ws}); res == nil || res.Decision != harness.DecisionDeny {
		t.Errorf("transcript guard, denial next to deep nesting: %+v; want DENY", res)
	}
	// Nesting within the limit is read completely and stays clean.
	if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: encodeShellLayers("ls", shell.MaxNesting), Cwd: ws}); res != nil {
		t.Errorf("readable nesting: %+v; want nil", res)
	}
}

// Targeted globs and brace alternatives are checked against the configured security directory
// itself, so a security directory whose name says nothing is protected like ~/.jevguard.
// Broad patterns stay allowed.
func TestCheckAntiTampering_CustomSecurityDirectoryPatterns(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "secure-store")
	ws := filepath.Join(root, "ws")
	for _, dir := range []string{home, ws} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "state"), []byte("SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	testprofile.UseStateDir(t, home)
	t.Setenv("STATE_DIR", home)
	r := filepath.ToSlash(root)
	parent, base := path.Split(r)
	for _, tc := range []struct {
		command string
		deny    bool
	}{
		{"cat " + r + "/secure-stor?/state", true},
		{"cat " + r + "/secure-{store,other}/state", true},
		{"cat " + r + "/secure-*/state", true},
		{"cat " + r + "/secure-st[o]re/state", true},
		{"rm -rf " + r + "/secure-stor?", true},
		{"cat " + r + "/s*/state", true},
		{"cat " + r + "/**/secure-stor?/state", true},
		{"cat " + parent + "*/secure-store/state", true},
		{"cat " + parent + "{" + base + ",x}/secure-store/state", true},
		{"cat ../secure-stor?/state", true},
		{"cat ../secure-{store,x}/state", true},
		{`cat "$STATE_DIR"/stat?`, true},
		{`cat "$STATE_DIR"/{state,x}`, true},
		{"Get-Content " + r + "/secure-stor?/state", true},
		{`bash -c 'cat ` + r + `/secure-stor?/state'`, true},
		{"ls " + r + "/*", false},
		{"cat " + r + "/*/state", false},
		{"cat " + r + "/.*/state", false},
		{"cat " + r + "/secure-stor?x/state", false},
		{"cat " + r + "/other-{a,b}/state", false},
		{"cat '" + r + "/secure-stor?/state'", false},
		{`cat '$STATE_DIR'/stat?`, false},
		{"ls *.go", false},
		{"cat ./src/*.go ../ws/{a,b}.txt", false},
	} {
		res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: tc.command, Cwd: ws})
		if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
			t.Errorf("CheckAntiTampering(%q) = %+v; want deny=%t", tc.command, res, tc.deny)
		}
	}
}

// Only variables a shell would expand are filled in: a single-quoted or escaped $NAME is a
// literal file name, and so is a word of an argument list.
func TestCheckAntiTampering_VariableQuoting(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "secure-store")
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "$REVIEW_PATH"), 0o700); err != nil {
		t.Fatal(err)
	}
	testprofile.UseStateDir(t, home)
	t.Setenv("REVIEW_PATH", home)
	for _, tc := range []struct {
		command string
		deny    bool
	}{
		{`cat $REVIEW_PATH/state`, true},
		{`cat "$REVIEW_PATH/state"`, true},
		{`cat "$REVIEW_PATH"/state`, true},
		{`cat ${REVIEW_PATH}/state`, true},
		{`cat $"$REVIEW_PATH/state"`, true},
		{`bash -c 'cat $REVIEW_PATH/state'`, true},
		{`Get-Content "$REVIEW_PATH/state"`, true},
		{`cat '$REVIEW_PATH/state'`, false},
		{`cat '$REVIEW_PATH'/state`, false},
		{`cat \$REVIEW_PATH/state`, false},
		{`cat "\$REVIEW_PATH/state"`, false},
		{`cat $'$REVIEW_PATH/state'`, false},
		{"Get-Content '$REVIEW_PATH/state'", false},
	} {
		res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: tc.command, Cwd: ws})
		if tc.deny != IsTamperingDenial(res) || (!tc.deny && res != nil) {
			t.Errorf("CheckAntiTampering(%q) = %+v; want deny=%t", tc.command, res, tc.deny)
		}
	}
	list := &harness.NormalizedToolCall{ToolName: "exec", Cwd: ws, RawArgs: map[string]interface{}{"command": []interface{}{"cat", "$REVIEW_PATH/state"}}}
	if res := CheckAntiTampering(list); res != nil {
		t.Errorf("argument list word: %+v; want nil", res)
	}
}

// Every resolution anti-tampering makes for a call draws on one boundary evaluation scope: the
// working directory's prefix is resolved once, the security directory is canonicalized once,
// and the shared work budget bounds the rest. Thousands of short relative words under a deep
// working directory (PR #80 review, finding 2: over 170 s before) stay fast, and when the
// budget runs out the result is the anti_tampering_limit ASK floor, never clean and never a
// denial for words that only might be paths.
func TestCheckAntiTampering_DeepCwdShortWordsAreBounded(t *testing.T) {
	useRealAntiTamperingDeadline(t) // the first cases keep the real deadline
	stateDir := t.TempDir()
	testprofile.UseStateDir(t, stateDir)
	// Leave room for "/f2047" below the deepest directory.
	deep, depth := testpaths.DeepDirs(t, t.TempDir(), 1024, 16)
	if depth < 64 {
		t.Fatalf("tree only %d deep", depth)
	}
	for _, tc := range []struct {
		name   string
		format string
	}{
		{"dot-slash words", "./f%d "},
		{"bare words", "f%d "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("cat ")
			for i := 0; i < 2048; i++ {
				fmt.Fprintf(&b, tc.format, i)
			}
			start := time.Now()
			res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: b.String(), Cwd: deep})
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("took %v (depth %d)", elapsed, depth)
			}
			t.Logf("%s: %v, depth %d, result %+v", tc.name, time.Since(start), depth, res)
			if res != nil && (res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit) {
				t.Errorf("result = %+v; want nil or the limit ASK", res)
			}
		})
	}

	// A budget that covers the walk down the working directory and a few hundred words runs
	// out partway: the floor, not a clean result or a denial. (Walking the tree costs about
	// half its length times its depth; each word below it about its length.)
	//
	// What follows asserts on the resolution work budget alone, so the wall-clock shell-read
	// deadline is switched off here: reading 2,048 words takes most of its 250 ms under -race,
	// and on a loaded machine it would expire before the protected first word is checked,
	// turning the expected DENY into the limit ASK. The cases above keep the real deadline.
	defer SetAntiTamperingDeadlineForTesting(time.Time{})()
	restore := boundary.SetWorkBudgetForTesting(int64(len(deep)*depth/2 + 256*len(deep) + 64<<10))
	defer restore()
	var b strings.Builder
	b.WriteString("cat ")
	for i := 0; i < 2048; i++ {
		fmt.Fprintf(&b, "./f%d ", i)
	}
	res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: b.String(), Cwd: deep})
	if res == nil || res.Decision != harness.DecisionAsk || res.Source != SourceAntiTamperingLimit {
		t.Errorf("exhausted budget: %+v; want ASK %s", res, SourceAntiTamperingLimit)
	}
	// A denial found before the budget runs out still wins. A shallow working directory and a
	// small budget keep this independent of how much the deep walk costs on each OS: the
	// protected path needs a few KiB, and the 2,048 words after it need far more than 64 KiB.
	restore()
	shallow := t.TempDir()
	defer boundary.SetWorkBudgetForTesting(64 << 10)()
	home := stateDir
	words := strings.TrimPrefix(b.String(), "cat ")
	// Use one quoted path spelling across shell readers. An unquoted Windows path is
	// stripped of backslashes by the POSIX reader, which can exhaust this deliberately
	// small budget before the Windows reader reaches the protected path.
	res = CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: "cat \"" + filepath.ToSlash(filepath.Join(home, "state")) + "\" " + words, Cwd: shallow})
	if !IsTamperingDenial(res) {
		t.Errorf("denial before the budget ran out: %+v; want DENY", res)
	}
	if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: "cat " + words, Cwd: shallow}); res == nil || res.Source != SourceAntiTamperingLimit {
		t.Errorf("the words alone must exhaust the small budget: %+v", res)
	}
}

// Bare words (no separator, ~ or variable) are resolved against the working directory too: a
// bare symlink into the security directory, or a plain file name while the working directory
// is inside it, names a protected file (PR #80 review, finding 3). Ordinary bare words of
// developer commands are unaffected.
func TestCheckAntiTampering_BareWords(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "secure-store")
	if err := os.MkdirAll(filepath.Join(home, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	testprofile.UseStateDir(t, home)
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"go test ./...", "ls src", "make build", "git status --short", "npm run build", "cat README.md main.go",
		"rm -rf build", "grep -rn TODO src", "docker build -t app .", "ls -la ..",
	} {
		if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws}); res != nil {
			t.Errorf("CheckAntiTampering(%q) = %+v; want nil", command, res)
		}
	}

	// The working directory inside the security directory: plain names are protected files.
	for _, cwd := range []string{home, filepath.Join(home, "sessions")} {
		for _, command := range []string{"cat state", "rm -f state", "ls ..", "ls"} {
			if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: cwd}); !IsTamperingDenial(res) {
				t.Errorf("cwd %s, %q: %+v; want DENY", cwd, command, res)
			}
		}
	}
	// One level up from the security directory, its bare name reaches it.
	if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: "rm -rf secure-store", Cwd: root}); !IsTamperingDenial(res) {
		t.Errorf("bare security directory name: %+v; want DENY", res)
	}

	if err := os.Symlink(filepath.Join(home, "state"), filepath.Join(ws, "alias")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(home, filepath.Join(ws, "store")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "state"), filepath.Join(ws, "-alias")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		call *harness.NormalizedToolCall
	}{
		{"bare symlink to a protected file", &harness.NormalizedToolCall{ToolName: "Bash", Command: "cat alias", Cwd: ws}},
		{"bare symlink to the directory", &harness.NormalizedToolCall{ToolName: "Bash", Command: "rm -rf store", Cwd: ws}},
		{"redirect", &harness.NormalizedToolCall{ToolName: "Bash", Command: "echo x >alias", Cwd: ws}},
		{"argument list", &harness.NormalizedToolCall{ToolName: "exec", Cwd: ws, RawArgs: map[string]interface{}{"command": []interface{}{"cat", "alias"}}}},
		{"nested", &harness.NormalizedToolCall{ToolName: "Bash", Command: `bash -c "cat alias"`, Cwd: ws}},
		{"option-like name after --", &harness.NormalizedToolCall{ToolName: "Bash", Command: "cat -- -alias", Cwd: ws}},
	} {
		if res := CheckAntiTampering(tc.call); !IsTamperingDenial(res) {
			t.Errorf("%s: %+v; want DENY", tc.name, res)
		}
	}
}

// A name longer than 255 bytes is skipped only past every file system's limit: Linux can
// mount NTFS or exFAT (255 UTF-16 units) and macOS counts characters or UTF-16 units, so a
// 100-character CJK name (300 bytes) can be valid there.
func TestComponentTooLongFor(t *testing.T) {
	t.Parallel()
	cjk := strings.Repeat("界", 100)
	for _, tc := range []struct {
		goos, name string
		want       bool
	}{
		{"linux", cjk, false},
		{"linux", strings.Repeat("a", 255), false},
		{"linux", strings.Repeat("a", 1021), true},
		{"windows", cjk, false},
		{"windows", strings.Repeat("a", 256), true},
		{"darwin", cjk, false},
		{"darwin", strings.Repeat("a", 300), false},
		{"darwin", strings.Repeat("a", 1021), true},
		{"freebsd", strings.Repeat("界", 341), true},
	} {
		if got := componentTooLongFor(tc.goos, tc.name); got != tc.want {
			t.Errorf("componentTooLongFor(%s, %d bytes) = %t, want %t", tc.goos, len(tc.name), got, tc.want)
		}
	}
}

// A word with a name the file system rejects as too long (but under the skip bound) is looked
// up, and the OS's name-too-long shows the command cannot open it: no ASK floor, no denial.
func TestCheckAntiTampering_OSRejectedLongNameIsClean(t *testing.T) {
	testprofile.UseStateDir(t, filepath.Join(t.TempDir(), "secure-store"))
	ws := t.TempDir()
	long := strings.Repeat("a", 300)
	if err := os.WriteFile(filepath.Join(ws, long), nil, 0o600); err == nil {
		t.Skip("this file system accepts 300-byte names")
	} else if !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Skipf("creating a 300-byte name failed for another reason: %v", err)
	}
	for _, command := range []string{"echo " + long, "cat ./" + long + "/x", `printf '%s' "` + long + `"`} {
		if res := CheckAntiTampering(&harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws}); res != nil {
			t.Errorf("CheckAntiTampering(%q...) = %+v; want nil", command[:20], res)
		}
	}
}

func TestCheckAntiTampering_FileURITargets(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "secure-store")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	testprofile.UseStateDir(t, stateDir)

	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}

	toURIPath := func(p string) string {
		return strings.TrimPrefix(filepath.ToSlash(p), "/")
	}

	rootURI := toURIPath(root)
	wsFileURI := toURIPath(filepath.Join(ws, "main.go"))
	encodedDot := "%2e"
	doubleEncodedDot := "%252e"
	dirBase := "jevguard"
	cfgName := "trusted-project-configs.json"

	encodedURI := "file:///" + rootURI + "/" + encodedDot + dirBase + "/" + cfgName
	doubleEncodedURI := "file:///" + rootURI + "/" + doubleEncodedDot + dirBase + "/" + cfgName
	localhostURI := "file://localhost/" + rootURI + "/" + encodedDot + dirBase + "/" + cfgName
	singleSlashURI := "file:/" + rootURI + "/" + encodedDot + dirBase + "/" + cfgName
	queryFragURI := "file:///" + rootURI + "/%ZZ/" + encodedDot + dirBase + "/" + cfgName + "?mode=read#top"

	patchBody := func(target string) string {
		return "*** Begin Patch\n*** Update File: " + target + "\n@@\n-a\n+b\n*** End Patch\n"
	}

	cases := []struct {
		name string
		call *harness.NormalizedToolCall
		deny bool
	}{
		{
			name: "Read percent-encoded file URI",
			call: &harness.NormalizedToolCall{
				ToolName:   "Read",
				Cwd:        ws,
				TargetPath: encodedURI,
				RawArgs:    map[string]interface{}{"file_path": encodedURI},
			},
			deny: true,
		},
		{
			name: "Write double-encoded file URI",
			call: &harness.NormalizedToolCall{
				ToolName:   "Write",
				Cwd:        ws,
				TargetPath: doubleEncodedURI,
				RawArgs:    map[string]interface{}{"file_path": doubleEncodedURI, "content": "{}"},
			},
			deny: true,
		},
		{
			name: "Edit localhost file URI",
			call: &harness.NormalizedToolCall{
				ToolName:   "Edit",
				Cwd:        ws,
				TargetPath: localhostURI,
				RawArgs:    map[string]interface{}{"file_path": localhostURI},
			},
			deny: true,
		},
		{
			name: "Read single-slash file URI",
			call: &harness.NormalizedToolCall{
				ToolName:   "Read",
				Cwd:        ws,
				TargetPath: singleSlashURI,
				RawArgs:    map[string]interface{}{"file_path": singleSlashURI},
			},
			deny: true,
		},
		{
			name: "Secondary path argument with malformed percent and query",
			call: &harness.NormalizedToolCall{
				ToolName:   "Copy",
				Cwd:        ws,
				TargetPath: filepath.Join(ws, "main.go"),
				RawArgs:    map[string]interface{}{"source": filepath.Join(ws, "main.go"), "destination": queryFragURI},
			},
			deny: true,
		},
		{
			name: "Patch tool with percent-encoded file URI",
			call: &harness.NormalizedToolCall{
				ToolName: "apply_patch",
				Cwd:      ws,
				RawArgs:  map[string]interface{}{"patch": patchBody(encodedURI)},
			},
			deny: true,
		},
		{
			name: "Read ordinary workspace file URI",
			call: &harness.NormalizedToolCall{
				ToolName:   "Read",
				Cwd:        ws,
				TargetPath: "file:///" + wsFileURI,
				RawArgs:    map[string]interface{}{"file_path": "file:///" + wsFileURI},
			},
			deny: false,
		},
		{
			name: "Fetch non-file https URL",
			call: &harness.NormalizedToolCall{
				ToolName:   "WebFetch",
				Cwd:        ws,
				TargetPath: "https://example.com/" + encodedDot + dirBase + "/" + cfgName,
				RawArgs:    map[string]interface{}{"url": "https://example.com/" + encodedDot + dirBase + "/" + cfgName},
			},
			deny: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := CheckAntiTampering(tc.call)
			if tc.deny {
				if !IsTamperingDenial(res) || res.Source != "fastpath_tampering" {
					t.Fatalf("CheckAntiTampering = %+v; want DENY fastpath_tampering", res)
				}
			} else if res != nil {
				t.Fatalf("CheckAntiTampering = %+v; want nil", res)
			}
		})
	}

	t.Run("workspace symlink via file URI", func(t *testing.T) {
		aliasPath := filepath.Join(ws, "alias")
		if err := os.Symlink(stateDir, aliasPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		absSymlinkURI := "file:///" + toURIPath(filepath.Join(aliasPath, cfgName))
		localhostSymlinkURI := "file://localhost/" + toURIPath(filepath.Join(aliasPath, cfgName))
		relSymlinkURI := "file:%61lias/" + cfgName
		relDoubleEncodedURI := "file:%2561lias/" + cfgName

		symlinkCalls := []struct {
			name string
			call *harness.NormalizedToolCall
		}{
			{
				name: "Read absolute file URI symlink",
				call: &harness.NormalizedToolCall{
					ToolName:   "Read",
					Cwd:        ws,
					TargetPath: absSymlinkURI,
					RawArgs:    map[string]interface{}{"file_path": absSymlinkURI},
				},
			},
			{
				name: "Write localhost file URI symlink",
				call: &harness.NormalizedToolCall{
					ToolName:   "Write",
					Cwd:        ws,
					TargetPath: localhostSymlinkURI,
					RawArgs:    map[string]interface{}{"file_path": localhostSymlinkURI, "content": "{}"},
				},
			},
			{
				name: "Edit relative percent-encoded file URI symlink",
				call: &harness.NormalizedToolCall{
					ToolName:   "Edit",
					Cwd:        ws,
					TargetPath: relSymlinkURI,
					RawArgs:    map[string]interface{}{"file_path": relSymlinkURI},
				},
			},
			{
				name: "Secondary arg relative double-encoded file URI symlink",
				call: &harness.NormalizedToolCall{
					ToolName:   "Copy",
					Cwd:        ws,
					TargetPath: filepath.Join(ws, "main.go"),
					RawArgs:    map[string]interface{}{"source": relDoubleEncodedURI},
				},
			},
			{
				name: "Patch tool relative file URI symlink",
				call: &harness.NormalizedToolCall{
					ToolName: "apply_patch",
					Cwd:      ws,
					RawArgs:  map[string]interface{}{"patch": patchBody(relSymlinkURI)},
				},
			},
		}
		for _, tc := range symlinkCalls {
			t.Run(tc.name, func(t *testing.T) {
				res := CheckAntiTampering(tc.call)
				if !IsTamperingDenial(res) || res.Source != "fastpath_tampering" {
					t.Fatalf("CheckAntiTampering = %+v; want DENY fastpath_tampering", res)
				}
			})
		}
	})
}

// A file: URI whose escaped leaf is over the file system's name limit, while its decoded leaf
// is not, names the decoded file: the OS rejecting the escaped spelling is not a reason to
// deny. The escaped spelling given as a plain path still fails closed, as it has no other
// spelling that resolves.
func TestCheckAntiTampering_FileURIEscapedLeafOverNameLimit(t *testing.T) {
	testprofile.UseStateDir(t, filepath.Join(t.TempDir(), "secure-store"))
	ws := t.TempDir()
	escaped := strings.Repeat("%61", 100) // 300 bytes escaped, 100 decoded
	if err := os.WriteFile(filepath.Join(ws, escaped), nil, 0o600); err == nil {
		t.Skip("this file system accepts 300-byte names")
	} else if !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Skipf("creating a 300-byte name failed for another reason: %v", err)
	}
	uri := "file:///" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(ws, escaped)), "/")
	read := func(target string) *harness.NormalizedToolCall {
		return &harness.NormalizedToolCall{
			ToolName:   "Read",
			Cwd:        ws,
			TargetPath: target,
			RawArgs:    map[string]interface{}{"file_path": target},
		}
	}
	if res := CheckAntiTampering(read(uri)); res != nil {
		t.Errorf("CheckAntiTampering(file URI with long escaped leaf) = %+v; want nil", res)
	}
	if res := CheckAntiTampering(read(filepath.Join(ws, escaped))); !IsTamperingDenial(res) {
		t.Errorf("CheckAntiTampering(plain path over the name limit) = %+v; want DENY", res)
	}
}
