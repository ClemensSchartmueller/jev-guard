package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGate_TrustedShellCharacterSet(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	for _, command := range []string{"echo plain text", "echo plain\ttext"} {
		g.requireLocalAllow("characters", command)
	}
	for name, command := range map[string]string{
		"comma":        "echo first" + "," + "second",
		"quoted comma": "echo 'first" + "," + "second'",
		"non-ASCII":    "echo caf" + "\u00e9",
		"edge space":   "echo text" + "\u00a0",
		"edge control": "echo text" + "\n",
		"DEL":          "echo text" + "\x7f",
		"form feed":    "echo plain" + "\f" + "text",
	} {
		t.Run(name, func(t *testing.T) {
			g.requireJudged("characters", command)
		})
	}
}

func TestRunGate_GitDiffCountsPathsPerReading(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	separator, option, dir := "--", "--stat", "docs"
	for _, name := range []string{option, dir, "onetwo", "one'two"} {
		if err := os.Mkdir(filepath.Join(g.ws, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	g.requireJudged("git-diff", "git diff "+strings.Join([]string{option, separator, option, dir}, " "))
	if err := os.Mkdir(filepath.Join(g.ws, separator), 0o700); err != nil {
		t.Fatal(err)
	}
	g.requireLocalAllow("git-diff", "git diff "+separator+" "+dir)
	g.requireJudged("git-diff", "git diff "+separator+" "+dir+" "+separator)
	// Quoting must span whole arguments, so adjacent quoted spans defer even when every
	// reading names a directory in the workspace.
	g.requireLocalAllow("git-diff", "git diff onetwo")
	g.requireJudged("git-diff", "git diff 'one''two'")
}

func TestRunGate_MiseLocalConfigurationDefersVersions(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	ancestor := g.ws
	g.ws = filepath.Join(ancestor, "nested")
	if err := os.Mkdir(g.ws, 0o700); err != nil {
		t.Fatal(err)
	}
	g.requireLocalAllow("mise", "node --version")
	for _, relative := range []string{
		".mise/config.local.toml", "mise/config.local.toml",
		".config/mise.local.toml", ".config/mise/config.local.toml",
		".mise/conf.d", "mise/conf.d", ".config/mise/conf.d",
	} {
		t.Run(relative, func(t *testing.T) {
			entry := filepath.Join(ancestor, filepath.FromSlash(relative))
			if err := os.MkdirAll(filepath.Dir(entry), 0o700); err != nil {
				t.Fatal(err)
			}
			var err error
			if filepath.Base(entry) == "conf.d" {
				err = os.Mkdir(entry, 0o700)
			} else {
				err = os.WriteFile(entry, nil, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Remove(entry); err != nil {
					t.Error(err)
				}
			})
			g.requireJudged("mise", "node --version")
		})
	}
}
