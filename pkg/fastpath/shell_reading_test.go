package fastpath

import (
	"os"
	"path/filepath"
	"testing"
)

// PowerShell reads an unquoted comma as an array separator and passes each element to a
// native program as its own argument, so every element must pass as an option or a
// contained operand.
func TestTrustedCommandsCheckEveryPowerShellArrayElement(t *testing.T) {
	t.Parallel()
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	requireTrustedCommands(t, ws, nil, []string{
		"cat notes.txt,linked", "cat ,linked", "head -n 5 notes.txt,linked", "tail -n 5 notes.txt,linked",
		"wc -l notes.txt,linked", "stat notes.txt,linked", "file notes.txt,linked",
		"git diff ,linked", "git log notes.txt,linked", "git show notes.txt,linked",
		"file notes.txt,-C,-m,magic", "file ,-C,-m,magic", "file notes.txt,'-C','-m',magic", "file notes.txt,-f,list.txt",
		"wc notes.txt,--files0-from=list.txt", "tail notes.txt,-f", "tail notes.txt,--follow",
		"git diff notes.txt,--ext-diff", "git show HEAD,--textconv", "cat notes.txt,", "cat ,",
	})
}

// PowerShell separates words at vertical tab and form feed too; other shells do not. Control
// characters other than tab never fast-path.
func TestTrustedCommandsDeferControlCharacters(t *testing.T) {
	t.Parallel()
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	deferred := []string{
		"cat notes.txt\vlinked", "head -n 5 notes.txt\flinked", "file notes.txt\v-C\v-m\vmagic",
		"wc notes.txt\f--files0-from=list.txt", "tail notes.txt\v-f", "git diff notes.txt\f--ext-diff",
		"git diff a\vlinked", "cat notes.txt\x00", "cat notes.txt\x1b", "cat notes.txt\x7f", "git status\v--short",
	}
	requireTrustedCommands(t, ws, []string{"cat -n\tnotes.txt", "git status --short\t-b"}, deferred)
}

// A BSD or POSIXLY_CORRECT getopt stops at the first operand and reads every later word as a
// file name, so words after an operand must also be contained.
func TestFileReadersContainWordsAfterTheFirstOperand(t *testing.T) {
	t.Parallel()
	ws, outside := inspectionWorkspace(t)
	for _, name := range []string{"5", "+5", "-n", "-l", "-L", "-i", "-20", "-p"} {
		linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, name))
	}
	requireTrustedCommands(t, ws, []string{
		"head -n 5 notes.txt", "cat -n notes.txt", "wc notes.txt -w", "head notes.txt -c 3", "git log --stat src",
	}, []string{
		"head notes.txt -n 5", "tail notes.txt -n +5", "head notes.txt -20", "cat notes.txt -n",
		"wc notes.txt -l", "stat notes.txt -L", "file notes.txt -i", "git log src -p",
	})
}

// D:name is relative to the current directory of drive D, not to the working directory.
func TestFileReadersDeferDriveRelativePaths(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, nil, []string{
		"cat D:secret.txt", "cat D:outside/notes.txt", "head -n 5 c:notes.txt", "cat C:", "git diff D:notes.txt",
		"ls D:", "ls D:src",
	})
}

// PowerShell takes an en dash, em dash or horizontal bar as a parameter prefix.
func TestTrustedCommandsDeferUnicodeDashOptions(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, nil, []string{
		"cat –Wait notes.txt", "cat —Wait notes.txt", "cat ―Wait notes.txt",
		"cat –Stream x notes.txt", "ls –Recurse", "git log –p", "head notes.txt —n 5",
	})
}

// An unquoted # starts a comment in POSIX shells and PowerShell, dropping the words after it.
func TestTrustedCommandsDeferComments(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, nil, []string{
		"cat # notes.txt", "head -n 5 # notes.txt", "tail -n 5 # notes.txt", "wc -l # notes.txt",
		"stat # notes.txt", "file # notes.txt", "git status #x", "cat notes.txt,#x",
	})
}

// PowerShell-only quoting (typographic quotes, doubled single quotes) keeps a comma inside
// one argument, so the whole word must be contained as well as each comma-separated piece.
func TestPowerShellQuotedCommaWordsStayContained(t *testing.T) {
	t.Parallel()
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "a,b"))
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "a'b,c"))
	requireTrustedCommands(t, ws, nil, []string{
		"cat ‘a,b’", "cat “a,b”", "head -n 5 ‘a,b’", "file ‘a,b’",
		"git diff ‘a,b’", "git log ‘a,b’", "git show ‘a,b’",
		"cat 'a''b,c'", "cat \"a,b\"‘’",
	})
}

// git reads every word after the first "--" as a path, a later "--" included.
func TestRepeatedSeparatorIsAnOperand(t *testing.T) {
	t.Parallel()
	plain, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, plain, []string{"git diff -- notes.txt", "git log -- src", "git show -- notes.txt"}, nil)
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "--"))
	requireTrustedCommands(t, ws, []string{"git log -- src"}, []string{
		"git diff -- --", "git log -- --", "git show -- --", "git diff notes.txt -- --",
	})
}

// With a directory named "--" holding a file, a second "--" adds a path git can compare.
func TestGitDiffCountsARepeatedSeparatorAsAPath(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	if err := os.MkdirAll(filepath.Join(ws, "--"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "--", ".env"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireTrustedCommands(t, ws, nil, []string{"git diff -- src --"})
}
