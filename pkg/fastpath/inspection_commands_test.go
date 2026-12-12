package fastpath

import (
	"os"
	"path/filepath"
	"testing"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

// inspectionWorkspace returns a resolved workspace holding notes.txt and src/main.go, and a
// directory outside it holding notes.txt.
func inspectionWorkspace(t *testing.T) (ws, outside string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, outside = filepath.Join(root, "workspace"), filepath.Join(root, "outside")
	for _, dir := range []string{filepath.Join(ws, "src"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(ws, "notes.txt"), filepath.Join(ws, "src", "main.go"), filepath.Join(outside, "notes.txt")} {
		if err := os.WriteFile(name, []byte("ordinary text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ws, outside
}

// linkOrSkip creates link -> target or skips the test where symlinks are unavailable.
func linkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func shellCall(ws, command string) *harness.NormalizedToolCall {
	return &harness.NormalizedToolCall{ToolName: "Bash", Command: command, Cwd: ws, WorkspaceRoots: []string{ws}}
}

func TestFileReaderOperandsMustStayInWorkspace(t *testing.T) {
	t.Parallel()
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	linkOrSkip(t, outside, filepath.Join(ws, "elsewhere"))
	filter := NewDefaultFilter()

	for _, command := range []string{"cat notes.txt", "cat src/main.go", "cat -n notes.txt src/main.go"} {
		assertTrustedAllow(t, filter, command, shellCall(ws, command))
	}
	for _, command := range []string{
		"cat linked", "cat notes.txt linked", "cat elsewhere/notes.txt", "cat ../outside/notes.txt",
		"head linked", "tail -n 1 linked", "wc -l linked", "stat linked", "file linked", "file -L elsewhere/notes.txt",
		"git diff linked", "git log linked", "git show linked", "git diff -- linked", "git log -- -n linked",
	} {
		assertDeferred(t, filter, command, shellCall(ws, command))
	}
}

func requireTrustedCommands(t *testing.T, ws string, allow, deferred []string) {
	t.Helper()
	filter := NewDefaultFilter()
	for _, command := range allow {
		assertTrustedAllow(t, filter, command, shellCall(ws, command))
	}
	for _, command := range deferred {
		assertDeferred(t, filter, command, shellCall(ws, command))
	}
}

// A case-sensitive file system can hold a program whose name differs from a built-in
// command only in case, such as libwww-perl's HTTP client HEAD beside head. A standalone
// command needs the built-in spelling exactly, as a pipeline producer does.
func TestBuiltInCommandsRequireExactProgramSpelling(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws,
		[]string{"head notes.txt", "cat notes.txt", "git status", "git log --oneline -5", "ls src"},
		[]string{
			"HEAD notes.txt", "Head -n 5 notes.txt", "CAT notes.txt", "Tail notes.txt", "WC -l notes.txt",
			"STAT notes.txt", "File notes.txt", "LS src", "Dir src", "PWD", "Echo ok", "WHOAMI", "Which git",
			"GIT status", "git STATUS", "Git Log --oneline", "NODE -v", "Npm --version", "Python3 -V",
			"Where.exe git",
		})
}

func TestHeadAndTailTakeTypedCounts(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	for _, program := range []string{"head", "tail"} {
		t.Run(program, func(t *testing.T) {
			var allow, deferred []string
			for _, args := range []string{
				"notes.txt", "-n 5 notes.txt", "-n5 notes.txt", "-n -5 notes.txt", "-n +5 notes.txt",
				"--lines=5 notes.txt", "--lines 5 notes.txt", "-c 10 notes.txt", "--bytes=+10 notes.txt",
				"-20 notes.txt", "-q notes.txt src/main.go", "--quiet notes.txt", "--silent notes.txt",
				"-v notes.txt", "--verbose notes.txt",
			} {
				allow = append(allow, program+" "+args)
			}
			for _, args := range []string{
				"", "-n 5", "-", "-n 5 -", "-n notes.txt", "-n x notes.txt", "-n 5x notes.txt", "-n 1K notes.txt",
				"-n=5 notes.txt", "--lines5 notes.txt", "--lines= notes.txt", "-n -q notes.txt", "-n5 -n",
				"-qv notes.txt", "-x notes.txt", "-- notes.txt",
			} {
				deferred = append(deferred, program+" "+args)
			}
			requireTrustedCommands(t, ws, allow, deferred)
		})
	}
	var follow []string
	for _, args := range []string{"-f", "-F", "--follow", "--follow=name", "--retry", "--pid=1", "--pid 1", "-s 1", "--sleep-interval=1"} {
		follow = append(follow, "tail "+args+" notes.txt")
	}
	requireTrustedCommands(t, ws, nil, follow)
}

func TestMetadataReadersAllowOnlySafeFlags(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, []string{
		"wc notes.txt", "wc -l notes.txt", "wc -lwc notes.txt src/main.go", "wc --lines --words --bytes --chars --max-line-length notes.txt",
		"wc -mL notes.txt", "stat notes.txt", "stat -L notes.txt", "stat --dereference -t notes.txt", "stat --terse -x notes.txt",
		"file notes.txt", "file -b -i notes.txt", "file --brief --mime notes.txt", "file --mime-type notes.txt",
		"file --mime-encoding -L notes.txt", "file --dereference notes.txt", "file -h --no-dereference notes.txt",
	}, []string{
		"wc", "wc -l", "wc -", "wc --files0-from=list.txt", "wc --files0-from list.txt notes.txt", "wc -lx notes.txt",
		"stat", "stat -c x notes.txt", "stat --format=x notes.txt", "stat --printf=x notes.txt", "stat -f notes.txt", "stat -Lt notes.txt",
		"file", "file -C", "file --compile notes.txt", "file -f list.txt", "file --files-from=list.txt", "file -m magic notes.txt",
		"file --magic-file=magic notes.txt", "file -z notes.txt", "file -Z notes.txt", "file -s notes.txt",
		"file --special-files notes.txt", "file -P bytes=1 notes.txt", "file -bi notes.txt",
	})
}

func TestFileReadersDeferShellPatternsAndEscapes(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	var deferred []string
	for _, program := range []string{"cat", "head", "tail", "wc", "stat", "file"} {
		for _, arg := range []string{"*.txt", "note?.txt", "[n]otes.txt", "'*.txt'", `"note?.txt"`, `notes\.txt`, `src\main.go`, "{notes,x}.txt"} {
			deferred = append(deferred, program+" "+arg)
		}
	}
	requireTrustedCommands(t, ws, nil, deferred)
}

func TestEnvironmentAndVersionChecksTakeNoOperands(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	versions := []string{
		"git --version", "git -v", "npm -v", "npm --version", "node --version", "node -v", "python3 --version",
		"python3 -V", "python -V", "python --version",
	}
	deferred := []string{
		"uname notes.txt", "uname -a notes.txt", "uname -x", "uname --kernel-name", "uname -as -",
		"python -v", "python3 -v", "PYTHON -v", "git -V",
		// rustup reads toolchain files from the working directory before it runs cargo or rustc.
		"cargo --version", "cargo -V", "rustc --version", "rustc -V",
		// The go command can switch to, and download, the toolchain go.mod or go.work names.
		"go version", "GO VERSION", "go version -m notes.txt",
	}
	for _, command := range versions {
		deferred = append(deferred, command+" notes.txt", command+" -q", command+" --")
	}
	requireTrustedCommands(t, ws, append([]string{
		"uname", "uname -a", "uname --all", "uname -s -n -r -v -m -p -i -o", "uname -snrvmpio",
	}, versions...), append(deferred, "PYTHON -V", "Git --version", "UNAME -a"))
}

func TestTypedOptionValuesRejectShellSyntax(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	var deferred []string
	for _, value := range []string{"5%", "%N%", "5>x", "5<x", "5;x", "5&x", "5|x", "$N", "$(n)", "`n`", "(5)", "{5}", "5\nx", "5\rx", "!N!", "5^"} {
		deferred = append(deferred, "head -n "+value+" notes.txt", "head --lines="+value+" notes.txt", "tail -n"+value+" notes.txt")
	}
	deferred = append(deferred,
		"head -n 5 @args notes.txt", "cat @args", "wc -l notes.txt; uname", "cat notes.txt && uname", "cat notes.txt | sh",
		"cat notes.txt > copy.txt", "uname\nuname",
		"git -C src --version", "git -c core.pager=x -v", "git --no-pager --version", "git --git-dir=x -v",
		"git --work-tree=src --version", "git -C src log", "git --no-pager diff",
	)
	requireTrustedCommands(t, ws, nil, deferred)
}

// Version managers pick the program a version query runs from files in the working
// directory or its ancestors, so these queries defer when such a file exists there.
func TestVersionQueriesDeferUnderVersionManagerFiles(t *testing.T) {
	t.Parallel()
	queries := []string{
		"node -v", "node --version", "npm -v", "npm --version",
		"python --version", "python -V", "python3 --version", "python3 -V",
	}
	for _, name := range []string{
		".tool-versions", ".python-version", ".node-version", ".nvmrc", ".go-version", "rust-toolchain",
		"rust-toolchain.toml", "package.json", ".prototools", ".vfox.toml",
		"mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml", ".rtx.toml", ".rtx.local.toml",
		".mise/config.toml", "mise/config.toml", ".config/mise.toml", ".config/mise/config.toml",
	} {
		t.Run(name, func(t *testing.T) {
			for _, where := range []string{"src", ".", ".."} {
				ws, _ := inspectionWorkspace(t)
				file := filepath.Join(ws, where, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				cwd := filepath.Join(ws, "src")
				filter := NewDefaultFilter()
				for _, command := range queries {
					call := shellCall(ws, command)
					call.Cwd = cwd
					assertDeferred(t, filter, command+" under "+where+"/"+name, call)
				}
				// Other built-ins do not run a managed program.
				for _, command := range []string{"git --version", "cat main.go"} {
					call := shellCall(ws, command)
					call.Cwd = cwd
					assertTrustedAllow(t, filter, command+" under "+where+"/"+name, call)
				}
			}
		})
	}
	t.Run("directory entry", func(t *testing.T) {
		ws, _ := inspectionWorkspace(t)
		if err := os.Mkdir(filepath.Join(ws, ".nvmrc"), 0o700); err != nil {
			t.Fatal(err)
		}
		requireTrustedCommands(t, ws, nil, []string{"node -v"})
	})
	t.Run("selector above symlink to working directory", func(t *testing.T) {
		ws, _ := inspectionWorkspace(t)
		alias := filepath.Join(ws, "linked")
		linkOrSkip(t, t.TempDir(), alias)
		if err := os.WriteFile(filepath.Join(ws, ".tool-versions"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		requireTrustedCommands(t, alias, nil, []string{"node -v"})
	})
	t.Run("dangling symlink", func(t *testing.T) {
		ws, _ := inspectionWorkspace(t)
		linkOrSkip(t, filepath.Join(ws, "missing"), filepath.Join(ws, ".python-version"))
		requireTrustedCommands(t, ws, nil, []string{"python3 -V"})
	})
	t.Run("no working directory", func(t *testing.T) {
		ws, _ := inspectionWorkspace(t)
		call := shellCall(ws, "node -v")
		call.Cwd = ""
		assertDeferred(t, NewDefaultFilter(), "node -v without cwd", call)
	})
}

// go version is no longer built in. A user config written by an earlier release lists the
// old defaults, so the entry must not turn into a prefix that admits any arguments.
func TestRetiredBuiltInPrefixesDeferEvenWhenConfigured(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	cfg := config.DefaultConfig()
	cfg.TrustedCommands = append(cfg.TrustedCommands, "go version", "Go Version")
	filter := NewFilter(nil, cfg)
	for _, command := range []string{"go version", "GO VERSION", "go version -m notes.txt", "go version notes.txt"} {
		assertDeferred(t, filter, command, shellCall(ws, command))
	}
}

// The version manager lookup resolves the working directory within the evaluation's work
// budget; a lookup the budget cannot cover counts as a version manager file found.
func TestVersionQueriesDeferWhenTheWorkBudgetIsSpent(t *testing.T) {
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	filter := NewFilter(&mockBoundaryChecker{contained: true}, nil)
	call := &harness.NormalizedToolCall{ToolName: "run_command", Command: "node -v", Cwd: cwd}
	assertTrustedAllow(t, filter, "node -v with a full budget", call)
	defer boundary.SetWorkBudgetForTesting(1)()
	assertDeferred(t, filter, "node -v with a spent budget", call)
}
