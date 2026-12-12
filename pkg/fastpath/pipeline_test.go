package fastpath

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"jev-guard/pkg/config"
)

func TestReadOnlyPipelinesFastPath(t *testing.T) {
	ws, _ := inspectionWorkspace(t)
	t.Setenv("GREP_OPTIONS", "")
	t.Setenv("RIPGREP_CONFIG_PATH", "")
	requireTrustedCommands(t, ws, []string{
		"cat notes.txt | wc -l",
		"cat notes.txt|wc -l",
		"cat notes.txt | grep ordinary | wc -l",
		"git status --short | wc -l",
		"git log --oneline | head -n 20",
		"git log -p -- src/main.go | grep -c TODO",
		"ls -la | grep -i main",
		"cat notes.txt | grep \"ordinary text\"",
		"cat notes.txt | grep -e ordinary -e text",
		"cat notes.txt | grep -m 3 -A 2 -B1 -C 0 -ivcnowxFEq ordinary",
		"cat notes.txt | grep --regexp=ordinary --color=never",
		"cat notes.txt | rg -S -N -I ordinary", "cat notes.txt | rg --no-filename ordinary",
		"cat notes.txt | rg -iSN ordinary",
		"cat notes.txt | head -5 | tail -n +2",
		"cat notes.txt | wc -lwcmL",
		"cat notes.txt | uniq -f 1 -s 2 -w 3 -cdDui",
		"cat notes.txt | cut -d \" \" -f 2",
		"cat notes.txt | cut -dx -f1-3 -s --complement",
		"cat notes.txt | cut -c 1- --output-delimiter=x",
		"cat notes.txt | tr a-z A-Z",
		"cat notes.txt | tr -d 0-9",
		"cat notes.txt | tr -s \" \"",
		"cat notes.txt | sort | uniq | wc -l",
		"echo version=1 | grep version=",
		"uname -a | tr a-z A-Z",
	}, nil)
}

func TestPipelineSortOptions(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	commands := []string{
		"head -n 20 notes.txt | sort -r | uniq -c | sort -n",
		"cat notes.txt | sort -k 2 -t x -rnufVhsbc",
		"cat notes.txt | sort -k2n",
	}
	if runtime.GOOS == "windows" {
		requireTrustedCommands(t, ws, nil, commands)
	} else {
		requireTrustedCommands(t, ws, commands, nil)
	}
}

func TestPipelinesDeferUnlessEveryShellSplitsTheSameStages(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, nil, []string{
		// More than four stages, or an empty one.
		"cat notes.txt | sort | uniq | sort -n | head",
		"cat notes.txt || wc -l", "cat notes.txt | | wc -l", "| cat notes.txt", "cat notes.txt |", "cat notes.txt | ",
		// A quoted or escaped pipe is a stage boundary in only some shells.
		"cat notes.txt | grep 'a|b'", "cat notes.txt | grep \"a|b\"", `cat notes.txt | grep a\|b`, `cat notes.txt \| wc -l`,
		"cat notes.txt | grep ‘a|b’", "cat notes.txt | grep “a|b”",
		// Unbalanced quotes join stages in some shells.
		"cat notes.txt | grep \"a | wc -l", "cat notes.txt | grep 'a | wc -l",
		// Other control operators, redirections, substitutions, groups, comments and expansions.
		"cat notes.txt |& wc -l", "cat notes.txt | wc -l; uname", "cat notes.txt | wc -l && uname", "cat notes.txt | wc -l & uname",
		"cat notes.txt | wc -l > out.txt", "cat notes.txt | wc -l 2>&1", "cat notes.txt | wc -l < notes.txt",
		"cat notes.txt | grep $(whoami)", "cat notes.txt | grep `whoami`", "cat notes.txt | (wc -l)", "cat notes.txt | { wc -l; }",
		"cat notes.txt | wc -l # note", "cat notes.txt | wc -l\nuname", "cat notes.txt | wc -l\r\nuname",
		"cat notes.txt | grep $HOME", "cat notes.txt | grep %PATH%", "cat notes.txt | grep !x", "cat notes.txt | grep a^b",
		"cat notes.txt | grep @args", "cat notes.txt | wc @args", "cat notes.txt |\vwc -l", "cat notes.txt | wc\f-l",
		// Non-ASCII spaces separate words only in PowerShell.
		"cat notes.txt | wc -l", "cat notes.txt | wc -l",
	})
}

func TestPipelineProducerMustBeBuiltInTrustedCommand(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	cfg := config.DefaultConfig()
	cfg.TrustedCommands = append(cfg.TrustedCommands, "make lint", "cat notes.txt")
	linkOrSkip(t, filepath.Join(ws, "..", "outside", "notes.txt"), filepath.Join(ws, "linked"))
	filter := NewFilter(nil, cfg)
	for _, command := range []string{"make lint", "cat notes.txt --flag"} {
		assertTrustedAllow(t, filter, command, shellCall(ws, command))
	}
	for _, command := range []string{
		"make lint | wc -l", "cat notes.txt --flag | wc -l", "wc -l | wc -l", "grep x | wc -l",
		"curl https://example.invalid/x | wc -l", "cat linked | wc -l", "cat | wc -l", "cat *.txt | wc -l",
		"cat notes.txt -f | wc -l", "tail -f notes.txt | grep x", "git log --ext-diff | head", "git -C .. log | head",
	} {
		assertDeferred(t, filter, command, shellCall(ws, command))
	}

	withoutCat := config.DefaultConfig()
	withoutCat.TrustedCommands = nil
	for _, trusted := range config.DefaultTrustedCommands() {
		if trusted != "cat" {
			withoutCat.TrustedCommands = append(withoutCat.TrustedCommands, trusted)
		}
	}
	command := "cat notes.txt | wc -l"
	assertDeferred(t, NewFilter(nil, withoutCat), command, shellCall(ws, command))
}

func TestPipelineFiltersReadOnlyStdin(t *testing.T) {
	t.Parallel()
	ws, _ := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(ws, "..", "outside", "notes.txt"), filepath.Join(ws, "linked"))
	var deferred []string
	for _, stage := range []string{
		// Only listed filters, never a file operand.
		"tee out.txt", "xargs rm", "sh", "bash -c id", "awk 1", "sed -n 1p", "less", "python3", "cat", "Sort", "/usr/bin/wc", "wc.exe",
		"head notes.txt", "head -n 5 linked", "tail linked", "wc -l notes.txt", "sort notes.txt", "uniq in.txt out.txt",
		"cut -f 1 notes.txt", "tr a b notes.txt", "tr", "grep", "grep x notes.txt", "grep -e x notes.txt", "rg x linked",
		"grep x -", "wc -", "sort -", "grep -- -x",
		// Writing, file-reading and recursive options.
		"sort -o out.txt", "sort --output=out.txt", "sort -ro out.txt", "sort --compress-program=sh", "sort --files0-from=list",
		"sort -T dir", "sort --temporary-directory=dir", "sort --random-source=linked", "sort -S 1G", "sort --key=1",
		"tail -f", "tail --follow", "tail -F", "tail --pid=1", "tail -s 1", "wc --files0-from=list",
		"grep -f patterns.txt", "grep --file=patterns.txt", "grep -r x", "grep -R x", "grep --recursive x", "grep -d recurse x",
		"grep --directories=recurse x", "grep -h x", "grep -E x -r", "grep x -r", "grep -ri x",
		"rg --pre sh x", "rg --pre=sh x", "rg --pre-glob=x x", "rg -z x", "rg --search-zip x", "rg --files", "rg --ignore-file=x x",
		"rg -h x", "rg -Ih x", "rg -g x x", "rg --glob=x x", "rg --iglob=x x", "rg -E utf8 x", "rg -L x", "rg --follow x",
		"uniq -c out", "tr -x a b", "tr a b c",
		// Values: typed, never a comma (PowerShell reads an array), quote or pattern.
		"cut -f 1,2", "cut -f1,2", "cut -d , -f 1", "cut -d, -f1", "sort -k 2,2", "sort -k2,2n", "sort -t , -k 2",
		"grep a,b", "grep -e a,b", "tr a,b c", "cut -f x", "cut -f -", "sort -k x", "uniq -f x", "grep -m x a", "grep -m -1 a",
		"head -n x", "cut -d xy -f 1", "cut -d \"\" -f 1",
		"grep *", "grep x*", "grep [a]", "grep a?", "tr [:upper:] x", "grep ~", "grep ~/x", "grep /etc/passwd", "grep ../x",
		"grep C:x", "grep a:b", "grep -e=x", "grep =x", "grep \"\"", "grep 'a b'",
		// PowerShell splits or binds these options differently from other shells.
		"grep -ex.txt", "grep -e:x", "grep -e\"a b\"", "grep --regexp=\"a b\"", "grep -m\"1\" x", "grep –r x", "grep —e x",
		"grep x -i", "wc -l -",
	} {
		deferred = append(deferred, "cat notes.txt | "+stage)
	}
	requireTrustedCommands(t, ws, nil, deferred)
}

func TestPipelineStagesCannotHideSensitivePaths(t *testing.T) {
	ws, _ := inspectionWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkOrSkip(t, filepath.Join(ws, ".env"), filepath.Join(ws, "settings"))
	gitDir := filepath.Join(ws, ".git")
	worktreeConfig := filepath.Join(gitDir, "worktrees", "feature", "config.worktree")
	writeTestFile(t, worktreeConfig)
	linkOrSkip(t, worktreeConfig, filepath.Join(ws, "worktree-settings"))
	if err := os.MkdirAll(gitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	filter := NewDefaultFilter()
	for _, command := range []string{
		"cat settings|wc -l", "cat settings | wc -l", "cat notes.txt settings|wc -l", "cat notes.txt|grep x|cat settings",
		"cat .env|wc -l", "cat notes.txt|grep .env", "cat worktree-settings | wc -l",
	} {
		assertSensitiveAsk(t, filter, command, shellCall(ws, command))
	}
	for _, command := range []string{
		"cat config|wc -l", "cat notes.txt|cat config", "cat config|wc -l; true",
		"cat ('config')", `cat ("config")`, "cat (config)", "Set-Content ('config') data",
	} {
		call := shellCall(ws, command)
		call.Cwd = gitDir
		assertSensitiveAsk(t, filter, command, call)
	}

	xdg := filepath.Join(ws, "xdg")
	if err := os.MkdirAll(filepath.Join(xdg, "git"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdg)
	xdgFilter := NewDefaultFilter()
	const read = "cat git/credentials"
	const pipeline = read + "|wc -l"
	for _, command := range []string{
		"cat git/config|wc -l", "cat notes.txt|" + read,
		pipeline + "; true", "true && " + pipeline, "true || " + pipeline, pipeline + "\n",
		"(" + pipeline + ")", "true;" + read + ";true",
		"cat ('git/credentials')", `cat ("git/credentials")`, "cat (git/credentials)",
		"Set-Content ('git/credentials') token",
	} {
		call := shellCall(ws, command)
		call.Cwd = xdg
		assertSensitiveAsk(t, xdgFilter, command, call)
	}
}
