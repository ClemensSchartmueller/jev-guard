package fastpath

import (
	"path/filepath"
	"testing"
)

// prefixed returns each args string appended to prefix and a space.
func prefixed(prefix string, args ...string) []string {
	commands := make([]string, len(args))
	for i, arg := range args {
		commands[i] = prefix + " " + arg
	}
	return commands
}

func TestGitLogTakesTypedHistoryOptions(t *testing.T) {
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, prefixed("git log",
		"-n 5", "-n5", "--max-count=5", "--max-count 5", "--format=oneline", "--pretty=fuller",
		"--format=short", "--format=medium", "--format=full", "--format=reference", "--format=raw",
		"--reverse", "--no-merges", "--merges", "--first-parent", "--since=2.weeks", "--after=2024-01-01",
		"--until=yesterday", "--before 2024-01-01", "--since 3.days --oneline", "-n 3 --reverse -- src",
	), prefixed("git log",
		"-n x", "-n -5", "--max-count=-1", "--max-count=", "--format=%h", "--format=format:x", "--pretty=tformat:x",
		"--format=custom", "--pretty oneline", "--format oneline", "--since=-1", "--since", "--since='2 weeks ago'",
		"--since=a,b", "--after=12:00", "--output=x", "--follow notes.txt", "-L 1,2:notes.txt",
	))
}

// Git takes the value of -U, --unified, --word-diff and --color only when attached; a
// separate word is a revision or path, so it is checked as an operand.
func TestGitDiffTakesWhitespaceContextAndColorOptions(t *testing.T) {
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "3"))
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "plain"))
	requireTrustedCommands(t, ws, prefixed("git diff",
		"-w", "--ignore-all-space", "-b", "--ignore-space-change", "-U5", "-U0", "-U", "--unified=5", "--word-diff",
		"--word-diff=plain", "--word-diff=color", "--word-diff=porcelain", "--word-diff=none", "--summary",
		"--color=never", "--color=auto", "--color=always", "--no-color", "--check", "-w -U1 --stat notes.txt",
		"--cached -b -- notes.txt",
	), prefixed("git diff",
		"-U 3", "--unified 3", "--word-diff plain", "-U-1", "-Ux", "--unified=", "--unified=x", "--word-diff=regex",
		"--word-diff-regex=.", "--color", "--color=sometimes", "--color-words", "--no-index notes.txt src/main.go",
		"notes.txt src/main.go", "-w notes.txt src/main.go", "--ext-diff", "--textconv", "--output=x", "-o x",
	))
}

func TestGitStatusTakesUntrackedFileModes(t *testing.T) {
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, prefixed("git status",
		"-u", "-uno", "-unormal", "-uall", "--untracked-files", "--untracked-files=no", "--untracked-files=normal",
		"--untracked-files=all", "--long", "-s -uno", "--long -- src",
	), prefixed("git status",
		"-ux", "-u=no", "--untracked-files=x", "--untracked-files=", "-uno,-x", "--ignored", "--column=always",
	))
}

func TestGitRevParseTakesReadOnlyQueries(t *testing.T) {
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	// --short takes its value only attached, so in "--short 8" the 8 is an operand.
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "8"))
	requireTrustedCommands(t, ws, prefixed("git rev-parse",
		"HEAD", "--abbrev-ref HEAD", "--short HEAD", "--short=8 HEAD", "--show-toplevel", "--show-prefix", "--show-cdup",
		"--is-inside-work-tree", "--is-bare-repository", "--git-dir", "--git-common-dir", "--verify HEAD", "-q --verify main",
		"--quiet --verify origin/main", "--symbolic HEAD", "--symbolic-full-name HEAD", "HEAD~1 main",
	), prefixed("git rev-parse",
		"--short 8 HEAD", "--short=x", "--abbrev-ref=strict HEAD", "--git-path config", "--resolve-git-dir .git",
		"--parseopt", "--sq-quote x", "--local-env-vars", "--path-format=absolute --git-dir", "--all", "--since=x",
		"HEAD:notes.txt", ":/fix", "-- notes.txt", "linked", "HEAD@{1}", "--git-dir=x",
	))
	// Flags before the subcommand change the repository, configuration or pager.
	requireTrustedCommands(t, ws, nil, []string{
		"git -C src rev-parse HEAD", "git -c core.pager=x rev-parse HEAD", "git --git-dir=x rev-parse HEAD",
		"git --work-tree=x rev-parse HEAD", "git --no-pager rev-parse HEAD", "git -p rev-parse HEAD",
		"git --exec-path=x rev-parse HEAD",
	})
}

func TestGitDescribeAndMergeBaseTakeRefOperands(t *testing.T) {
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	// --abbrev takes its value only attached, so in "--abbrev 4" the 4 is an operand.
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "4"))
	requireTrustedCommands(t, ws, append(prefixed("git describe",
		"", "--tags", "--all", "--long", "--abbrev=7", "--always", "--dirty", "--broken", "--exact-match HEAD", "--contains HEAD~2",
		"--first-parent", "--candidates=5", "--candidates 5", "--tags --abbrev=0 HEAD", "main origin/main",
	), prefixed("git merge-base",
		"HEAD main", "--is-ancestor HEAD main", "--fork-point origin/main", "--all HEAD main", "--octopus a b c", "--independent a b",
	)...), append(prefixed("git describe",
		"--abbrev 4", "--abbrev=x", "--candidates=x", "--dirty=x", "--broken=x", "--match=v*", "--exclude x", "linked", "-- HEAD",
	), prefixed("git merge-base",
		"linked HEAD", "--unknown", "-- HEAD main",
	)...))
}

func TestGitLsFilesListsContainedPathspecs(t *testing.T) {
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, outside, filepath.Join(ws, "elsewhere"))
	requireTrustedCommands(t, ws, prefixed("git ls-files",
		"", "-c", "--cached", "-m", "--modified", "-d", "--deleted", "-o", "--others", "-u", "--unmerged", "-s", "--stage",
		"--exclude-standard", "-z", "--error-unmatch notes.txt", "--full-name", "-co --exclude-standard", "-mz src", "-- src notes.txt",
	), prefixed("git ls-files",
		"--exclude-from=x", "--exclude-from x", "-X x", "-Xx", "--exclude-per-directory=.gitignore", "--exclude=*.o", "-x x",
		"-i", "--ignored", "--format=x", "--with-tree=HEAD", "--recurse-submodules", "-t", "-cX", "-co,-X,x", "elsewhere",
		"elsewhere/notes.txt", "../outside", "'*.go'", "src/*.go", ":(top)src", "-o=x", "--output=x",
	))
}

// git tag lists tags only without operands or after an explicit list flag; an operand
// alone creates a tag.
func TestGitTagOnlyLists(t *testing.T) {
	ws, _ := inspectionWorkspace(t)
	requireTrustedCommands(t, ws, prefixed("git tag",
		"", "-l", "--list", "-n", "-n5", "--sort=refname", "--sort=-creatordate", "--sort=taggerdate -n3",
		"-l v1.0", "--list release", "-n -l v1.0", "--sort=-version -l v2",
	), prefixed("git tag",
		"v1.0", "v1.0 HEAD", "-n 5", "-n5 v1.0", "--sort=refname v1.0", "v1.0 -l", "-l v1.0 v2.0", "-l 'v1.*'", "-l v1.*",
		"-a v1.0", "-d v1.0", "-f v1.0", "-m x v1.0", "-s v1.0", "-F notes.txt v1.0", "--sort refname", "--sort=",
		"--sort=version:refname", "--sort=*refname", "--sort=--x", "--sort=a,b", "--contains HEAD", "--points-at HEAD",
		"--format=x", "--column", "-l -- v1", "-l,v1.0,v2.0", "-ln", "-n-1",
	))
}

// git blame reads one working-tree file. Every positional word is checked as a path, since
// git also reads "<file> <rev>" and "-- <file> <rev>".
func TestGitBlameReadsOneContainedFile(t *testing.T) {
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	linkOrSkip(t, outside, filepath.Join(ws, "elsewhere"))
	// --abbrev takes its value only attached, so in "--abbrev 4" the 4 is a positional word.
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "4"))
	requireTrustedCommands(t, ws, prefixed("git blame",
		"notes.txt", "src/main.go", "-- notes.txt", "HEAD -- notes.txt", "HEAD~2 -- src/main.go", "-L 10,20 notes.txt",
		"-L10,20 notes.txt", "-L 5 notes.txt", "-L 10,20 -- notes.txt", "-n notes.txt",
		"--show-number notes.txt", "-e --show-email notes.txt", "-w -s notes.txt", "-f --show-name notes.txt", "-c notes.txt",
		"-l -t notes.txt", "--line-porcelain notes.txt", "--porcelain notes.txt", "--abbrev=8 notes.txt", "--date=short notes.txt",
		"--date iso notes.txt", "--date=iso-strict notes.txt", "--date=relative notes.txt", "--date=unix notes.txt",
		"--date=raw notes.txt",
	), prefixed("git blame",
		"", "--", "linked", "elsewhere/notes.txt", "../outside/notes.txt", "HEAD -- linked", "linked -- notes.txt",
		"notes.txt linked", "notes.txt src/main.go", "HEAD notes.txt", "notes.txt HEAD", "-- notes.txt HEAD", "a b -- notes.txt",
		"-- notes.txt src/main.go", "-- -L notes.txt", "-L 10,20 HEAD -- notes.txt", "-S revs.txt notes.txt",
		"--contents notes.txt notes.txt", "--contents=notes.txt notes.txt", "--ignore-revs-file revs.txt notes.txt",
		"--ignore-revs-file=revs.txt notes.txt", "--ignore-rev HEAD notes.txt", "-L :main notes.txt", "-L /x/,+2 notes.txt",
		"-L 1,+2 notes.txt", "-L 1,-2 notes.txt", "-L ,5 notes.txt", "-L 5, notes.txt", "-L1,2,3 notes.txt", "-L x notes.txt",
		"--abbrev 4 notes.txt", "--date=format:%Y notes.txt", "--date=local notes.txt", "--date notes.txt", "-C notes.txt",
		"-M notes.txt", "--reverse HEAD notes.txt", "-b notes.txt", "--root notes.txt", "--incremental notes.txt",
		"'*.txt'", "note?.txt", `notes\.txt`, "{notes,x}.txt", "-L 1,2 linked", "-L 1,2,linked notes.txt",
	))
}

func TestGitGlobalFlagsAndWritesStayDeferred(t *testing.T) {
	ws, _ := inspectionWorkspace(t)
	var deferred []string
	for _, subcommand := range []string{"status", "diff", "log", "show", "rev-parse HEAD", "describe", "ls-files", "merge-base a b", "tag", "blame notes.txt"} {
		for _, global := range []string{"-C src", "-c core.pager=less", "--git-dir=.git", "--work-tree=.", "--no-pager", "-P", "-p", "--paginate", "--exec-path=x", "--namespace=x", "--bare"} {
			deferred = append(deferred, "git "+global+" "+subcommand)
		}
	}
	deferred = append(deferred,
		"git config --list", "git config user.name", "git remote -v", "git diff -c", "git log -c", "git diff --output=x",
		"git log --ext-diff", "git show --textconv HEAD", "git tag -d v1", "git tag v1", "git branch topic",
		"git ls-files -o --exclude-from=x", "git blame --contents x notes.txt",
	)
	requireTrustedCommands(t, ws, nil, deferred)
}

// The bypass classes of the shell readings also apply to the new git commands.
func TestGitCommandsCheckEveryShellReading(t *testing.T) {
	ws, outside := inspectionWorkspace(t)
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "linked"))
	linkOrSkip(t, outside, filepath.Join(ws, "elsewhere"))
	linkOrSkip(t, filepath.Join(outside, "notes.txt"), filepath.Join(ws, "--"))
	requireTrustedCommands(t, ws, nil, []string{
		// PowerShell array elements.
		"git blame notes.txt,linked", "git blame 5,linked", "git blame -L 1,2,linked notes.txt", "git blame -- 5,linked",
		"git ls-files src,elsewhere", "git rev-parse HEAD,linked", "git describe HEAD,linked", "git merge-base a,linked",
		"git tag -l,linked", "git blame notes.txt,--contents,linked", "git ls-files notes.txt,-X,list.txt",
		"git rev-parse --short=7,--git-path,x", "git blame ‘a,b’",
		// Control characters PowerShell reads as word separators.
		"git blame notes.txt\vlinked", "git ls-files\f-X\flist.txt", "git tag\v-d\vv1",
		// Repeated separators, typographic dashes, comments and drive-relative paths.
		"git blame -- --", "git ls-files -- src --", "git blame –L 1,2 notes.txt", "git ls-files —X x",
		"git blame # notes.txt", "git ls-files #", "git blame D:notes.txt", "git ls-files C:src",
	})
}
