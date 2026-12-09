package gate

import "testing"

func TestRunGate_GitReadOnlyCommandsFastPath(t *testing.T) {
	g := newInspectionGate(t)
	for _, command := range []string{
		"git log -n 5 --format=oneline --no-merges", "git log --since=2.weeks --first-parent", "git diff -w -U5 --word-diff=plain",
		"git diff --color=never --check", "git status -uno --long", "git rev-parse --abbrev-ref HEAD", "git rev-parse --show-toplevel",
		"git describe --tags --abbrev=0", "git ls-files -co --exclude-standard", "git merge-base --is-ancestor HEAD main",
		"git tag", "git tag -l v1.0", "git tag -n3 --sort=-creatordate", "git blame -L 10,20 notes.txt", "git blame HEAD -- notes.txt",
		"git blame --date=short -w notes.txt",
	} {
		g.requireLocalAllow("git", command)
	}
	for _, command := range []string{
		"git blame linked", "git blame -L 1,2 notes.txt,linked", "git ls-files --exclude-from=notes.txt", "git ls-files -X notes.txt",
		"git blame -S notes.txt notes.txt", "git blame --contents notes.txt notes.txt", "git blame --ignore-revs-file notes.txt notes.txt",
		"git tag v9", "git tag -l v1 v2", "git -C . rev-parse HEAD", "git --no-pager log -n 5", "git diff --no-index notes.txt CLAUDE.md",
		"git describe --dirty=x", "git log --format=%h",
	} {
		g.requireJudged("git", command)
	}
}
