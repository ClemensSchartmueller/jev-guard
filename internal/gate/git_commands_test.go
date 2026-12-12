package gate

import (
	"strings"
	"testing"
)

func TestRunGate_GitReadOnlyCommandsFastPath(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	for _, command := range []string{
		"git log -n 5 --format=oneline --no-merges", "git log --since=2.weeks --first-parent", "git diff -w -U5 --word-diff=plain",
		"git diff --color=never --check", "git status -uno --long", "git rev-parse --abbrev-ref HEAD", "git rev-parse --show-toplevel",
		"git describe --tags --abbrev=0", "git ls-files -co --exclude-standard", "git merge-base --is-ancestor HEAD main",
		"git tag", "git tag -l v1.0", "git tag -n3 --sort=-creatordate", "git blame HEAD -- notes.txt",
		"git blame --date=short -w notes.txt",
	} {
		g.requireLocalAllow("git", command)
	}
	for _, command := range []string{
		"git blame linked", "git blame -L 10,20 notes.txt", "git ls-files --exclude-from=notes.txt", "git ls-files -X notes.txt",
		"git blame -S notes.txt notes.txt", "git blame --contents notes.txt notes.txt", "git blame --ignore-revs-file notes.txt notes.txt",
		"git tag v9", "git tag -l v1 v2", "git -C . rev-parse HEAD", "git --no-pager log -n 5", "git diff --no-index notes.txt CLAUDE.md",
		"git diff -U notes.txt CLAUDE.md", "git describe --dirty", "git describe --broken", "git log --format=%h",
		`git ls-files -- "a,b.txt"`, "git blame -- caf\u00e9.txt",
	} {
		g.requireJudged("git", command)
	}
}

func TestRunGate_GitBlameChecksSensitiveFile(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	code, output, judged := g.run("git", "git blame HEAD -- .env")
	if code != 2 || judged || !strings.Contains(output, "sensitive file") {
		t.Errorf("want a local sensitive-file hold, got exit %d, judged %t: %s", code, judged, output)
	}
}
