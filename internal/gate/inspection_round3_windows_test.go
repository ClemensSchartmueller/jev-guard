package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGate_DriveRootedGitDiff(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	paths := make([]string, 0, 2)
	for _, name := range []string{"before", "after"} {
		fullPath := filepath.Join(g.ws, name)
		if err := os.Mkdir(fullPath, 0o700); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, driveRootedShellArg(fullPath))
	}
	g.requireJudged("drive-rooted", "git diff "+strings.Join(paths, " "))
	g.requireLocalAllow("drive-rooted", "git diff "+paths[0])
}

func TestRunGate_DriveRootedResolvedSensitiveFile(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	protected := filepath.Join(g.ws, "managed.txt")
	if err := os.WriteFile(protected, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.cfg.SensitiveFiles = append(g.cfg.SensitiveFiles, filepath.ToSlash(protected))
	code, out, judged := g.run("drive-rooted", "cat "+driveRootedShellArg(protected))
	if code != 2 || judged || !strings.Contains(out, "Access to sensitive file or credential pattern") {
		t.Errorf("want a local sensitive-file prompt, got exit %d, judged %t: %s", code, judged, out)
	}
}

func driveRootedShellArg(path string) string {
	arg := filepath.ToSlash(strings.TrimPrefix(path, filepath.VolumeName(path)))
	if strings.ContainsAny(arg, " \t") {
		return `"` + arg + `"`
	}
	return arg
}
