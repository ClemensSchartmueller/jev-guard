//go:build windows

package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// antigravityLaunch starts command the way Antigravity runs a hook on Windows:
// cmd /s /c "<command>", with that command line set verbatim rather than built
// from quoted arguments.
func antigravityLaunch(command string) *exec.Cmd {
	cmd := exec.Command("cmd")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd /s /c "` + command + `"`}
	return cmd
}

// TestAntigravityQuotedHookLaunch starts the double-quoted command init falls
// back to for an Antigravity hook when the path has spaces and no 8.3 short
// form, which TestHookLaunch misses on a volume that keeps short names.
func TestAntigravityQuotedHookLaunch(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("builds a stub binary")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	binDir := filepath.Join(root, "bin dir")
	for _, dir := range []string{home, binDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	exe := buildHookStub(t, binDir)
	quoted, err := quoteHookExecutableForOS("antigravity", exe, "windows", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(quoted, `"`) {
		t.Fatalf("expected a double-quoted path, got %s", quoted)
	}
	hook := managedHook{agent: "antigravity", exe: exe, quoted: quoted}.with(AntigravityHookFlag)
	cmd := antigravityLaunch(hook.shellCommand())
	cmd.Dir, cmd.Env = root, isolatedEnv(home, os.Getenv("PATH"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v\n%s", hook.shellCommand(), err, out.String())
	}
	want := fmt.Sprintf("jev-guard stub args=%q", []string{AntigravityHookFlag})
	if got := strings.TrimSpace(out.String()); got != want {
		t.Fatalf("cmd /s /c did not start jev-guard; output:\n%s", out.String())
	}
}
