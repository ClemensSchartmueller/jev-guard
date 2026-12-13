//go:build unix || windows

package auditlog_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"jev-guard/pkg/auditlog"
)

func TestOpenRejectsMultipleLinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(dir, "alias.jsonl")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}

	for _, opener := range []struct {
		name string
		open func(string) (*os.File, error)
	}{
		{"OpenAppend", auditlog.OpenAppend},
		{"Inspect", func(path string) (*os.File, error) {
			_, err := auditlog.Inspect(path)
			return nil, err
		}},
	} {
		t.Run(opener.name, func(t *testing.T) {
			f, err := opener.open(path)
			if f != nil {
				f.Close()
				t.Error("opened a file with multiple links")
			}
			if err == nil || !strings.Contains(err.Error(), "exactly one hard link") {
				t.Errorf("expected a link count error, got %v", err)
			}
		})
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0644 {
			t.Errorf("rejected file mode changed to %04o", got)
		}
	}
}

func TestAppendPreservesCallerBuffer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit")
	buf := []byte("{}X")
	if err := auditlog.Append(path, buf[:2], -1); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "{}X" {
		t.Fatalf("caller buffer changed to %q", buf)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "{}\n" {
		t.Fatalf("log = %q, %v", got, err)
	}
}
