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

// Inspect refuses what Append's open refuses, and changes nothing: a missing
// file is not created and loose permissions are reported, not restricted.
func TestInspectIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.jsonl")
	if state, err := auditlog.Inspect(missing); err != nil || state.Exists {
		t.Fatalf("missing file: state %+v, err %v", state, err)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("Inspect created %s (err %v)", missing, err)
	}

	if _, err := auditlog.Inspect(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory: expected a regular-file error, got %v", err)
	}

	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte("entry\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
	}
	state, err := auditlog.Inspect(path)
	if err != nil || !state.Exists || state.Size != 6 {
		t.Fatalf("regular file: state %+v, err %v", state, err)
	}
	if runtime.GOOS != "windows" {
		if state.LooseMode != 0644 {
			t.Fatalf("LooseMode = %#o, want 0644", state.LooseMode)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("Inspect changed the mode: %v (err %v)", info.Mode().Perm(), err)
		}
	}

	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(path, link); err == nil {
		if _, err := auditlog.Inspect(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("symlink: expected a link error, got %v", err)
		}
	}

	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0); err == nil {
		f.Close()
		t.Skip("current user can write read-only files")
	}
	if _, err := auditlog.Inspect(path); err == nil {
		t.Fatal("read-only file: expected an error")
	}
}

func TestCheckDir(t *testing.T) {
	dir := t.TempDir()
	var want error
	if runtime.GOOS == "windows" {
		want = auditlog.ErrCreateUnverified
	}
	if err := auditlog.CheckDir(dir); err != want {
		t.Fatalf("writable directory: %v", err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := auditlog.CheckDir(file); err == nil {
		t.Fatal("a file passed as a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("CheckDir created files: %v (err %v)", entries, err)
	}
}
