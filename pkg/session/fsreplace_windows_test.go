//go:build windows

package session

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// openShared opens path the way readSharedFile does and keeps it open.
func openShared(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := openSharedFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestReplaceFile_LongPaths(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120), strings.Repeat("e", 120))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "session.json")
	src := dst + ".tmp"
	if len(src) < 260 {
		t.Fatalf("fixture path too short to exceed MAX_PATH: %d", len(src))
	}
	if err := os.WriteFile(dst, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	reader := openShared(t, dst)
	if err := os.WriteFile(src, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(src, dst); err != nil {
		t.Fatalf("replaceFile on a long path: %v", err)
	}
	if got, err := readSharedFile(dst); err != nil || string(got) != "new" {
		t.Fatalf("readSharedFile(long dst) = %q, %v", got, err)
	}
	if old, err := io.ReadAll(reader); err != nil || string(old) != "old" {
		t.Fatalf("open reader read %q, %v", old, err)
	}
}

func TestReadSharedFile_DirectoryFailsWithoutRetry(t *testing.T) {
	t.Parallel()
	_, err := readSharedFile(t.TempDir())
	if err == nil {
		t.Fatal("readSharedFile(directory) succeeded")
	}
	if isTransientFSError(err) {
		t.Fatalf("readSharedFile(directory) = %v, a transient error that would be retried", err)
	}
}

func TestReplaceFile_SucceedsWhileSharedReaderHoldsTarget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dst := filepath.Join(dir, "s.json")
	src := filepath.Join(dir, "s.json.tmp")
	if err := os.WriteFile(dst, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	reader := openShared(t, dst)
	if err := os.WriteFile(src, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := replaceFile(src, dst); err != nil {
		t.Fatalf("replaceFile with an open shared reader: %v", err)
	}

	got, err := readSharedFile(dst)
	if err != nil || string(got) != "new" {
		t.Fatalf("readSharedFile(dst) = %q, %v; want \"new\"", got, err)
	}
	old, err := io.ReadAll(reader)
	if err != nil || string(old) != "old" {
		t.Fatalf("open reader read %q, %v; want the content it opened, \"old\"", old, err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source still exists after replace: %v", err)
	}
}

func TestReplaceFile_RelativeDestination(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	if err := os.WriteFile("a.tmp", []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile("a.tmp", "a.json"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "a.json")); err != nil || string(got) != "x" {
		t.Fatalf("a.json = %q, %v", got, err)
	}
}

func TestReplaceFile_MissingSourceIsNotExist(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	err := replaceFile(filepath.Join(dir, "missing"), filepath.Join(dir, "dst"))
	if !os.IsNotExist(err) {
		t.Fatalf("replaceFile(missing) = %v, want a not-exist error", err)
	}
}

func TestReadSharedFile_MissingIsNotExist(t *testing.T) {
	t.Parallel()
	_, err := readSharedFile(filepath.Join(t.TempDir(), "missing.json"))
	if !os.IsNotExist(err) {
		t.Fatalf("readSharedFile(missing) = %v, want a not-exist error", err)
	}
}

// A reader holding the session file open must not make SaveSession retry.
func TestSaveSession_DoesNotRetryWhileSharedReaderHoldsFile(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "r", Prompt: "one"}); err != nil {
		t.Fatal(err)
	}
	openShared(t, SessionFilePath("r"))
	oldSleep := retrySleep
	t.Cleanup(func() { retrySleep = oldSleep })
	retrySleep = func(d time.Duration) {
		t.Fatalf("SaveSession retried (slept %s) while a shared reader held the file", d)
	}

	if err := SaveSession(&SessionState{SessionID: "r", Prompt: "two"}); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSession("r")
	if err != nil || s == nil || s.Prompt != "two" {
		t.Fatalf("LoadSession = %+v, %v; want prompt \"two\"", s, err)
	}
}
