//go:build unix || windows

package auditlog_test

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"jev-guard/pkg/auditlog"
)

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func appendAll(t *testing.T, path string, maxBytes int64, entries ...string) {
	if maxBytes > 0 && !auditlog.RotationSupported {
		t.Skip("rotation unsupported")
	}
	t.Helper()
	for _, e := range entries {
		if err := auditlog.Append(path, []byte(e), maxBytes); err != nil {
			t.Fatalf("Append(%q): %v", e, err)
		}
	}
}

// An append that finds the log at or over the limit moves it to <log>.1 and
// writes its line to a fresh log; the next rotation replaces the older .1.
func TestAppendRotatesAtLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	// Each line is 6 bytes with its newline; the limit is reached after two.
	appendAll(t, path, 12, "line1", "line2")
	if got := readLines(t, path); strings.Join(got, ",") != "line1,line2" {
		t.Fatalf("log before the limit = %q", got)
	}

	appendAll(t, path, 12, "line3")
	if got := readLines(t, path+".1"); strings.Join(got, ",") != "line1,line2" {
		t.Fatalf(".1 after first rotation = %q", got)
	}
	if got := readLines(t, path); strings.Join(got, ",") != "line3" {
		t.Fatalf("log after first rotation = %q", got)
	}

	appendAll(t, path, 12, "line4", "line5")
	if got := readLines(t, path+".1"); strings.Join(got, ",") != "line3,line4" {
		t.Fatalf(".1 after second rotation = %q", got)
	}
	if got := readLines(t, path); strings.Join(got, ",") != "line5" {
		t.Fatalf("log after second rotation = %q", got)
	}
}

// A negative limit is the user config's "no limit": the log is never rotated.
func TestAppendWithNegativeLimitNeverRotates(t *testing.T) {
	for _, limit := range []int64{-1, math.MinInt64} {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		appendAll(t, path, limit, "line1", "line2", "line3", "line4")
		if got := readLines(t, path); len(got) != 4 {
			t.Fatalf("limit %d: log = %q, want all four lines", limit, got)
		}
		if _, err := os.Lstat(path + ".1"); !os.IsNotExist(err) {
			t.Fatalf("limit %d: .1 exists with no limit (err %v)", limit, err)
		}
	}
}

// requireRotateRefused appends one line to a full log whose rotation must be
// refused, and checks the line still reached the log and the error says why.
func requireRotateRefused(t *testing.T, path, want string) {
	t.Helper()
	err := auditlog.Append(path, []byte("line3"), 12)
	var rotateErr *auditlog.RotateError
	if !errors.As(err, &rotateErr) || !strings.Contains(err.Error(), want) {
		t.Fatalf("Append error = %v, want a RotateError mentioning %q", err, want)
	}
	if got := readLines(t, path); strings.Join(got, ",") != "line1,line2,line3" {
		t.Fatalf("log = %q, want the line written to the unrotated log", got)
	}
}

// A symbolic link at <log>.1 is neither followed nor replaced.
func TestAppendRefusesSymlinkAtRotatedPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".1"); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	appendAll(t, path, 12, "line1", "line2")

	requireRotateRefused(t, path, "symbolic link")
	if data, err := os.ReadFile(victim); err != nil || string(data) != "original\n" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
	if info, err := os.Lstat(path + ".1"); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf(".1 is no longer the planted link (err %v)", err)
	}
}

// A directory at <log>.1 makes the rename impossible; the line is still written.
func TestAppendRefusesDirectoryAtRotatedPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.Mkdir(path+".1", 0700); err != nil {
		t.Fatal(err)
	}
	appendAll(t, path, 12, "line1", "line2")
	requireRotateRefused(t, path, "not a regular file")
}

// A hard link at <log>.1 is refused like the log itself, and the file it
// shares is left untouched.
func TestAppendRefusesHardLinkAtRotatedPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	shared := filepath.Join(dir, "shared.txt")
	if err := os.WriteFile(shared, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(shared, path+".1"); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	appendAll(t, path, 12, "line1", "line2")

	requireRotateRefused(t, path, "hard link")
	if data, err := os.ReadFile(shared); err != nil || string(data) != "original\n" {
		t.Fatalf("linked file changed: %q, %v", data, err)
	}
}

// The rotation lock file is not followed either.
func TestAppendRefusesSymlinkedLockFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, auditlog.LockPath(path)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	appendAll(t, path, 12, "line1", "line2")

	requireRotateRefused(t, path, "lock")
	if data, err := os.ReadFile(victim); err != nil || string(data) != "original\n" {
		t.Fatalf("lock symlink target changed: %q, %v", data, err)
	}
}

// The rotated file and the lock file keep the log's 0600 mode.
func TestRotatedAndLockFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendAll(t, path, 12, "line1", "line2", "line3")
	for _, p := range []string{path, auditlog.RotatedPath(path), auditlog.LockPath(path)} {
		if info, err := os.Lstat(p); err != nil || info.Mode() != 0600 {
			t.Fatalf("%s mode = %v (err %v), want regular 0600", p, info.Mode(), err)
		}
	}
}

func TestUnsupportedRotationStillAppends(t *testing.T) {
	if auditlog.RotationSupported {
		t.Skip("requires unsupported rotation")
	}
	path := filepath.Join(t.TempDir(), "audit")
	if err := auditlog.Append(path, []byte("first"), 1); err != nil {
		t.Fatal(err)
	}
	var rotationErr *auditlog.RotateError
	if err := auditlog.Append(path, []byte("second"), 1); !errors.As(err, &rotationErr) {
		t.Fatalf("expected rotation warning, got %v", err)
	}
	if got := strings.Join(readLines(t, path), ","); got != "first,second" {
		t.Fatalf("entries = %q", got)
	}
}
