//go:build linux || darwin

package session

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestScanSessionsSkipsNonRegularMarkers(t *testing.T) {
	setupTestJevguardDir(t)
	dir := SessionDirPath("pipes")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "abort.event"), flatStatePath("pipes") + ".taint.event"} {
		if err := syscall.Mkfifo(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Fail before a regression can block opening a pipe.
	orig := readFileFunc
	t.Cleanup(func() { readFileFunc = orig })
	readFileFunc = func(path string) ([]byte, error) {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeNamedPipe != 0 {
			t.Fatalf("attempted to read pipe %s", path)
		}
		return orig(path)
	}
	scan, err := ScanSessions()
	if err != nil || len(scan.Active) != 0 || len(scan.Unreadable) != 0 {
		t.Fatalf("scan = %+v, %v", scan, err)
	}
}
