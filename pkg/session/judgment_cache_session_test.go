package session

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"jev-guard/internal/fsutil"
	"jev-guard/internal/testprofile"
)

func TestClearAllSessionsClearsJudgmentCache(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	cacheDir := GetJudgmentCacheDir()
	shard := filepath.Join(cacheDir, "ab")
	if err := os.MkdirAll(shard, 0700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(shard, strings.Repeat("a", 64)+".json")
	if err := os.WriteFile(entry, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	// ClearAllSessions must clear cached judgments even when sessions/ does not exist yet.
	if err := ClearAllSessions(); err != nil {
		t.Fatalf("ClearAllSessions failed: %v", err)
	}
	if _, err := os.Lstat(entry); !os.IsNotExist(err) {
		t.Fatalf("expected judgment cache entry to be removed, lstat err=%v", err)
	}
}

func TestIsJevguardPathProtectsJudgmentCacheDir(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	cacheFile := filepath.Join(GetJudgmentCacheDir(), "cd", strings.Repeat("c", 64)+".json")
	if !IsJevguardPath(cacheFile) {
		t.Fatalf("expected IsJevguardPath(%q) = true", cacheFile)
	}
}

// An explicit clear must not wait without bound for a stalled sweep holder.
func TestClearJudgmentCacheWithinReportsBusySweepLock(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	cacheDir := GetJudgmentCacheDir()
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	f, ok := fsutil.OpenNoFollowRegularFile(filepath.Join(cacheDir, JudgmentSweepStampName))
	if !ok {
		t.Fatal("open .sweep")
	}
	defer f.Close()
	if locked, err := fsutil.TryLockFile(f); !locked || err != nil {
		t.Fatalf("lock .sweep: locked=%t err=%v", locked, err)
	}
	defer fsutil.UnlockFile(f)

	done := make(chan error, 1)
	go func() {
		_, err := ClearJudgmentCacheWithin(50 * time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrJudgmentCacheBusy) {
			t.Fatalf("err = %v, want ErrJudgmentCacheBusy", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ClearJudgmentCacheWithin blocked on the .sweep lock")
	}
}

// ClearAllSessions must not report success when session files remain.
func TestClearAllSessionsReportsSessionRemovalFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX directory permissions enforced for the current user")
	}
	testprofile.UseStateDir(t, t.TempDir())
	sessionsDir := GetSessionsDir()
	if err := os.MkdirAll(sessionsDir, 0700); err != nil {
		t.Fatal(err)
	}
	sessionFile := filepath.Join(sessionsDir, "stuck.json")
	if err := os.WriteFile(sessionFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessionsDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessionsDir, 0700) })

	err := ClearAllSessions()
	if err == nil || !strings.Contains(err.Error(), "failed to clear session files") {
		t.Fatalf("ClearAllSessions error = %v, want a session file failure", err)
	}
	if _, statErr := os.Lstat(sessionFile); statErr != nil {
		t.Fatalf("session file unexpectedly removed: %v", statErr)
	}
}
