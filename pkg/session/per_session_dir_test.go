package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"
)

func TestPerSessionDirLayoutAndModes(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "alpha", TurnID: 1, Prompt: "run tests"}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	sessDir := SessionDirPath("alpha")
	statePath := SessionFilePath("alpha")
	lockPath := sessionLockPath("alpha")

	if filepath.Base(sessDir) != "alpha" {
		t.Fatalf("SessionDirPath = %q, want base alpha", sessDir)
	}
	if statePath != filepath.Join(sessDir, "state.json") {
		t.Fatalf("SessionFilePath = %q, want %q", statePath, filepath.Join(sessDir, "state.json"))
	}
	if lockPath != filepath.Join(sessDir, "session.lock") {
		t.Fatalf("sessionLockPath = %q, want %q", lockPath, filepath.Join(sessDir, "session.lock"))
	}

	dirInfo, err := os.Lstat(sessDir)
	if err != nil || !dirInfo.IsDir() {
		t.Fatalf("session dir missing or not a dir: %v", err)
	}
	stateInfo, err := os.Lstat(statePath)
	if err != nil || !stateInfo.Mode().IsRegular() {
		t.Fatalf("state.json missing or not regular: %v", err)
	}
	lockInfo, err := os.Lstat(lockPath)
	if err != nil || !lockInfo.Mode().IsRegular() {
		t.Fatalf("session.lock missing or not regular: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := dirInfo.Mode().Perm(); perm != 0700 {
			t.Errorf("session dir mode = %o, want 0700", perm)
		}
		if perm := stateInfo.Mode().Perm(); perm != 0600 {
			t.Errorf("state.json mode = %o, want 0600", perm)
		}
		if perm := lockInfo.Mode().Perm(); perm != 0600 {
			t.Errorf("session.lock mode = %o, want 0600", perm)
		}
	}
}

func TestMarkersFor_RejectsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}
	t.Run("symlink session directory", func(t *testing.T) {
		setupTestJevguardDir(t)
		outside := t.TempDir()
		if err := os.MkdirAll(GetSessionsDir(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, SessionDirPath("symdir")); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSession("symdir"); err == nil {
			t.Fatal("LoadSession must fail closed on a symlink session directory")
		}
		scan, err := ScanSessions()
		if err != nil {
			t.Fatalf("ScanSessions: %v", err)
		}
		if len(scan.Unreadable) != 1 || scan.Unreadable[0].FileName != "symdir" {
			t.Fatalf("ScanSessions Unreadable = %+v, want [symdir]", scan.Unreadable)
		}
	})

	t.Run("symlink marker file", func(t *testing.T) {
		setupTestJevguardDir(t)
		outside := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(outside, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		sessDir := SessionDirPath("symmarker")
		if err := os.MkdirAll(sessDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(sessDir, "taint.evil")); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSession("symmarker"); err == nil {
			t.Fatal("LoadSession must fail closed on a symlink marker file")
		}
	})

	t.Run("sweep and clear do not follow symlinked session dir", func(t *testing.T) {
		setupTestJevguardDir(t)
		outside := t.TempDir()
		precious := filepath.Join(outside, "state.json")
		writeAged(t, precious, []byte(`{"session_id":"x","updated_at":"2020-01-01T00:00:00Z"}`), ancient)
		if err := os.MkdirAll(GetSessionsDir(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, SessionDirPath("link")); err != nil {
			t.Fatal(err)
		}
		Sweep()
		if !exists(precious) {
			t.Fatal("Sweep followed symlink outside sessions directory")
		}
		// The gate fails closed on the link, so clearing reports it.
		if err := ClearAllSessions(); err == nil {
			t.Fatal("ClearAllSessions reported success with a symlinked session directory left in place")
		}
		if !exists(precious) {
			t.Fatal("ClearAllSessions followed symlink outside sessions directory")
		}
	})
}

func TestSweep_RemovesEmptySessionDirectories(t *testing.T) {
	setupTestJevguardDir(t)

	// 1. Abandoned session with lock and stale marker: lock, marker, and directory are all removed.
	goneDir := SessionDirPath("gone")
	writeAged(t, sessionLockPath("gone"), nil, ancient)
	writeAged(t, filepath.Join(goneDir, "taint.old1"), []byte(`{"session_id":"gone"}`), ancient)

	// 2. Pre-existing empty session directory (e.g. left after crash): removed without creating a lock.
	emptyDir := SessionDirPath("orphan")
	if err := os.MkdirAll(emptyDir, 0700); err != nil {
		t.Fatal(err)
	}

	Sweep()

	if exists(goneDir) {
		t.Errorf("abandoned session directory %s was not removed", goneDir)
	}
	if exists(emptyDir) {
		t.Errorf("empty session directory %s was not removed", emptyDir)
	}
}

func TestSweep_KeepsSessionDirWhenLockRemovalNotConfirmed(t *testing.T) {
	setupTestJevguardDir(t)
	sessDir := SessionDirPath("sticky")
	lockPath := sessionLockPath("sticky")
	writeAged(t, lockPath, nil, ancient)

	// Simulate Windows, where the lock file can remain after release (an
	// open handle): classification sees the real lock file, and only the
	// post-release removal check is told it is still there.
	oldLstat := sweepLstat
	reached := false
	sweepLstat = func(p string) (os.FileInfo, error) {
		info, err := oldLstat(p)
		if p == lockPath && os.IsNotExist(err) {
			reached = true
			return oldLstat(sessDir)
		}
		return info, err
	}
	t.Cleanup(func() { sweepLstat = oldLstat })

	Sweep()

	if !reached {
		t.Fatal("sweep never checked the released lock file's removal")
	}
	if !exists(sessDir) {
		t.Fatal("session directory removed even though lock removal was not confirmed")
	}
}

func TestUpgradeCompatibility_ScanClearAndSweepMixedLayout(t *testing.T) {
	t.Run("ScanSessions reports new dirs and legacy flat files", func(t *testing.T) {
		setupTestJevguardDir(t)
		dir := GetSessionsDir()
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}

		// New per-session directory: active session.
		if err := SaveSession(&SessionState{SessionID: "new-active", Prompt: "hello", UpdatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		// New per-session directory: marker-only session.
		if err := writeMarker(abortMarkerPath("new-marker"), markerRecord{SessionID: "new-marker"}); err != nil {
			t.Fatal(err)
		}
		// Legacy flat active session file.
		legacyData, _ := json.Marshal(SessionState{SessionID: "old-active", Prompt: "legacy prompt", UpdatedAt: time.Now().UTC()})
		if err := os.WriteFile(filepath.Join(dir, "old-active.json"), legacyData, 0600); err != nil {
			t.Fatal(err)
		}
		// Legacy flat marker-only session.
		if err := os.WriteFile(filepath.Join(dir, "old-marker.json.abort.1"), []byte(`{"session_id":"old-marker"}`), 0600); err != nil {
			t.Fatal(err)
		}
		// Legacy flat unreadable session file.
		if err := os.WriteFile(filepath.Join(dir, "old-bad.json"), []byte("{corrupt"), 0600); err != nil {
			t.Fatal(err)
		}

		scan, err := ScanSessions()
		if err != nil {
			t.Fatalf("ScanSessions: %v", err)
		}
		var activeIDs []string
		for _, s := range scan.Active {
			activeIDs = append(activeIDs, s.SessionID)
		}
		sort.Strings(activeIDs)
		wantActive := []string{"new-active", "new-marker", "old-active", "old-marker"}
		if len(activeIDs) != len(wantActive) {
			t.Fatalf("active = %v, want %v", activeIDs, wantActive)
		}
		for i := range wantActive {
			if activeIDs[i] != wantActive[i] {
				t.Fatalf("active = %v, want %v", activeIDs, wantActive)
			}
		}
		if len(scan.Unreadable) != 1 || scan.Unreadable[0].FileName != "old-bad.json" {
			t.Fatalf("unreadable = %+v, want [old-bad.json]", scan.Unreadable)
		}
	})

	t.Run("ClearAllSessions cleans both new dirs and flat files without unlinking lock files", func(t *testing.T) {
		setupTestJevguardDir(t)
		dir := GetSessionsDir()
		if err := SaveSession(&SessionState{SessionID: "new-s", Prompt: "work"}); err != nil {
			t.Fatal(err)
		}
		if err := writeMarker(taintMarkerPath("new-s"), markerRecord{SessionID: "new-s"}); err != nil {
			t.Fatal(err)
		}
		flatRemovable := []string{
			filepath.Join(dir, "old.json"),
			filepath.Join(dir, "old.json.taint.1"),
			filepath.Join(dir, "old.json.abort.2"),
			filepath.Join(dir, "old.json.tmp.999"),
		}
		flatLock := filepath.Join(dir, "old.json.lock")
		for _, p := range append(flatRemovable, flatLock) {
			if err := os.WriteFile(p, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}

		if err := ClearAllSessions(); err != nil {
			t.Fatalf("ClearAllSessions: %v", err)
		}
		if got, err := LoadSession("new-s"); err != nil || got != nil {
			t.Fatalf("new session survived ClearAllSessions: %+v, %v", got, err)
		}
		for _, p := range flatRemovable {
			if exists(p) {
				t.Errorf("flat file survived ClearAllSessions: %s", p)
			}
		}
		if !exists(flatLock) {
			t.Errorf("ClearAllSessions unlinked flat lock file %s without holding its lock", flatLock)
		}
	})

	t.Run("Sweep cleans both new dirs and legacy flat files", func(t *testing.T) {
		setupTestJevguardDir(t)
		dir := GetSessionsDir()

		// Abandoned per-session directory.
		newDir := SessionDirPath("new-old")
		writeAged(t, sessionLockPath("new-old"), nil, ancient)
		writeAged(t, filepath.Join(newDir, "taint.1"), nil, ancient)

		// Abandoned legacy flat files.
		legacyState, _ := json.Marshal(SessionState{SessionID: "flat-old", Aborted: true, UpdatedAt: time.Now().Add(-ancient)})
		legacyFiles := []string{
			filepath.Join(dir, "flat-old.json"),
			filepath.Join(dir, "flat-old.json.lock"),
			filepath.Join(dir, "flat-old.json.taint.1"),
			filepath.Join(dir, "flat-old.json.abort.2"),
		}
		writeAged(t, legacyFiles[0], legacyState, ancient)
		for _, p := range legacyFiles[1:] {
			writeAged(t, p, nil, ancient)
		}

		if n := Sweep(); n != 2 {
			t.Fatalf("Sweep visited %d sessions, want 2", n)
		}
		if exists(newDir) {
			t.Errorf("abandoned per-session directory survived Sweep: %s", newDir)
		}
		for _, p := range legacyFiles {
			if exists(p) {
				t.Errorf("legacy flat file survived Sweep: %s", p)
			}
		}
	})
}
