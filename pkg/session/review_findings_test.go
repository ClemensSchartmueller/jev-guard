package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func skipSymlinksOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}
}

// A symlinked session directory is refused before any marker, lock or state
// file is created through it, and the abort fallback does not claim success.
func TestWritesRefuseSymlinkedSessionDirectory(t *testing.T) {
	skipSymlinksOnWindows(t)
	setupTestJevguardDir(t)
	outside := t.TempDir()
	if err := os.MkdirAll(GetSessionsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, SessionDirPath("linked")); err != nil {
		t.Fatal(err)
	}
	err := SaveSession(&SessionState{SessionID: "linked", Prompt: "stop"})
	if err == nil || strings.Contains(err.Error(), "abort recorded") {
		t.Fatalf("SaveSession(stop) = %v; want a failure that records no abort", err)
	}
	if err := writeMarker(taintMarkerPath("linked"), markerRecord{}); err == nil {
		t.Fatal("writeMarker wrote through a symlinked session directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("files created through the link: %v", entries)
	}
}

// A symlink at the directory state path is unreadable state, never followed.
func TestDirectoryStateSymlinkIsUnreadable(t *testing.T) {
	skipSymlinksOnWindows(t)
	setupTestJevguardDir(t)
	target := filepath.Join(t.TempDir(), "state.json")
	data, _ := json.Marshal(SessionState{SessionID: "ls", Prompt: "outside", UpdatedAt: time.Now().UTC()})
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(SessionDirPath("ls"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, SessionFilePath("ls")); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadSession("ls"); err == nil {
		t.Fatalf("LoadSession followed a symlinked state file: %+v", got)
	}
	scan, err := ScanSessions()
	if err != nil || len(scan.Active) != 0 || len(scan.Unreadable) != 1 {
		t.Fatalf("scan = %+v, %v; want one unreadable session", scan, err)
	}
}

// clear-intent --all removes an empty directory at the state path and reports
// one it cannot remove, instead of reporting success while the gate holds.
func TestClearAllSessions_StatePathDirectory(t *testing.T) {
	setupTestJevguardDir(t)
	statePath := SessionFilePath("dirstate")
	if err := os.MkdirAll(statePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ClearAllSessions(); err != nil {
		t.Fatalf("ClearAllSessions: %v", err)
	}
	if exists(statePath) {
		t.Fatal("empty directory at the state path was left in place")
	}

	if err := os.MkdirAll(filepath.Join(statePath, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ClearAllSessions(); err == nil {
		t.Fatal("ClearAllSessions reported success with a non-empty state directory")
	}
	if !exists(filepath.Join(statePath, "child")) {
		t.Fatal("ClearAllSessions recursed into the state directory")
	}
}

// A flat session's directory state, promoted after the root listing, is
// cleared under the session lock together with the flat files.
func TestClearAllSessions_ClearsPromotedDirectoryState(t *testing.T) {
	setupTestJevguardDir(t)
	flatPath := writeFlatState(t, "promo", SessionState{SessionID: "promo", Aborted: true, UpdatedAt: time.Now().UTC()})
	// Stand in for a promotion that ran between the listing and the flat
	// removal: list first, then promote.
	entriesBefore, err := os.ReadDir(GetSessionsDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkTainted("promo", "WebFetch", time.Now()); err != nil {
		t.Fatal(err)
	}
	if exists(flatPath) {
		t.Fatal("MarkTainted did not promote the flat abort")
	}
	if got, err := LoadSession("promo"); err != nil || got == nil || !got.Aborted {
		t.Fatalf("promoted = %+v, %v; want aborted", got, err)
	}
	var flat []string
	for _, e := range entriesBefore {
		flat = append(flat, filepath.Join(GetSessionsDir(), e.Name()))
	}
	if errs := clearFlatSession(GetSessionsDir(), "promo", flat); len(errs) != 0 {
		t.Fatalf("clearFlatSession: %v", errs)
	}
	if got, err := LoadSession("promo"); err != nil || (got != nil && got.Aborted) {
		t.Fatalf("after clear = %+v, %v; want the promoted abort cleared", got, err)
	}
}

// A refused symlinked flat marker is reported under its session, once.
func TestScanSessions_SymlinkFlatMarkerJoinsItsSession(t *testing.T) {
	skipSymlinksOnWindows(t)
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "fl", Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "m")
	if err := os.WriteFile(target, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := flatStatePath("fl") + ".abort.e1"
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	scan, err := ScanSessions()
	if err != nil || len(scan.Active) != 0 || len(scan.Unreadable) != 1 {
		t.Fatalf("scan = %+v, %v; want one unreadable session", scan, err)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("symlinked marker touched: %v", err)
	}
}

// A non-directory at a session's directory path is reported by status and by
// clear-intent --all, since the gate holds that session.
func TestNonDirectoryAtSessionKey(t *testing.T) {
	setupTestJevguardDir(t)
	if err := os.MkdirAll(GetSessionsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	path := SessionDirPath("occupied")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession("occupied"); err == nil {
		t.Fatal("gate did not hold the occupied session")
	}
	scan, err := ScanSessions()
	if err != nil || len(scan.Unreadable) != 1 || scan.Unreadable[0].FileName != "occupied" {
		t.Fatalf("scan = %+v, %v; want occupied unreadable", scan, err)
	}
	if err := ClearAllSessions(); err == nil {
		t.Fatal("ClearAllSessions reported success with the collision in place")
	}
	if !exists(path) {
		t.Fatal("ClearAllSessions removed the colliding entry")
	}
}
