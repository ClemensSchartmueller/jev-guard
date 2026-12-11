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

// writeLegacyState writes a flat session file as releases before per-session
// directories stored it (<sessions>/<key>.json).
func writeLegacyState(t *testing.T, sessionID string, state SessionState) string {
	t.Helper()
	dir := GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, SafeSessionDirName(sessionID)+".json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeLegacyMarker writes a flat marker (<sessions>/<key>.json.<kind>.<id>).
func writeLegacyMarker(t *testing.T, sessionID, kind, id string, rec markerRecord) string {
	t.Helper()
	dir := GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(rec)
	path := filepath.Join(dir, SafeSessionDirName(sessionID)+".json."+kind+"."+id)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadSession_KeepsLegacyFlatSignals(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name        string
		id          string
		setup       func(t *testing.T, id string)
		wantAborted bool
		wantTainted bool
		wantPrompt  string
	}{
		{
			name: "aborted state file",
			id:   "legacy-abort",
			setup: func(t *testing.T, id string) {
				writeLegacyState(t, id, SessionState{SessionID: id, Aborted: true, UpdatedAt: now})
			},
			wantAborted: true,
		},
		{
			name: "abort marker only",
			id:   "legacy-abort-marker",
			setup: func(t *testing.T, id string) {
				writeLegacyMarker(t, id, abortMarkerKind, "e1", markerRecord{SessionID: id})
			},
			wantAborted: true,
		},
		{
			name: "taint marker beside a prompt",
			id:   "legacy-taint",
			setup: func(t *testing.T, id string) {
				writeLegacyState(t, id, SessionState{SessionID: id, Prompt: "run tests", UpdatedAt: now})
				writeLegacyMarker(t, id, taintMarkerKind, "e2", markerRecord{SessionID: id, ToolName: "WebFetch", At: now})
			},
			wantTainted: true,
			wantPrompt:  "run tests",
		},
		{
			name: "hashed session ID",
			id:   "Mixed Case Session",
			setup: func(t *testing.T, id string) {
				writeLegacyState(t, id, SessionState{SessionID: id, Aborted: true, UpdatedAt: now})
			},
			wantAborted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupTestJevguardDir(t)
			tc.setup(t, tc.id)
			got, err := LoadSession(tc.id)
			if err != nil {
				t.Fatalf("LoadSession: %v", err)
			}
			if got == nil {
				t.Fatal("LoadSession returned nil: legacy signal lost")
			}
			if got.Aborted != tc.wantAborted || got.Tainted != tc.wantTainted || got.Prompt != tc.wantPrompt {
				t.Fatalf("LoadSession = aborted %v tainted %v prompt %q, want %v %v %q",
					got.Aborted, got.Tainted, got.Prompt, tc.wantAborted, tc.wantTainted, tc.wantPrompt)
			}
			// The legacy files now live in the session's directory.
			entries, _ := os.ReadDir(GetSessionsDir())
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), SafeSessionDirName(tc.id)+".json") && !strings.HasSuffix(e.Name(), ".lock") {
					t.Errorf("legacy file %s left after migration", e.Name())
				}
			}
		})
	}
}

func TestLoadSession_LegacyMarkerKeepsItsAge(t *testing.T) {
	setupTestJevguardDir(t)
	p := writeLegacyMarker(t, "aged", abortMarkerKind, "e1", markerRecord{SessionID: "aged"})
	old := time.Now().Add(-2 * SessionTTL())
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession("aged")
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if got != nil {
		t.Fatalf("expired legacy abort marker revived: %+v", got)
	}
}

func TestLoadSession_IgnoresBareHashLegacyNames(t *testing.T) {
	setupTestJevguardDir(t)
	bare := strings.Repeat("ab", 16)
	dir := GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, bare+".json")
	data, _ := json.Marshal(SessionState{SessionID: bare, Aborted: true, UpdatedAt: time.Now().UTC()})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession("other"); err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if !exists(path) {
		t.Fatal("bare-hash legacy file was moved")
	}
	if exists(filepath.Join(dir, bare)) {
		t.Fatal("bare-hash legacy file got a session directory")
	}
}

func TestLegacyAbortBesideNewState_HoldsUntilNextPrompt(t *testing.T) {
	setupTestJevguardDir(t)
	id := "mixed"
	if err := SaveSession(&SessionState{SessionID: id, Prompt: "deploy"}); err != nil {
		t.Fatal(err)
	}
	// A previous release recorded a stop after the new state was written.
	legacy := writeLegacyState(t, id, SessionState{SessionID: id, Aborted: true, UpdatedAt: time.Now().UTC()})

	got, err := LoadSession(id)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if got == nil || !got.Aborted || got.Prompt != "" {
		t.Fatalf("legacy abort lost beside new state: %+v", got)
	}
	if exists(legacy) {
		t.Fatal("legacy state left in place after its signal moved")
	}

	// A positive prompt retires the moved abort, as for any abort marker.
	if err := SaveSession(&SessionState{SessionID: id, Prompt: "continue"}); err != nil {
		t.Fatal(err)
	}
	got, err = LoadSession(id)
	if err != nil || got == nil || got.Aborted || got.Prompt != "continue" {
		t.Fatalf("after next prompt = %+v, %v; want resumed prompt", got, err)
	}
}

func TestLegacyFileWrittenAfterCheck_StillMigrated(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "first", Prompt: "x"}); err != nil {
		t.Fatal(err)
	}
	// Age the directory past the settle time so the next loads record a check.
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(GetSessionsDir(), past, past); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := LoadSession("first"); err != nil {
			t.Fatal(err)
		}
	}
	check := filepath.Join(GetSessionsDir(), legacyCheckName)
	if info, err := os.Stat(check); err != nil || !info.ModTime().Equal(past) {
		t.Fatalf("check not recorded at the directory time: %v", err)
	}
	writeLegacyMarker(t, "late", abortMarkerKind, "e1", markerRecord{SessionID: "late"})
	got, err := LoadSession("late")
	if err != nil || got == nil || !got.Aborted {
		t.Fatalf("LoadSession(late) = %+v, %v; want aborted", got, err)
	}
}

func TestUnreadableLegacyBesideNewState_FailsClosedAndClearRecovers(t *testing.T) {
	setupTestJevguardDir(t)
	id := "bad-legacy"
	if err := SaveSession(&SessionState{SessionID: id, Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(GetSessionsDir(), id+".json")
	if err := os.WriteFile(legacy, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	marker := writeLegacyMarker(t, id, taintMarkerKind, "e9", markerRecord{SessionID: id})
	if _, err := LoadSession(id); err == nil {
		t.Fatal("LoadSession ignored an unreadable legacy session file")
	}
	if err := ClearSession(id); err != nil {
		t.Fatalf("ClearSession: %v", err)
	}
	if exists(legacy) {
		t.Fatal("ClearSession left the legacy session file")
	}
	if exists(marker) {
		t.Fatal("ClearSession left the legacy marker")
	}
	got, err := LoadSession(id)
	if err != nil || got != nil {
		t.Fatalf("after ClearSession = %+v, %v; want nothing", got, err)
	}
}

func TestClearAllSessions_ReportsUnremovableSessionFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions")
	}
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "stuck", Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	dir := SessionDirPath("stuck")
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if err := ClearAllSessions(); err == nil {
		t.Fatal("ClearAllSessions reported success with the session file still present")
	}

	if err := os.Chmod(dir, 0300); err != nil {
		t.Fatal(err)
	}
	if err := ClearAllSessions(); err == nil {
		t.Fatal("ClearAllSessions reported success for an unreadable session directory")
	}
}

// Inspecting session directories shares the visiting budget, so a run that
// cannot finish inspecting stops at the first directory it did not inspect
// and a later run resumes there, instead of skipping it.
func TestSweep_DirectoryInspectionDoesNotSkipUninspectedSessions(t *testing.T) {
	setupTestJevguardDir(t)
	for i := 0; i < 12; i++ {
		d := SessionDirPath("busy-" + string(rune('a'+i)))
		for j := 0; j < 20; j++ {
			writeAged(t, filepath.Join(d, "taint.fresh"+string(rune('a'+j))), nil, 0)
		}
	}
	stale := filepath.Join(SessionDirPath("zz-stale"), "abort.old")
	writeAged(t, stale, nil, ancient)
	writeAged(t, sessionLockPath("zz-stale"), nil, ancient)

	// A clock that advances on every check makes each filesystem step cost time.
	clock := time.Now()
	oldNow := sweepNow
	sweepNow = func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	t.Cleanup(func() { sweepNow = oldNow })

	cursor := 0
	for run := 0; run < 40 && exists(stale); run++ {
		_, cursor = sweepFrom(cursor)
	}
	if exists(stale) {
		t.Fatal("stale marker behind busy session directories was never swept")
	}
}
