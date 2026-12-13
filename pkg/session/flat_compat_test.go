package session

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// writeFlatState writes a pre-upgrade flat session file (<sessions>/<key>.json).
func writeFlatState(t *testing.T, sessionID string, state SessionState) string {
	t.Helper()
	dir := GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, SafeSessionFileName(sessionID))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeFlatMarker writes a pre-upgrade flat marker (<sessions>/<key>.json.<kind>.<id>).
func writeFlatMarker(t *testing.T, sessionID, kind, id string, rec markerRecord) string {
	t.Helper()
	dir := GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(rec)
	path := filepath.Join(dir, SafeSessionFileName(sessionID)+"."+kind+"."+id)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadSession_ReadsFlatSignalsWithoutTakingLocks(t *testing.T) {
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
			id:   "flat-abort",
			setup: func(t *testing.T, id string) {
				writeFlatState(t, id, SessionState{SessionID: id, Aborted: true, UpdatedAt: now})
			},
			wantAborted: true,
		},
		{
			name: "abort marker only",
			id:   "flat-abort-marker",
			setup: func(t *testing.T, id string) {
				writeFlatMarker(t, id, abortMarkerKind, "e1", markerRecord{SessionID: id})
			},
			wantAborted: true,
		},
		{
			name: "taint marker beside a prompt",
			id:   "flat-taint",
			setup: func(t *testing.T, id string) {
				writeFlatState(t, id, SessionState{SessionID: id, Prompt: "run tests", UpdatedAt: now})
				writeFlatMarker(t, id, taintMarkerKind, "e2", markerRecord{SessionID: id, ToolName: "WebFetch", At: now})
			},
			wantTainted: true,
			wantPrompt:  "run tests",
		},
		{
			name: "hashed session ID",
			id:   "Mixed Case Session",
			setup: func(t *testing.T, id string) {
				writeFlatState(t, id, SessionState{SessionID: id, Aborted: true, UpdatedAt: now})
			},
			wantAborted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupTestJevguardDir(t)
			tc.setup(t, tc.id)

			// Hold the per-session lock to verify LoadSession remains lock-free (invariant 5).
			held, err := acquireLock(sessionLockPath(tc.id), false, false, nil)
			if err != nil || held == nil {
				t.Fatalf("acquireLock: %v", err)
			}
			t.Cleanup(func() { held.release(false) })

			got, err := LoadSession(tc.id)
			if err != nil {
				t.Fatalf("LoadSession: %v", err)
			}
			if got == nil {
				t.Fatal("LoadSession returned nil: flat signal lost")
			}
			if got.Aborted != tc.wantAborted || got.Tainted != tc.wantTainted || got.Prompt != tc.wantPrompt {
				t.Fatalf("LoadSession = aborted %v tainted %v prompt %q, want %v %v %q",
					got.Aborted, got.Tainted, got.Prompt, tc.wantAborted, tc.wantTainted, tc.wantPrompt)
			}
			// LoadSession must never create a flat .json.lock file.
			flatLock := filepath.Join(GetSessionsDir(), SafeSessionFileName(tc.id)+".lock")
			if exists(flatLock) {
				t.Fatalf("LoadSession created flat lock file %s", flatLock)
			}
		})
	}
}

func TestLoadSession_FlatMarkerKeepsItsAge(t *testing.T) {
	setupTestJevguardDir(t)
	p := writeFlatMarker(t, "aged", abortMarkerKind, "e1", markerRecord{SessionID: "aged"})
	old := time.Now().Add(-2 * SessionTTL())
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession("aged")
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if got != nil {
		t.Fatalf("expired flat abort marker revived: %+v", got)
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
	// bare is the ID a verbatim mapping would resolve to the legacy file.
	got, err := LoadSession(bare)
	if err != nil || got != nil {
		t.Fatalf("LoadSession(bare) = %+v, %v; want nil, nil", got, err)
	}
	if !exists(path) {
		t.Fatal("bare-hash legacy file was removed")
	}
	if exists(filepath.Join(dir, bare)) {
		t.Fatal("bare-hash legacy file got a session directory")
	}
}

func TestFlatAbortBesideNewState_HoldsUntilNextPrompt(t *testing.T) {
	setupTestJevguardDir(t)
	id := "mixed"
	if err := SaveSession(&SessionState{SessionID: id, Prompt: "deploy"}); err != nil {
		t.Fatal(err)
	}
	// A previous release recorded a stop after the new state was written.
	flat := writeFlatState(t, id, SessionState{SessionID: id, Aborted: true, UpdatedAt: time.Now().UTC()})

	got, err := LoadSession(id)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if got == nil || !got.Aborted || got.Prompt != "" {
		t.Fatalf("flat abort lost beside new state: %+v", got)
	}

	// EndTurn preserves the flat abort.
	aborted, err := EndTurn(id)
	if err != nil || !aborted {
		t.Fatalf("EndTurn = %v, %v; want aborted=true", aborted, err)
	}

	// A positive prompt retires the flat state file and resumes work.
	if err := SaveSession(&SessionState{SessionID: id, Prompt: "continue"}); err != nil {
		t.Fatal(err)
	}
	if exists(flat) {
		t.Fatal("flat state left in place after next prompt")
	}
	got, err = LoadSession(id)
	if err != nil || got == nil || got.Aborted || got.Prompt != "continue" {
		t.Fatalf("after next prompt = %+v, %v; want resumed prompt", got, err)
	}
}

// countFlatRootListings counts lookups that list the sessions directory.
func countFlatRootListings(t *testing.T) *int {
	t.Helper()
	n := 0
	old := openFlatRoot
	openFlatRoot = func(name string) (*os.File, error) { n++; return old(name) }
	t.Cleanup(func() { openFlatRoot = old })
	return &n
}

// setRootModTime sets the sessions directory's mtime, standing in for a root
// that has not changed since mt.
func setRootModTime(t *testing.T, mt time.Time) {
	t.Helper()
	if err := os.Chtimes(GetSessionsDir(), mt, mt); err != nil {
		t.Fatal(err)
	}
}

func TestFlatCheckStamp_SticksAfterWarmupAndDetectsLateFlatMarker(t *testing.T) {
	setupTestJevguardDir(t)
	listings := countFlatRootListings(t)
	if err := SaveSession(&SessionState{SessionID: "first", Prompt: "x"}); err != nil {
		t.Fatal(err)
	}
	settled := time.Now().Add(-time.Hour).Truncate(2 * time.Second)
	setRootModTime(t, settled)
	if _, err := LoadSession("first"); err != nil {
		t.Fatal(err)
	}
	checkPath := filepath.Join(GetSessionsDir(), flatCheckName)
	checkInfo, err := os.Lstat(checkPath)
	if err != nil {
		t.Fatalf("flat check stamp not created: %v", err)
	}
	if !checkInfo.ModTime().Equal(settled) {
		t.Fatalf("stamp mtime = %v, want root mtime %v", checkInfo.ModTime(), settled)
	}

	// Installing the stamp changed the root; restore the certified mtime so
	// the next lookup sees an unchanged root and trusts the stamp.
	setRootModTime(t, settled)
	before := *listings
	if _, err := LoadSession("first"); err != nil {
		t.Fatal(err)
	}
	if *listings != before {
		t.Fatalf("lookup listed the root despite a valid stamp (%d listings)", *listings-before)
	}

	// A marker created from that valid cached state invalidates it.
	writeFlatMarker(t, "late", abortMarkerKind, "e1", markerRecord{SessionID: "late"})
	got, err := LoadSession("late")
	if err != nil || got == nil || !got.Aborted {
		t.Fatalf("LoadSession(late) = %+v, %v; want aborted", got, err)
	}
	if *listings != before+1 {
		t.Fatalf("lookup after a new marker did not list the root (%d listings)", *listings-before)
	}
}

func TestFlatCheckStamp_WaitsOutCoarseTimestampResolution(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "first", Prompt: "x"}); err != nil {
		t.Fatal(err)
	}
	// On FAT (2 s write times) a marker created within the same interval as
	// the root's last change leaves the root mtime unchanged.
	recent := time.Now().Add(-time.Second)
	setRootModTime(t, recent)
	if _, err := LoadSession("first"); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(GetSessionsDir(), flatCheckName)) {
		t.Fatal("stamp recorded for a root mtime within the timestamp resolution")
	}
	writeFlatMarker(t, "late", abortMarkerKind, "e1", markerRecord{SessionID: "late"})
	setRootModTime(t, recent)
	got, err := LoadSession("late")
	if err != nil || got == nil || !got.Aborted {
		t.Fatalf("LoadSession(late) = %+v, %v; want aborted", got, err)
	}
}

func TestUnreadableFlatBesideNewState_FailsClosedAndClearRecovers(t *testing.T) {
	setupTestJevguardDir(t)
	id := "bad-flat"
	if err := SaveSession(&SessionState{SessionID: id, Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	flat := filepath.Join(GetSessionsDir(), id+".json")
	if err := os.WriteFile(flat, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	marker := writeFlatMarker(t, id, taintMarkerKind, "e9", markerRecord{SessionID: id})
	if _, err := LoadSession(id); err == nil {
		t.Fatal("LoadSession ignored an unreadable flat session file")
	}
	if err := ClearSession(id); err != nil {
		t.Fatalf("ClearSession: %v", err)
	}
	if exists(flat) {
		t.Fatal("ClearSession left the flat session file")
	}
	if exists(marker) {
		t.Fatal("ClearSession left the flat marker")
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
	// A runner with DAC override (e.g. root) ignores the mode bits, so probe
	// each denial with a disposable entry and skip only the case it bypasses.
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	t.Run("unremovable", func(t *testing.T) {
		if os.Remove(probe) == nil {
			t.Skip("runner bypasses directory write permission")
		}
		if err := ClearAllSessions(); err == nil {
			t.Fatal("ClearAllSessions reported success with the session file still present")
		}
	})

	if err := os.Chmod(dir, 0300); err != nil {
		t.Fatal(err)
	}
	t.Run("unreadable", func(t *testing.T) {
		if _, err := os.ReadDir(dir); err == nil {
			t.Skip("runner bypasses directory read permission")
		}
		if err := ClearAllSessions(); err == nil {
			t.Fatal("ClearAllSessions reported success for an unreadable session directory")
		}
	})
}

func TestClearAllSessions_ReportsSymlinkedSessionEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	for _, name := range []string{"abort.e1", sessionStateFileName} {
		t.Run(name, func(t *testing.T) {
			setupTestJevguardDir(t)
			if err := SaveSession(&SessionState{SessionID: "linked", Prompt: "work"}); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(SessionDirPath("linked"), name)
			_ = os.Remove(link)
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			if err := ClearAllSessions(); err == nil {
				t.Fatal("ClearAllSessions reported success with a symlinked session entry left in place")
			}
			if !exists(link) || !exists(target) {
				t.Fatal("ClearAllSessions followed or removed the symlink")
			}
		})
	}
	t.Run("top-level", func(t *testing.T) {
		setupTestJevguardDir(t)
		if err := os.MkdirAll(GetSessionsDir(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), filepath.Join(GetSessionsDir(), "linked")); err != nil {
			t.Fatal(err)
		}
		if err := ClearAllSessions(); err == nil {
			t.Fatal("ClearAllSessions reported success with a symlinked session directory")
		}
	})
}

// A retained flat abort keeps its own expiry instead of inheriting the newer
// timestamp of the directory state's prompt.
func TestPromotionKeepsFlatAbortExpiry(t *testing.T) {
	setupTestJevguardDir(t)
	now := time.Now().UTC()
	old := now.Add(-SessionTTL() / 2)
	if err := SaveSession(&SessionState{SessionID: "exp", UpdatedAt: now, Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	writeFlatState(t, "exp", SessionState{SessionID: "exp", UpdatedAt: old, Aborted: true})
	if err := ClearPositiveIntent("exp"); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession("exp")
	if err != nil || got == nil || !got.Aborted || !got.UpdatedAt.Equal(old) {
		t.Fatalf("promoted state = %+v, %v; want abort at %v", got, err, old)
	}
}

// A storage key present in both layouts is reported once, merged like LoadSession.
func TestScanSessions_FlatAndDirectorySameKeyOneStatus(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "dual", Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	writeFlatState(t, "dual", SessionState{SessionID: "dual", UpdatedAt: time.Now().UTC(), Aborted: true})
	scan, err := ScanSessions()
	if err != nil || len(scan.Unreadable) != 0 || len(scan.Active) != 1 || !scan.Active[0].Aborted || scan.Active[0].Prompt != "" {
		t.Fatalf("scan = %+v, %v; want one aborted session", scan, err)
	}

	if err := os.WriteFile(filepath.Join(GetSessionsDir(), "dual.json"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	scan, err = ScanSessions()
	if err != nil || len(scan.Active) != 0 || len(scan.Unreadable) != 1 {
		t.Fatalf("scan = %+v, %v; want one unreadable session", scan, err)
	}
}

// Inspecting session directories shares the visiting budget, so a run that
// cannot finish inspecting stops at the first directory it did not inspect
// and a later run resumes there, instead of skipping it.
func TestSweep_DirectoryInspectionDoesNotSkipUninspectedSessions(t *testing.T) {
	setupTestJevguardDir(t)
	// Each busy directory also holds one stale marker, listed after its fresh
	// ones, so its removal shows that the run finished that directory.
	busyStale := map[string]string{}
	for i := 0; i < 12; i++ {
		name := "busy-" + string(rune('a'+i))
		d := SessionDirPath(name)
		for j := 0; j < 20; j++ {
			writeAged(t, filepath.Join(d, "taint.fresh"+string(rune('a'+j))), nil, 0)
		}
		busyStale[name] = filepath.Join(d, "taint.zz-old")
		writeAged(t, busyStale[name], nil, ancient)
	}
	stale := filepath.Join(SessionDirPath("zz-stale"), "abort.old")
	writeAged(t, stale, nil, ancient)
	writeAged(t, sessionLockPath("zz-stale"), nil, ancient)

	// List names in sorted order, so the busy directories come before
	// zz-stale whatever order the filesystem returns.
	oldRead := sweepReadNames
	pending := map[*os.File][]string{}
	sweepReadNames = func(f *os.File, n int) ([]string, error) {
		names, ok := pending[f]
		if !ok {
			all, err := f.Readdirnames(-1)
			if err != nil {
				return nil, err
			}
			sort.Strings(all)
			names = all
		}
		if len(names) == 0 {
			delete(pending, f)
			return nil, io.EOF
		}
		if n <= 0 || n > len(names) {
			n = len(names)
		}
		pending[f] = names[n:]
		return names[:n], nil
	}
	t.Cleanup(func() { sweepReadNames = oldRead })

	// A clock that advances on every check makes each filesystem step cost time.
	clock := time.Now()
	oldNow := sweepNow
	sweepNow = func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	t.Cleanup(func() { sweepNow = oldNow })

	names, err := os.ReadDir(GetSessionsDir()) // sorted by name
	if err != nil {
		t.Fatal(err)
	}
	stalePos := -1
	for i, e := range names {
		if e.Name() == "zz-stale" {
			stalePos = i
		}
	}

	_, cursor := sweepFrom(0)
	if !exists(stale) || cursor <= 0 || cursor > stalePos {
		t.Fatalf("first run: stale swept = %v, cursor = %d (zz-stale at %d); want a resume cursor before it", !exists(stale), cursor, stalePos)
	}
	// The cursor names the first directory the run did not finish: every
	// directory before it is finished, and the one at it is not.
	for i, e := range names[:cursor] {
		if p := busyStale[e.Name()]; p != "" && exists(p) {
			t.Fatalf("first run: cursor %d skips unfinished %s at %d", cursor, e.Name(), i)
		}
	}
	if p := busyStale[names[cursor].Name()]; p != "" && !exists(p) {
		t.Fatalf("first run: cursor %d is past finished %s", cursor, names[cursor].Name())
	}
	for run := 0; run < 40 && exists(stale); run++ {
		_, cursor = sweepFrom(cursor)
	}
	if exists(stale) {
		t.Fatal("stale marker behind busy session directories was never swept")
	}
	for name, p := range busyStale {
		if exists(p) {
			t.Fatalf("stale marker in %s was never swept", name)
		}
	}
}

func TestPromotionKeepsNewestHolds(t *testing.T) {
	setupTestJevguardDir(t)
	now := time.Now().UTC()
	old := now.Add(-SessionTTL() / 2)
	if err := SaveSession(&SessionState{SessionID: "both", UpdatedAt: old, Tainted: true, TaintSource: &TaintSource{At: old}}); err != nil {
		t.Fatal(err)
	}
	flat := writeFlatState(t, "both", SessionState{SessionID: "both", UpdatedAt: now, Aborted: true, Tainted: true, TaintSource: &TaintSource{At: now}})
	if err := ClearPositiveIntent("both"); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession("both")
	if err != nil || exists(flat) || got == nil || !got.Aborted || !got.UpdatedAt.Equal(now) || !got.Tainted || got.TaintSource == nil || !got.TaintSource.At.Equal(now) {
		t.Fatalf("promoted state = %+v, %v", got, err)
	}
}

func TestFlatReadDuringPromotion(t *testing.T) {
	for _, scan := range []bool{false, true} {
		t.Run(map[bool]string{true: "scan", false: "load"}[scan], func(t *testing.T) {
			setupTestJevguardDir(t)
			id := "Hashed"
			flat := writeFlatState(t, id, SessionState{SessionID: id, UpdatedAt: time.Now(), Aborted: true})
			orig := readFileFunc
			t.Cleanup(func() { readFileFunc = orig })
			readFileFunc = func(path string) ([]byte, error) {
				if path == flat {
					readFileFunc = orig
					if err := os.MkdirAll(SessionDirPath(id), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(flat, SessionFilePath(id)); err != nil {
						t.Fatal(err)
					}
				}
				return orig(path)
			}
			if scan {
				got, err := ScanSessions()
				if err != nil || len(got.Active) != 1 || !got.Active[0].Aborted {
					t.Fatalf("scan = %+v, %v", got, err)
				}
			} else if got, err := LoadSession(id); err != nil || got == nil || !got.Aborted {
				t.Fatalf("load = %+v, %v", got, err)
			}
		})
	}
}

func TestFirstStampCannotCertifyLaterMarker(t *testing.T) {
	setupTestJevguardDir(t)
	root := GetSessionsDir()
	before := time.Now().Add(-time.Hour)
	writeFlatMarker(t, "late", abortMarkerKind, "e1", markerRecord{SessionID: "late"})
	recordFlatCheck(root, filepath.Join(root, flatCheckName), before)
	got, err := LoadSession("late")
	if err != nil || got == nil || !got.Aborted {
		t.Fatalf("late marker = %+v, %v", got, err)
	}
}

func TestSweepSlowInspectionReclaimsPartialBatch(t *testing.T) {
	setupTestJevguardDir(t)
	dir := SessionDirPath("slow")
	for i := 0; i < 200; i++ {
		writeAged(t, filepath.Join(dir, fmt.Sprintf("abort.%d", i)), nil, ancient)
	}
	lock := sessionLockPath("slow")
	writeAged(t, lock, nil, ancient)
	clock := time.Now()
	old := sweepNow
	t.Cleanup(func() { sweepNow = old })
	sweepNow = func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	sweepFrom(0)
	left, err := os.ReadDir(dir)
	if err != nil || len(left) >= 201 || !exists(lock) {
		t.Fatalf("remaining entries = %d, lock = %v, err = %v", len(left), exists(lock), err)
	}
}
