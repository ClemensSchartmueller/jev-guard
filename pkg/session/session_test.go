package session

import (
	"errors"
	"fmt"
	"jev-guard/internal/testprofile"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"jev-guard/pkg/boundary"
)

func setupTestJevguardDir(t *testing.T) string {
	t.Helper()
	tempDir := t.TempDir()
	testprofile.UseStateDir(t, tempDir)
	return tempDir
}

func TestSession_SaveAndLoad(t *testing.T) {
	setupTestJevguardDir(t)

	sessionID := "test-session-123"
	state := &SessionState{
		SessionID: sessionID,
		TurnID:    2,
		Prompt:    "Delete the build directory",
		UpdatedAt: time.Now().UTC(),
	}

	if err := SaveSession(state); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}

	loaded, err := LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession failed: %v", err)
	}
	if loaded == nil {
		t.Fatal("expected loaded session, got nil")
	}

	if loaded.SessionID != sessionID {
		t.Errorf("expected session ID %s, got %s", sessionID, loaded.SessionID)
	}
	if loaded.TurnID != 2 {
		t.Errorf("expected turn ID 2, got %d", loaded.TurnID)
	}
	if loaded.Prompt != "Delete the build directory" {
		t.Errorf("expected prompt 'Delete the build directory', got '%s'", loaded.Prompt)
	}
	if loaded.Aborted {
		t.Error("expected session not to be aborted")
	}
}

func TestSession_NegativeIntentAbort(t *testing.T) {
	setupTestJevguardDir(t)

	sessionID := "abort-session"
	state := &SessionState{
		SessionID: sessionID,
		TurnID:    1,
		Prompt:    "Stop! Do not run that command",
	}

	if err := SaveSession(state); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}

	loaded, err := LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession failed: %v", err)
	}
	if loaded == nil {
		t.Fatal("expected loaded session, got nil")
	}

	if !loaded.Aborted {
		t.Error("expected session to be marked as aborted")
	}
	if loaded.Prompt != "" {
		t.Errorf("expected prompt to be cleared upon abort, got '%s'", loaded.Prompt)
	}
}

func TestSession_NonAbortInstructions(t *testing.T) {
	t.Parallel()
	nonAborts := []string{
		"don't forget to run unit tests",
		"dont modify package.json",
		"wait for the build to finish before committing",
		"stop the docker container named my-app",
		"quit the background daemon and restart",
		"halt if you see compiler warnings",
	}

	for _, prompt := range nonAborts {
		if IsNegativeIntent(prompt) {
			t.Errorf("expected prompt %q NOT to be classified as negative abort intent", prompt)
		}
	}
}

func TestSession_ConversationalAbortInstructions(t *testing.T) {
	t.Parallel()
	aborts := []string{
		"stop",
		"please stop",
		"stop please",
		"stop running",
		"cancel the build",
		"cancel this task",
		"wait, abort!",
		"wait! stop",
		"hey, halt execution",
		"stop right now",
		"abort immediately",
		"kill the process",
		"terminate execution",
		"don't proceed",
		"do not continue",
		"Stop! Do not run that command",
	}

	for _, prompt := range aborts {
		if !IsNegativeIntent(prompt) {
			t.Errorf("expected prompt %q TO be classified as negative abort intent", prompt)
		}
	}
}

func TestSession_Clear(t *testing.T) {
	setupTestJevguardDir(t)

	sessionID := "to-clear"
	state := &SessionState{
		SessionID: sessionID,
		TurnID:    1,
		Prompt:    "Clean dist",
	}

	if err := SaveSession(state); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}

	if err := ClearSession(sessionID); err != nil {
		t.Fatalf("ClearSession failed: %v", err)
	}

	loaded, err := LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession failed: %v", err)
	}
	if loaded != nil {
		t.Errorf("expected nil after clear, got %+v", loaded)
	}
}

func TestSession_ClearAll(t *testing.T) {
	setupTestJevguardDir(t)

	for _, id := range []string{"sess-1", "sess-2", "sess-3"} {
		_ = SaveSession(&SessionState{SessionID: id, Prompt: "test"})
	}

	list, err := ListSessions()
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("expected 3 sessions, got %d", len(list))
	}

	if err := ClearAllSessions(); err != nil {
		t.Fatalf("ClearAllSessions failed: %v", err)
	}

	listAfter, err := ListSessions()
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 sessions after ClearAll, got %d", len(listAfter))
	}
}

func TestSession_TTLExpiration(t *testing.T) {
	setupTestJevguardDir(t)

	sessionID := "expired-session"
	state := &SessionState{
		SessionID: sessionID,
		TurnID:    1,
		Prompt:    "old prompt",
		UpdatedAt: time.Now().UTC().Add(-2 * time.Hour),
	}

	if err := SaveSession(state); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}

	loaded, err := LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession failed: %v", err)
	}
	if loaded != nil {
		t.Errorf("expected expired session to return nil, got %+v", loaded)
	}
}

func TestIsJevguardPath(t *testing.T) {
	tempHome := setupTestJevguardDir(t)

	// Absolute path inside the state directory
	inside := filepath.Join(tempHome, "sessions", "abc.json")
	if !IsJevguardPath(inside) {
		t.Errorf("expected %s to be recognized as jevguard path", inside)
	}

	// Relative path containing .jevguard
	relInside := filepath.Join(".jevguard", "sessions", "abc.json")
	if !IsJevguardPath(relInside) {
		t.Errorf("expected relative path %s to be recognized as jevguard path", relInside)
	}

	// Tilde path
	tildePath := "~/.jevguard/sessions/xyz.json"
	if !IsJevguardPath(tildePath) {
		t.Errorf("expected tilde path %s to be recognized as jevguard path", tildePath)
	}

	// Outside path
	outside := filepath.Join(filepath.Dir(tempHome), "workspace", "file.go")
	if IsJevguardPath(outside) {
		t.Errorf("expected %s NOT to be recognized as jevguard path", outside)
	}

	// Normal workspace relative path
	relOutside := "pkg/session/session.go"
	if IsJevguardPath(relOutside) {
		t.Errorf("expected relative workspace file %s NOT to be recognized as jevguard path", relOutside)
	}

	// Configuration and log files
	for _, cfgFile := range []string{".jevguard.json", "jevguard.json", ".jevguard.log", ".jevguard.log.1", ".jevguard.log.lock", "sub/.jevguard.json"} {
		if !IsJevguardPath(cfgFile) {
			t.Errorf("expected config file %s to be recognized as jevguard path", cfgFile)
		}
	}
}

func TestIsJevguardPath_FileURIs(t *testing.T) {
	stateDir := setupTestJevguardDir(t)
	parentDir := filepath.Dir(stateDir)
	wsDir := filepath.Join(parentDir, "workspace")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	toURIPath := func(p string) string {
		return strings.TrimPrefix(filepath.ToSlash(p), "/")
	}

	parentURI := toURIPath(parentDir)
	wsFileURI := toURIPath(filepath.Join(wsDir, "main.go"))
	encodedDot := "%2e"
	doubleEncodedDot := "%252e"
	dirBase := "jevguard"
	cfgName := "trusted-project-configs.json"

	cases := []struct {
		name   string
		target string
		want   bool
	}{
		{"percent-encoded file URI", "file:///" + parentURI + "/" + encodedDot + dirBase + "/" + cfgName, true},
		{"double-encoded file URI", "file:///" + parentURI + "/" + doubleEncodedDot + dirBase + "/" + cfgName, true},
		{"uppercase scheme file URI", "FILE:///" + parentURI + "/" + encodedDot + dirBase + "/" + cfgName, true},
		{"localhost file URI", "file://localhost/" + parentURI + "/" + encodedDot + dirBase + "/" + cfgName, true},
		{"single-slash file URI", "file:/" + parentURI + "/" + encodedDot + dirBase + "/" + cfgName, true},
		{"windows drive file URI", "file:///C:/Users/example/" + encodedDot + dirBase + "/" + cfgName, true},
		{"query and fragment file URI", "file:///" + parentURI + "/" + encodedDot + dirBase + "/" + cfgName + "?x=1#y", true},
		{"invalid percent sequence with valid escape", "file:///" + parentURI + "/%ZZ/" + encodedDot + dirBase + "/" + cfgName, true},
		{"ordinary workspace file URI", "file:///" + wsFileURI, false},
		{"non-file https URL with encoded segment", "https://example.com/" + encodedDot + dirBase + "/" + cfgName, false},
		{"non-file https URL ordinary", "https://example.com/workspace/main.go", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsJevguardPath(tc.target); got != tc.want {
				t.Errorf("IsJevguardPath(%q) = %t, want %t", tc.target, got, tc.want)
			}
		})
	}

	t.Run("workspace symlink accessed via file URI", func(t *testing.T) {
		aliasPath := filepath.Join(wsDir, "alias")
		if err := os.Symlink(stateDir, aliasPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		aliasURI := toURIPath(filepath.Join(aliasPath, cfgName))
		wsURI := toURIPath(wsDir)
		symlinkCases := []struct {
			name   string
			target string
		}{
			{"file triple-slash symlink", "file:///" + aliasURI},
			{"file localhost symlink", "file://localhost/" + aliasURI},
			{"file single-slash symlink", "file:/" + aliasURI},
			{"percent-encoded symlink name", "file:///" + wsURI + "/%61lias/" + cfgName},
			{"double-encoded symlink name", "file:///" + wsURI + "/%2561lias/" + cfgName},
		}
		for _, tc := range symlinkCases {
			t.Run(tc.name, func(t *testing.T) {
				if !IsJevguardPath(tc.target) {
					t.Errorf("IsJevguardPath(%q) = false, want true", tc.target)
				}
			})
		}
	})
}

// The OS rejecting a file: URI's escaped spelling as too long does not make the URI
// unverifiable when its decoded spelling resolves: only the decoded name can be opened.
func TestIsJevguardPathInIgnoresOSRejectedURISpelling(t *testing.T) {
	home := setupTestJevguardDir(t)
	ws := t.TempDir()
	escaped := strings.Repeat("%61", 100) // 300 bytes escaped, 100 decoded
	if err := os.WriteFile(filepath.Join(ws, escaped), nil, 0o600); err == nil {
		t.Skip("this file system accepts 300-byte names")
	} else if !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Skipf("creating a 300-byte name failed for another reason: %v", err)
	}
	uri := "file:///" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(ws, escaped)), "/")
	if in, err := IsJevguardPathIn(home, uri); in || err != nil {
		t.Errorf("IsJevguardPathIn(file URI with long escaped leaf) = %t, %v; want false, nil", in, err)
	}
	if IsJevguardPath(uri) {
		t.Error("file URI with a long escaped leaf reported as a jev-guard path")
	}
	// With no other spelling, the OS-rejected path is still reported (fail closed).
	if _, err := IsJevguardPathIn(home, filepath.Join(ws, escaped)); !errors.Is(err, boundary.ErrOSNameTooLong) {
		t.Errorf("IsJevguardPathIn(plain path over the name limit) error = %v; want ErrOSNameTooLong", err)
	}
}

func TestSafeSessionFileName(t *testing.T) {
	t.Parallel()
	// Standard safe IDs should keep their name
	if got := SafeSessionFileName("my-session_123"); got != "my-session_123.json" {
		t.Errorf("expected my-session_123.json, got %s", got)
	}

	// Empty string defaults to default.json
	if got := SafeSessionFileName(""); got != "default.json" {
		t.Errorf("expected default.json, got %s", got)
	}

	// Lowercase Windows device names otherwise qualify for verbatim storage.
	reserved := []string{
		"con", "prn", "aux", "nul",
		"com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
	}
	hashed := regexp.MustCompile(`^h_[0-9a-f]{32}\.json$`)
	for _, name := range reserved {
		if got := SafeSessionFileName(name); !hashed.MatchString(got) {
			t.Errorf("SafeSessionFileName(%q) = %q, want a prefixed hash", name, got)
		}
	}

	// Unsafe characters should be hashed
	got := SafeSessionFileName("session/with/slashes")
	if strings.Contains(got, "/") || strings.Contains(got, "\\") {
		t.Errorf("expected slashes to be stripped or hashed, got %s", got)
	}
}

// Only lowercase IDs are stored under their own name. Any other ID, including one that
// differs from another only by letter case, maps to a prefixed hash, so distinct session
// IDs never share a file on a case-insensitive file system.
func TestSafeSessionFileNameHashesAllButLowercaseIDs(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"abc", "my-session_123", "0199a5c2-7b1e-4f3a-9c41-2d6f0e8b5a17"} {
		if got := SafeSessionFileName(id); got != id+".json" {
			t.Errorf("SafeSessionFileName(%q) = %q, want %q", id, got, id+".json")
		}
	}
	// SHA-256("Abc") begins 06d90109c8cce34ec0c776950465421e; the name keeps its first 16 bytes.
	if got := SafeSessionFileName("Abc"); got != "h_06d90109c8cce34ec0c776950465421e.json" {
		t.Errorf("SafeSessionFileName(%q) = %q", "Abc", got)
	}
	hashed := regexp.MustCompile(`^h_[0-9a-f]{32}\.json$`)
	seen := map[string]string{}
	for _, id := range []string{
		"abc", "Abc", "ABC", "aBc", "Session-1", "SESSION-1", "session/with/slashes", "con", "CON",
		"com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³",
		strings.Repeat("a", 65), "h_06d90109c8cce34ec0c776950465421e",
	} {
		name := SafeSessionFileName(id)
		if id != "abc" && !hashed.MatchString(name) && name != id+".json" {
			t.Errorf("SafeSessionFileName(%q) = %q, want a verbatim lowercase name or h_<32-hex>.json", id, name)
		}
		if id != strings.ToLower(id) && !hashed.MatchString(name) {
			t.Errorf("SafeSessionFileName(%q) = %q; an ID with uppercase letters must be hashed", id, name)
		}
		folded := strings.ToLower(name)
		if other, dup := seen[folded]; dup {
			t.Errorf("session IDs %q and %q share the file name %q on a case-insensitive file system", other, id, name)
		}
		seen[folded] = id
	}
}

func TestSession_TempFileCleanup(t *testing.T) {
	setupTestJevguardDir(t)
	sessionsDir := GetSessionsDir()
	if err := os.MkdirAll(sessionsDir, 0700); err != nil {
		t.Fatalf("failed to create sessions dir: %v", err)
	}

	// 1. Save an active session
	state := &SessionState{
		SessionID: "active-1",
		TurnID:    1,
		Prompt:    "Active session",
		UpdatedAt: time.Now().UTC(),
	}
	if err := SaveSession(state); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}

	// 2. Create an orphaned old temp file
	oldTempPath := filepath.Join(sessionsDir, "sess.tmp.12345")
	if err := os.WriteFile(oldTempPath, []byte("stale"), 0600); err != nil {
		t.Fatalf("failed to write old temp file: %v", err)
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	_ = os.Chtimes(oldTempPath, oldTime, oldTime)

	// 3. Create a fresh temp file
	freshTempPath := filepath.Join(sessionsDir, "sess.tmp.67890")
	if err := os.WriteFile(freshTempPath, []byte("fresh"), 0600); err != nil {
		t.Fatalf("failed to write fresh temp file: %v", err)
	}

	// 4. ListSessions should clean up old temp file (>5 min) but not touch fresh temp file
	sessions, err := ListSessions()
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions) != 1 || sessions[0].SessionID != "active-1" {
		t.Errorf("expected 1 active session, got %d", len(sessions))
	}

	if _, err := os.Stat(oldTempPath); !os.IsNotExist(err) {
		t.Errorf("expected old temp file to be deleted by ListSessions")
	}
	if _, err := os.Stat(freshTempPath); err != nil {
		t.Errorf("expected fresh temp file to be preserved: %v", err)
	}

	// 5. ClearAllSessions should wipe both .json and any remaining .tmp. files
	if err := ClearAllSessions(); err != nil {
		t.Fatalf("ClearAllSessions failed: %v", err)
	}
	entries := entriesExceptLocks(t, sessionsDir)
	if len(entries) != 0 {
		t.Errorf("expected sessionsDir to be empty after ClearAllSessions, got %d files", len(entries))
	}
}

func TestSaveSession_OverwriteAndNoTempLeft(t *testing.T) {
	dir := setupTestJevguardDir(t)
	for i, prompt := range []string{"first", "second"} {
		if err := SaveSession(&SessionState{SessionID: "ow", TurnID: i, Prompt: prompt}); err != nil {
			t.Fatalf("SaveSession failed: %v", err)
		}
	}
	loaded, err := LoadSession("ow")
	if err != nil || loaded == nil || loaded.Prompt != "second" {
		t.Fatalf("unexpected load: %+v, %v", loaded, err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "sessions"))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp.") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestSaveSession_RetriesThenCleansUp(t *testing.T) {
	dir := setupTestJevguardDir(t)
	oldRename, oldSleep, oldRetryable := renameFunc, retrySleep, retryable
	defer func() { renameFunc, retrySleep, retryable = oldRename, oldSleep, oldRetryable }()
	errTransient := errors.New("transient")
	var sleeps []time.Duration
	calls := 0
	retrySleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	retryable = func(err error) bool { return errors.Is(err, errTransient) }
	renameFunc = func(a, b string) error { calls++; return errTransient }
	if err := SaveSession(&SessionState{SessionID: "fail", Prompt: "x"}); err == nil {
		t.Fatal("expected error")
	}
	if calls != retryAttempts {
		t.Fatalf("expected %d attempts, got %d", retryAttempts, calls)
	}
	ms := time.Millisecond
	want := []time.Duration{5 * ms, 10 * ms, 20 * ms, 40 * ms, 50 * ms, 50 * ms, 50 * ms, 50 * ms, 50 * ms}
	if fmt.Sprint(sleeps) != fmt.Sprint(want) {
		t.Fatalf("backoff sequence = %v, want %v", sleeps, want)
	}
	entries := entriesExceptLocks(t, filepath.Join(dir, "sessions"))
	if len(entries) != 0 {
		t.Fatalf("expected empty sessions dir, got %d entries", len(entries))
	}
}

// entriesExceptLocks lists dir without persistent session lock files or
// per-session directories that contain only session.lock.
func entriesExceptLocks(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			subs, _ := os.ReadDir(filepath.Join(dir, e.Name()))
			for _, sub := range subs {
				if sub.Name() != sessionLockFileName {
					names = append(names, filepath.Join(e.Name(), sub.Name()))
				}
			}
			continue
		}
		if !strings.HasSuffix(e.Name(), ".lock") {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestSaveSession_PermanentRenameErrorNotRetried(t *testing.T) {
	setupTestJevguardDir(t)
	oldRename, oldSleep, oldRetryable := renameFunc, retrySleep, retryable
	defer func() { renameFunc, retrySleep, retryable = oldRename, oldSleep, oldRetryable }()
	calls, sleeps := 0, 0
	retrySleep = func(time.Duration) { sleeps++ }
	retryable = func(error) bool { return false }
	renameFunc = func(a, b string) error { calls++; return errors.New("permanent") }
	if err := SaveSession(&SessionState{SessionID: "perm", Prompt: "x"}); err == nil {
		t.Fatal("expected error")
	}
	if calls != 1 || sleeps != 0 {
		t.Fatalf("expected 1 attempt and no sleeps, got %d attempts, %d sleeps", calls, sleeps)
	}
}

func TestLoadSession_PermanentReadErrorNotRetried(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "perm", Prompt: "x"}); err != nil {
		t.Fatal(err)
	}
	oldRead, oldSleep := readFileFunc, retrySleep
	defer func() { readFileFunc, retrySleep = oldRead, oldSleep }()
	calls, sleeps := 0, 0
	retrySleep = func(time.Duration) { sleeps++ }
	readFileFunc = func(string) ([]byte, error) { calls++; return nil, errors.New("permanent") }
	if _, err := LoadSession("perm"); err == nil {
		t.Fatal("expected error")
	}
	if calls != 1 || sleeps != 0 {
		t.Fatalf("expected 1 attempt and no sleeps, got %d attempts, %d sleeps", calls, sleeps)
	}
}

func TestLoadSession_TransientReadErrorRetried(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "tr", Prompt: "hello"}); err != nil {
		t.Fatal(err)
	}
	oldRead, oldSleep, oldRetryable := readFileFunc, retrySleep, retryable
	defer func() { readFileFunc, retrySleep, retryable = oldRead, oldSleep, oldRetryable }()
	errTransient := errors.New("transient")
	calls := 0
	retrySleep = func(time.Duration) {}
	retryable = func(err error) bool { return errors.Is(err, errTransient) }
	readFileFunc = func(p string) ([]byte, error) {
		calls++
		if calls < 3 {
			return nil, errTransient
		}
		return os.ReadFile(p)
	}
	s, err := LoadSession("tr")
	if err != nil || s == nil || s.Prompt != "hello" {
		t.Fatalf("unexpected load: %+v, %v", s, err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 read attempts, got %d", calls)
	}
}

func TestLoadSession_ExhaustedTransientRetriesReturnError(t *testing.T) {
	setupTestJevguardDir(t)
	if err := SaveSession(&SessionState{SessionID: "ex", Prompt: "hello"}); err != nil {
		t.Fatal(err)
	}
	oldRead, oldSleep, oldRetryable := readFileFunc, retrySleep, retryable
	defer func() { readFileFunc, retrySleep, retryable = oldRead, oldSleep, oldRetryable }()
	errTransient := errors.New("transient")
	calls := 0
	retrySleep = func(time.Duration) {}
	retryable = func(err error) bool { return errors.Is(err, errTransient) }
	readFileFunc = func(string) ([]byte, error) {
		calls++
		return nil, errTransient
	}
	s, err := LoadSession("ex")
	if s != nil || err == nil {
		t.Fatalf("expected (nil, error), got (%+v, %v)", s, err)
	}
	if !errors.Is(err, errTransient) {
		t.Fatalf("expected errTransient in chain, got %v", err)
	}
	if calls != retryAttempts {
		t.Fatalf("expected %d read attempts, got %d", retryAttempts, calls)
	}
}

func TestLoadSession_CorruptFileReturnsError(t *testing.T) {
	setupTestJevguardDir(t)
	path := SessionFilePath("corrupt")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSession("corrupt")
	if s != nil || err == nil {
		t.Fatalf("expected (nil, error), got (%+v, %v)", s, err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("corrupt file should remain: %v", statErr)
	}
}

func TestLoadSession_AbsentReturnsNilNil(t *testing.T) {
	setupTestJevguardDir(t)
	s, err := LoadSession("absent")
	if s != nil || err != nil {
		t.Fatalf("expected (nil, nil), got (%+v, %v)", s, err)
	}
}

// TestSaveSession_ConcurrentSaveLoadNeverMissing only reproduces the original
// bug on Windows: on POSIX, rename(2) replaces the target atomically, so the
// old remove-then-rename fallback was never reached. CI runs windows-latest.
func TestSaveSession_ConcurrentSaveLoadNeverMissing(t *testing.T) {
	setupTestJevguardDir(t)
	// 10 writers each take the lock 10 times back to back, far above real hook
	// concurrency. On a healthy windows-latest runner saves take about 1ms and
	// never retry the rename (#172), but when the whole test suite starves the
	// runner, every lock poll and hold slows 15-30x and some waits pass the 2s
	// production timeout. The test checks that readers never see a missing
	// file, not lock latency, so it allows more time.
	oldTimeout := lockTimeout
	lockTimeout = 10 * time.Second
	t.Cleanup(func() { lockTimeout = oldTimeout })
	if err := SaveSession(&SessionState{SessionID: "cc", Prompt: "init"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 200)
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if g%2 == 0 {
					if err := SaveSession(&SessionState{SessionID: "cc", TurnID: i, Prompt: "p"}); err != nil {
						errs <- "save: " + err.Error()
					}
				} else {
					s, err := LoadSession("cc")
					if err != nil || s == nil {
						errs <- fmt.Sprintf("load: %v %v", s, err)
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestSession_NegatedImperativeAborts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		prompt string
		want   bool
	}{
		{"do not run this", true},
		{"don't delete that", true},
		{"Don't push anything", true},
		{"never mind", true},
		{"nevermind, don't do it", true},
		{"dont deploy it", true},
		{"don't proceed with the migration", true},
		{"do not continue the deploy", true},
		{"never commit this.", true},
		{"don't forget to run the tests", false},
		{"make sure it doesn't stop the server", false},
		{"fix the stop button", false},
		{"add a cancel endpoint", false},
		{"please delete the build folder", false},
		{"dont modify package.json", false},
		// Typographic (U+2019) and missing apostrophes.
		{"don’t run this", true},
		{"Don’t proceed", true},
		{"dont run this", true},
		{"don’t forget to run the tests", false},
		// Lead-in interjections.
		{"Stop, don't run this", true},
		{"No, don't run this", true},
		{"no don't push it", true},
		{"Wait, don't do that", true},
		{"No, wait, don't run that", true},
		// Trailing adverbs.
		{"don't run this yet", true},
		{"never do that again", true},
		{"don't deploy it now", true},
		// Scoped instructions and ordinary prompts stay positive.
		{"don't push to main", false},
		{"never run this on production", false},
		{"no need to run the tests, just commit", false},
		{"wait for CI then push", false},
		{"stop the docker container named my-app", false},
	}
	for _, tc := range tests {
		if got := IsNegativeIntent(tc.prompt); got != tc.want {
			t.Errorf("IsNegativeIntent(%q) = %v, want %v", tc.prompt, got, tc.want)
		}
	}
}

func TestSession_ConfiguredTTL(t *testing.T) {
	setupTestJevguardDir(t)
	t.Cleanup(func() { SetSessionTTL(0) })

	if SessionTTL() != DefaultSessionTTL || DefaultSessionTTL != 30*time.Minute {
		t.Fatalf("expected 30m default TTL, got %v (const %v)", SessionTTL(), DefaultSessionTTL)
	}

	state := &SessionState{SessionID: "ttl", Prompt: "p", UpdatedAt: time.Now().UTC().Add(-10 * time.Minute)}
	if err := SaveSession(state); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := LoadSession("ttl"); loaded == nil {
		t.Fatal("10 minute old session should be valid under the 30 minute default")
	}

	SetSessionTTL(5 * time.Minute)
	if list, _ := ListSessions(); len(list) != 0 {
		t.Fatalf("expected session older than 5m TTL to be expired in list, got %d", len(list))
	}

	if err := SaveSession(state); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := LoadSession("ttl"); loaded != nil {
		t.Fatal("session older than configured TTL should be expired")
	}
}

func TestScanSessions_ReportsUnreadable(t *testing.T) {
	setupTestJevguardDir(t)
	if err := os.MkdirAll(GetSessionsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(&SessionState{SessionID: "good", Prompt: "Working", UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	corruptPath := SessionFilePath("corrupt")
	if err := os.MkdirAll(filepath.Dir(corruptPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	dirPath := SessionFilePath("dir")
	if err := os.MkdirAll(dirPath, 0700); err != nil {
		t.Fatal(err)
	}

	scan, err := ScanSessions()
	if err != nil {
		t.Fatalf("ScanSessions: %v", err)
	}
	if len(scan.Active) != 1 || scan.Active[0].SessionID != "good" {
		t.Fatalf("expected exactly one active session 'good', got %+v", scan.Active)
	}

	if len(scan.Unreadable) != 2 {
		t.Fatalf("expected 2 unreadable sessions, got %+v", scan.Unreadable)
	}
	names := []string{scan.Unreadable[0].FileName, scan.Unreadable[1].FileName}
	sort.Strings(names)
	if names[0] != "corrupt/state.json" || names[1] != "dir/state.json" {
		t.Fatalf("unexpected unreadable file names %v", names)
	}
	for _, u := range scan.Unreadable {
		if u.Err == nil {
			t.Errorf("unreadable %s has nil Err", u.FileName)
		}
	}

	for _, path := range []string{corruptPath, dirPath} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("unreadable session path must remain: %v", err)
		}
	}

	listed, err := ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(listed) != 1 || listed[0].SessionID != "good" {
		t.Fatalf("expected ListSessions to return only 'good', got %+v", listed)
	}
}
