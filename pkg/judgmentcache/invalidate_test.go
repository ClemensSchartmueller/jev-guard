package judgmentcache

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/session"
)

func setCacheNow(t *testing.T, now *time.Time) {
	t.Helper()
	orig := cacheNow
	t.Cleanup(func() { cacheNow = orig })
	cacheNow = func() time.Time { return *now }
}

// A judgment whose request was sent before an invalidation must not be served,
// even when it is stored after the invalidation cleared the cache.
func TestInvalidateRejectsEntriesRequestedBeforeIt(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Now().UTC()
	setCacheNow(t, &now)

	key := testKey("in-flight")
	requestedBefore := now
	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	now = now.Add(time.Second)
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("expected a hit before invalidation")
	}

	now = now.Add(time.Second)
	if err := Invalidate(); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("expected a miss after invalidation")
	}

	// A sibling whose request was sent before the invalidation stores late.
	now = now.Add(time.Second)
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("an entry requested before the invalidation must not be served")
	}

	// A request sent after the invalidation captures the new generation and is served again.
	genAfter, ok := CurrentGeneration()
	if !ok || genAfter <= genBefore {
		t.Fatalf("expected generation to advance, before=%d after=%d ok=%t", genBefore, genAfter, ok)
	}
	if err := Store(key, sampleJudgments(false, false), time.Hour, now, genAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("an entry requested after the invalidation must be served")
	}
}

// An entry requested in the same instant as the invalidation is rejected.
func TestInvalidateRejectsEntryRequestedAtSameInstant(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Now().UTC()
	setCacheNow(t, &now)
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}
	gen, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected generation after invalidation")
	}
	key := testKey("same-instant")
	if err := Store(key, sampleJudgments(false, false), time.Hour, now, gen); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("an entry requested at the invalidation instant must not be served")
	}
}

// Even if the wall clock steps backward between a request starting and an
// invalidation running, the generation mismatch still rejects the late store.
func TestInvalidateFencesInFlightRequestAcrossBackwardClockJump(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 12, 12, 0, 10, 0, time.UTC)
	setCacheNow(t, &now)

	key := testKey("clock-jump")
	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	requestedBefore := now

	// Clock steps backward to 12:00:00 and an auth failure invalidates the cache.
	now = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}

	// At 12:00:01 the earlier request finishes; Store caps requestedAt to 12:00:01
	// (which is after the 12:00:00 timestamp), but its generation is still genBefore.
	now = time.Date(2026, 12, 12, 12, 0, 1, 0, time.UTC)
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("in-flight request from earlier generation must remain rejected after backward clock jump")
	}

	// A request started after the invalidation captures the new generation and is served.
	genAfter, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected generation after invalidation")
	}
	if err := Store(key, sampleJudgments(false, false), time.Hour, now, genAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("request started in new generation after invalidation must be served")
	}
}

// Concurrent invalidations must serialize so an earlier timestamp never
// overwrites a newer stamp or regresses the generation.
func TestConcurrentInvalidateNeverRegressesStamp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	t10 := time.Date(2026, 12, 12, 12, 0, 10, 0, time.UTC)
	t30 := time.Date(2026, 12, 12, 12, 0, 30, 0, time.UTC)

	entered := make(chan struct{})
	release := make(chan struct{})
	origHook := invalidationLockedHook
	t.Cleanup(func() { invalidationLockedHook = origHook })
	var once sync.Once
	invalidationLockedHook = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	// Every started writer is joined before the test reports a failure, so
	// none still uses invalidationLockedHook or the state directory while
	// cleanup runs.
	errCh := make(chan error, 2)
	go func() { errCh <- writeInvalidationStamp(t30) }()
	select {
	case <-entered:
	case err := <-errCh:
		t.Fatalf("first writer returned before holding the stamp lock: %v", err)
	case <-time.After(10 * time.Second):
		close(release)
		err := <-errCh
		t.Fatalf("first writer never reached the stamp lock (returned %v)", err)
	}
	go func() { errCh <- writeInvalidationStamp(t10) }()
	// Let the second goroutine block on .invalidated.lock before releasing the first.
	time.Sleep(25 * time.Millisecond)
	close(release)

	errs := []error{<-errCh, <-errCh}
	for _, err := range errs {
		if err != nil {
			t.Fatalf("writeInvalidationStamp failed: %v", err)
		}
	}
	state, ok := readInvalidation(CacheDir())
	if !ok {
		t.Fatal("expected valid invalidation stamp")
	}
	if state.Generation != 2 {
		t.Fatalf("generation = %d, want 2", state.Generation)
	}
	if !state.At.Equal(t30) {
		t.Fatalf("invalidated_at = %v, want %v (must not regress to t10)", state.At, t30)
	}
}

// A stamp that cannot be read safely turns every lookup into a miss.
func TestLookupMissesOnUnsafeInvalidationStamp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("unsafe-stamp")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now().Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("control: expected a hit without a stamp")
	}
	stamp := filepath.Join(CacheDir(), session.JudgmentInvalidationStampName)

	t.Run("corrupt", func(t *testing.T) {
		if err := os.Remove(stamp); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.WriteFile(stamp, []byte("not a valid stamp"), 0600); err != nil {
			t.Fatalf("write corrupt stamp: %v", err)
		}
		if _, ok := Lookup(key, false, false, time.Hour); ok {
			t.Fatal("corrupt stamp: expected a miss")
		}
	})
}

// A symlinked stamp turns every lookup into a miss, even when its target holds
// the same valid state that a regular stamp serves the entry under.
func TestLookupMissesOnSymlinkedInvalidationStamp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}
	gen, ok := CurrentGeneration()
	if !ok || gen == 0 {
		t.Fatalf("expected a nonzero generation, got %d ok=%t", gen, ok)
	}
	key := testKey("symlink-stamp")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now().Add(time.Second), gen); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("control: expected a hit with the regular stamp")
	}

	stamp := filepath.Join(CacheDir(), session.JudgmentInvalidationStampName)
	contents, err := os.ReadFile(stamp)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, contents, 0600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	if err := os.Remove(stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, stamp); err != nil {
		// Windows ERROR_PRIVILEGE_NOT_HELD.
		if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatalf("create stamp symlink: %v", err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("symlink stamp: expected a miss")
	}
}

// Clear keeps permanent coordination files (.invalidated, .invalidated.lock,
// .sweep, .commit.lock) and any pending invalidation temp file so concurrent
// sweeps, invalidations, and commits cannot be disrupted.
func TestClearKeepsCoordinationFiles(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}
	// Trigger creation of .sweep and .commit.lock and stage a pending .invalidated.tmp.* file.
	gen, _ := CurrentGeneration()
	if err := Store(testKey("keep-coord"), sampleJudgments(false, false), time.Hour, time.Now().Add(time.Second), gen); err != nil {
		t.Fatal(err)
	}
	MaybeSweep(512, 4<<20)
	pendingTmp := filepath.Join(CacheDir(), session.JudgmentInvalidationStampName+".tmp.1.2.3")
	if err := os.WriteFile(pendingTmp, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := Clear(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		session.JudgmentInvalidationStampName,
		session.JudgmentInvalidationLockName,
		session.JudgmentSweepStampName,
		session.JudgmentCommitLockName,
		filepath.Base(pendingTmp),
	} {
		if _, err := os.Lstat(filepath.Join(CacheDir(), name)); err != nil {
			t.Fatalf("%s must survive Clear: %v", name, err)
		}
	}
}
