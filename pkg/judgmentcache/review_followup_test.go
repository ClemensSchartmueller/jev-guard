package judgmentcache

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"jev-guard/internal/fsutil"
	"jev-guard/internal/testprofile"
	"jev-guard/pkg/session"
)

// A judgment requested before an invalidation must not replace an entry stored
// in the current generation.
func TestStoreSkipsObsoletePublication(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("obsolete-publication")
	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	requestedBefore := time.Now().Add(-time.Second)
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}
	genAfter, ok := CurrentGeneration()
	if !ok || genAfter == genBefore {
		t.Fatalf("expected generation to advance, got %d ok=%t", genAfter, ok)
	}
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now().Add(time.Second), genAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("expected the current entry to hit")
	}

	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("an obsolete publication replaced the current entry")
	}
	leftovers, _ := filepath.Glob(filepath.Join(CacheDir(), key[:2], "*.tmp.*"))
	if len(leftovers) != 0 {
		t.Fatalf("obsolete publication left temp files: %v", leftovers)
	}
}

// Stats counts an entry as active only if Lookup would serve it under the
// configured TTL.
func TestStatsAppliesConfiguredTTL(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Now().UTC()
	setCacheNow(t, &now)
	key := testKey("stats-ttl")
	if err := Store(key, sampleJudgments(false, false), 300*time.Second, now.Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Second)
	if _, ok := Lookup(key, false, false, 60*time.Second); ok {
		t.Fatal("expected a miss under the lowered TTL")
	}
	stats, err := Stats(60 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if stats.ActiveEntries != 0 || stats.ExpiredEntries != 1 {
		t.Fatalf("stats under 60s TTL = %+v, want 0 active, 1 expired", stats)
	}
	stats, err = Stats(300 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if stats.ActiveEntries != 1 {
		t.Fatalf("stats under 300s TTL = %+v, want 1 active", stats)
	}
}

// holdSweepLock takes the .sweep lock through a separate file handle, as a
// stalled sweep or clear in another process would.
func holdSweepLock(t *testing.T) func() {
	t.Helper()
	for _, dir := range []string{filepath.Dir(filepath.Dir(CacheDir())), filepath.Dir(CacheDir()), CacheDir()} {
		if err := ensurePrivateDir(dir); err != nil {
			t.Fatal(err)
		}
	}
	f, ok := fsutil.OpenNoFollowRegularFile(filepath.Join(CacheDir(), session.JudgmentSweepStampName))
	if !ok {
		t.Fatal("open .sweep")
	}
	if locked, err := fsutil.TryLockFile(f); !locked || err != nil {
		_ = f.Close()
		t.Fatalf("lock .sweep: locked=%t err=%v", locked, err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		_ = fsutil.UnlockFile(f)
		_ = f.Close()
	}
	t.Cleanup(release)
	return release
}

// A stalled .sweep holder must not block invalidation after an authentication
// failure. The generation still advances, so stale entries stay unservable.
func TestInvalidateDoesNotWaitOnStalledSweepLock(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("stalled-sweep")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now().Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}
	holdSweepLock(t)

	done := make(chan error, 1)
	go func() { done <- Invalidate() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Invalidate blocked on the .sweep lock")
	}
	if !errors.Is(err, session.ErrJudgmentCacheBusy) {
		t.Fatalf("Invalidate error = %v, want ErrJudgmentCacheBusy", err)
	}
	if gen, ok := CurrentGeneration(); !ok || gen == 0 {
		t.Fatalf("generation did not advance: %d ok=%t", gen, ok)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("a stale entry was served after invalidation skipped cleanup")
	}
	if _, err := os.Lstat(filepath.Join(CacheDir(), key[:2], key+".json")); err != nil {
		t.Fatalf("cleanup should have been skipped, lstat err=%v", err)
	}
}

func failStampTempCreation(t *testing.T, failures int) {
	t.Helper()
	orig := stampCreateTemp
	t.Cleanup(func() { stampCreateTemp = orig })
	remaining := failures
	stampCreateTemp = func(path string) (*os.File, error) {
		if remaining != 0 {
			remaining--
			return nil, errors.New("no space left on device")
		}
		return orig(path)
	}
}

// When the stamp cannot be replaced atomically (for example the filesystem is
// out of inodes), the generation still advances, so a request that captured
// the old generation cannot be served after the cleanup.
func TestInvalidateAdvancesFenceWhenStampReplaceFails(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}
	genBefore, _ := CurrentGeneration()
	requestedBefore := time.Now()
	failStampTempCreation(t, -1)

	if err := Invalidate(); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	genAfter, ok := CurrentGeneration()
	if !ok || genAfter != genBefore+1 {
		t.Fatalf("generation = %d ok=%t, want %d", genAfter, ok, genBefore+1)
	}
	key := testKey("fence-in-place")
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("a judgment requested before the invalidation was served")
	}
}

// Without an existing stamp there is nothing to overwrite in place; the
// replacement is retried after the cleanup has freed space.
func TestInvalidateRetriesFirstStampAfterCleanup(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	requestedBefore := time.Now()
	failStampTempCreation(t, 1)

	if err := Invalidate(); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	gen, ok := CurrentGeneration()
	if !ok || gen != 1 {
		t.Fatalf("generation = %d ok=%t, want 1", gen, ok)
	}
	key := testKey("fence-retry")
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("a judgment requested before the invalidation was served")
	}
}

// holdInvalidationLock takes .invalidated.lock through a separate file handle,
// as a stalled writer in another process would.
func holdInvalidationLock(t *testing.T) func() {
	t.Helper()
	if _, err := ensureJudgmentCacheDir(); err != nil {
		t.Fatal(err)
	}
	f, ok := fsutil.OpenNoFollowRegularFile(filepath.Join(CacheDir(), session.JudgmentInvalidationLockName))
	if !ok {
		t.Fatal("open .invalidated.lock")
	}
	if locked, err := fsutil.TryLockFile(f); !locked || err != nil {
		_ = f.Close()
		t.Fatalf("lock .invalidated.lock: locked=%t err=%v", locked, err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		_ = fsutil.UnlockFile(f)
		_ = f.Close()
	}
	t.Cleanup(release)
	return release
}

// When another process holds .invalidated.lock through both attempts in
// Invalidate, the stamp cannot advance, so Invalidate writes a lock-free
// fail-closed fence (.invalidated.fence). An in-flight request that captured
// the old generation must not publish or be served while the fence is active,
// and once the lock is released, Clear (or a later Invalidate) advances
// .invalidated and clears the fence while keeping the old generation rejected.
func TestInvalidateFencesAcrossProcessesWhenLockHeldThroughBothAttempts(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	origWait := invalidationLockWait
	invalidationLockWait = 25 * time.Millisecond
	t.Cleanup(func() { invalidationLockWait = origWait })

	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	requestedBefore := time.Now().Add(-time.Second)
	existingKey := testKey("existing-before-locked-invalidate")
	if err := Store(existingKey, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}

	releaseLock := holdInvalidationLock(t)

	// Hold .invalidated.lock through both stamp attempts in Invalidate.
	err := Invalidate()
	if err == nil {
		t.Fatal("expected Invalidate to report lock contention error")
	}

	// The lock-free fail-closed fence must be armed on disk.
	fencePath := filepath.Join(CacheDir(), session.JudgmentInvalidationFenceName)
	if !hasInvalidationFence(CacheDir()) {
		t.Fatalf("expected invalidation fence %s to be armed", fencePath)
	}

	// CurrentGeneration must fail closed while the fence is present.
	if _, ok := CurrentGeneration(); ok {
		t.Fatal("expected CurrentGeneration to report ok=false while fenced")
	}

	// An in-flight request that captured genBefore before Invalidate finishes
	// late and tries to publish: Store must skip it and Lookup must miss.
	inFlightKey := testKey("in-flight-during-locked-invalidate")
	if err := Store(inFlightKey, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(inFlightKey, false, false, time.Hour); ok {
		t.Fatal("in-flight judgment from old generation must not be served while fenced")
	}
	if _, err := os.Lstat(filepath.Join(CacheDir(), inFlightKey[:2], inFlightKey+".json")); !os.IsNotExist(err) {
		t.Fatalf("in-flight Store should have skipped publication while fenced, lstat err=%v", err)
	}

	// Even if a file were still on disk, Lookup must miss and Stats must report 0 active.
	stats, err := Stats(time.Hour)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.ActiveEntries != 0 {
		t.Fatalf("expected 0 active entries while fenced, got %+v", stats)
	}

	// Once the stalled holder releases .invalidated.lock, Clear advances
	// .invalidated and clears the fence so new entries work again, while the
	// old generation stays permanently rejected.
	releaseLock()
	if _, err := Clear(); err != nil {
		t.Fatalf("Clear after lock release: %v", err)
	}
	if hasInvalidationFence(CacheDir()) {
		t.Fatalf("expected fence %s to be reset after Clear", fencePath)
	}
	if info, err := os.Lstat(fencePath); err != nil || info.Size() != invalidationFenceSize {
		t.Fatalf("expected pre-allocated fence inode to remain after Clear, info=%v err=%v", info, err)
	}
	genAfter, ok := CurrentGeneration()
	if !ok || genAfter != genBefore+1 {
		t.Fatalf("generation after recovery = %d ok=%t, want %d", genAfter, ok, genBefore+1)
	}
	if err := Store(inFlightKey, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(inFlightKey, false, false, time.Hour); ok {
		t.Fatal("old generation must remain rejected after fence recovery")
	}
	freshKey := testKey("fresh-after-recovery")
	if err := Store(freshKey, sampleJudgments(false, false), time.Hour, time.Now().Add(time.Second), genAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(freshKey, false, false, time.Hour); !ok {
		t.Fatal("fresh entry in new generation should hit after recovery")
	}
}

// Even when .invalidated.lock and .sweep are both held and the filesystem has
// no free inodes (so neither .invalidated replacement, cache cleanup, nor new
// file creation can succeed), Invalidate still fails closed across processes by
// arming the pre-allocated .invalidated.fence file in place.
func TestInvalidateFencesWhenLocksHeldAndNoFreeInodes(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	origLockWait := invalidationLockWait
	origClearWait := invalidationClearWait
	invalidationLockWait = 25 * time.Millisecond
	invalidationClearWait = 25 * time.Millisecond
	t.Cleanup(func() {
		invalidationLockWait = origLockWait
		invalidationClearWait = origClearWait
	})

	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	requestedBefore := time.Now().Add(-time.Second)
	existingKey := testKey("existing-before-locks-and-enospc")
	if err := Store(existingKey, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(existingKey, false, false, time.Hour); !ok {
		t.Fatal("expected control hit before invalidation")
	}

	releaseInvLock := holdInvalidationLock(t)
	releaseSweepLock := holdSweepLock(t)

	// Simulate zero free inodes: any new file creation fails with ENOSPC.
	origStampCreate := stampCreateTemp
	origFenceCreate := fenceCreateFile
	enospc := errors.New("no space left on device")
	stampCreateTemp = func(string) (*os.File, error) { return nil, enospc }
	fenceCreateFile = func(string) (*os.File, error) { return nil, enospc }
	t.Cleanup(func() {
		stampCreateTemp = origStampCreate
		fenceCreateFile = origFenceCreate
	})

	err := Invalidate()
	if err == nil {
		t.Fatal("expected Invalidate to report lock contention / busy error")
	}
	if !errors.Is(err, session.ErrJudgmentCacheBusy) {
		t.Fatalf("Invalidate error = %v, want ErrJudgmentCacheBusy", err)
	}

	// Existing entry must NOT be served even though cleanup was skipped and no
	// new inode could be allocated.
	if _, ok := Lookup(existingKey, false, false, time.Hour); ok {
		t.Fatal("existing entry under old generation was served despite Invalidate")
	}
	if _, ok := CurrentGeneration(); ok {
		t.Fatal("expected CurrentGeneration to report ok=false while fenced")
	}
	stats, err := Stats(time.Hour)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.ActiveEntries != 0 {
		t.Fatalf("expected 0 active entries while fenced, got %+v", stats)
	}

	// Late in-flight Store under old generation must not publish or become servable.
	inFlightKey := testKey("in-flight-during-locks-and-enospc")
	if err := Store(inFlightKey, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(inFlightKey, false, false, time.Hour); ok {
		t.Fatal("in-flight entry from old generation must not be served while fenced")
	}

	// Once locks are released and inode creation is available again, Clear
	// advances .invalidated and resets .invalidated.fence in place.
	releaseInvLock()
	releaseSweepLock()
	stampCreateTemp = origStampCreate
	fenceCreateFile = origFenceCreate

	if _, err := Clear(); err != nil {
		t.Fatalf("Clear after recovery: %v", err)
	}
	if hasInvalidationFence(CacheDir()) {
		t.Fatal("expected fence to be reset after Clear")
	}
	genAfter, ok := CurrentGeneration()
	if !ok || genAfter != genBefore+1 {
		t.Fatalf("generation after recovery = %d ok=%t, want %d", genAfter, ok, genBefore+1)
	}
	if err := Store(inFlightKey, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(inFlightKey, false, false, time.Hour); ok {
		t.Fatal("old generation must remain rejected after recovery")
	}
	freshKey := testKey("fresh-after-enospc-recovery")
	if err := Store(freshKey, sampleJudgments(false, false), time.Hour, time.Now().Add(time.Second), genAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(freshKey, false, false, time.Hour); !ok {
		t.Fatal("fresh entry in new generation should hit after recovery")
	}
}

// Regression: when Store is initializing .invalidated.fence for the first time
// and pauses before publishing it, a concurrent Invalidate that cannot advance
// .invalidated (both .invalidated.lock and .sweep held) arms .invalidated.fence.
// Resuming Store must not overwrite the armed fence with the inactive marker or
// publish a judgment under the unchanged generation.
func TestStoreFenceInitDoesNotClearConcurrentArming(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	origLockWait := invalidationLockWait
	origClearWait := invalidationClearWait
	invalidationLockWait = 25 * time.Millisecond
	invalidationClearWait = 25 * time.Millisecond
	t.Cleanup(func() {
		invalidationLockWait = origLockWait
		invalidationClearWait = origClearWait
	})

	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	requestedBefore := time.Now().Add(-time.Second)

	// Hold both .invalidated.lock and .sweep before the first Store so
	// Invalidate cannot advance .invalidated and cleanup is blocked.
	if _, err := ensureJudgmentCacheDir(); err != nil {
		t.Fatal(err)
	}
	releaseInvLock := holdInvalidationLock(t)
	releaseSweepLock := holdSweepLock(t)

	// Confirm .invalidated.fence does not yet exist before the first Store.
	fencePath := filepath.Join(CacheDir(), session.JudgmentInvalidationFenceName)
	if _, err := os.Lstat(fencePath); !os.IsNotExist(err) {
		t.Fatalf("expected fence to not exist yet, lstat err=%v", err)
	}

	hookRan := false
	var invErr error
	origHook := fenceBeforePublishHook
	fenceBeforePublishHook = func() {
		if hookRan {
			return
		}
		hookRan = true
		invErr = Invalidate()
	}
	t.Cleanup(func() { fenceBeforePublishHook = origHook })

	key := testKey("first-store-racing-with-invalidate")
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatalf("Store returned unexpected error: %v", err)
	}
	if !hookRan {
		t.Fatal("expected fenceBeforePublishHook to run during first Store")
	}
	if invErr == nil || !errors.Is(invErr, session.ErrJudgmentCacheBusy) {
		t.Fatalf("Invalidate error = %v, want ErrJudgmentCacheBusy", invErr)
	}

	// Store must not have overwritten the armed fence, and must not have
	// published the judgment under the unchanged generation.
	if !hasInvalidationFence(CacheDir()) {
		t.Fatal("first-store fence initialization cleared the concurrently armed fence")
	}
	if _, ok := CurrentGeneration(); ok {
		t.Fatal("expected CurrentGeneration to report ok=false while fenced")
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("judgment from unchanged generation must not be served after concurrent arming")
	}
	if p, ok := entryPath(key); ok {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("Store should have skipped publishing %s while fenced, lstat err=%v", p, err)
		}
	}

	// Release locks and recover via Clear; old generation stays rejected and
	// fresh entries in the new generation succeed.
	releaseInvLock()
	releaseSweepLock()
	if _, err := Clear(); err != nil {
		t.Fatalf("Clear after recovery: %v", err)
	}
	if hasInvalidationFence(CacheDir()) {
		t.Fatal("expected fence to be reset after Clear")
	}
	genAfter, ok := CurrentGeneration()
	if !ok || genAfter != genBefore+1 {
		t.Fatalf("generation after recovery = %d ok=%t, want %d", genAfter, ok, genBefore+1)
	}
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("old generation must remain rejected after recovery")
	}
	freshKey := testKey("fresh-after-first-store-race-recovery")
	if err := Store(freshKey, sampleJudgments(false, false), time.Hour, time.Now().Add(time.Second), genAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(freshKey, false, false, time.Hour); !ok {
		t.Fatal("fresh entry in new generation should hit after recovery")
	}
}
