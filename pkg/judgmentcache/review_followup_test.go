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
func holdSweepLock(t *testing.T) {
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
		t.Fatalf("lock .sweep: locked=%t err=%v", locked, err)
	}
	t.Cleanup(func() {
		_ = fsutil.UnlockFile(f)
		_ = f.Close()
	})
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
