package judgmentcache

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"jev-guard/internal/fsutil"
	"jev-guard/internal/testprofile"
	"jev-guard/pkg/session"
)

func TestSweepPrunesExpiredAndEnforcesEntryQuota(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	// Create 2 expired entries and 5 active entries with staggered expirations.
	for i := 0; i < 2; i++ {
		if err := Store(testKey(fmt.Sprintf("expired-%d", i)), sampleJudgments(false, false), 10*time.Second, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	activeKeys := make([]string, 5)
	for i := 0; i < 5; i++ {
		k := testKey(fmt.Sprintf("active-%d", i))
		activeKeys[i] = k
		ttl := time.Duration(60+i*30) * time.Second
		if err := Store(k, sampleJudgments(false, false), ttl, now, 0); err != nil {
			t.Fatal(err)
		}
	}

	now = now.Add(20 * time.Second)
	removed := Sweep(3, 4<<20)
	if removed != 4 {
		t.Fatalf("Sweep removed %d files, want 4 (2 expired + 2 oldest active)", removed)
	}

	// Oldest 2 active entries should be evicted; newest 3 must remain intact.
	for i := 0; i < 2; i++ {
		if _, ok := Lookup(activeKeys[i], false, false, 5*time.Minute); ok {
			t.Fatalf("expected oldest active entry %d to be evicted", i)
		}
	}
	for i := 2; i < 5; i++ {
		if _, ok := Lookup(activeKeys[i], false, false, 5*time.Minute); !ok {
			t.Fatalf("expected newer active entry %d to remain intact", i)
		}
	}
}

func TestSweepRespectsBoundedOpBudget(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	for i := 0; i < 20; i++ {
		if err := Store(testKey(fmt.Sprintf("budget-%d", i)), sampleJudgments(false, false), 5*time.Minute, time.Now(), 0); err != nil {
			t.Fatal(err)
		}
	}

	origMaxOps := sweepMaxOps
	origLstat := sweepLstat
	t.Cleanup(func() {
		sweepMaxOps = origMaxOps
		sweepLstat = origLstat
	})
	sweepMaxOps = 12
	var calls atomic.Int32
	sweepLstat = func(path string) (os.FileInfo, error) {
		calls.Add(1)
		return os.Lstat(path)
	}

	Sweep(1, 1)
	if got := calls.Load(); got > int32(sweepMaxOps) {
		t.Fatalf("sweep made %d lstat calls, exceeding budget %d", got, sweepMaxOps)
	}
}

func TestMaybeSweepRateLimitsAndSkipsWhenLocked(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	if err := Store(testKey("stale"), sampleJudgments(false, false), 5*time.Second, now, 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)

	// First MaybeSweep runs and prunes the expired entry.
	MaybeSweep(512, 4<<20)
	stats, err := Stats(MaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("expected first MaybeSweep to prune expired entry, got %+v", stats)
	}

	// Add another expired entry within sweepInterval: second MaybeSweep should be rate-limited.
	if err := Store(testKey("stale-2"), sampleJudgments(false, false), 5*time.Second, now, 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	MaybeSweep(512, 4<<20)
	stats, err = Stats(MaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 1 {
		t.Fatalf("expected MaybeSweep within interval to skip, got %+v", stats)
	}

	// Advance past sweepInterval by backdating the stamp file's modtime.
	stamp := filepath.Join(CacheDir(), session.JudgmentSweepStampName)
	past := time.Now().Add(-sweepInterval - time.Second)
	if err := os.Chtimes(stamp, past, past); err != nil {
		t.Fatal(err)
	}
	MaybeSweep(512, 4<<20)
	stats, err = Stats(MaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("expected MaybeSweep after interval to prune expired entry, got %+v", stats)
	}
}

func TestMaybeSweepDoesNotRateLimitAfterPartialStampWrite(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	if err := Store(testKey("partial-stamp"), sampleJudgments(false, false), 5*time.Second, now, 0); err != nil {
		t.Fatal(err)
	}
	// Simulate a 1-byte partial write left in .sweep with a fresh mtime.
	stamp := filepath.Join(CacheDir(), session.JudgmentSweepStampName)
	if err := os.WriteFile(stamp, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)

	MaybeSweep(512, 4<<20)
	stats, err := Stats(MaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("partial 1-byte .sweep stamp must not rate-limit MaybeSweep, got %+v", stats)
	}
}

func TestSweepPrunesInvalidatedEntriesBeforeQuota(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	requestedBefore := now
	genBefore, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	// An entry published just before an invalidation whose cleanup was
	// skipped (Store refuses to publish already-invalidated judgments).
	lateKey := testKey("late-invalidated")
	validKey := testKey("valid-after")
	if err := Store(lateKey, sampleJudgments(false, false), 2*time.Hour, requestedBefore, genBefore); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := writeInvalidationStamp(now); err != nil {
		t.Fatal(err)
	}
	genAfter, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected post-invalidation generation")
	}

	// Store one valid live entry with a shorter TTL.
	now = now.Add(time.Second)
	if err := Store(validKey, sampleJudgments(false, false), 10*time.Minute, now, genAfter); err != nil {
		t.Fatal(err)
	}

	// With maxEntries=1, Sweep must remove the invalidated entry and preserve the valid entry.
	removed := Sweep(1, 4<<20)
	if removed != 1 {
		t.Fatalf("Sweep removed %d entries, want 1", removed)
	}
	if _, ok := Lookup(validKey, false, false, time.Hour); !ok {
		t.Fatal("expected valid entry to survive quota sweep")
	}
	if path, _ := entryPath(lateKey); func() bool { _, err := os.Lstat(path); return !os.IsNotExist(err) }() {
		t.Fatal("expected invalidated entry to be removed by Sweep")
	}

	// An unreadable/corrupt invalidation stamp must NOT cause Sweep to delete live entries.
	stamp := filepath.Join(CacheDir(), session.JudgmentInvalidationStampName)
	if err := os.WriteFile(stamp, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if removed := Sweep(10, 4<<20); removed != 0 {
		t.Fatalf("Sweep removed %d entries under unreadable invalidation stamp, want 0", removed)
	}
	if path, _ := entryPath(validKey); func() bool { _, err := os.Lstat(path); return err != nil }() {
		t.Fatal("Sweep must not delete entries when invalidation stamp is unreadable")
	}
}

func TestSweepDoesNotEvictBelowQuotaOnPartialScan(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow, origMaxOps := cacheNow, sweepNow, sweepMaxOps
	t.Cleanup(func() { cacheNow, sweepNow, sweepMaxOps = origCacheNow, origSweepNow, origMaxOps })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	// Shard 00 has 2 live entries and shard 01 has 1 live entry; total is 3 == maxEntries.
	k1 := fmt.Sprintf("00%062x", 1)
	k2 := fmt.Sprintf("00%062x", 2)
	k3 := fmt.Sprintf("01%062x", 3)
	for _, k := range []string{k1, k2, k3} {
		if err := Store(k, sampleJudgments(false, false), time.Hour, now, 0); err != nil {
			t.Fatal(err)
		}
	}

	// Budget allows scanning only the first shard (00) per pass.
	sweepMaxOps = 10
	for pass := 0; pass < 4; pass++ {
		if removed := Sweep(3, 4<<20); removed != 0 {
			t.Fatalf("pass %d: Sweep evicted %d live entries when total (3) <= limit (3)", pass, removed)
		}
	}
	for _, k := range []string{k1, k2, k3} {
		if _, ok := Lookup(k, false, false, time.Hour); !ok {
			t.Fatalf("entry %s was evicted despite cache being within quota", k)
		}
	}
}

func TestSweepDoesNotDeleteFreshReplacement(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow, origHook := cacheNow, sweepNow, sweepBeforeRemoveHook
	t.Cleanup(func() {
		cacheNow = origCacheNow
		sweepNow = origSweepNow
		sweepBeforeRemoveHook = origHook
	})
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	// Case 1: expired entry replaced by Store right before Sweep deletes it.
	expiredKey := testKey("race-expired")
	if err := Store(expiredKey, sampleJudgments(false, false), 10*time.Second, now, 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(20 * time.Second)
	expiredPath, _ := entryPath(expiredKey)
	replaced := false
	sweepBeforeRemoveHook = func(p string) {
		if p == expiredPath && !replaced {
			replaced = true
			if err := Store(expiredKey, sampleJudgments(false, false), time.Hour, now, 0); err != nil {
				t.Errorf("concurrent Store failed: %v", err)
			}
		}
	}
	if removed := Sweep(512, 4<<20); removed != 0 {
		t.Fatalf("expected Sweep not to remove freshly replaced entry, removed %d", removed)
	}
	if _, ok := Lookup(expiredKey, false, false, time.Hour); !ok {
		t.Fatal("freshly replaced entry must remain readable after Sweep")
	}

	// Case 2: quota-selected entry replaced by Store right before Sweep evicts it.
	otherKey := testKey("race-other")
	if err := Store(otherKey, sampleJudgments(false, false), 2*time.Hour, now, 0); err != nil {
		t.Fatal(err)
	}
	replacedQuota := false
	sweepBeforeRemoveHook = func(p string) {
		if p == expiredPath && !replacedQuota {
			replacedQuota = true
			if err := Store(expiredKey, sampleJudgments(false, false), 3*time.Hour, now, 0); err != nil {
				t.Errorf("concurrent Store during quota eviction failed: %v", err)
			}
		}
	}
	Sweep(1, 4<<20)
	if _, ok := Lookup(expiredKey, false, false, 3*time.Hour); !ok {
		t.Fatal("freshly replaced entry must survive quota eviction")
	}
}

func holdCacheLock(t *testing.T, name string) *os.File {
	t.Helper()
	if err := os.MkdirAll(CacheDir(), 0700); err != nil {
		t.Fatal(err)
	}
	f, ok := fsutil.OpenNoFollowRegularFile(filepath.Join(CacheDir(), name))
	if !ok {
		t.Fatalf("open %s", name)
	}
	t.Cleanup(func() { f.Close() })
	if err := fsutil.LockFile(f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestStoreSkipsBusyCommitLock(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	holdCacheLock(t, session.JudgmentCommitLockName)
	key := testKey("busy")
	done := make(chan error, 1)
	go func() { done <- Store(key, sampleJudgments(false, false), time.Hour, time.Now(), 0) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Store blocked on optional publication")
	}
	files, err := os.ReadDir(filepath.Join(CacheDir(), key[:2]))
	if err != nil || len(files) != 0 {
		t.Fatalf("expected empty shard, got %v, %v", files, err)
	}
}

func TestClearWaitsForSweepStatePublication(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	f := holdCacheLock(t, session.JudgmentSweepStampName)
	done := make(chan error, 1)
	go func() { _, err := Clear(); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("clear returned during sweep: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	state := filepath.Join(CacheDir(), sweepStateName)
	if err := os.WriteFile(state, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.UnlockFile(f); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("clear blocked after sweep")
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("expected sweep state removed, got %v", err)
	}
}

func TestRecentSweepRejectsWrongMarkerOfCorrectSize(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	f := holdCacheLock(t, session.JudgmentSweepStampName)
	if _, err := f.WriteAt([]byte("xx"), 0); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if recentSweep(f, info) {
		t.Fatal("invalid marker rate-limited a sweep")
	}
}

func TestReplacementInvalidatesCountedShard(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Now().UTC()
	setCacheNow(t, &now)
	old := sweepNow
	t.Cleanup(func() { sweepNow = old })
	sweepNow = func() time.Time { return now }
	keys := []string{fmt.Sprintf("00%062x", 1), fmt.Sprintf("00%062x", 2), fmt.Sprintf("01%062x", 3)}
	for _, key := range keys {
		if err := Store(key, sampleJudgments(false, false), time.Hour, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	writeSweepState(CacheDir(), sweepCycleState{NextShard: "01", SeenEntries: 2, ValidUntil: now.Add(time.Hour)})
	if err := Store(keys[0], sampleJudgments(false, false), time.Second, now, 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	Sweep(2, 0)
	for _, key := range keys[1:] {
		if _, ok := Lookup(key, false, false, time.Hour); !ok {
			t.Fatalf("evicted live entry %s", key)
		}
	}
}
