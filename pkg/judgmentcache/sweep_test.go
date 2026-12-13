package judgmentcache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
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
	writeSweepState(CacheDir(), sweepCycleState{NextShard: "01", Width: 1, Buckets: []sweepBucket{{Expiry: now.Add(time.Hour).Unix(), Entries: 2}}})
	if seeded := readSweepState(CacheDir(), now); seeded.NextShard != "01" {
		t.Fatalf("seeded sweep state did not load: %+v", seeded)
	} else if n, _ := seeded.totals(); n != 2 {
		t.Fatalf("seeded sweep state counts %d entries, want 2", n)
	}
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

// With default settings, automatic sweeps bring more than one pass's worth of
// live entries within judgment_cache_max_entries, even when the earliest
// counted entries expire between passes.
func TestMaybeSweepEnforcesDefaultEntryQuota(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	const total, limit, ttl = 600, 512, 300 * time.Second
	for i := 0; i < total; i++ {
		now = base.Add(time.Duration(i) * 400 * time.Millisecond)
		if err := Store(testKey(fmt.Sprintf("default-quota-%d", i)), sampleJudgments(false, false), ttl, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	// The first entry expires two seconds after the first pass.
	now = base.Add(ttl - 2*time.Second)

	stamp := filepath.Join(CacheDir(), session.JudgmentSweepStampName)
	for pass := 0; pass < 10; pass++ {
		MaybeSweep(limit, 4<<20)
		// Simulate the next hook arriving sweepContinueInterval later.
		now = now.Add(sweepContinueInterval + time.Second)
		past := time.Now().Add(-sweepContinueInterval - time.Second)
		if err := os.Chtimes(stamp, past, past); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := Stats(ttl)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries > limit {
		t.Fatalf("cache still over quota: %d entries, limit %d", stats.TotalEntries, limit)
	}
	expired := int((now.Sub(base.Add(ttl)) + 400*time.Millisecond - 1) / (400 * time.Millisecond))
	if stats.TotalEntries < total-expired-limit/2 {
		t.Fatalf("sweep evicted far below quota: %d entries left, limit %d", stats.TotalEntries, limit)
	}
	if _, err := os.Lstat(filepath.Join(CacheDir(), sweepStateName)); !os.IsNotExist(err) {
		t.Fatalf("expected the scan cycle to finish, state err=%v", err)
	}
}

// A shard larger than one pass's budget is resumed at the first uninspected
// entry, so the cycle reaches later shards.
func TestSweepResumesWithinOversizedShard(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow, origMaxOps := cacheNow, sweepNow, sweepMaxOps
	t.Cleanup(func() { cacheNow, sweepNow, sweepMaxOps = origCacheNow, origSweepNow, origMaxOps })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }
	sweepMaxOps = 32

	for i := 0; i < 30; i++ {
		if err := Store(fmt.Sprintf("ab%062x", i), sampleJudgments(false, false), time.Hour, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	// An expired entry in a later shard is only pruned once the cycle gets past "ab".
	lateKey := fmt.Sprintf("cd%062x", 1)
	if err := Store(lateKey, sampleJudgments(false, false), time.Minute, now, 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)

	lastEntry := ""
	for pass := 0; pass < 10; pass++ {
		Sweep(100, 512<<20)
		st := readSweepState(CacheDir(), now)
		if st.NextShard == "" {
			break
		}
		if st.NextShard == "ab" {
			if st.NextEntry <= lastEntry {
				t.Fatalf("pass %d did not advance within shard ab: next entry %q after %q", pass, st.NextEntry, lastEntry)
			}
			lastEntry = st.NextEntry
		}
	}
	if path, _ := entryPath(lateKey); func() bool { _, err := os.Lstat(path); return !os.IsNotExist(err) }() {
		t.Fatal("sweep never reached the shard after the oversized one")
	}
	if stats, err := Stats(time.Hour); err != nil || stats.ActiveEntries != 30 {
		t.Fatalf("expected all 30 live entries kept below quota, got %+v, %v", stats, err)
	}
}

// Expiry buckets drop counted entries once they may have expired and merge
// when there are too many, never counting an entry past its expiry.
func TestSweepCycleStateBuckets(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var st sweepCycleState
	st.NextShard = "00"
	for i := 0; i < 1000; i++ {
		st.count(base.Add(time.Duration(i)*time.Second), 10)
	}
	if len(st.Buckets) > maxSweepBuckets {
		t.Fatalf("got %d buckets, cap %d", len(st.Buckets), maxSweepBuckets)
	}
	if n, b := st.totals(); n != 1000 || b != 10000 {
		t.Fatalf("totals = %d, %d; want 1000, 10000", n, b)
	}
	testprofile.UseStateDir(t, t.TempDir())
	if err := os.MkdirAll(CacheDir(), 0700); err != nil {
		t.Fatal(err)
	}
	writeSweepState(CacheDir(), st)
	at := base.Add(500 * time.Second)
	got := readSweepState(CacheDir(), at)
	n, _ := got.totals()
	if n > 500 {
		t.Fatalf("counted %d entries at %v, but only 500 expire after it", n, at)
	}
	if n < 500-int(got.Width) {
		t.Fatalf("counted %d entries, undercount beyond one bucket of width %d", n, got.Width)
	}
}

// If TouchLockFile fails after WriteAt in markSweepStamp, the marker must be
// invalidated so the next MaybeSweep does not treat the skipped pass as recent.
func TestMaybeSweepInvalidatesStampWhenTouchFails(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	origTouch := sweepTouchLockFile
	t.Cleanup(func() {
		cacheNow, sweepNow = origCacheNow, origSweepNow
		sweepTouchLockFile = origTouch
	})
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	key := testKey("touch-fail-expired")
	if err := Store(key, sampleJudgments(false, false), 10*time.Second, now.Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)

	sweepTouchLockFile = func(*os.File) error { return errors.New("injected touch failure") }
	MaybeSweep(512, 4<<20)

	// Sweep was skipped, so the expired entry is still on disk and the stamp was truncated.
	path, _ := entryPath(key)
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("expected sweep to be skipped when TouchLockFile fails, lstat err=%v", err)
	}
	stampInfo, err := os.Lstat(filepath.Join(CacheDir(), session.JudgmentSweepStampName))
	if err != nil {
		t.Fatalf("lstat .sweep: %v", err)
	}
	if stampInfo.Size() != 0 {
		t.Fatalf("expected .sweep to be invalidated (size 0) on TouchLockFile failure, got size %d", stampInfo.Size())
	}

	// Restoring TouchLockFile allows the very next MaybeSweep to run immediately.
	sweepTouchLockFile = origTouch
	MaybeSweep(512, 4<<20)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected subsequent MaybeSweep to prune expired entry, lstat err=%v", err)
	}
}

// Sweep must verify entry identity under .commit.lock before removing a
// non-regular entry so a fresh replacement published by Store is preserved,
// while an unchanged symlink is removed without touching its target.
func TestSweepPreservesReplacementOfSymlinkEntry(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	origHook := sweepBeforeRemoveHook
	t.Cleanup(func() {
		cacheNow, sweepNow = origCacheNow, origSweepNow
		sweepBeforeRemoveHook = origHook
	})
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	replacedKey := testKey("symlink-replaced-by-store")
	unchangedKey := testKey("symlink-unchanged")
	if err := Store(replacedKey, sampleJudgments(false, false), time.Hour, now.Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}
	if err := Store(unchangedKey, sampleJudgments(false, false), time.Hour, now.Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	replacedPath, _ := entryPath(replacedKey)
	unchangedPath, _ := entryPath(unchangedKey)
	for _, p := range []string{replacedPath, unchangedPath} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
				t.Skipf("symlinks unavailable: %v", err)
			}
			t.Fatalf("create symlink %s: %v", p, err)
		}
	}

	// Simulate Store replacing replacedPath between Sweep's Lstat and removal.
	sweepBeforeRemoveHook = func(p string) {
		if p != replacedPath {
			return
		}
		if err := Store(replacedKey, sampleJudgments(false, false), time.Hour, now.Add(-time.Second), 0); err != nil {
			t.Errorf("concurrent Store failed: %v", err)
		}
	}

	Sweep(512, 4<<20)

	if _, ok := Lookup(replacedKey, false, false, time.Hour); !ok {
		t.Fatal("Sweep unlinked a fresh judgment that replaced a symlink")
	}
	if _, err := os.Lstat(unchangedPath); !os.IsNotExist(err) {
		t.Fatalf("expected unchanged symlink to be removed, lstat err=%v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "keep" {
		t.Fatalf("symlink target was modified or removed: data=%q err=%v", string(data), err)
	}
}
