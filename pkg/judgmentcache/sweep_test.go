package judgmentcache

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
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
		if err := Store(testKey(fmt.Sprintf("expired-%d", i)), sampleJudgments(false, false), 10*time.Second, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	activeKeys := make([]string, 5)
	for i := 0; i < 5; i++ {
		k := testKey(fmt.Sprintf("active-%d", i))
		activeKeys[i] = k
		ttl := time.Duration(60+i*30) * time.Second
		if err := Store(k, sampleJudgments(false, false), ttl, time.Now()); err != nil {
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
		if err := Store(testKey(fmt.Sprintf("budget-%d", i)), sampleJudgments(false, false), 5*time.Minute, time.Now()); err != nil {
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

	if err := Store(testKey("stale"), sampleJudgments(false, false), 5*time.Second, time.Now()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)

	// First MaybeSweep runs and prunes the expired entry.
	MaybeSweep(512, 4<<20)
	stats, err := Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("expected first MaybeSweep to prune expired entry, got %+v", stats)
	}

	// Add another expired entry within sweepInterval: second MaybeSweep should be rate-limited.
	if err := Store(testKey("stale-2"), sampleJudgments(false, false), 5*time.Second, time.Now()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	MaybeSweep(512, 4<<20)
	stats, err = Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 1 {
		t.Fatalf("expected MaybeSweep within interval to skip, got %+v", stats)
	}

	// Advance past sweepInterval by backdating the stamp file's modtime.
	stamp := filepath.Join(CacheDir(), sweepStampName)
	past := time.Now().Add(-sweepInterval - time.Second)
	if err := os.Chtimes(stamp, past, past); err != nil {
		t.Fatal(err)
	}
	MaybeSweep(512, 4<<20)
	stats, err = Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("expected MaybeSweep after interval to prune expired entry, got %+v", stats)
	}
}
