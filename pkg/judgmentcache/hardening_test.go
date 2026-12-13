package judgmentcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/session"
)

func TestStoreRemovesTempFileWhenWriteFails(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	orig := storeWriteFile
	t.Cleanup(func() { storeWriteFile = orig })
	storeWriteFile = func(name string, data []byte, perm os.FileMode) error {
		if err := os.WriteFile(name, data[:len(data)/2], perm); err != nil {
			return err
		}
		return errors.New("short write")
	}

	key := testKey("partial-write")
	if err := Store(key, sampleJudgments(false, false), time.Minute, time.Now(), 0); err == nil {
		t.Fatal("expected Store to report the write failure")
	}
	path, _ := entryPath(key)
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if strings.Contains(ent.Name(), ".tmp.") {
			t.Fatalf("temporary file %q left behind after failed write", ent.Name())
		}
	}
}

// linkCacheRootOutside replaces <state>/cache with a symlink to a directory
// outside the state dir that holds a plausible cache layout.
func linkCacheRootOutside(t *testing.T, key string) (outsideEntry, outsideKeep string) {
	t.Helper()
	state := session.GetJevguardDir()
	outside := t.TempDir()
	shard := filepath.Join(outside, "judgments", key[:2])
	if err := os.MkdirAll(shard, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(CacheEntry{
		Version:     EntrySchemaVersion,
		RequestedAt: time.Now().UTC(),
		ExpiresAt:   time.Now().Add(time.Hour).UTC(),
		Judgments:   *sampleJudgments(false, false),
	})
	if err != nil {
		t.Fatal(err)
	}
	outsideEntry = filepath.Join(shard, key+".json")
	if err := os.WriteFile(outsideEntry, data, 0600); err != nil {
		t.Fatal(err)
	}
	outsideKeep = filepath.Join(shard, "keep.txt")
	if err := os.WriteFile(outsideKeep, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(state, "cache")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	return outsideEntry, outsideKeep
}

func TestCacheRejectsSymlinkedAncestor(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("symlinked-ancestor")
	outsideEntry, outsideKeep := linkCacheRootOutside(t, key)

	if got, ok := Lookup(key, false, false, time.Hour); ok || got != nil {
		t.Fatalf("expected miss through symlinked cache ancestor, got (%+v, %t)", got, ok)
	}
	if _, err := Stats(MaxTTL); !errors.Is(err, session.ErrUnsafeJudgmentCacheDir) {
		t.Fatalf("expected Stats to report ErrUnsafeJudgmentCacheDir, got %v", err)
	}
	if _, err := Clear(); err == nil {
		t.Fatal("expected Clear to refuse a symlinked cache ancestor")
	}
	if err := session.ClearAllSessions(); err == nil {
		t.Fatal("expected ClearAllSessions to refuse a symlinked cache ancestor")
	}
	if removed := Sweep(1, 1); removed != 0 {
		t.Fatalf("Sweep removed %d files through a symlinked ancestor", removed)
	}
	for _, p := range []string{outsideEntry, outsideKeep} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("file outside the cache must remain untouched: %v", err)
		}
	}
}

func TestClearReportsRemovalFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX directory permissions and a non-root user")
	}
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("undeletable")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	path, _ := entryPath(key)
	shard := filepath.Dir(path)
	if err := os.Chmod(shard, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shard, 0700) })

	if _, err := Clear(); err == nil {
		t.Fatal("expected Clear to report the entry it could not remove")
	}
	if err := session.ClearAllSessions(); err == nil {
		t.Fatal("expected ClearAllSessions to report the entry it could not remove")
	}
}

func TestMaybeSweepLeavesSymlinkedStampTargetUntouched(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := Store(testKey("stamp"), sampleJudgments(false, false), time.Hour, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(target, []byte("original contents"), 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(target, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(CacheDir(), session.JudgmentSweepStampName)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	MaybeSweep(512, 4<<20)

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original contents" {
		t.Fatalf("stamp symlink target was modified: %q", got)
	}
}

func TestSweepMakesQuotaProgressWhenScanExceedsBudget(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }

	const total, limit = 600, 512
	for i := 0; i < total; i++ {
		if err := Store(testKey(fmt.Sprintf("quota-%d", i)), sampleJudgments(false, false), time.Hour, now, 0); err != nil {
			t.Fatal(err)
		}
	}

	for pass := 0; pass < 12; pass++ {
		Sweep(limit, 512<<20)
	}
	stats, err := Stats(MaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries > limit {
		t.Fatalf("cache still over quota after repeated sweeps: %d entries, limit %d", stats.TotalEntries, limit)
	}
	if stats.TotalEntries < limit/2 {
		t.Fatalf("sweep evicted far below quota: %d entries left, limit %d", stats.TotalEntries, limit)
	}
}

func TestSweepEvictsFromSingleOversizedShard(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origCacheNow, origSweepNow, origMaxOps := cacheNow, sweepNow, sweepMaxOps
	t.Cleanup(func() { cacheNow, sweepNow, sweepMaxOps = origCacheNow, origSweepNow, origMaxOps })
	cacheNow = func() time.Time { return now }
	sweepNow = func() time.Time { return now }
	sweepMaxOps = 32

	// Place 30 entries into a single shard so a single pass cannot finish scanning it.
	for i := 0; i < 30; i++ {
		key := fmt.Sprintf("ab%062x", i)
		if err := Store(key, sampleJudgments(false, false), time.Hour, now, 0); err != nil {
			t.Fatal(err)
		}
	}

	removed := Sweep(10, 512<<20)
	if removed == 0 {
		t.Fatal("expected Sweep to evict entries even when a single shard exceeds the scan budget")
	}
}

func TestStatsReportsUnreadableShard(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX directory permissions and a non-root user")
	}
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("unreadable-shard")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	path, _ := entryPath(key)
	shard := filepath.Dir(path)
	if err := os.Chmod(shard, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shard, 0700) })

	if _, err := Stats(MaxTTL); err == nil {
		t.Fatal("expected Stats to return an error when a shard directory cannot be read")
	}
}

func TestStatsReportsUnsearchableShard(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX directory permissions and a non-root user")
	}
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("unsearchable-shard")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	path, _ := entryPath(key)
	shard := filepath.Dir(path)
	// Mode 0400 allows ReadDir to list entry names while child Lstat fails with EACCES.
	if err := os.Chmod(shard, 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shard, 0700) })

	if _, err := Stats(MaxTTL); err == nil {
		t.Fatal("expected Stats to return an error when shard children cannot be inspected")
	}
}

func TestClearReportsNonEmptyShardRemovalFailure(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("non-empty-shard")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	path, _ := entryPath(key)
	shard := filepath.Dir(path)
	// A subdirectory inside a shard is not deleted by the file loop, causing os.Remove(shard) to fail.
	if err := os.Mkdir(filepath.Join(shard, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	removed, err := Clear()
	if err == nil {
		t.Fatal("expected Clear to report shard-removal failure when shard cannot be removed")
	}
	if removed != 1 {
		t.Fatalf("expected removed count 1 to be preserved on shard-removal error, got %d", removed)
	}
}

func TestStatsCountsInvalidJudgmentAsCorrupt(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("invalid-category-stats")
	path, _ := entryPath(key)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	body := fmt.Sprintf(`{"version":1,"expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"bogus","ViolationConfidence":0.9}}`, future)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	stats, err := Stats(MaxTTL)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if stats.TotalEntries != 1 || stats.CorruptEntries != 1 || stats.ActiveEntries != 0 || stats.ExpiredEntries != 0 {
		t.Fatalf("expected invalid judgment to be counted as corrupt, got %+v", stats)
	}
}
