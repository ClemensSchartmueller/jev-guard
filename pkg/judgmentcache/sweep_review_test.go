package judgmentcache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/session"
)

func pinSweepClock(t *testing.T, now *time.Time) {
	t.Helper()
	origCacheNow, origSweepNow := cacheNow, sweepNow
	t.Cleanup(func() { cacheNow, sweepNow = origCacheNow, origSweepNow })
	cacheNow = func() time.Time { return *now }
	sweepNow = func() time.Time { return *now }
}

func entryExists(t *testing.T, key string) bool {
	t.Helper()
	path, _ := entryPath(key)
	_, err := os.Lstat(path)
	return err == nil
}

// Without CreatedAt, the configured TTL is measured from RequestedAt, not from
// how close the stored expiry is.
func TestEntryExpiredAnchorsMissingCreatedAtToRequestedAt(t *testing.T) {
	requested := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	entry := &CacheEntry{RequestedAt: requested, ExpiresAt: requested.Add(5 * time.Minute)}
	for _, at := range []time.Duration{time.Minute, 4*time.Minute + 30*time.Second} {
		if !entryExpired(entry, requested.Add(at), time.Minute) {
			t.Fatalf("entry requested at 12:00 with a 1m TTL must be expired at +%v", at)
		}
	}
	if entryExpired(entry, requested.Add(30*time.Second), time.Minute) {
		t.Fatal("entry within the configured TTL must stay valid")
	}
}

// A read error that is not about size does not show the entry is corrupt.
func TestSweepKeepsEntryOnTransientReadError(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	pinSweepClock(t, &now)
	key := testKey("transient-read")
	if err := Store(key, sampleJudgments(false, false), 10*time.Minute, now, 0); err != nil {
		t.Fatal(err)
	}
	path, _ := entryPath(key)
	origOpen := sweepOpenFile
	t.Cleanup(func() { sweepOpenFile = origOpen })
	sweepOpenFile = func(p string) (*os.File, error) {
		if p == path {
			return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EIO}
		}
		return origOpen(p)
	}
	if removed := Sweep(10, 4<<20); removed != 0 {
		t.Fatalf("Sweep removed %d entries after a transient read error, want 0", removed)
	}
	if !entryExists(t, key) {
		t.Fatal("entry was deleted after a transient read error")
	}
}

// An entry stored under a generation published after Sweep read the stamp
// must not be deleted on the basis of the older snapshot.
func TestSweepKeepsEntryFromNewerGeneration(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	pinSweepClock(t, &now)
	key := testKey("newer-generation")
	if err := Store(key, sampleJudgments(false, false), 10*time.Minute, now, 0); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Dir(func() string { p, _ := entryPath(key); return p }())

	// The hook below moves the pinned clock; keep the pass inside its budget.
	origReadDir, origBudget := sweepReadDir, sweepBudget
	t.Cleanup(func() { sweepReadDir, sweepBudget = origReadDir, origBudget })
	sweepBudget = time.Hour
	sweepReadDir = func(p string) ([]os.DirEntry, error) {
		if p == shard {
			now = now.Add(time.Second)
			if err := writeInvalidationStamp(now); err != nil {
				t.Errorf("writeInvalidationStamp: %v", err)
			}
			gen, ok := CurrentGeneration()
			if !ok {
				t.Error("expected a generation after invalidation")
			}
			now = now.Add(time.Second)
			if err := Store(key, sampleJudgments(false, false), 10*time.Minute, now, gen); err != nil {
				t.Errorf("Store: %v", err)
			}
		}
		return origReadDir(p)
	}
	if removed := Sweep(10, 4<<20); removed != 0 {
		t.Fatalf("Sweep removed %d entries, want 0", removed)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("Sweep deleted an entry stored in the newer generation")
	}
}

// When an entry counted by an earlier pass expires before eviction, the quota
// decision is stale and no live entry is evicted.
func TestSweepAbandonsQuotaEvictionWhenCountedEntryExpires(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	pinSweepClock(t, &now)
	key := testKey("sole-live-entry")
	if err := Store(key, sampleJudgments(false, false), time.Hour, now, 0); err != nil {
		t.Fatal(err)
	}
	// An earlier pass counted one entry, which expires in 10s.
	st := sweepCycleState{
		NextShard: key[:2],
		Width:     1,
		Buckets:   []sweepBucket{{Expiry: now.Add(10 * time.Second).Unix(), Entries: 1, Bytes: 100}},
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(CacheDir(), sweepStateName), data, 0600); err != nil {
		t.Fatal(err)
	}
	origHook := sweepBeforeRemoveHook
	t.Cleanup(func() { sweepBeforeRemoveHook = origHook })
	sweepBeforeRemoveHook = func(string) { now = now.Add(11 * time.Second) }

	if removed := Sweep(1, 4<<20); removed != 0 {
		t.Fatalf("Sweep removed %d entries on a stale quota count, want 0", removed)
	}
	if !entryExists(t, key) {
		t.Fatal("Sweep evicted the sole live entry after the counted entry expired")
	}
}

// A damaged stamp disables caching until Clear publishes a fresh epoch, which
// must not reuse a generation an in-flight request may hold.
func TestClearRecoversDamagedInvalidationStamp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	pinSweepClock(t, &now)
	inFlightGen, ok := CurrentGeneration()
	if !ok {
		t.Fatal("expected initial generation")
	}
	inFlightRequested := now
	if err := writeInvalidationStamp(now); err != nil {
		t.Fatal(err)
	}
	dir := CacheDir()
	if err := writeInvalidationFence(dir); err != nil {
		t.Fatal(err)
	}
	// A torn in-place rewrite: an old JSON suffix remains after a shorter payload.
	stamp := filepath.Join(dir, session.JudgmentInvalidationStampName)
	if err := os.WriteFile(stamp, []byte(`{"generation":2}"invalidated_at":"x"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeInvalidationStamp(now); err == nil {
		t.Fatal("an ordinary invalidation must not overwrite a damaged stamp")
	}
	if _, ok := CurrentGeneration(); ok {
		t.Fatal("a damaged stamp must disable caching")
	}

	now = now.Add(time.Second)
	if _, err := Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	gen, ok := CurrentGeneration()
	if !ok {
		t.Fatal("Clear did not restore a readable stamp")
	}
	if gen == 0 || gen == inFlightGen || gen < 1<<62 {
		t.Fatalf("recovered generation %d may collide with an in-flight generation", gen)
	}
	if hasInvalidationFence(dir) {
		t.Fatal("Clear left the fence armed after publishing the new epoch")
	}

	// A request that was in flight before the recovery cannot publish.
	staleKey := testKey("in-flight-before-recovery")
	_ = Store(staleKey, sampleJudgments(false, false), 10*time.Minute, inFlightRequested, inFlightGen)
	if _, ok := Lookup(staleKey, false, false, time.Hour); ok {
		t.Fatal("judgment from before the recovery was served")
	}
	// New requests cache again.
	now = now.Add(time.Second)
	key := testKey("after-recovery")
	if err := Store(key, sampleJudgments(false, false), 10*time.Minute, now, gen); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); !ok {
		t.Fatal("caching did not resume after recovery")
	}
}
