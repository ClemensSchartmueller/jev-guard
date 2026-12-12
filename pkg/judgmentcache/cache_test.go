package judgmentcache

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/evaluator"
)

func testKey(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:])
}

func sampleJudgments(hasIntent, pathVerified bool) *evaluator.JevJudgments {
	j := &evaluator.JevJudgments{
		DestructivePotential:  0.2,
		DestructiveConfidence: 0.92,
		ViolationCategory:     "none",
		ViolationConfidence:   0.95,
		Model:                 "jev-2026-01",
	}
	if !pathVerified {
		j.IsWorkspaceContained = 0.98
	}
	if hasIntent {
		j.IntentAlignment = "explicitly_requested"
		j.IntentConfidence = 0.91
	}
	return j
}

func TestStoreAndLookup(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("store-and-lookup")
	want := sampleJudgments(true, false)

	if got, ok := Lookup(key, true, false, 5*time.Minute); ok || got != nil {
		t.Fatalf("expected initial cache miss, got (%+v, %t)", got, ok)
	}
	if err := Store(key, want, 5*time.Minute, time.Now(), 0); err != nil {
		t.Fatalf("Store failed: %v", err)
	}

	path, ok := entryPath(key)
	if !ok {
		t.Fatal("entryPath returned false")
	}
	if filepath.Base(filepath.Dir(path)) != key[:2] {
		t.Fatalf("expected shard dir %q, got path %q", key[:2], path)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(CacheDir()); err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("cache dir perms = %o (err=%v), want 0700", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(filepath.Dir(path)); err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("shard dir perms = %o (err=%v), want 0700", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("entry file perms = %o (err=%v), want 0600", info.Mode().Perm(), err)
		}
	}

	got, ok := Lookup(key, true, false, 5*time.Minute)
	if !ok || got == nil {
		t.Fatalf("expected cache hit, got (%+v, %t)", got, ok)
	}
	if *got != *want {
		t.Fatalf("cached judgment = %+v, want %+v", *got, *want)
	}
}

func TestLookupExpiresWithoutDeletingEntry(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origNow := cacheNow
	t.Cleanup(func() { cacheNow = origNow })
	cacheNow = func() time.Time { return now }

	key := testKey("expiry")
	if err := Store(key, sampleJudgments(false, false), 60*time.Second, time.Now(), 0); err != nil {
		t.Fatalf("Store failed: %v", err)
	}
	if _, ok := Lookup(key, false, false, 60*time.Second); !ok {
		t.Fatal("expected hit before TTL")
	}

	now = now.Add(61 * time.Second)
	if got, ok := Lookup(key, false, false, 60*time.Second); ok || got != nil {
		t.Fatalf("expected miss after TTL, got (%+v, %t)", got, ok)
	}
	// Lookup is read-only so a slow reader never unlinks a concurrently published replacement;
	// Sweep handles expired entry cleanup.
	path, _ := entryPath(key)
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("expected Lookup not to unlink expired entry directly, lstat err=%v", err)
	}
	origSweepNow := sweepNow
	t.Cleanup(func() { sweepNow = origSweepNow })
	sweepNow = func() time.Time { return now }
	if removed := Sweep(512, 4<<20); removed != 1 {
		t.Fatalf("expected Sweep to remove 1 expired entry, removed %d", removed)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected Sweep to remove expired file, lstat err=%v", err)
	}
}

func TestLookupCapsExpiryAtConfiguredAndMaxTTL(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origNow := cacheNow
	t.Cleanup(func() { cacheNow = origNow })
	cacheNow = func() time.Time { return now }

	// Lowering maxTTL shortens already-written entries based on CreatedAt.
	key := testKey("lowered-ttl")
	if err := Store(key, sampleJudgments(false, false), 5*time.Minute, time.Now(), 0); err != nil {
		t.Fatalf("Store failed: %v", err)
	}
	now = now.Add(30 * time.Second)
	if _, ok := Lookup(key, false, false, time.Minute); !ok {
		t.Fatal("expected hit within lowered 1m TTL at +30s")
	}
	now = now.Add(31 * time.Second) // +61s total
	if got, ok := Lookup(key, false, false, time.Minute); ok || got != nil {
		t.Fatalf("expected miss after lowered 1m TTL at +61s, got (%+v, %t)", got, ok)
	}

	// Far-future ExpiresAt without CreatedAt is rejected as a miss.
	farKey := testKey("far-future-no-created")
	farPath, _ := entryPath(farKey)
	if err := os.MkdirAll(filepath.Dir(farPath), 0700); err != nil {
		t.Fatal(err)
	}
	body := `{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`
	if err := os.WriteFile(farPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if got, ok := Lookup(farKey, false, false, MaxTTL); ok || got != nil {
		t.Fatalf("expected miss for far-future expires_at, got (%+v, %t)", got, ok)
	}

	// Far-future ExpiresAt with CreatedAt is also rejected.
	farCreatedKey := testKey("far-future-with-created")
	farCreatedPath, _ := entryPath(farCreatedKey)
	if err := os.MkdirAll(filepath.Dir(farCreatedPath), 0700); err != nil {
		t.Fatal(err)
	}
	bodyWithCreated := fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","created_at":%q,"expires_at":"2099-01-01T00:00:00Z","judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, now.Format(time.RFC3339))
	if err := os.WriteFile(farCreatedPath, []byte(bodyWithCreated), 0600); err != nil {
		t.Fatal(err)
	}
	if got, ok := Lookup(farCreatedKey, false, false, MaxTTL); ok || got != nil {
		t.Fatalf("expected miss for far-future expires_at with created_at, got (%+v, %t)", got, ok)
	}
}

func TestLookupTreatsCorruptAndInvalidFilesAsMiss(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	future := time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339)
	cases := []struct {
		name string
		body string
	}{
		{"corrupt json", `{not-json`},
		{"wrong schema version", fmt.Sprintf(`{"version":99,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"missing requested_at", fmt.Sprintf(`{"version":1,"expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"requested_at after created_at", fmt.Sprintf(`{"version":1,"requested_at":"2099-01-01T00:00:00Z","created_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"invalid violation category", fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"bogus","ViolationConfidence":0.9}}`, future)},
		{"out of range destructive score", fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":9.9,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"missing destructive potential", fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"null destructive potential", fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":null,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"missing destructive confidence", fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)},
		{"oversized file", strings.Repeat(" ", int(maxCacheEntryBytes)+10)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := testKey("corrupt-" + tc.name)
			path, _ := entryPath(key)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if got, ok := Lookup(key, false, false, 10*time.Minute); ok || got != nil {
				t.Fatalf("expected miss for %s, got (%+v, %t)", tc.name, got, ok)
			}
		})
	}

	// Explicit zero DestructivePotential remains valid.
	zeroKey := testKey("explicit-zero-destructive")
	zeroPath, _ := entryPath(zeroKey)
	if err := os.MkdirAll(filepath.Dir(zeroPath), 0700); err != nil {
		t.Fatal(err)
	}
	zeroBody := fmt.Sprintf(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":%q,"judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`, future)
	if err := os.WriteFile(zeroPath, []byte(zeroBody), 0600); err != nil {
		t.Fatal(err)
	}
	got, ok := Lookup(zeroKey, false, false, 10*time.Minute)
	if !ok || got == nil || got.DestructivePotential != 0 {
		t.Fatalf("expected explicit zero DestructivePotential to hit, got (%+v, %t)", got, ok)
	}
}

func TestLookupRejectsSymlinkEntry(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("symlink-entry")
	path, _ := entryPath(key)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{"version":1,"requested_at":"2000-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","judgments":{"IsWorkspaceContained":0.9,"DestructivePotential":0.1,"DestructiveConfidence":0.9,"ViolationCategory":"none","ViolationConfidence":0.9}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got, ok := Lookup(key, false, false, 5*time.Minute); ok || got != nil {
		t.Fatalf("expected symlink entry to be rejected as miss, got (%+v, %t)", got, ok)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("symlink target outside cache must remain untouched: %v", err)
	}
}

func TestConcurrentLockFreeStoreAndLookup(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("concurrent-key")
	want := sampleJudgments(false, true)

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := Store(key, want, 5*time.Minute, time.Now(), 0); err != nil {
					errs <- fmt.Errorf("writer %d: %w", id, err)
					return
				}
			}
		}(i)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if got, ok := Lookup(key, false, true, 5*time.Minute); ok && *got != *want {
					errs <- fmt.Errorf("reader %d saw corrupt judgment %+v", id, *got)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	got, ok := Lookup(key, false, true, 5*time.Minute)
	if !ok || got == nil || *got != *want {
		t.Fatalf("final lookup = (%+v, %t), want %+v", got, ok, want)
	}
}

func TestStatsAndClear(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	origNow := cacheNow
	t.Cleanup(func() { cacheNow = origNow })
	cacheNow = func() time.Time { return now }

	if err := Store(testKey("active-1"), sampleJudgments(false, false), 5*time.Minute, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := Store(testKey("active-2"), sampleJudgments(true, false), 5*time.Minute, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := Store(testKey("expired-1"), sampleJudgments(false, false), 10*time.Second, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)

	stats, err := Stats(MaxTTL)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if stats.TotalEntries != 3 || stats.ActiveEntries != 2 || stats.ExpiredEntries != 1 || stats.TotalBytes <= 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	removed, err := Clear()
	if err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	if removed != 3 {
		t.Fatalf("Clear removed %d entries, want 3", removed)
	}
	stats, err = Stats(MaxTTL)
	if err != nil {
		t.Fatalf("Stats after Clear failed: %v", err)
	}
	if stats.TotalEntries != 0 || stats.TotalBytes != 0 {
		t.Fatalf("expected empty cache after Clear, got %+v", stats)
	}
}
