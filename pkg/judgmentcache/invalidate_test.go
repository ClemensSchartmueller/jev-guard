package judgmentcache

import (
	"os"
	"path/filepath"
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
	now = now.Add(time.Second)
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore); err != nil {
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
	if err := Store(key, sampleJudgments(false, false), time.Hour, requestedBefore); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("an entry requested before the invalidation must not be served")
	}

	// A request sent after the invalidation is served again.
	if err := Store(key, sampleJudgments(false, false), time.Hour, now); err != nil {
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
	key := testKey("same-instant")
	if err := Store(key, sampleJudgments(false, false), time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("an entry requested at the invalidation instant must not be served")
	}
}

// A stamp that cannot be read safely turns every lookup into a miss.
func TestLookupMissesOnUnsafeInvalidationStamp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	key := testKey("unsafe-stamp")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	stamp := filepath.Join(CacheDir(), session.JudgmentInvalidationStampName)
	for name, write := range map[string]func() error{
		"corrupt": func() error { return os.WriteFile(stamp, []byte("not a time"), 0600) },
		"symlink": func() error {
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(target, []byte(time.Unix(0, 0).UTC().Format(time.RFC3339Nano)), 0600); err != nil {
				return err
			}
			return os.Symlink(target, stamp)
		},
	} {
		_ = os.Remove(stamp)
		if err := write(); err != nil {
			t.Skipf("%s: %v", name, err)
		}
		if _, ok := Lookup(key, false, false, time.Hour); ok {
			t.Fatalf("%s stamp: expected a miss", name)
		}
	}
}

// Clear keeps the invalidation stamp, so a user clear cannot reopen the window
// for entries requested before an authentication failure.
func TestClearKeepsInvalidationStamp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := Invalidate(); err != nil {
		t.Fatal(err)
	}
	if _, err := Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(CacheDir(), session.JudgmentInvalidationStampName)); err != nil {
		t.Fatalf("invalidation stamp must survive Clear: %v", err)
	}
}
