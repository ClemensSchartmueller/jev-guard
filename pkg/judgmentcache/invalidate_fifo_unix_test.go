//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package judgmentcache

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/session"
)

// When stamp advancement fails and .invalidated.fence has been replaced by a
// FIFO with no reader, Invalidate must reject it without blocking on open so
// the fail-safe verdict path stays bounded.
func TestInvalidateDoesNotBlockOnFIFOFence(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	origWait := invalidationLockWait
	invalidationLockWait = 25 * time.Millisecond
	t.Cleanup(func() { invalidationLockWait = origWait })

	key := testKey("fifo-fence")
	if err := Store(key, sampleJudgments(false, false), time.Hour, time.Now().Add(-time.Second), 0); err != nil {
		t.Fatal(err)
	}
	fence := filepath.Join(CacheDir(), session.JudgmentInvalidationFenceName)
	if err := os.Remove(fence); err != nil {
		t.Fatalf("remove pre-allocated fence: %v", err)
	}
	if err := syscall.Mkfifo(fence, 0600); err != nil {
		t.Fatalf("mkfifo fence: %v", err)
	}

	// Hold .invalidated.lock so stamp advancement fails and Invalidate attempts
	// to arm .invalidated.fence in place.
	holdInvalidationLock(t)

	done := make(chan error, 1)
	go func() { done <- Invalidate() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Invalidate blocked opening a FIFO at .invalidated.fence")
	}
	if err == nil {
		t.Fatal("expected Invalidate error when stamp lock is held and fence is a FIFO")
	}
	if _, ok := Lookup(key, false, false, time.Hour); ok {
		t.Fatal("expected lookup to fail closed while a non-regular file occupies .invalidated.fence")
	}
}
