package fsutil

import (
	"os"
	"time"
)

// LockFileWithin takes an exclusive lock on f, polling TryLockFile until the
// lock is acquired or wait elapses. It reports false with a nil error when
// another holder kept the lock for the whole wait, so a stalled holder (for
// example a suspended process) cannot block the caller without bound.
func LockFileWithin(f *os.File, wait time.Duration) (bool, error) {
	deadline := time.Now().Add(wait)
	backoff := time.Millisecond
	for {
		locked, err := TryLockFile(f)
		if locked || err != nil {
			return locked, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false, nil
		}
		if backoff > remaining {
			backoff = remaining
		}
		time.Sleep(backoff)
		if backoff < 20*time.Millisecond {
			backoff *= 2
		}
	}
}
