//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package fsutil

import (
	"errors"
	"os"
)

// OpenNoFollow is 0 on platforms without O_NOFOLLOW.
const OpenNoFollow = 0

// OpenNonBlock is 0 on platforms without O_NONBLOCK.
const OpenNonBlock = 0

// LockFile fails on platforms without a supported advisory lock.
func LockFile(*os.File) error {
	return errors.New("file locking is not supported on this platform")
}

// TryLockFile fails on platforms without a supported advisory lock, so
// callers report an error instead of proceeding without mutual exclusion.
func TryLockFile(*os.File) (bool, error) {
	return false, errors.New("file locking is not supported on this platform")
}

// UnlockFile is a no-op on platforms without a supported advisory lock.
func UnlockFile(*os.File) error { return nil }

// TouchLockFile is a no-op on platforms without a supported advisory lock.
func TouchLockFile(*os.File) error { return nil }

// RemoveLockedFile unlinks path and closes f.
func RemoveLockedFile(path string, f *os.File) {
	_ = os.Remove(path)
	_ = f.Close()
}
