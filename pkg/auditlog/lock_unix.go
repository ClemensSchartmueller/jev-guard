//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package auditlog

import (
	"errors"
	"os"
	"syscall"
)

// openLockFile opens the rotation lock file with the log's protections,
// creating it when create is set.
const rotationSupported = true

func (dir rotationDir) openLockFile(path string, create bool) (*os.File, error) {
	f, _, err := dir.open(path, create)
	return f, err
}

// tryLock takes a non-blocking exclusive flock on f. It reports false with a
// nil error when another open file description holds the lock.
func tryLock(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return false, nil
		default:
			return false, err
		}
	}
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
