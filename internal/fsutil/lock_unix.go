//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fsutil

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// OpenNoFollow prevents os.OpenFile from following a symlink at the final path component.
const OpenNoFollow = syscall.O_NOFOLLOW

// OpenNonBlock prevents os.OpenFile from blocking when opening non-regular files such as FIFOs.
const OpenNonBlock = syscall.O_NONBLOCK

// LockFile takes a blocking exclusive flock on f, retrying on EINTR.
func LockFile(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		default:
			return err
		}
	}
}

// TryLockFile takes a non-blocking exclusive flock on f. It reports false
// with a nil error when another open file description holds the lock.
func TryLockFile(f *os.File) (bool, error) {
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

// UnlockFile releases the flock held on f.
func UnlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// TouchLockFile sets the lock file's modification time to now.
func TouchLockFile(f *os.File) error {
	tv := syscall.NsecToTimeval(time.Now().UnixNano())
	return syscall.Futimes(int(f.Fd()), []syscall.Timeval{tv, tv})
}

// RemoveLockedFile unlinks the lock file while still holding its lock, then
// releases it. Errors are ignored: a lock file that stays is harmless.
func RemoveLockedFile(path string, f *os.File) {
	_ = os.Remove(path)
	_ = UnlockFile(f)
	_ = f.Close()
}
