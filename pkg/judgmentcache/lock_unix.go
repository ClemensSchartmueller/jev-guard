//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package judgmentcache

import (
	"errors"
	"os"
	"syscall"
	"time"
)

func tryLockFile(f *os.File) (bool, error) {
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

func touchLockFile(f *os.File) error {
	tv := syscall.NsecToTimeval(time.Now().UnixNano())
	return syscall.Futimes(int(f.Fd()), []syscall.Timeval{tv, tv})
}

// openNoFollow makes opening the sweep stamp fail on a final symlink.
const openNoFollow = syscall.O_NOFOLLOW
