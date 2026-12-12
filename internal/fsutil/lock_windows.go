//go:build windows

package fsutil

import (
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// OpenNoFollow is 0 on Windows where os.OpenFile has no O_NOFOLLOW equivalent;
// callers verify file identity with os.Lstat and os.SameFile.
const OpenNoFollow = 0

// OpenNonBlock is 0 on Windows where Unix O_NONBLOCK does not apply.
const OpenNonBlock = 0

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// LockFile takes a blocking exclusive LockFileEx lock on the first byte of f.
func LockFile(f *os.File) error {
	var ol syscall.Overlapped
	r, _, err := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock, 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	if r == 0 {
		return err
	}
	return nil
}

// TryLockFile takes a non-blocking exclusive LockFileEx lock on the first
// byte of f. It reports false with a nil error when another handle holds it.
func TryLockFile(f *os.File) (bool, error) {
	var ol syscall.Overlapped
	r, _, err := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock|lockfileFailImmediately, 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	if r != 0 {
		return true, nil
	}
	if errors.Is(err, errorLockViolation) || errors.Is(err, syscall.ERROR_IO_PENDING) {
		return false, nil
	}
	return false, err
}

// UnlockFile releases the LockFileEx lock held on f.
func UnlockFile(f *os.File) error {
	var ol syscall.Overlapped
	r, _, err := procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	if r == 0 {
		return err
	}
	return nil
}

// TouchLockFile sets the lock file's modification time to now, through the
// open handle (opening the path again would hit a sharing violation).
func TouchLockFile(f *os.File) error {
	ft := syscall.NsecToFiletime(time.Now().UnixNano())
	return syscall.SetFileTime(syscall.Handle(f.Fd()), nil, nil, &ft)
}

// RemoveLockedFile releases the lock and then deletes the lock file. Windows
// cannot delete a file while any handle is open on it, because Go opens files
// without FILE_SHARE_DELETE, so the deletion has to come after the close.
// Errors are ignored.
func RemoveLockedFile(path string, f *os.File) {
	_ = UnlockFile(f)
	_ = f.Close()
	_ = os.Remove(path)
}
