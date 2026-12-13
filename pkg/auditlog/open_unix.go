//go:build unix

package auditlog

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// createRetries bounds how often a create-open that failed with ENOENT is
// tried again. On macOS, open(2) with O_CREAT can fail with ENOENT while
// another process is creating the same name, although the parent directory
// exists: CI saw it on the rotation lock file, which is never removed. Every
// appender creates the log, the fresh log and the lock file this way at once.
const createRetries = 10

// retryCreate runs open until it stops failing with ENOENT, at most
// createRetries times. Without create, ENOENT is final.
func retryCreate[T any](create bool, open func() (T, error)) (T, error) {
	for attempt := 1; ; attempt++ {
		v, err := open()
		if !create || !errors.Is(err, syscall.ENOENT) || attempt == createRetries {
			return v, err
		}
	}
}

// openNoFollow opens path with O_NOFOLLOW, so a symbolic link in the final
// component fails instead of being followed. O_NONBLOCK keeps a FIFO from
// blocking the open; it is refused as non-regular afterwards.
func openNoFollow(path string, create bool) (*os.File, error) {
	flag := os.O_WRONLY | os.O_APPEND | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flag |= os.O_CREATE
	}
	return retryCreate(create, func() (*os.File, error) { return os.OpenFile(path, flag, 0600) })
}

// prepareFile checks the opened file's link count before changing its mode.
func prepareFile(f *os.File, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if ok && st.Nlink == 0 {
		return fmt.Errorf("audit log %s %w", f.Name(), errRemoved)
	}
	if !ok || st.Nlink != 1 {
		return fmt.Errorf("audit log %s must have exactly one hard link", f.Name())
	}
	mode := info.Mode()
	if mode.Perm()&^0600 == 0 {
		return nil
	}
	if err := f.Chmod(mode.Perm() & 0600); err != nil {
		return fmt.Errorf("restrict audit log permissions: %w", err)
	}
	return nil
}

// isRemoved reports whether the open file f no longer has a name: rotation
// replaced it after it was opened.
func isRemoved(f *os.File) (bool, error) {
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 0, nil
}
