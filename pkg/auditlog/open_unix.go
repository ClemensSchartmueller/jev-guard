//go:build unix

package auditlog

import (
	"fmt"
	"os"
	"syscall"
)

// openNoFollow opens path with O_NOFOLLOW, so a symbolic link in the final
// component fails instead of being followed. O_NONBLOCK keeps a FIFO from
// blocking the open; it is refused as non-regular afterwards.
func openNoFollow(path string, create bool) (*os.File, error) {
	flag := os.O_WRONLY | os.O_APPEND | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flag |= os.O_CREATE
	}
	return os.OpenFile(path, flag, 0600)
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
