//go:build unix

package auditlog

import (
	"fmt"
	"os"
	"syscall"
)

// Access modes for syscall.Access; POSIX fixes their values.
const (
	accessExecute = 0x1
	accessWrite   = 0x2
)

const looseModeApplies = true

// inspectFile checks what prepareFile and the write open would refuse: a link
// count other than one, or a file the caller cannot restrict or write.
func inspectFile(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return fmt.Errorf("audit log %s must have exactly one hard link", path)
	}
	// Group write access alone does not permit prepareFile's chmod.
	if !canRestrict(info.Mode(), st.Uid, os.Geteuid()) {
		return fmt.Errorf("cannot restrict audit log permissions on %s: file owned by another user", path)
	}
	if err := syscall.Access(path, accessWrite); err != nil {
		return &os.PathError{Op: "access", Path: path, Err: err}
	}
	return nil
}

func dirWritable(dir string) error {
	if err := syscall.Access(dir, accessWrite|accessExecute); err != nil {
		return &os.PathError{Op: "access", Path: dir, Err: err}
	}
	return nil
}

func canRestrict(mode os.FileMode, owner uint32, euid int) bool {
	return mode.Perm()&^0600 == 0 || euid == 0 || uint32(euid) == owner
}
