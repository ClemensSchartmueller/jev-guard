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
// count other than one, and a file the current user cannot write.
func inspectFile(path string, info os.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return fmt.Errorf("audit log %s must have exactly one hard link", path)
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
