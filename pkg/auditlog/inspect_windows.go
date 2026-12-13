//go:build windows

package auditlog

import (
	"fmt"
	"os"
	"syscall"
)

// fileReadAttributes is FILE_READ_ATTRIBUTES: a handle that can read the
// file's attributes and link count, and neither its data nor write anything.
const fileReadAttributes = 0x0080

// Windows has no Unix mode for Append to restrict.
const looseModeApplies = false

// inspectFile checks what openNoFollow and requireDiskFile would refuse,
// through a handle opened for reading attributes only, and the read-only
// attribute, which makes the write open fail. Access control lists are not
// evaluated.
func inspectFile(path string, info os.FileInfo) error {
	name, err := syscall.UTF16PtrFromString(longPath(path))
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, fileReadAttributes, shareAll, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer syscall.CloseHandle(h)
	if err := requireDiskFile(path, h); err != nil {
		return err
	}
	if info.Mode().Perm()&0200 == 0 {
		return fmt.Errorf("audit log %s is read-only", path)
	}
	return nil
}

// dirWritable cannot tell without creating a file: a directory's read-only
// attribute does not stop files being created in it, and access control
// lists are not evaluated.
func dirWritable(string) error { return ErrCreateUnverified }
