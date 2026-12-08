//go:build windows

package auditlog

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openNoFollow opens path for appending with FILE_FLAG_OPEN_REPARSE_POINT, so a
// symlink or junction in the final component is opened itself rather than
// followed, and then requires a disk file that is neither a reparse point nor
// a directory.
func openNoFollow(path string, create bool) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	disposition := uint32(syscall.OPEN_EXISTING)
	if create {
		disposition = syscall.OPEN_ALWAYS
	}
	// FILE_APPEND_DATA without FILE_WRITE_DATA: every write goes to the end.
	access := uint32(syscall.FILE_APPEND_DATA | syscall.FILE_WRITE_ATTRIBUTES | syscall.SYNCHRONIZE)
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	h, err := syscall.CreateFile(name, access, share, nil, disposition, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := requireDiskFile(path, h); err != nil {
		syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func requireDiskFile(path string, h syscall.Handle) error {
	kind, err := syscall.GetFileType(h)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	if kind != syscall.FILE_TYPE_DISK {
		return fmt.Errorf("audit log %s is not a regular file", path)
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	switch {
	case info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return fmt.Errorf("audit log %s is a symbolic link or reparse point", path)
	case info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0:
		return fmt.Errorf("audit log %s is not a regular file", path)
	}
	return nil
}

// clampMode is a no-op: Windows has no Unix permission bits to clamp.
func clampMode(*os.File, fs.FileMode) error { return nil }
