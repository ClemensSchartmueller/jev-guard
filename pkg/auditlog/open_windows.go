//go:build windows

package auditlog

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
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
		return fmt.Errorf("audit log %s is a reparse point (all reparse points including symbolic links are refused, including non-link types such as cloud or deduplicated files)", path)
	case info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0:
		return fmt.Errorf("audit log %s is not a regular file", path)
	case info.NumberOfLinks == 0:
		return fmt.Errorf("audit log %s %w", path, errRemoved)
	case info.NumberOfLinks != 1:
		return fmt.Errorf("audit log %s must have exactly one hard link", path)
	}
	return nil
}

// requireDiskFile already validated the handle, and Windows has no Unix mode to clamp.
func prepareFile(*os.File, os.FileInfo) error { return nil }

var procGetFileInformationByHandleEx = kernel32.NewProc("GetFileInformationByHandleEx")

const fileStandardInfo = 1 // FILE_INFO_BY_HANDLE_CLASS FileStandardInfo

// fileStandardInfoData mirrors FILE_STANDARD_INFO.
type fileStandardInfoData struct {
	AllocationSize int64
	EndOfFile      int64
	NumberOfLinks  uint32
	DeletePending  byte
	Directory      byte
}

// isRemoved reports whether the open file f no longer has a name: rotation
// replaced it after it was opened. A POSIX-semantics rename that replaces an
// open file leaves it delete-pending, possibly still counting its link, so
// both are checked.
func isRemoved(f *os.File) (bool, error) {
	var info fileStandardInfoData
	r, _, err := procGetFileInformationByHandleEx.Call(f.Fd(), fileStandardInfo, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if r == 0 {
		return false, &os.PathError{Op: "stat", Path: f.Name(), Err: err}
	}
	return info.NumberOfLinks == 0 || info.DeletePending != 0, nil
}
