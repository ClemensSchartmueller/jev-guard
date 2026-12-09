//go:build windows

package session

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Session files are replaced while lock-free readers may have them open. Go's
// os.ReadFile opens without FILE_SHARE_DELETE and os.Rename uses MoveFileEx,
// so every rename over a file a reader holds open fails with a sharing
// violation and is retried while the writer holds the session lock (#172).
// readSharedFile and replaceFile remove that conflict: readers share delete
// access, and the replacement uses POSIX semantics, which unlinks the old
// file even while it is open. A reader keeps reading the content it opened.

var procSetFileInformationByHandle = kernel32.NewProc("SetFileInformationByHandle")

const (
	fileRenameInfoEx = 22 // FILE_INFO_BY_HANDLE_CLASS FileRenameInfoEx

	fileRenameFlagReplaceIfExists = 0x00000001
	fileRenameFlagPOSIXSemantics  = 0x00000002

	accessDelete               = 0x00010000 // DELETE
	fileFlagOpenReparsePoint   = 0x00200000
	errorInvalidFunction       = syscall.Errno(1)
	errorInvalidParameter      = syscall.Errno(87)
	errorNotSupported          = syscall.Errno(50)
	shareReadWriteDelete       = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
	fileRenameInfoNameOffset   = unsafe.Offsetof(fileRenameInfo{}.FileName)
	fileRenameInfoMinimumBytes = unsafe.Sizeof(fileRenameInfo{})
)

// fileRenameInfo mirrors FILE_RENAME_INFO with the Flags member of its union.
type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  syscall.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

// readSharedFile is os.ReadFile, except that it opens the file with
// FILE_SHARE_DELETE so a concurrent replaceFile over it does not fail.
func readSharedFile(path string) ([]byte, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, shareReadWriteDelete, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	return io.ReadAll(f)
}

// replaceFile renames src over dst. It first tries a POSIX-semantics rename,
// which succeeds while readers that share delete access have dst open. Where
// the filesystem or Windows version does not support it (FAT, Windows before
// 10 1709), it falls back to os.Rename.
func replaceFile(src, dst string) error {
	err := posixRename(src, dst)
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == errorInvalidParameter || errno == errorNotSupported || errno == errorInvalidFunction) {
		return os.Rename(src, dst)
	}
	return &os.LinkError{Op: "rename", Old: src, New: dst, Err: err}
}

func posixRename(src, dst string) error {
	if err := procSetFileInformationByHandle.Find(); err != nil {
		return errorNotSupported
	}
	absDst, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	name, err := syscall.UTF16FromString(absDst)
	if err != nil {
		return err
	}
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(srcPtr, accessDelete, shareReadWriteDelete, nil, syscall.OPEN_EXISTING, fileFlagOpenReparsePoint, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)

	nameBytes := uintptr(len(name)-1) * 2 // without the terminating NUL
	size := fileRenameInfoNameOffset + nameBytes + 2
	if size < fileRenameInfoMinimumBytes {
		size = fileRenameInfoMinimumBytes
	}
	buf := make([]uint64, (size+7)/8) // 8-byte aligned, like the C struct
	info := (*fileRenameInfo)(unsafe.Pointer(&buf[0]))
	info.Flags = fileRenameFlagReplaceIfExists | fileRenameFlagPOSIXSemantics
	info.FileNameLength = uint32(nameBytes)
	copy(unsafe.Slice(&info.FileName[0], len(name)), name)

	r, _, e := procSetFileInformationByHandle.Call(uintptr(h), fileRenameInfoEx, uintptr(unsafe.Pointer(info)), size)
	if r == 0 {
		return e
	}
	return nil
}
