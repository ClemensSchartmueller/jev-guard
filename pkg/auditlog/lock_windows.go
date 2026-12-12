//go:build windows

package auditlog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx                 = kernel32.NewProc("LockFileEx")
	procUnlockFileEx               = kernel32.NewProc("UnlockFileEx")
	procSetFileInformationByHandle = kernel32.NewProc("SetFileInformationByHandle")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errorLockViolation      = syscall.Errno(33) // ERROR_LOCK_VIOLATION

	fileRenameInfoEx              = 22 // FILE_INFO_BY_HANDLE_CLASS FileRenameInfoEx
	fileRenameFlagReplaceIfExists = 0x00000001
	fileRenameFlagPOSIXSemantics  = 0x00000002
	accessDelete                  = 0x00010000 // DELETE
	fileFlagOpenReparsePoint      = 0x00200000
	shareAll                      = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
)

// openLockFile opens the rotation lock file without following a reparse point
// and requires a regular file with one link, as for the log. LockFileEx needs
// a handle with GENERIC_READ or GENERIC_WRITE, which the log's append-only
// handle does not have, so the lock file is opened with both. It is created
// when create is set.
const rotationSupported = true

func (dir rotationDir) openLockFile(path string, create bool) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	disposition := uint32(syscall.OPEN_EXISTING)
	if create {
		disposition = syscall.OPEN_ALWAYS
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, shareAll, nil, disposition, syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := requireDiskFile(path, h); err != nil {
		syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// tryLock takes a non-blocking exclusive LockFileEx lock on the first byte of
// f. It reports false with a nil error when another handle holds it.
func tryLock(f *os.File) (bool, error) {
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

func unlockFile(f *os.File) error {
	var ol syscall.Overlapped
	r, _, err := procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	if r == 0 {
		return err
	}
	return nil
}

// renameLog moves the log to the rotated path. Appenders open the log with
// FILE_SHARE_DELETE, so it can be renamed while they hold it. The rotated path
// may also be open (an appender that wrote into it after the last rotation),
// which a plain MoveFileEx cannot replace; a POSIX-semantics rename can. The
// source is opened without following a reparse point. Where POSIX semantics
// are unsupported (FAT, older Windows, some network filesystems) it falls back
// to os.Rename, and a failure there is retried by a later append. The same
// approach is used for session files (#172).
func (dir rotationDir) renameLog(src, dst string) error {
	err := posixRename(src, dst)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(src, dst)
}

// fileRenameInfo mirrors FILE_RENAME_INFO with the Flags member of its union.
type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  syscall.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func posixRename(src, dst string) error {
	if err := procSetFileInformationByHandle.Find(); err != nil {
		return err
	}
	name, err := syscall.UTF16FromString(longPath(dst))
	if err != nil {
		return err
	}
	srcPtr, err := syscall.UTF16PtrFromString(longPath(src))
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(srcPtr, accessDelete, shareAll, nil, syscall.OPEN_EXISTING, fileFlagOpenReparsePoint, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)

	nameBytes := uintptr(len(name)-1) * 2 // without the terminating NUL
	size := unsafe.Offsetof(fileRenameInfo{}.FileName) + nameBytes + 2
	if minimum := unsafe.Sizeof(fileRenameInfo{}); size < minimum {
		size = minimum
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

// longPath returns path in a form CreateFile and FILE_RENAME_INFO accept
// beyond MAX_PATH: an absolute path, with the \\?\ prefix when it is long.
func longPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if len(abs) < 248 || strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(abs, `\\.\`) {
		return abs
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:]
	}
	return `\\?\` + abs
}
