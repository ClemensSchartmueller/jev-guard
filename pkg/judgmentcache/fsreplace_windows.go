//go:build windows

package judgmentcache

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var procSetFileInformationByHandle = kernel32.NewProc("SetFileInformationByHandle")

const (
	fileRenameInfoEx = 22 // FILE_INFO_BY_HANDLE_CLASS FileRenameInfoEx

	fileRenameFlagReplaceIfExists = 0x00000001
	fileRenameFlagPOSIXSemantics  = 0x00000002

	accessDelete               = 0x00010000 // DELETE
	fileFlagBackupSemantics    = 0x02000000
	fileFlagOpenReparsePoint   = 0x00200000
	shareReadWriteDelete       = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
	fileRenameInfoNameOffset   = unsafe.Offsetof(fileRenameInfo{}.FileName)
	fileRenameInfoMinimumBytes = unsafe.Sizeof(fileRenameInfo{})
)

type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  syscall.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func openSharedFile(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, shareReadWriteDelete, nil, syscall.OPEN_EXISTING, fileFlagBackupSemantics, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func replaceFile(src, dst string) error {
	err := posixRename(src, dst)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return &os.LinkError{Op: "rename", Old: src, New: dst, Err: err}
	}
	return os.Rename(src, dst)
}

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
	h, err := syscall.CreateFile(srcPtr, accessDelete, shareReadWriteDelete, nil, syscall.OPEN_EXISTING, fileFlagOpenReparsePoint, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)

	nameBytes := uintptr(len(name)-1) * 2
	size := fileRenameInfoNameOffset + nameBytes + 2
	if size < fileRenameInfoMinimumBytes {
		size = fileRenameInfoMinimumBytes
	}
	buf := make([]uint64, (size+7)/8)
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
