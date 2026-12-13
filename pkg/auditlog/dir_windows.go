//go:build windows

package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultMaxBytes requires explicit rotation on Windows. A successor can
// inherit broader access from its parent than the current file permits.
const DefaultMaxBytes int64 = -1

// Keep every sibling lookup and both rename variants relative to one directory.
type rotationDir struct{ handle windows.Handle }

func pinRotationDir(path string) (rotationDir, error) {
	// Make the full path absolute first. Normalizing the parent separately
	// would trim a trailing space from the last directory component.
	// Keep the same Win32 namespace as openNoFollow, even near MAX_PATH.
	// Adding an extended prefix here would make dotted components literal.
	full, err := filepath.Abs(path)
	if err != nil {
		return rotationDir{}, err
	}
	parent, _ := filepath.Split(full)
	name, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return rotationDir{}, err
	}
	h, err := windows.CreateFile(name, windows.FILE_TRAVERSE, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return rotationDir{}, &os.PathError{Op: "open rotation directory", Path: parent, Err: err}
	}
	return rotationDir{h}, nil
}

func (dir rotationDir) close() { _ = windows.CloseHandle(dir.handle) }

// Both sibling names must use the same live name as the initial append.
func rotationStem(path string) string {
	dir, _ := filepath.Split(path)
	return dir + rotationBase(path)
}

// Native relative opens and renames bypass the Win32 name normalization
// used by CreateFile for the initial append. Extended paths are literal.
func rotationBase(path string) string {
	_, base := filepath.Split(path)
	if base == "." || base == ".." || strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return base
	}
	return strings.TrimRight(base, " .")
}

func (dir rotationDir) openRelative(path string, create bool, access uint32) (*os.File, error) {
	name, err := windows.NewNTUnicodeString(rotationBase(path))
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: dir.handle, ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_OPEN_IF
	}
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &attrs, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, shareAll, disposition, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		if nt, ok := err.(windows.NTStatus); ok {
			if nt == windows.STATUS_FILE_IS_A_DIRECTORY {
				return nil, requireRegular(path, os.ModeDir)
			}
			err = nt.Errno()
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := requireDiskFile(path, syscall.Handle(h)); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func (dir rotationDir) openLockFile(path string, create bool) (*os.File, error) {
	return dir.openRelative(path, create, windows.GENERIC_READ|windows.GENERIC_WRITE)
}

const appendAccess = windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_READ_ATTRIBUTES

func (dir rotationDir) open(path string, create bool) (*os.File, os.FileInfo, error) {
	f, err := dir.openRelative(path, create, appendAccess)
	if err != nil {
		return nil, nil, err
	}
	return validateOpened(path, f)
}

func (dir rotationDir) openSource(path string) (*os.File, os.FileInfo, error) {
	f, err := dir.openRelative(path, false, appendAccess|windows.DELETE)
	if err != nil {
		return nil, nil, err
	}
	return validateOpened(path, f)
}

// FILE_RENAME_INFORMATION and its extended version share this layout.
type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func (dir rotationDir) renameLog(source *os.File, _ string, dst string) error {
	return dir.renameRelative(source, dst, true)
}

func (dir rotationDir) restoreLog(source *os.File, _ string, dst string) error {
	return dir.renameRelative(source, dst, false)
}

func (dir rotationDir) renameRelative(source *os.File, dst string, replace bool) error {
	name, err := windows.UTF16FromString(rotationBase(dst))
	if err != nil {
		return err
	}
	n := uintptr(len(name)-1) * 2
	size := max(unsafe.Sizeof(fileRenameInfo{}), unsafe.Offsetof(fileRenameInfo{}.FileName)+n)
	buf := make([]uint64, (size+7)/8)
	info := (*fileRenameInfo)(unsafe.Pointer(&buf[0]))
	info.RootDirectory = dir.handle
	info.FileNameLength = uint32(n)
	copy(unsafe.Slice(&info.FileName[0], len(name)-1), name)
	var status windows.IO_STATUS_BLOCK
	rename := func(class, flags uint32) error {
		info.Flags = flags
		return windows.NtSetInformationFile(windows.Handle(source.Fd()), &status, (*byte)(unsafe.Pointer(info)), uint32(size), class)
	}
	if !replace {
		err := rename(windows.FileRenameInformation, 0)
		if err == windows.STATUS_OBJECT_NAME_COLLISION {
			return os.ErrExist
		}
		return err
	}
	// POSIX replacement permits concurrent appenders to hold the old generation.
	const fileRenameInformationEx = 65
	if err := rename(fileRenameInformationEx, windows.FILE_RENAME_REPLACE_IF_EXISTS|windows.FILE_RENAME_POSIX_SEMANTICS); err == nil {
		return nil
	}
	return rename(windows.FileRenameInformation, windows.FILE_RENAME_REPLACE_IF_EXISTS)
}
