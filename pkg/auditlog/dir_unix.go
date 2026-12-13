//go:build unix

package auditlog

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Keep the same parent from lock acquisition through the fresh log open.
// Split preserves the kernel's interpretation of symlink/.. components.
type rotationDir struct{ fd int }

func pinRotationDir(path string) (rotationDir, error) {
	parent, _ := filepath.Split(path)
	if parent == "" {
		parent = "."
	}
	fd, err := unix.Open(parent, unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return rotationDir{}, &os.PathError{Op: "open rotation directory", Path: parent, Err: err}
	}
	return rotationDir{fd}, nil
}

func (dir rotationDir) close() { _ = unix.Close(dir.fd) }

func (dir rotationDir) open(path string, create bool) (*os.File, os.FileInfo, error) {
	_, name := filepath.Split(path)
	var st unix.Stat_t
	err := unix.Fstatat(dir.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil && !(create && err == unix.ENOENT) {
		return nil, nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if err == nil {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
		case unix.S_IFLNK:
			return nil, nil, requireRegular(path, os.ModeSymlink)
		default:
			return nil, nil, fmt.Errorf("audit log %s is not a regular file", path)
		}
	}
	flags := unix.O_WRONLY | unix.O_APPEND | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if create {
		flags |= unix.O_CREAT
	}
	fd, err := retryCreate(create, func() (int, error) { return unix.Openat(dir.fd, name, flags, 0600) })
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return validateOpened(path, os.NewFile(uintptr(fd), path))
}

func (dir rotationDir) renameLog(_ *os.File, src, dst string) error {
	_, from := filepath.Split(src)
	_, to := filepath.Split(dst)
	return unix.Renameat(dir.fd, from, dir.fd, to)
}

func (dir rotationDir) openSource(path string) (*os.File, os.FileInfo, error) {
	return dir.open(path, false)
}
