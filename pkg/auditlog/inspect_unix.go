//go:build unix

package auditlog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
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

func rotationInspectionError(path string, err error) error {
	if !errors.Is(err, syscall.ENAMETOOLONG) {
		return err
	}
	dir, openErr := pinRotationDir(path)
	// A missing parent can be created on first append. Without its descriptor
	// we cannot verify the relative lookup or its filesystem's NAME_MAX.
	if errors.Is(openErr, syscall.ENOENT) && len(filepath.Base(path)) <= 255 {
		return fmt.Errorf("%w: %w", ErrInspectionUnverified, err)
	}
	if openErr != nil {
		return openErr
	}
	defer dir.close()
	_, name := filepath.Split(path)
	var st unix.Stat_t
	lookupErr := unix.Fstatat(dir.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if lookupErr != nil && !errors.Is(lookupErr, syscall.ENOENT) {
		return &os.PathError{Op: "stat rotation sibling", Path: path, Err: lookupErr}
	}
	// The name fits, but full-path access and ownership checks did not run.
	return fmt.Errorf("%w: %w", ErrInspectionUnverified, err)
}
