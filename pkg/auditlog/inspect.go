package auditlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// FileState is what Inspect found at a path that Append opens.
type FileState struct {
	// Exists is false when nothing is at the path; Append creates the log
	// or the lock there, and never creates the rotated file.
	Exists bool
	// Size is the file's size.
	Size int64
	// LooseMode, when not zero, is the file's Unix permissions, which allow
	// more than owner read and write. Opening the file for an append or a
	// rotation restricts them to 0600.
	LooseMode fs.FileMode
}

// Inspect checks the file at path the way Append checks the log, the rotated
// file and the rotation lock when it opens them, and returns the error that
// open would return: a link, anything but a regular file, a file with more
// than one hard link, or one the current user cannot write. It never opens
// the file for writing or changes anything: it uses lstat and access checks,
// and on Windows a handle that can only read attributes. A missing file is
// not an error.
func Inspect(path string) (FileState, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return FileState{}, nil
	}
	if err != nil {
		return FileState{}, err
	}
	if err := requireRegular(path, info.Mode()); err != nil {
		return FileState{}, err
	}
	if err := inspectFile(path, info); err != nil {
		return FileState{}, err
	}
	state := FileState{Exists: true, Size: info.Size()}
	if looseModeApplies && info.Mode().Perm()&^0600 != 0 {
		state.LooseMode = info.Mode().Perm()
	}
	return state, nil
}

// CheckDir reports whether dir is a directory in which the current user can
// create the log, without creating anything there.
func CheckDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return dirWritable(dir)
}
