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
	// rotation requires restricting them to at most 0600.
	LooseMode fs.FileMode
}

// Inspect checks file type, link count and write restrictions where supported.
// It never writes or creates files. Windows checks attributes without evaluating
// ACLs. A missing file is not an error.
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

// ErrCreateUnverified means read-only inspection cannot establish creation rights.
var ErrCreateUnverified = errors.New("creation permission unverified")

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

// CheckRotationDir tries the same read-only directory open as rotation.
// Missing parents are created on the first append.
func CheckRotationDir(path string) error {
	dir, err := pinRotationDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dir.close()
	return nil
}

// ErrInspectionUnverified indicates that a full path could not be inspected
// even though rotation can look up its last component relative to the parent.
var ErrInspectionUnverified = errors.New("rotation sibling inspection unverified")

// InspectRotationSibling distinguishes failures of the full-path diagnostic
// from failures the writer will also encounter in its pinned directory.
func InspectRotationSibling(path string) (FileState, error) {
	state, err := Inspect(path)
	if err != nil {
		err = rotationInspectionError(path, err)
	}
	return state, err
}
