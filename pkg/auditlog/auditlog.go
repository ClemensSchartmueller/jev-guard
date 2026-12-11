// Package auditlog opens the JSONL audit log for appending. Audit logging and
// doctor share it, so both refuse the same targets.
//
// On Unix and Windows the final path component is opened without following
// links, and files with multiple hard links are refused. Windows also refuses
// every reparse point. Missing parent directories are created with mode 0700;
// directories that already exist keep their permissions, since they may be
// shared. On Unix an existing log is clamped to 0600 when it is opened.
package auditlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// OpenAppend opens the audit log at path for appending, creating it (0600) and
// any missing parent directories (0700).
func OpenAppend(path string) (*os.File, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	return open(path, true)
}

// Append writes one JSONL entry (without its trailing newline) to the audit log
// at path, opened as OpenAppend does. It is the only way entries are written.
func Append(path string, entry []byte) error {
	f, err := OpenAppend(path)
	if err != nil {
		return err
	}
	_, err = f.Write(append(entry, '\n'))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// OpenExisting opens an existing audit log at path for appending without
// creating it or its directory. A missing log is reported as fs.ErrNotExist.
func OpenExisting(path string) (*os.File, error) {
	return open(path, false)
}

func open(path string, create bool) (*os.File, error) {
	// The no-follow open below is what enforces the rules; this check only
	// gives a clearer error for the common cases.
	if info, err := os.Lstat(path); err == nil {
		if err := requireRegular(path, info.Mode()); err != nil {
			return nil, err
		}
	} else if !create || !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f, err := openNoFollow(path, create)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = requireRegular(path, info.Mode())
	}
	if err == nil {
		err = prepareFile(f, info)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func requireRegular(path string, mode fs.FileMode) error {
	switch {
	case mode.IsRegular():
		return nil
	case mode&fs.ModeSymlink != 0:
		return fmt.Errorf("audit log %s is a symbolic link", path)
	default:
		return fmt.Errorf("audit log %s is not a regular file", path)
	}
}
