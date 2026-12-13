// Package auditlog opens the JSONL audit log for appending. Audit logging and
// doctor share it, so both refuse the same targets.
//
// On Unix and Windows the final path component is opened without following
// links, and files with multiple hard links are refused. Windows also refuses
// every reparse point. Missing parent directories are created with mode 0700;
// directories that already exist keep their permissions, since they may be
// shared. On Unix an existing log is clamped to 0600 when it is opened.
//
// Append also bounds the log: see rotate.go.
package auditlog

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// OpenAppend opens the audit log at path for appending, creating it (0600) and
// any missing parent directories (0700).
func OpenAppend(path string) (*os.File, error) {
	f, _, err := openAppend(path)
	return f, err
}

// errRemoved means the file was unlinked between opening it by path and
// checking the open handle: another process rotated the log twice in that
// window, so the file opened is a dropped generation.
var errRemoved = errors.New("was removed while it was being opened")

// openRetries bounds how often openAppend opens the log again after finding
// that the file it opened was removed.
const openRetries = 5

func openAppend(path string) (*os.File, os.FileInfo, error) {
	if dir, _ := filepath.Split(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, nil, err
		}
	}
	for attempt := 1; ; attempt++ {
		f, info, err := open(path, true)
		if !errors.Is(err, errRemoved) || attempt == openRetries {
			return f, info, err
		}
	}
}

// Append writes one JSONL entry (without its trailing newline) to the audit log
// at path, opened as OpenAppend does. It is the only way entries are written.
//
// When maxBytes is positive and the open log is already maxBytes or larger,
// Append first rotates it (see rotate) and writes the entry to the fresh log.
// A negative maxBytes (the user config's "no limit") never rotates; so does 0,
// although config never passes it, since 0 turns audit logging off at load.
// If rotation fails, the entry is still written to the log that was open, and
// Append returns a *RotateError. A failed fresh open can occur after the
// previous generation was replaced. ErrDeliveryUnknown means a write completed
// but could not be verified. Retrying it may duplicate the entry.
//
// Between opening the log and writing, other processes may rotate it twice,
// so the file this process holds is renamed to .1 and then replaced, and the
// write lands in a removed file. Append checks the handle after writing and,
// if the file is gone, writes the entry again to the current log. Readers reopening
// the files by name see only the retry. A collector still holding the removed
// file open may observe both writes. A removal
// after the check is the normal expiry of an entry already recorded in .1.
func Append(path string, entry []byte, maxBytes int64) error {
	return AppendContext(context.Background(), path, entry, maxBytes)
}

// AppendContext skips rotation if the caller has canceled before the rename.
// The append itself remains best effort, and filesystem calls cannot be canceled.
func AppendContext(ctx context.Context, path string, entry []byte, maxBytes int64) error {
	line := make([]byte, len(entry)+1)
	copy(line, entry)
	line[len(entry)] = '\n'
	var warning error
	for attempt := 1; ; attempt++ {
		removed, rotationErr, err := appendOnce(ctx, path, line, maxBytes)
		if rotationErr != nil {
			warning = errors.Join(warning, rotationErr)
		}
		if !removed {
			return appendResult(path, warning, err)
		}
		if attempt == appendRetries {
			return appendResult(path, warning, fmt.Errorf("audit log %s: entry not written: the log was rotated away under each of %d writes", path, appendRetries))
		}
	}
}

// Only a confirmed write may return a RotateError. Preserve the underlying
// rotation diagnostic alongside a failed or unconfirmed write.
func appendResult(path string, rotationErr, writeErr error) error {
	if rotationErr == nil {
		return writeErr
	}
	if writeErr != nil {
		return errors.Join(writeErr, fmt.Errorf("audit log %s rotation failed: %w", path, rotationErr))
	}
	return &RotateError{Path: path, Err: rotationErr}
}

// appendRetries bounds how often Append writes an entry again after finding
// that rotation removed the file it was written to.
const appendRetries = 5

// appendOnce opens the log, rotates it if due, and writes line. It reports
// removed when the write went to a file that rotation has since removed, in
// which case the entry was lost and must be written again.
func appendOnce(ctx context.Context, path string, line []byte, maxBytes int64) (removed bool, rotateErr, err error) {
	f, info, err := openAppend(path)
	if err != nil {
		return false, nil, err
	}
	if maxBytes > 0 && info.Size() >= maxBytes {
		// f stays open until the fresh log is open, so the entry always has a
		// file to go to. If rotation renamed it, a write to f lands in .1.
		fresh, err := rotate(ctx, path, maxBytes, info)
		switch {
		case errors.Is(err, errRotationSkipped):
		// Keep writing to the original handle when the pathname has changed.
		case errors.Is(err, errLockBusy):
			// Another process is rotating; it re-checks the size itself.
		case err != nil:
			rotateErr = err
		default:
			f.Close()
			f = fresh
		}
	}
	if beforeWrite != nil {
		beforeWrite()
	}
	if _, err = f.Write(line); err != nil {
		f.Close()
		return false, rotateErr, err
	}
	removed, err = finishAppend(f)
	return removed, rotateErr, err
}

// ErrDeliveryUnknown means the write succeeded but the final check or close failed.
var ErrDeliveryUnknown = errors.New("audit entry delivery unconfirmed; retrying may duplicate the entry")

func finishAppend(f *os.File) (bool, error) {
	removed, checkErr := isRemoved(f)
	closeErr := f.Close()
	if removed {
		return true, nil
	}
	if err := errors.Join(checkErr, closeErr); err != nil {
		return false, fmt.Errorf("%w: %s: %w", ErrDeliveryUnknown, f.Name(), err)
	}
	return false, nil
}

// beforeWrite, when set by a test, runs between opening the log and writing.
var beforeWrite func()

// RotateError reports that an entry was written but the log it went to could
// not be rotated successfully. Older history may already have expired.
type RotateError struct {
	Path string
	Err  error
}

func (e *RotateError) Error() string {
	return fmt.Sprintf("audit log %s not rotated: %v", e.Path, e.Err)
}

func (e *RotateError) Unwrap() error { return e.Err }

// open opens path for appending after checking it is a regular file with one
// link, and returns the file with the Stat it made of the open handle.
func open(path string, create bool) (*os.File, os.FileInfo, error) {
	// The no-follow open below is what enforces the rules; this check only
	// gives a clearer error for the common cases.
	if info, err := os.Lstat(path); err == nil {
		if err := requireRegular(path, info.Mode()); err != nil {
			return nil, nil, err
		}
	} else if !create || !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	f, err := openNoFollow(path, create)
	if err != nil {
		return nil, nil, err
	}
	return validateOpened(path, f)
}

func validateOpened(path string, f *os.File) (*os.File, os.FileInfo, error) {
	info, err := f.Stat()
	if err == nil {
		err = requireRegular(path, info.Mode())
	}
	if err == nil {
		err = prepareFile(f, info)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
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
