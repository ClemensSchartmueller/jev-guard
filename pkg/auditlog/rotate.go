package auditlog

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// The log is bounded by size with one older generation: an append that finds
// the log at or over the limit renames it to RotatedPath and the next write
// starts a fresh log. The previous rotated file is replaced, so the two files
// together are a rolling window of the most recent entries.
//
// Several hook processes append at once. Rotation is serialised by a lock on
// a sibling file (LockPath), taken without waiting: a process that finds it
// held skips rotation, since the holder is rotating. The holder checks the
// size again by path before renaming, so a log that another process already
// rotated is not rotated twice, which would drop a generation. An appender
// that opened the log before the rename writes its line into the rotated file;
// lines are never split, because each is one append-mode write. If a second
// rotation removed that file before the write, Append notices after writing
// and writes the line again to the current log (see Append).

// DefaultMaxBytes is the audit log size limit when the user config sets none.
const DefaultMaxBytes int64 = 25 << 20

// LivePath returns the effective log name, including Win32 filename normalization.
func LivePath(path string) string { return rotationStem(path) }

// RotatedPath is where the log at path is moved when it is rotated.
func RotatedPath(path string) string { return rotationStem(path) + ".1" }

// LockPath is the lock file that serialises rotation of the log at path.
func LockPath(path string) string { return rotationStem(path) + ".lock" }

var errRotationSkipped = errors.New("log no longer requires rotation")

// errLockBusy means another process holds the rotation lock.
var errLockBusy = errors.New("rotation lock is held by another process")

// rotate renames the log at path to RotatedPath(path) if it is still maxBytes
// or larger. It returns errLockBusy without waiting when another process holds
// the rotation lock. It refuses to rotate when anything but a regular file
// with one link sits at the rotated path, so a planted link is never followed
// or replaced.
func rotate(ctx context.Context, path string, maxBytes int64, original os.FileInfo) (*os.File, error) {
	dir, err := pinRotationDir(path)
	if err != nil {
		return nil, err
	}
	defer dir.close()
	return dir.rotate(ctx, path, maxBytes, original, dir.openFresh)
}

func (dir rotationDir) openFresh(path string) (*os.File, error) {
	for attempt := 1; ; attempt++ {
		fresh, _, err := dir.open(path, true)
		if errors.Is(err, errRemoved) && attempt < openRetries {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open the fresh log: %w", err)
		}
		return fresh, nil
	}
}

func (dir rotationDir) rotate(ctx context.Context, path string, maxBytes int64, original os.FileInfo, openFresh func(string) (*os.File, error)) (*os.File, error) {
	unlock, err := dir.lockRotation(LockPath(path))
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Check again by path: the log this process opened may already have been
	// rotated by another process, and a fresh log must not be rotated again.
	f, info, err := dir.openSource(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errRotationSkipped
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !os.SameFile(original, info) || info.Size() < maxBytes {
		return nil, errRotationSkipped
	}

	rotated := RotatedPath(path)
	hadHistory, err := dir.checkRotated(rotated)
	if err != nil {
		return nil, err
	}
	// Do not expire the previous generation once the supervisor has given up.
	if ctx.Err() != nil {
		return nil, errRotationSkipped
	}
	if err := dir.renameLog(f, path, rotated); err != nil {
		return nil, fmt.Errorf("rename to %s: %w", rotated, err)
	}
	// Hold the lock through creation and recovery. Another appender can still
	// create the live file, so recovery must never replace an existing name.
	fresh, err := openFresh(path)
	if err != nil {
		if hadHistory {
			err = fmt.Errorf("previous audit history at %s was replaced before fresh log creation failed: %w", rotated, err)
		}
		if restoreErr := dir.restoreLog(f, rotated, path); restoreErr != nil && !errors.Is(restoreErr, fs.ErrExist) {
			return nil, errors.Join(err, fmt.Errorf("restore live log: %w", restoreErr))
		}
		return nil, err
	}
	return fresh, nil
}

// checkRotated validates an existing file at the rotated path the way the log
// itself is validated. A missing file is fine.
func (dir rotationDir) checkRotated(rotated string) (bool, error) {
	f, _, err := dir.open(rotated, false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

// lockRotation takes the rotation lock at lockPath without waiting. The lock
// file is created and validated like the log. It is left in place afterwards:
// removing it would let two processes lock different files.
func (dir rotationDir) lockRotation(lockPath string) (unlock func(), err error) {
	f, err := dir.openLockFile(lockPath, true)
	if err != nil {
		return nil, fmt.Errorf("open rotation lock: %w", err)
	}
	locked, err := tryLock(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("take rotation lock %s: %w", lockPath, err)
	}
	if !locked {
		f.Close()
		return nil, errLockBusy
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}

// RotationSupported reports whether this platform has the cross-process lock
// rotation needs. Without it the log is never rotated, whatever the limit.
const RotationSupported = rotationSupported
