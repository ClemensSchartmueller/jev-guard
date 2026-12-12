package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"jev-guard/internal/fsutil"
)

// Permanent coordination files inside ~/.jevguard/cache/judgments/ that
// ClearJudgmentCache keeps in place so concurrent sweeps, invalidations, and
// atomic entry commits never lose their locks or fencing state.
const (
	// JudgmentInvalidationStampName records the latest invalidation generation
	// and timestamp. Keeping it is always safe; removing it would let an
	// in-flight store from before the invalidation be served again.
	JudgmentInvalidationStampName = ".invalidated"

	// JudgmentInvalidationLockName serializes updates to JudgmentInvalidationStampName.
	JudgmentInvalidationLockName = ".invalidated.lock"

	// JudgmentSweepStampName coordinates rate-limited sweep runs.
	JudgmentSweepStampName = ".sweep"

	// JudgmentCommitLockName coordinates entry replacement in Store with entry
	// deletion in Sweep so a sweep never removes a freshly published entry.
	JudgmentCommitLockName = ".commit.lock"
)

func isPreservedJudgmentCacheFile(name string) bool {
	switch name {
	case JudgmentInvalidationStampName,
		JudgmentInvalidationLockName,
		JudgmentSweepStampName,
		JudgmentCommitLockName:
		return true
	}
	return strings.HasPrefix(name, JudgmentInvalidationStampName+".tmp.")
}

// ErrUnsafeJudgmentCacheDir reports that the judgment cache directory or one of
// its parents inside the state directory is a symlink or not a directory.
var ErrUnsafeJudgmentCacheDir = errors.New("judgment cache directory or one of its parents is not a plain directory")

// CheckJudgmentCacheDir returns the judgment cache directory after checking,
// without following symlinks, that the state directory, its cache child and the
// judgments directory are all plain directories. It returns an error matching
// os.ErrNotExist when a component is missing, ErrUnsafeJudgmentCacheDir when a
// component is a symlink or a non-directory, and errSessionStateUnavailable when
// the account home cannot be resolved.
func CheckJudgmentCacheDir() (string, error) {
	judgmentsDir := GetJudgmentCacheDir()
	if judgmentsDir == "" {
		return "", errSessionStateUnavailable
	}
	cacheRoot := filepath.Dir(judgmentsDir)
	jevDir := filepath.Dir(cacheRoot)
	for _, dir := range []string{jevDir, cacheRoot, judgmentsDir} {
		info, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %s", ErrUnsafeJudgmentCacheDir, dir)
		}
	}
	return judgmentsDir, nil
}

// ClearJudgmentCache removes cached judgment files and empty shard directories
// under ~/.jevguard/cache/judgments/ without following symlinks. It returns the
// number of .json entry files removed and every failure to inspect or remove a
// file, so callers never report a clear that left entries behind. A missing
// cache directory is not an error; a symlinked or non-directory component is.
// The invalidation stamp (JudgmentInvalidationStampName) is kept.
func ClearJudgmentCache() (int, error) {
	cacheDir, err := CheckJudgmentCacheDir()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to inspect judgment cache directory: %w", err)
	}
	// Serialize removal of entries and .sweep.state with the entire scan.
	stamp, ok := fsutil.OpenNoFollowRegularFile(filepath.Join(cacheDir, JudgmentSweepStampName))
	if !ok {
		return 0, fmt.Errorf("failed to open judgment sweep lock in %s", cacheDir)
	}
	defer stamp.Close()
	if err := fsutil.LockFile(stamp); err != nil {
		return 0, fmt.Errorf("lock judgment sweep for clear: %w", err)
	}
	defer fsutil.UnlockFile(stamp)
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to read judgment cache directory: %w", err)
	}
	removed := 0
	var errs []error
	removeFile := func(path string) {
		if err := os.Remove(path); err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("failed to remove %s: %w", path, err))
			}
			return
		}
		if strings.HasSuffix(path, ".json") {
			removed++
		}
	}
	for _, entry := range entries {
		if isPreservedJudgmentCacheFile(entry.Name()) {
			continue
		}
		entryPath := filepath.Join(cacheDir, entry.Name())
		entryInfo, err := os.Lstat(entryPath)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("failed to inspect %s: %w", entryPath, err))
			}
			continue
		}
		switch {
		case entryInfo.Mode()&os.ModeSymlink != 0:
			// Unlinks the symlink itself; its target is never touched.
			removeFile(entryPath)
		case entryInfo.IsDir():
			subEntries, err := os.ReadDir(entryPath)
			if err != nil {
				if !os.IsNotExist(err) {
					errs = append(errs, fmt.Errorf("failed to read %s: %w", entryPath, err))
				}
				continue
			}
			for _, sub := range subEntries {
				subPath := filepath.Join(entryPath, sub.Name())
				subInfo, err := os.Lstat(subPath)
				if err != nil {
					if !os.IsNotExist(err) {
						errs = append(errs, fmt.Errorf("failed to inspect %s: %w", subPath, err))
					}
					continue
				}
				if !subInfo.IsDir() {
					removeFile(subPath)
				}
			}
			if err := os.Remove(entryPath); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("failed to remove %s: %w", entryPath, err))
			}
		case entryInfo.Mode().IsRegular():
			removeFile(entryPath)
		}
	}
	return removed, errors.Join(errs...)
}
