package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// JudgmentInvalidationStampName names the regular file in the judgment cache
// directory that records the latest invalidation time. ClearJudgmentCache keeps
// it: it only rejects entries requested before it, so keeping it is always safe,
// and removing it would let an in-flight store from before the invalidation be
// served again.
const JudgmentInvalidationStampName = ".invalidated"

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
		if entry.Name() == JudgmentInvalidationStampName {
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
			// A shard left non-empty holds no entry Lookup would read; ignore rmdir failure.
			_ = os.Remove(entryPath)
		case entryInfo.Mode().IsRegular():
			removeFile(entryPath)
		}
	}
	return removed, errors.Join(errs...)
}
