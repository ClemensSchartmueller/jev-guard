package judgmentcache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"jev-guard/internal/fsutil"
	"jev-guard/pkg/session"
)

// maxInvalidationStampBytes bounds the invalidation stamp read from disk.
const maxInvalidationStampBytes = 64

// Invalidate makes every judgment requested up to now unservable and removes
// the cached entries. It first records the current time in the invalidation
// stamp, then clears the cache. Lookup rejects any entry whose judge request
// was sent at or before the stamp, so a request that was already in flight
// cannot repopulate the cache by storing after the clear.
func Invalidate() error {
	if CacheDir() == "" {
		return ErrCacheUnavailable
	}
	stampErr := writeInvalidationStamp(cacheNow().UTC())
	_, clearErr := Clear()
	return errors.Join(stampErr, clearErr)
}

// writeInvalidationStamp atomically replaces the stamp with at, unless the
// stamp already holds a later time. The cache directories are created with
// the same checks as Store; rename replaces a symlinked stamp without
// following it.
func writeInvalidationStamp(at time.Time) error {
	judgmentsDir := session.GetJudgmentCacheDir()
	if judgmentsDir == "" {
		return ErrCacheUnavailable
	}
	cacheRoot := filepath.Dir(judgmentsDir)
	for _, dir := range []string{filepath.Dir(cacheRoot), cacheRoot, judgmentsDir} {
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}
	if existing, ok := readInvalidation(judgmentsDir); ok && existing.After(at) {
		return nil
	}
	stamp := filepath.Join(judgmentsDir, session.JudgmentInvalidationStampName)
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", stamp, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))
	f, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|fsutil.OpenNoFollow, 0600)
	if err != nil {
		return fmt.Errorf("failed to create judgment cache invalidation stamp: %w", err)
	}
	_, writeErr := f.WriteString(at.Format(time.RFC3339Nano) + "\n")
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to write judgment cache invalidation stamp: %w", err)
	}
	if err := fsutil.RenameWithRetry(tempPath, stamp); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to commit judgment cache invalidation stamp: %w", err)
	}
	return nil
}

// readInvalidation returns the latest invalidation time recorded in dir. A
// missing stamp yields the zero time. ok is false when the stamp exists but is
// not a small regular file holding a valid time; callers then treat every
// entry as unservable.
func readInvalidation(dir string) (at time.Time, ok bool) {
	stamp := filepath.Join(dir, session.JudgmentInvalidationStampName)
	info, err := os.Lstat(stamp)
	if err != nil {
		return time.Time{}, os.IsNotExist(err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxInvalidationStampBytes {
		return time.Time{}, false
	}
	data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, stamp, maxInvalidationStampBytes)
	if err != nil {
		return time.Time{}, false
	}
	at, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil || at.IsZero() {
		return time.Time{}, false
	}
	return at, true
}

// invalidatedBy reports whether entry was requested at or before invalidatedAt.
func invalidatedBy(entry *CacheEntry, invalidatedAt time.Time) bool {
	return !invalidatedAt.IsZero() && !entry.RequestedAt.After(invalidatedAt)
}
