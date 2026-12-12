package judgmentcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"jev-guard/internal/fsutil"
	"jev-guard/pkg/session"
)

// maxInvalidationStampBytes bounds the invalidation stamp read from disk.
const maxInvalidationStampBytes = 256

// invalidationState is stored as JSON in .invalidated.
// Generation increments strictly monotonically under .invalidated.lock so
// in-flight requests are fenced even if the wall clock steps backward.
type invalidationState struct {
	Generation uint64    `json:"generation"`
	At         time.Time `json:"invalidated_at"`
}

// Test seam: runs while .invalidated.lock is held, after reading the existing
// stamp and before writing the replacement.
var invalidationLockedHook func()

// CurrentGeneration returns the current invalidation generation of the judgment
// cache. A missing cache directory or missing stamp yields generation 0 with
// ok=true. ok is false when the cache directory is unsafe or the stamp exists
// but cannot be read safely; callers must not cache results when ok is false.
func CurrentGeneration() (uint64, bool) {
	dir, err := session.CheckJudgmentCacheDir()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, true
		}
		return 0, false
	}
	state, ok := readInvalidation(dir)
	if !ok {
		return 0, false
	}
	return state.Generation, true
}

// Invalidate makes every judgment requested up to now unservable and removes
// the cached entries. It first advances the generation and records the current
// time in the invalidation stamp under .invalidated.lock, then clears the
// cache. Lookup rejects any entry whose generation does not match or whose
// judge request was sent at or before the stamp, so a request that was already
// in flight cannot repopulate the cache by storing after the clear—even if the
// wall clock steps backward.
func Invalidate() error {
	if CacheDir() == "" {
		return ErrCacheUnavailable
	}
	stampErr := writeInvalidationStamp(cacheNow().UTC())
	_, clearErr := Clear()
	return errors.Join(stampErr, clearErr)
}

// writeInvalidationStamp serializes reading, advancing, and atomically
// replacing .invalidated across processes using .invalidated.lock. The
// generation always increases by 1 and invalidated_at never moves backward.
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

	lockPath := filepath.Join(judgmentsDir, session.JudgmentInvalidationLockName)
	lockFile, ok := fsutil.OpenNoFollowRegularFile(lockPath)
	if !ok {
		return fmt.Errorf("failed to open judgment cache invalidation lock: %s", lockPath)
	}
	defer lockFile.Close()
	if err := fsutil.LockFile(lockFile); err != nil {
		return fmt.Errorf("failed to lock judgment cache invalidation stamp: %w", err)
	}
	defer func() { _ = fsutil.UnlockFile(lockFile) }()

	existing, ok := readInvalidation(judgmentsDir)
	if !ok {
		return errors.New("existing judgment cache invalidation stamp is unreadable or invalid")
	}
	if invalidationLockedHook != nil {
		invalidationLockedHook()
	}

	next := invalidationState{
		Generation: existing.Generation + 1,
		At:         at.UTC(),
	}
	if !existing.At.IsZero() && existing.At.After(next.At) {
		next.At = existing.At
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("failed to marshal judgment cache invalidation stamp: %w", err)
	}
	payload = append(payload, '\n')

	stamp := filepath.Join(judgmentsDir, session.JudgmentInvalidationStampName)
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", stamp, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))
	f, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|fsutil.OpenNoFollow, 0600)
	if err != nil {
		return fmt.Errorf("failed to create judgment cache invalidation stamp: %w", err)
	}
	_, writeErr := f.Write(payload)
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

// readInvalidation returns the latest invalidation state recorded in dir. A
// missing stamp yields generation 0 and the zero time with ok=true. ok is false
// when the stamp exists but is not a small regular file holding a valid state;
// callers then treat every entry as unservable.
func readInvalidation(dir string) (state invalidationState, ok bool) {
	stamp := filepath.Join(dir, session.JudgmentInvalidationStampName)
	info, err := os.Lstat(stamp)
	if err != nil {
		return invalidationState{}, os.IsNotExist(err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxInvalidationStampBytes {
		return invalidationState{}, false
	}
	data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, stamp, maxInvalidationStampBytes)
	if err != nil {
		return invalidationState{}, false
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return invalidationState{}, false
	}
	if state.Generation == 0 || state.At.IsZero() {
		return invalidationState{}, false
	}
	return state, true
}

// invalidatedBy reports whether entry is invalidated by state—either because
// its captured generation does not match the current generation or because its
// judge request was sent at or before state.At.
func invalidatedBy(entry *CacheEntry, state invalidationState) bool {
	if entry.Generation != state.Generation {
		return true
	}
	return !state.At.IsZero() && !entry.RequestedAt.After(state.At)
}
