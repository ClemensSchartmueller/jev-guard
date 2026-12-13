package judgmentcache

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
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

// maxInvalidationFenceBytes bounds the invalidation fence token read from disk.
const maxInvalidationFenceBytes = 64

// invalidationFenceClear is the fixed-size inactive content of
// .invalidated.fence. Pre-allocating the file with this exact size in Store
// ensures arming the fence in place requires neither a free inode nor a new
// data block.
const (
	invalidationFenceClear = "00000000000000000000000000000000\n"
	invalidationFenceSize  = int64(len(invalidationFenceClear))
)

// invalidationState is stored as JSON in .invalidated.
// Generation increments strictly monotonically under .invalidated.lock so
// in-flight requests are fenced even if the wall clock steps backward.
type invalidationState struct {
	Generation uint64    `json:"generation"`
	At         time.Time `json:"invalidated_at"`
}

// Test seams.
var (
	// invalidationLockedHook runs while .invalidated.lock is held, after
	// reading the existing stamp and before writing the replacement.
	invalidationLockedHook func()

	// stampCreateTemp creates the temporary file for an atomic stamp
	// replacement. Tests replace it to simulate a full filesystem.
	stampCreateTemp = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|fsutil.OpenNoFollow, 0600)
	}

	// fenceCreateFile creates .invalidated.fence when it does not already
	// exist. Tests replace it to simulate a filesystem with no free inodes.
	fenceCreateFile = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|fsutil.OpenNoFollow, 0600)
	}

	// fenceBeforePublishHook runs in ensureInvalidationFence after writing the
	// inactive marker to a temporary file and before linking it into place.
	// Tests use it to arm .invalidated.fence concurrently during first-store
	// initialization.
	fenceBeforePublishHook func()
)

// Bounds on the waits in Invalidate, which runs on the gate's path after an
// authentication failure. Variables so tests can shorten them.
var (
	// invalidationLockWait bounds the wait for .invalidated.lock, which is
	// otherwise held only while a stamp is rewritten.
	invalidationLockWait = time.Second

	// invalidationClearWait bounds the wait for the sweep lock before the
	// physical cleanup. Once the stamp has advanced, Lookup rejects every
	// older entry, so the cleanup is skipped instead of delaying the verdict.
	invalidationClearWait = 250 * time.Millisecond
)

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
//
// No step waits without bound: a stalled holder of .invalidated.lock or of the
// sweep lock yields an error for the caller to report, never a hang. If the
// stamp cannot advance before the cleanup (for example because the filesystem
// is out of inodes or another process holds .invalidated.lock), a lock-free
// fail-closed fence (.invalidated.fence) is armed in place immediately so
// lookups miss and in-flight stores are skipped across all processes, and the
// stamp advance is retried after the cleanup. Once a later invalidation or
// Clear advances .invalidated, it resets the fence in place.
func Invalidate() error {
	if CacheDir() == "" {
		return ErrCacheUnavailable
	}
	stampErr := writeInvalidationStamp(cacheNow().UTC())
	if stampErr != nil {
		// Fail closed across processes immediately while cleanup and the retry
		// run, so an in-flight request cannot publish under the old generation.
		if dir, err := ensureJudgmentCacheDir(); err == nil {
			_ = writeInvalidationFence(dir)
		}
	}
	_, clearErr := session.ClearJudgmentCacheWithin(invalidationClearWait)
	if stampErr != nil {
		if retryErr := writeInvalidationStamp(cacheNow().UTC()); retryErr == nil {
			stampErr = nil
		} else if dir, err := ensureJudgmentCacheDir(); err == nil {
			// Ensure the fence is present even if the first attempt failed
			// before cleanup freed space (e.g. out of inodes).
			if fenceErr := writeInvalidationFence(dir); fenceErr != nil {
				stampErr = errors.Join(stampErr, fenceErr)
			}
		}
	}
	if errors.Is(clearErr, session.ErrJudgmentCacheBusy) && stampErr == nil {
		clearErr = fmt.Errorf("%w; cleanup skipped, stale entries are already rejected", clearErr)
	}
	return errors.Join(stampErr, clearErr)
}

func ensureJudgmentCacheDir() (string, error) {
	judgmentsDir := session.GetJudgmentCacheDir()
	if judgmentsDir == "" {
		return "", ErrCacheUnavailable
	}
	cacheRoot := filepath.Dir(judgmentsDir)
	for _, dir := range []string{filepath.Dir(cacheRoot), cacheRoot, judgmentsDir} {
		if err := ensurePrivateDir(dir); err != nil {
			return "", err
		}
	}
	return judgmentsDir, nil
}

// writeInvalidationStamp serializes reading, advancing, and atomically
// replacing .invalidated across processes using .invalidated.lock. The
// generation always increases by 1 and invalidated_at never moves backward.
// When a fail-closed fence (.invalidated.fence) was armed before the stamp was
// replaced and was not updated concurrently, it is reset in place after the
// advance.
func writeInvalidationStamp(at time.Time) error {
	return advanceInvalidationStamp(at, false)
}

// recoverInvalidationStamp advances .invalidated like writeInvalidationStamp,
// but when the existing stamp is damaged it publishes a fresh epoch instead of
// failing. Only an explicit Clear uses it. The fresh generation is random and
// never zero, so it does not match a generation an in-flight request captured
// before the damage; At is the current time, so such a request is rejected by
// time as well. An armed fence is reset only after the new stamp is published.
func recoverInvalidationStamp(at time.Time) error {
	return advanceInvalidationStamp(at, true)
}

// freshInvalidationGeneration returns a random generation in [2^62, 2^63), far
// from the small counters earlier epochs reach and never zero.
var freshInvalidationGeneration = func() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:])>>2 | 1<<62, nil
}

func advanceInvalidationStamp(at time.Time, recoverDamaged bool) error {
	judgmentsDir, err := ensureJudgmentCacheDir()
	if err != nil {
		return err
	}

	lockPath := filepath.Join(judgmentsDir, session.JudgmentInvalidationLockName)
	lockFile, ok := fsutil.OpenNoFollowRegularFile(lockPath)
	if !ok {
		return fmt.Errorf("failed to open judgment cache invalidation lock: %s", lockPath)
	}
	defer lockFile.Close()
	locked, err := fsutil.LockFileWithin(lockFile, invalidationLockWait)
	if err != nil {
		return fmt.Errorf("failed to lock judgment cache invalidation stamp: %w", err)
	}
	if !locked {
		return errors.New("judgment cache invalidation stamp is locked by another process")
	}
	defer func() { _ = fsutil.UnlockFile(lockFile) }()

	existing, ok := readInvalidationStamp(judgmentsDir)
	recovering := false
	if !ok {
		if !recoverDamaged {
			return errors.New("existing judgment cache invalidation stamp is unreadable or invalid")
		}
		gen, err := freshInvalidationGeneration()
		if err != nil {
			return fmt.Errorf("failed to choose a fresh judgment cache generation: %w", err)
		}
		existing = invalidationState{Generation: gen}
		recovering = true
	}
	if invalidationLockedHook != nil {
		invalidationLockedHook()
	}

	fenceBefore, hadFence := readInvalidationFenceToken(judgmentsDir)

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
	replaceErr := replaceStamp(stamp, tempPath, payload)
	if replaceErr != nil {
		// The atomic replacement needs a new inode. Overwriting the existing
		// stamp in place does not, so the fence still advances on a full
		// filesystem; a reader that sees a partial write treats the stamp as
		// invalid and misses.
		// A damaged stamp is only replaced atomically: rewriting it in
		// place is how it can end up damaged.
		if existing.Generation == 0 || recovering {
			return replaceErr
		}
		if err := overwriteStampInPlace(stamp, payload); err != nil {
			return errors.Join(replaceErr, err)
		}
	}
	if hadFence {
		if fenceAfter, ok := readInvalidationFenceToken(judgmentsDir); ok && bytes.Equal(fenceBefore, fenceAfter) {
			_ = resetInvalidationFence(judgmentsDir)
		}
	}
	return nil
}

// ensureInvalidationFence pre-allocates .invalidated.fence with the fixed-size
// inactive marker if it does not yet exist. It writes the inactive marker to a
// temporary file first and publishes it with os.Link (which fails with
// os.ErrExist if the target already exists) so first-store initialization can
// never expose a zero-byte file or overwrite a concurrently armed fence.
// Existing regular files are left untouched; symlinks and non-regular files fail.
func ensureInvalidationFence(dir string) error {
	fence := filepath.Join(dir, session.JudgmentInvalidationFenceName)
	info, err := os.Lstat(fence)
	if err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("judgment cache invalidation fence is not a regular file: %s", fence)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("failed to inspect judgment cache invalidation fence: %w", err)
	}
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", fence, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))
	f, err := fenceCreateFile(tempPath)
	if err != nil {
		return fmt.Errorf("failed to pre-allocate judgment cache invalidation fence: %w", err)
	}
	_, writeErr := f.WriteString(invalidationFenceClear)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to initialize judgment cache invalidation fence: %w", err)
	}
	if fenceBeforePublishHook != nil {
		fenceBeforePublishHook()
	}
	linkErr := os.Link(tempPath, fence)
	_ = os.Remove(tempPath)
	if linkErr != nil {
		if os.IsExist(linkErr) {
			info, statErr := os.Lstat(fence)
			if statErr == nil && info.Mode().IsRegular() {
				return nil
			}
		}
		return fmt.Errorf("failed to publish judgment cache invalidation fence: %w", linkErr)
	}
	return nil
}

// openExistingRegularNoFollow opens an already-existing regular file for
// in-place writing without creating a new inode, without following a final
// symlink, and without blocking on non-regular files such as FIFOs.
func openExistingRegularNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|fsutil.OpenNoFollow|fsutil.OpenNonBlock, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	named, err := os.Lstat(path)
	if err != nil || !named.Mode().IsRegular() || !os.SameFile(opened, named) {
		_ = f.Close()
		return nil, fmt.Errorf("file replaced or not regular: %s", path)
	}
	return f, nil
}

// hasInvalidationFence reports whether the fail-closed invalidation fence is
// armed (or cannot be inspected safely). A missing fence file or a regular file
// containing the exact fixed-size inactive marker is not armed; any other
// content, size, error, or non-regular file fails closed.
func hasInvalidationFence(dir string) bool {
	fence := filepath.Join(dir, session.JudgmentInvalidationFenceName)
	info, err := os.Lstat(fence)
	if err != nil {
		return !os.IsNotExist(err)
	}
	if !info.Mode().IsRegular() || info.Size() != invalidationFenceSize {
		return true
	}
	data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, fence, maxInvalidationFenceBytes)
	if err != nil {
		return true
	}
	return string(data) != invalidationFenceClear
}

func readInvalidationFenceToken(dir string) ([]byte, bool) {
	fence := filepath.Join(dir, session.JudgmentInvalidationFenceName)
	info, err := os.Lstat(fence)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxInvalidationFenceBytes {
		return nil, false
	}
	if info.Size() == 0 {
		return []byte{}, true
	}
	data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, fence, maxInvalidationFenceBytes)
	if err != nil {
		return nil, false
	}
	if string(data) == invalidationFenceClear {
		return nil, false
	}
	return data, true
}

// writeInvalidationFence arms the lock-free fail-closed fence in place so
// lookups miss and Store skips publication across all processes when
// .invalidated cannot advance. Because Store pre-allocates .invalidated.fence
// with invalidationFenceSize bytes, arming it in place needs neither a free
// inode nor a new data block.
func writeInvalidationFence(dir string) error {
	fence := filepath.Join(dir, session.JudgmentInvalidationFenceName)
	hi := uint64(time.Now().UnixNano())
	lo := (uint64(os.Getpid()) << 32) | (tempSeq.Add(1) & 0xffffffff) | (1 << 63)
	payload := fmt.Sprintf("%016x%016x\n", hi, lo)

	f, err := openExistingRegularNoFollow(fence)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("failed to open judgment cache invalidation fence: %w", err)
		}
		f, err = fenceCreateFile(fence)
		if err != nil {
			if os.IsExist(err) {
				f, err = openExistingRegularNoFollow(fence)
			}
			if err != nil {
				return fmt.Errorf("failed to create judgment cache invalidation fence: %w", err)
			}
		}
	}
	_, writeErr := f.WriteAt([]byte(payload), 0)
	var truncErr error
	if info, statErr := f.Stat(); statErr == nil && info.Size() != int64(len(payload)) {
		truncErr = f.Truncate(int64(len(payload)))
	}
	closeErr := f.Close()
	if err := errors.Join(writeErr, truncErr, closeErr); err != nil {
		return fmt.Errorf("failed to write judgment cache invalidation fence: %w", err)
	}
	return nil
}

// resetInvalidationFence overwrites .invalidated.fence in place with the
// fixed-size inactive marker, preserving its pre-allocated inode for future
// invalidations.
func resetInvalidationFence(dir string) error {
	fence := filepath.Join(dir, session.JudgmentInvalidationFenceName)
	f, err := openExistingRegularNoFollow(fence)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteAt([]byte(invalidationFenceClear), 0)
	var truncErr error
	if info, statErr := f.Stat(); statErr == nil && info.Size() != invalidationFenceSize {
		truncErr = f.Truncate(invalidationFenceSize)
	}
	closeErr := f.Close()
	return errors.Join(writeErr, truncErr, closeErr)
}

func replaceStamp(stamp, tempPath string, payload []byte) error {
	f, err := stampCreateTemp(tempPath)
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

func overwriteStampInPlace(stamp string, payload []byte) error {
	f, err := os.OpenFile(stamp, os.O_WRONLY|fsutil.OpenNoFollow, 0)
	if err != nil {
		return fmt.Errorf("failed to open judgment cache invalidation stamp in place: %w", err)
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.New("judgment cache invalidation stamp is not a regular file")
	}
	if _, err := f.WriteAt(payload, 0); err != nil {
		return fmt.Errorf("failed to overwrite judgment cache invalidation stamp: %w", err)
	}
	if err := f.Truncate(int64(len(payload))); err != nil {
		return fmt.Errorf("failed to truncate judgment cache invalidation stamp: %w", err)
	}
	return nil
}

// readInvalidation returns the latest invalidation state recorded in dir. A
// missing stamp yields generation 0 and the zero time with ok=true. ok is false
// when a fail-closed invalidation fence (.invalidated.fence) is present or when
// the stamp exists but is not a small regular file holding a valid state;
// callers then treat every entry as unservable.
func readInvalidation(dir string) (state invalidationState, ok bool) {
	if hasInvalidationFence(dir) {
		return invalidationState{}, false
	}
	return readInvalidationStamp(dir)
}

func readInvalidationStamp(dir string) (state invalidationState, ok bool) {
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
