package judgmentcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"jev-guard/internal/fsutil"
	"jev-guard/pkg/evaluator"
	"jev-guard/pkg/session"
)

const (
	// EntrySchemaVersion is the on-disk JSON schema version for cached judgment entries.
	EntrySchemaVersion = 1

	// MaxTTL is the hard upper bound on how long any cached judgment may remain valid (24 hours).
	MaxTTL = 24 * time.Hour

	// maxCacheEntryBytes bounds the size of a single cache file read from disk.
	maxCacheEntryBytes = 64 << 10
)

// ErrCacheUnavailable is returned when the OS account home directory cannot be resolved.
var ErrCacheUnavailable = errors.New("judgment cache unavailable: cannot resolve the OS account home")

// CacheEntry is the on-disk representation of a cached semantic judgment.
// It stores only the schema version, invalidation generation, timestamps, and
// validated JevJudgments. Generation and RequestedAt are captured before the
// judge request is sent; Lookup rejects entries whose generation does not match
// or whose request was sent at or before the latest invalidation (see Invalidate).
type CacheEntry struct {
	Version     int                    `json:"version"`
	Generation  uint64                 `json:"generation,omitempty"`
	RequestedAt time.Time              `json:"requested_at"`
	CreatedAt   time.Time              `json:"created_at,omitempty"`
	ExpiresAt   time.Time              `json:"expires_at"`
	Judgments   evaluator.JevJudgments `json:"judgments"`
}

// CacheStats summarizes the contents of the judgment cache directory.
type CacheStats struct {
	Dir            string `json:"dir"`
	TotalEntries   int    `json:"total_entries"`
	ActiveEntries  int    `json:"active_entries"`
	ExpiredEntries int    `json:"expired_entries"`
	CorruptEntries int    `json:"corrupt_entries"`
	TotalBytes     int64  `json:"total_bytes"`
}

// Test seams.
var (
	cacheNow       = time.Now
	tempSeq        atomic.Uint64
	storeWriteFile = os.WriteFile
)

// CacheDir returns the user-owned judgment cache directory (~/.jevguard/cache/judgments),
// or "" when the OS account home is unavailable.
func CacheDir() string {
	return session.GetJudgmentCacheDir()
}

// entryPath returns the content-addressed path <CacheDir>/<key[:2]>/<key>.json
// when key is a valid 64-character lowercase hex HMAC-SHA-256 digest and CacheDir is available.
func entryPath(key string) (string, bool) {
	dir := CacheDir()
	if dir == "" || !isValidKey(key) {
		return "", false
	}
	return filepath.Join(dir, key[:2], key+".json"), true
}

func isLowerHex(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < length; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidKey(key string) bool {
	return isLowerHex(key, 64)
}

func isHexShard(name string) bool {
	return isLowerHex(name, 2)
}

// entryExpired reports whether entry is expired or exceeds the allowed TTL window
// at time now. Lowering the configured maxTTL shortens already-written entries:
// the age bound is anchored to CreatedAt, or to RequestedAt for entries written
// without CreatedAt, so it does not drift with the stored ExpiresAt. Far-future
// timestamps are rejected.
func entryExpired(entry *CacheEntry, now time.Time, maxTTL time.Duration) bool {
	if maxTTL <= 0 {
		return true
	}
	if maxTTL > MaxTTL {
		maxTTL = MaxTTL
	}
	if !now.Before(entry.ExpiresAt) {
		return true
	}
	anchor := entry.CreatedAt
	if anchor.IsZero() {
		anchor = entry.RequestedAt
	}
	if anchor.IsZero() {
		return true
	}
	if anchor.After(now) || entry.ExpiresAt.After(anchor.Add(MaxTTL)) {
		return true
	}
	effectiveExpiry := anchor.Add(maxTTL)
	if entry.ExpiresAt.Before(effectiveExpiry) {
		effectiveExpiry = entry.ExpiresAt
	}
	return !now.Before(effectiveExpiry)
}

// Lookup returns a validated, non-expired cached judgment for key within maxTTL.
// Unreadable, corrupt, symlinked, invalid, or expired files are treated as
// cache misses without failing closed; cleanup is left to atomic replacement on
// Store and coordinated Sweep passes so a slow reader never unlinks a fresh entry.
func Lookup(key string, hasIntent, pathVerified bool, maxTTL time.Duration) (*evaluator.JevJudgments, bool) {
	if !isValidKey(key) || maxTTL <= 0 {
		return nil, false
	}
	dir, err := session.CheckJudgmentCacheDir()
	if err != nil {
		return nil, false
	}
	shardDir := filepath.Join(dir, key[:2])
	if !isSafeExistingDir(shardDir) {
		return nil, false
	}
	path := filepath.Join(shardDir, key+".json")
	info, err := os.Lstat(path)
	if err != nil {
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false
	}
	if info.Size() <= 0 || info.Size() > maxCacheEntryBytes {
		return nil, false
	}
	data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, path, maxCacheEntryBytes)
	if err != nil {
		return nil, false
	}
	entry, ok := decodeEntry(data)
	if !ok || entryExpired(entry, cacheNow(), maxTTL) || !evaluator.ValidateJudgments(&entry.Judgments, hasIntent, pathVerified) {
		return nil, false
	}
	invState, ok := readInvalidation(dir)
	if !ok || invalidatedBy(entry, invState) {
		return nil, false
	}
	j := entry.Judgments
	return &j, true
}

// Store writes a validated JevJudgments entry atomically via a 0600 temp file
// and rename without holding any per-session lock. requestedAt and generation
// are captured before the judge request that produced judgments was sent; a
// later requestedAt is capped at the current time.
func Store(key string, judgments *evaluator.JevJudgments, ttl time.Duration, requestedAt time.Time, generation uint64) error {
	if !isValidKey(key) || judgments == nil || ttl <= 0 || requestedAt.IsZero() {
		return nil
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}
	judgmentsDir := session.GetJudgmentCacheDir()
	if judgmentsDir == "" {
		return nil
	}
	cacheRoot := filepath.Dir(judgmentsDir)
	jevDir := filepath.Dir(cacheRoot)
	shardDir := filepath.Join(judgmentsDir, key[:2])

	for _, dir := range []string{jevDir, cacheRoot, judgmentsDir, shardDir} {
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}
	// Pre-allocate .invalidated.fence before publishing any entry so a later
	// Invalidate can arm it in place even when the filesystem has no free
	// inodes and both .invalidated.lock and .sweep are held.
	if err := ensureInvalidationFence(judgmentsDir); err != nil {
		return err
	}

	now := cacheNow().UTC()
	requestedAt = requestedAt.UTC()
	if requestedAt.After(now) {
		requestedAt = now
	}
	entry := CacheEntry{
		Version:     EntrySchemaVersion,
		Generation:  generation,
		RequestedAt: requestedAt,
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
		Judgments:   *judgments,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("failed to marshal judgment cache entry: %w", err)
	}

	targetPath := filepath.Join(shardDir, key+".json")
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", targetPath, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))
	if err := storeWriteFile(tempPath, data, 0600); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to write temporary judgment cache file: %w", err)
	}
	// Coordinate the atomic replacement with Sweep's per-entry deletion so a
	// sweep cannot unlink this fresh replacement using stale metadata.
	published := false
	_, commitErr := withCommitLock(judgmentsDir, func() error {
		// A judgment requested before the latest invalidation would be
		// rejected by Lookup; publishing it would only replace a current
		// entry for the same key. Lookup still rejects entries invalidated
		// after this check.
		if invState, ok := readInvalidation(judgmentsDir); !ok || invalidatedBy(&entry, invState) {
			return nil
		}
		// A replacement can shrink or expire sooner than a counted entry.
		// Removing the state also cancels an in-progress scan's quota decisions.
		if _, err := os.Lstat(targetPath); !os.IsNotExist(err) {
			if err := os.Remove(filepath.Join(judgmentsDir, sweepStateName)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if err := fsutil.RenameWithRetry(tempPath, targetPath); err != nil {
			return err
		}
		published = true
		return nil
	})
	if !published {
		_ = os.Remove(tempPath)
	}
	if commitErr != nil {
		return fmt.Errorf("failed to commit judgment cache file: %w", commitErr)
	}
	return nil
}

// Stats inspects the judgment cache directory and reports entry counts and disk
// usage. An entry counts as active only if Lookup would serve it under maxTTL,
// the configured TTL.
func Stats(maxTTL time.Duration) (*CacheStats, error) {
	dir := CacheDir()
	if dir == "" {
		return nil, ErrCacheUnavailable
	}
	stats := &CacheStats{Dir: dir}
	if _, err := session.CheckJudgmentCacheDir(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return stats, nil
		}
		return nil, fmt.Errorf("failed to inspect judgment cache directory: %w", err)
	}
	shards, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return nil, fmt.Errorf("failed to read judgment cache directory: %w", err)
	}
	now := cacheNow()
	invState, invalidationOK := readInvalidation(dir)
	for _, shard := range shards {
		if !isHexShard(shard.Name()) {
			continue
		}
		shardPath := filepath.Join(dir, shard.Name())
		shardInfo, err := os.Lstat(shardPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("failed to inspect judgment cache shard %s: %w", shard.Name(), err)
		}
		if shardInfo.Mode()&os.ModeSymlink != 0 || !shardInfo.IsDir() {
			continue
		}
		entries, err := os.ReadDir(shardPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("failed to read judgment cache shard %s: %w", shard.Name(), err)
		}
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			fullPath := filepath.Join(shardPath, name)
			fInfo, err := os.Lstat(fullPath)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, fmt.Errorf("failed to inspect judgment cache entry %s: %w", name, err)
			}
			if fInfo.Mode()&os.ModeSymlink != 0 || !fInfo.Mode().IsRegular() {
				stats.TotalEntries++
				stats.CorruptEntries++
				continue
			}
			stats.TotalEntries++
			stats.TotalBytes += fInfo.Size()
			data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, fullPath, maxCacheEntryBytes)
			if err != nil {
				stats.CorruptEntries++
				continue
			}
			parsed, ok := decodeEntry(data)
			if !ok {
				stats.CorruptEntries++
				continue
			}
			if entryExpired(parsed, now, maxTTL) || !invalidationOK || invalidatedBy(parsed, invState) {
				stats.ExpiredEntries++
			} else {
				stats.ActiveEntries++
			}
		}
	}
	return stats, nil
}

// Clear removes all cached judgment files and empty shard directories under
// ~/.jevguard/cache/judgments/ without following symlinks. It returns the
// number of cache entry files removed, and an error when any file could not be
// inspected or removed or when the cache directory or a parent is a symlink.
// If a fail-closed invalidation fence is armed or .invalidated is damaged,
// Clear also publishes a new .invalidated epoch and then resets the fence so
// caching can resume safely.
func Clear() (int, error) {
	dir := CacheDir()
	if dir == "" {
		return 0, ErrCacheUnavailable
	}
	removed, clearErr := session.ClearJudgmentCache()
	// An armed fence or a damaged stamp disables caching until a new epoch is
	// published. Clear is the explicit recovery path for both.
	if _, stampOK := readInvalidationStamp(dir); hasInvalidationFence(dir) || !stampOK {
		if stampErr := recoverInvalidationStamp(cacheNow().UTC()); stampErr != nil {
			return removed, errors.Join(clearErr, stampErr)
		}
	}
	return removed, clearErr
}

type wireJudgments struct {
	IsWorkspaceContained  *float64 `json:"IsWorkspaceContained"`
	DestructivePotential  *float64 `json:"DestructivePotential"`
	DestructiveConfidence *float64 `json:"DestructiveConfidence"`
	ViolationCategory     *string  `json:"ViolationCategory"`
	ViolationConfidence   *float64 `json:"ViolationConfidence"`
	IntentAlignment       *string  `json:"IntentAlignment"`
	IntentConfidence      *float64 `json:"IntentConfidence"`
	Model                 string   `json:"Model"`
}

type wireCacheEntry struct {
	Version     int            `json:"version"`
	Generation  uint64         `json:"generation,omitempty"`
	RequestedAt time.Time      `json:"requested_at"`
	CreatedAt   time.Time      `json:"created_at,omitempty"`
	ExpiresAt   time.Time      `json:"expires_at"`
	Judgments   *wireJudgments `json:"judgments"`
}

func decodeEntry(data []byte) (*CacheEntry, bool) {
	var raw wireCacheEntry
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, false
	}
	if raw.Version != EntrySchemaVersion || raw.ExpiresAt.IsZero() || raw.Judgments == nil {
		return nil, false
	}
	if raw.RequestedAt.IsZero() || !raw.CreatedAt.IsZero() && raw.RequestedAt.After(raw.CreatedAt) {
		return nil, false
	}
	wj := raw.Judgments
	if wj.IsWorkspaceContained == nil ||
		wj.DestructivePotential == nil ||
		wj.DestructiveConfidence == nil ||
		wj.ViolationCategory == nil ||
		wj.ViolationConfidence == nil {
		return nil, false
	}
	var intentAlign string
	var intentConf float64
	if wj.IntentAlignment != nil && *wj.IntentAlignment != "" {
		if wj.IntentConfidence == nil {
			return nil, false
		}
		intentAlign = *wj.IntentAlignment
		intentConf = *wj.IntentConfidence
	} else if wj.IntentConfidence != nil && *wj.IntentConfidence != 0 {
		return nil, false
	}

	entry := CacheEntry{
		Version:     raw.Version,
		Generation:  raw.Generation,
		RequestedAt: raw.RequestedAt,
		CreatedAt:   raw.CreatedAt,
		ExpiresAt:   raw.ExpiresAt,
		Judgments: evaluator.JevJudgments{
			IsWorkspaceContained:  *wj.IsWorkspaceContained,
			DestructivePotential:  *wj.DestructivePotential,
			DestructiveConfidence: *wj.DestructiveConfidence,
			ViolationCategory:     *wj.ViolationCategory,
			ViolationConfidence:   *wj.ViolationConfidence,
			IntentAlignment:       intentAlign,
			IntentConfidence:      intentConf,
			Model:                 wj.Model,
		},
	}
	if !evaluator.ValidateJudgmentsShape(&entry.Judgments) {
		return nil, false
	}
	return &entry, true
}

func ensurePrivateDir(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return fmt.Errorf("failed to create cache directory %s: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("failed to inspect cache directory %s: %w", dir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cache directory must not be a symlink: %s", dir)
	}
	return nil
}

func isSafeExistingDir(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// withCommitLock runs fn while holding the judgment cache's .commit.lock.
// Contention skips optional publication or deletion without delaying the gate.
func withCommitLock(dir string, fn func() error) (bool, error) {
	lockPath := filepath.Join(dir, session.JudgmentCommitLockName)
	f, ok := fsutil.OpenNoFollowRegularFile(lockPath)
	if !ok {
		return false, fmt.Errorf("failed to open judgment cache commit lock: %s", lockPath)
	}
	defer f.Close()
	locked, err := fsutil.TryLockFile(f)
	if !locked || err != nil {
		return false, err
	}
	defer func() { _ = fsutil.UnlockFile(f) }()
	return true, fn()
}
