package judgmentcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"jev-guard/pkg/evaluator"
	"jev-guard/pkg/session"
)

const (
	// EntrySchemaVersion is the on-disk JSON schema version for cached judgment entries.
	EntrySchemaVersion = 1

	// maxCacheEntryBytes bounds the size of a single cache file read from disk.
	maxCacheEntryBytes = 64 << 10
)

// ErrCacheUnavailable is returned when the OS account home directory cannot be resolved.
var ErrCacheUnavailable = errors.New("judgment cache unavailable: cannot resolve the OS account home")

// CacheEntry is the on-disk representation of a cached semantic judgment.
// It stores only the schema version, expiration timestamp, and validated JevJudgments.
type CacheEntry struct {
	Version   int                    `json:"version"`
	ExpiresAt time.Time              `json:"expires_at"`
	Judgments evaluator.JevJudgments `json:"judgments"`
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
	cacheNow = time.Now
	tempSeq  atomic.Uint64
)

// CacheDir returns the user-owned judgment cache directory (~/.jevguard/cache/judgments),
// or "" when the OS account home is unavailable.
func CacheDir() string {
	return session.GetJudgmentCacheDir()
}

// EntryPath returns the content-addressed path <CacheDir>/<key[:2]>/<key>.json
// when key is a valid 64-character lowercase hex SHA-256 digest and CacheDir is available.
func EntryPath(key string) (string, bool) {
	dir := CacheDir()
	if dir == "" || !isValidKey(key) {
		return "", false
	}
	return filepath.Join(dir, key[:2], key+".json"), true
}

func isValidKey(key string) bool {
	if len(key) != 64 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isHexShard(name string) bool {
	if len(name) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Lookup returns a validated, non-expired cached judgment for key.
// Unreadable, corrupt, symlinked, invalid, or expired files are treated as
// cache misses and removed safely without failing closed.
func Lookup(key string, hasIntent, pathVerified bool) (*evaluator.JevJudgments, bool) {
	dir := CacheDir()
	if dir == "" || !isValidKey(key) {
		return nil, false
	}
	if !isSafeExistingDir(dir) {
		return nil, false
	}
	shardDir := filepath.Join(dir, key[:2])
	if !isSafeExistingDir(shardDir) {
		return nil, false
	}
	entryPath := filepath.Join(shardDir, key+".json")
	info, err := os.Lstat(entryPath)
	if err != nil {
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		_ = os.Remove(entryPath)
		return nil, false
	}
	if info.Size() <= 0 || info.Size() > maxCacheEntryBytes {
		_ = os.Remove(entryPath)
		return nil, false
	}
	data, err := readSharedFileLimited(entryPath, maxCacheEntryBytes)
	if err != nil {
		if !os.IsNotExist(err) {
			_ = os.Remove(entryPath)
		}
		return nil, false
	}
	entry, ok := decodeEntry(data)
	if !ok || !cacheNow().Before(entry.ExpiresAt) || !evaluator.ValidateJudgments(&entry.Judgments, hasIntent, pathVerified) {
		_ = os.Remove(entryPath)
		return nil, false
	}
	j := entry.Judgments
	return &j, true
}

// Store writes a validated JevJudgments entry atomically via a 0600 temp file
// and rename without holding any per-session lock.
func Store(key string, judgments *evaluator.JevJudgments, ttl time.Duration) error {
	if !isValidKey(key) || judgments == nil || ttl <= 0 {
		return nil
	}
	jevDir := session.GetJevguardDir()
	if jevDir == "" {
		return nil
	}
	cacheRoot := filepath.Join(jevDir, "cache")
	judgmentsDir := filepath.Join(cacheRoot, "judgments")
	shardDir := filepath.Join(judgmentsDir, key[:2])

	for _, dir := range []string{jevDir, cacheRoot, judgmentsDir, shardDir} {
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}

	entry := CacheEntry{
		Version:   EntrySchemaVersion,
		ExpiresAt: cacheNow().UTC().Add(ttl),
		Judgments: *judgments,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("failed to marshal judgment cache entry: %w", err)
	}

	targetPath := filepath.Join(shardDir, key+".json")
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", targetPath, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))
	if err := os.WriteFile(tempPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write temporary judgment cache file: %w", err)
	}
	if err := replaceFile(tempPath, targetPath); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to commit judgment cache file: %w", err)
	}
	return nil
}

// Stats inspects the judgment cache directory and reports entry counts and disk usage.
func Stats() (*CacheStats, error) {
	dir := CacheDir()
	if dir == "" {
		return nil, ErrCacheUnavailable
	}
	stats := &CacheStats{Dir: dir}
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return nil, fmt.Errorf("failed to inspect judgment cache directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return stats, nil
	}
	shards, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return nil, fmt.Errorf("failed to read judgment cache directory: %w", err)
	}
	now := cacheNow()
	for _, shard := range shards {
		if !isHexShard(shard.Name()) {
			continue
		}
		shardPath := filepath.Join(dir, shard.Name())
		if !isSafeExistingDir(shardPath) {
			continue
		}
		entries, err := os.ReadDir(shardPath)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			fullPath := filepath.Join(shardPath, name)
			fInfo, err := os.Lstat(fullPath)
			if err != nil {
				continue
			}
			if fInfo.Mode()&os.ModeSymlink != 0 || !fInfo.Mode().IsRegular() {
				stats.TotalEntries++
				stats.CorruptEntries++
				continue
			}
			stats.TotalEntries++
			stats.TotalBytes += fInfo.Size()
			data, err := readSharedFileLimited(fullPath, maxCacheEntryBytes)
			if err != nil {
				stats.CorruptEntries++
				continue
			}
			parsed, ok := decodeEntry(data)
			if !ok {
				stats.CorruptEntries++
				continue
			}
			if !now.Before(parsed.ExpiresAt) {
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
// number of cache entry files removed.
func Clear() (int, error) {
	dir := CacheDir()
	if dir == "" {
		return 0, ErrCacheUnavailable
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to inspect judgment cache directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to read judgment cache directory: %w", err)
	}
	removed := 0
	for _, entry := range entries {
		entryPath := filepath.Join(dir, entry.Name())
		entryInfo, statErr := os.Lstat(entryPath)
		if statErr != nil {
			continue
		}
		if entryInfo.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(entryPath)
			continue
		}
		if entryInfo.IsDir() {
			subEntries, readErr := os.ReadDir(entryPath)
			if readErr == nil {
				for _, sub := range subEntries {
					subPath := filepath.Join(entryPath, sub.Name())
					if subInfo, err := os.Lstat(subPath); err == nil && !subInfo.IsDir() {
						if os.Remove(subPath) == nil && strings.HasSuffix(sub.Name(), ".json") {
							removed++
						}
					}
				}
			}
			_ = os.Remove(entryPath)
			continue
		}
		if entryInfo.Mode().IsRegular() {
			if os.Remove(entryPath) == nil && strings.HasSuffix(entry.Name(), ".json") {
				removed++
			}
		}
	}
	return removed, nil
}

func decodeEntry(data []byte) (*CacheEntry, bool) {
	var entry CacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, false
	}
	if entry.Version != EntrySchemaVersion || entry.ExpiresAt.IsZero() {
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

func readSharedFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := openSharedFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("cache entry exceeds size limit")
	}
	return data, nil
}
