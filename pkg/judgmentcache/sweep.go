package judgmentcache

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Sweep parameters. Variables so tests can shorten or override them.
var (
	sweepInterval     = 5 * time.Minute
	sweepBudget       = 50 * time.Millisecond
	sweepMaxOps       = 1024
	sweepStaleTempAge = 5 * time.Minute

	sweepNow      = time.Now
	sweepLstat    = os.Lstat
	sweepReadDir  = os.ReadDir
	sweepOpenFile = openSharedFile
	sweepRemove   = os.Remove

	// sweepLockedHook runs after MaybeSweep takes the coordination lock.
	// Tests use it to hold the lock while another MaybeSweep runs.
	sweepLockedHook func()
)

// sweepStampName is the permanent coordination file inside CacheDir.
const sweepStampName = ".sweep"

// MaybeSweep runs a bounded cleanup of expired and over-quota cache entries
// when no sweep has started within sweepInterval and no other sweep is running.
// It never creates the cache directory and never reports an error.
func MaybeSweep(maxEntries int, maxBytes int64) {
	dir := CacheDir()
	if dir == "" {
		return
	}
	stamp := filepath.Join(dir, sweepStampName)
	if info, err := os.Stat(stamp); err == nil {
		if recentSweep(info) {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	if !isSafeExistingDir(dir) {
		return
	}
	f, err := os.OpenFile(stamp, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	if locked, err := tryLockFile(f); !locked || err != nil {
		return
	}
	defer func() { _ = unlockFile(f) }()
	if sweepLockedHook != nil {
		sweepLockedHook()
	}
	// Recheck under the lock: another hook may have finished a sweep since the first stat.
	if info, err := f.Stat(); err != nil || recentSweep(info) {
		return
	}
	if !markSweepStamp(f) {
		return
	}
	Sweep(maxEntries, maxBytes)
}

func recentSweep(info os.FileInfo) bool {
	age := time.Since(info.ModTime())
	return info.Size() > 0 && age >= 0 && age < sweepInterval
}

func markSweepStamp(f *os.File) bool {
	if err := touchLockFile(f); err != nil {
		return false
	}
	if err := f.Truncate(0); err != nil {
		return false
	}
	_, err := f.WriteAt([]byte("1\n"), 0)
	return err == nil
}

type sweepBudgetState struct {
	deadline time.Time
	ops      int
	out      bool
}

func (b *sweepBudgetState) step() bool {
	if b.out || b.ops <= 0 || !sweepNow().Before(b.deadline) {
		b.out = true
		return false
	}
	b.ops--
	return true
}

type liveEntry struct {
	path      string
	shardDir  string
	expiresAt time.Time
	modTime   time.Time
	size      int64
}

// Sweep runs one bounded cleanup pass over CacheDir, removing expired, corrupt,
// symlinked, and stale temporary files, and evicting the oldest/soonest-to-expire
// active entries when maxEntries or maxBytes is exceeded. Returns the count of
// files removed.
func Sweep(maxEntries int, maxBytes int64) int {
	dir := CacheDir()
	if dir == "" || !isSafeExistingDir(dir) {
		return 0
	}
	now := sweepNow()
	budget := &sweepBudgetState{
		deadline: now.Add(sweepBudget),
		ops:      sweepMaxOps,
	}
	if !budget.step() {
		return 0
	}
	shards, err := sweepReadDir(dir)
	if err != nil {
		return 0
	}

	removed := 0
	var live []liveEntry
	var totalBytes int64
	emptyCandidates := make([]string, 0, len(shards))

	for _, shard := range shards {
		if budget.out {
			break
		}
		name := shard.Name()
		if name == sweepStampName {
			continue
		}
		shardPath := filepath.Join(dir, name)
		if !budget.step() {
			break
		}
		shardInfo, err := sweepLstat(shardPath)
		if err != nil {
			continue
		}
		if shardInfo.Mode()&os.ModeSymlink != 0 {
			if budget.step() && sweepRemove(shardPath) == nil {
				removed++
			}
			continue
		}
		if !shardInfo.IsDir() || !isHexShard(name) {
			continue
		}
		if !budget.step() {
			break
		}
		entries, err := sweepReadDir(shardPath)
		if err != nil {
			continue
		}
		remainingInShard := 0
		for _, ent := range entries {
			if budget.out {
				remainingInShard++
				break
			}
			entName := ent.Name()
			fullPath := filepath.Join(shardPath, entName)
			if !budget.step() {
				remainingInShard++
				break
			}
			info, err := sweepLstat(fullPath)
			if err != nil {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				if budget.step() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			if strings.Contains(entName, ".tmp.") {
				if now.Sub(info.ModTime()) > sweepStaleTempAge {
					if budget.step() && sweepRemove(fullPath) == nil {
						removed++
					} else {
						remainingInShard++
					}
				} else {
					remainingInShard++
				}
				continue
			}
			if !strings.HasSuffix(entName, ".json") {
				remainingInShard++
				continue
			}
			if info.Size() <= 0 || info.Size() > maxCacheEntryBytes {
				if budget.step() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			if !budget.step() {
				remainingInShard++
				break
			}
			data, err := readSweepFile(fullPath, maxCacheEntryBytes)
			if err != nil {
				if !os.IsNotExist(err) && budget.step() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			parsed, ok := decodeEntry(data)
			if !ok || !now.Before(parsed.ExpiresAt) {
				if budget.step() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			remainingInShard++
			live = append(live, liveEntry{
				path:      fullPath,
				shardDir:  shardPath,
				expiresAt: parsed.ExpiresAt,
				modTime:   info.ModTime(),
				size:      info.Size(),
			})
			totalBytes += info.Size()
		}
		if remainingInShard == 0 {
			emptyCandidates = append(emptyCandidates, shardPath)
		}
	}

	// Enforce entry count and disk byte quotas by evicting soonest-to-expire / oldest entries first.
	needEvict := (maxEntries > 0 && len(live) > maxEntries) || (maxBytes > 0 && totalBytes > maxBytes)
	if needEvict && !budget.out {
		sort.Slice(live, func(i, j int) bool {
			if !live[i].expiresAt.Equal(live[j].expiresAt) {
				return live[i].expiresAt.Before(live[j].expiresAt)
			}
			if !live[i].modTime.Equal(live[j].modTime) {
				return live[i].modTime.Before(live[j].modTime)
			}
			return live[i].path < live[j].path
		})
		remainingCount := len(live)
		for _, item := range live {
			overCount := maxEntries > 0 && remainingCount > maxEntries
			overBytes := maxBytes > 0 && totalBytes > maxBytes
			if !overCount && !overBytes {
				break
			}
			if !budget.step() {
				break
			}
			if sweepRemove(item.path) == nil {
				removed++
				remainingCount--
				totalBytes -= item.size
			}
		}
	}

	for _, shardPath := range emptyCandidates {
		if !budget.step() {
			break
		}
		_ = sweepRemove(shardPath)
	}

	return removed
}

func readSweepFile(path string, maxBytes int64) ([]byte, error) {
	f, err := sweepOpenFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, io.ErrUnexpectedEOF
	}
	return data, nil
}
