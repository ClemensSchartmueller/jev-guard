package judgmentcache

import (
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jev-guard/pkg/session"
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

	// sweepStartShard picks the shard a pass starts from, so passes that run
	// out of budget still cover every shard over time.
	sweepStartShard = func(n int) int { return rand.IntN(n) }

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
	dir, err := session.CheckJudgmentCacheDir()
	if err != nil {
		return
	}
	stamp := filepath.Join(dir, sweepStampName)
	if info, err := os.Lstat(stamp); err == nil {
		if !info.Mode().IsRegular() || recentSweep(info) {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	f, ok := openSweepStamp(stamp)
	if !ok {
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

// openSweepStamp opens or creates the stamp without following a final symlink
// where the platform supports it, and returns ok only when the opened file is
// the regular file named by stamp. Anything else skips maintenance so the
// stamp's truncate and write never reach another file.
func openSweepStamp(stamp string) (*os.File, bool) {
	f, err := os.OpenFile(stamp, os.O_CREATE|os.O_RDWR|openNoFollow, 0600)
	if err != nil {
		return nil, false
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		f.Close()
		return nil, false
	}
	named, err := os.Lstat(stamp)
	if err != nil || !named.Mode().IsRegular() || !os.SameFile(opened, named) {
		f.Close()
		return nil, false
	}
	return f, true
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
	deadline     time.Time
	scanDeadline time.Time
	ops          int
	reserve      int
	out          bool
	scanOut      bool
}

// step spends one unit of the whole pass budget.
func (b *sweepBudgetState) step() bool {
	if b.out || b.ops <= 0 || !sweepNow().Before(b.deadline) {
		b.out = true
		b.scanOut = true
		return false
	}
	b.ops--
	return true
}

// scanStep spends one unit of the scan budget, which stops short of the
// whole budget so quota eviction always keeps a reserve.
func (b *sweepBudgetState) scanStep() bool {
	if b.scanOut || b.ops <= b.reserve || !sweepNow().Before(b.scanDeadline) {
		b.scanOut = true
		return false
	}
	return b.step()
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
//
// A pass starts at a varying shard and keeps part of its budget for eviction.
// When the scan cannot cover every shard, the quotas are applied to the fully
// scanned shards in proportion to their share of all shards; keys are SHA-256
// digests, so entries spread evenly and repeated passes bring the whole cache
// under quota.
func Sweep(maxEntries int, maxBytes int64) int {
	dir, err := session.CheckJudgmentCacheDir()
	if err != nil {
		return 0
	}
	now := sweepNow()
	budget := &sweepBudgetState{
		deadline:     now.Add(sweepBudget),
		scanDeadline: now.Add(sweepBudget - sweepBudget/8),
		ops:          sweepMaxOps,
		reserve:      sweepMaxOps / 8,
	}
	if !budget.scanStep() {
		return 0
	}
	shards, err := sweepReadDir(dir)
	if err != nil {
		return 0
	}
	hexShards := 0
	for _, shard := range shards {
		if isHexShard(shard.Name()) {
			hexShards++
		}
	}

	removed := 0
	var live []liveEntry
	var totalBytes int64
	scannedShards := 0
	partialInspected := 0
	partialTotal := 0
	emptyCandidates := make([]string, 0, len(shards))

	start := 0
	if len(shards) > 0 {
		start = sweepStartShard(len(shards)) % len(shards)
	}
	for i := range shards {
		if budget.scanOut {
			break
		}
		shard := shards[(start+i)%len(shards)]
		name := shard.Name()
		if name == sweepStampName {
			continue
		}
		shardPath := filepath.Join(dir, name)
		if !budget.scanStep() {
			break
		}
		shardInfo, err := sweepLstat(shardPath)
		if err != nil {
			continue
		}
		if shardInfo.Mode()&os.ModeSymlink != 0 {
			if budget.scanStep() && sweepRemove(shardPath) == nil {
				removed++
			}
			continue
		}
		if !shardInfo.IsDir() || !isHexShard(name) {
			continue
		}
		if !budget.scanStep() {
			break
		}
		entries, err := sweepReadDir(shardPath)
		if err != nil {
			continue
		}
		remainingInShard := 0
		inspectedInShard := 0
		for _, ent := range entries {
			if budget.scanOut {
				remainingInShard++
				break
			}
			entName := ent.Name()
			fullPath := filepath.Join(shardPath, entName)
			if !budget.scanStep() {
				remainingInShard++
				break
			}
			info, err := sweepLstat(fullPath)
			if err != nil {
				inspectedInShard++
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				inspectedInShard++
				if budget.scanStep() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			if strings.Contains(entName, ".tmp.") {
				inspectedInShard++
				if now.Sub(info.ModTime()) > sweepStaleTempAge {
					if budget.scanStep() && sweepRemove(fullPath) == nil {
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
				inspectedInShard++
				remainingInShard++
				continue
			}
			if info.Size() <= 0 || info.Size() > maxCacheEntryBytes {
				inspectedInShard++
				if budget.scanStep() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			if !budget.scanStep() {
				remainingInShard++
				break
			}
			inspectedInShard++
			data, err := readSweepFile(fullPath, maxCacheEntryBytes)
			if err != nil {
				if !os.IsNotExist(err) && budget.scanStep() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			parsed, ok := decodeEntry(data)
			if !ok || !now.Before(parsed.ExpiresAt) {
				if budget.scanStep() && sweepRemove(fullPath) == nil {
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
		if budget.scanOut {
			if len(entries) > 0 && inspectedInShard > 0 {
				partialInspected = inspectedInShard
				partialTotal = len(entries)
			}
			break
		}
		scannedShards++
		if remainingInShard == 0 {
			emptyCandidates = append(emptyCandidates, shardPath)
		}
	}

	// Scale the quotas to the share of shards this pass scanned (including any
	// partially scanned boundary shard, so even a single oversized shard makes progress).
	entryLimit, byteLimit := maxEntries, maxBytes
	if hexShards > 0 && scannedShards < hexShards {
		scannedShare := float64(scannedShards)
		if partialTotal > 0 {
			scannedShare += float64(partialInspected) / float64(partialTotal)
		}
		fraction := scannedShare / float64(hexShards)
		if maxEntries > 0 {
			entryLimit = int(float64(maxEntries) * fraction)
		}
		if maxBytes > 0 {
			byteLimit = int64(float64(maxBytes) * fraction)
		}
	}

	// Enforce entry count and disk byte quotas by evicting soonest-to-expire / oldest entries first.
	needEvict := (maxEntries > 0 && len(live) > entryLimit) || (maxBytes > 0 && totalBytes > byteLimit)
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
			overCount := maxEntries > 0 && remainingCount > entryLimit
			overBytes := maxBytes > 0 && totalBytes > byteLimit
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
