package judgmentcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jev-guard/internal/fsutil"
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
	sweepOpenFile = fsutil.OpenSharedFile
	sweepRemove   = os.Remove

	// sweepLockedHook runs after MaybeSweep takes the coordination lock.
	// Tests use it to hold the lock while another MaybeSweep runs.
	sweepLockedHook func()

	// sweepBeforeRemoveHook runs right before Sweep acquires .commit.lock to
	// remove an inspected cache entry. Tests use it to publish a fresh
	// replacement in the gap between inspection and deletion.
	sweepBeforeRemoveHook func(path string)
)

const (
	// sweepStampMarker is the complete contents written to .sweep once a sweep starts.
	sweepStampMarker = "1\n"

	// sweepStateName records bounded multi-pass scan progress for quota accounting.
	sweepStateName = ".sweep.state"

	// maxSweepStateBytes bounds the sweep progress state read from disk.
	maxSweepStateBytes = 256
)

// MaybeSweep runs a bounded cleanup of expired and over-quota cache entries
// when no sweep has started within sweepInterval and no other sweep is running.
// It never creates the cache directory and never reports an error.
func MaybeSweep(maxEntries int, maxBytes int64) {
	dir, err := session.CheckJudgmentCacheDir()
	if err != nil {
		return
	}
	stamp := filepath.Join(dir, session.JudgmentSweepStampName)
	if info, err := os.Lstat(stamp); err == nil {
		if !info.Mode().IsRegular() {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	f, ok := fsutil.OpenNoFollowRegularFile(stamp)
	if !ok {
		return
	}
	defer f.Close()
	if locked, err := fsutil.TryLockFile(f); !locked || err != nil {
		return
	}
	defer func() { _ = fsutil.UnlockFile(f) }()
	if sweepLockedHook != nil {
		sweepLockedHook()
	}
	// Recheck under the lock: another hook may have finished a sweep since the first stat.
	if info, err := f.Stat(); err != nil || recentSweep(f, info) {
		return
	}
	if !markSweepStamp(f) {
		return
	}
	sweepLocked(dir, maxEntries, maxBytes)
}

func recentSweep(f *os.File, info os.FileInfo) bool {
	age := time.Since(info.ModTime())
	if info.Size() != int64(len(sweepStampMarker)) || age < 0 || age >= sweepInterval {
		return false
	}
	var marker [len(sweepStampMarker)]byte
	_, err := f.ReadAt(marker[:], 0)
	return err == nil && string(marker[:]) == sweepStampMarker
}

// markSweepStamp replaces the stamp contents with the full marker before
// refreshing its mtime, so a failed or partial write never rate-limits the next
// sweep attempt.
func markSweepStamp(f *os.File) bool {
	if err := f.Truncate(0); err != nil {
		return false
	}
	n, err := f.WriteAt([]byte(sweepStampMarker), 0)
	if err != nil || n != len(sweepStampMarker) {
		_ = f.Truncate(0)
		return false
	}
	if err := fsutil.TouchLockFile(f); err != nil {
		return false
	}
	return true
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
	shardName string
	shardDir  string
	expiresAt time.Time
	modTime   time.Time
	size      int64
	info      os.FileInfo
	evicted   bool
}

type sweepCycleState struct {
	NextShard   string    `json:"next_shard"`
	SeenEntries int       `json:"seen_entries"`
	SeenBytes   int64     `json:"seen_bytes"`
	ValidUntil  time.Time `json:"valid_until,omitempty"`
}

func readSweepState(dir string, now time.Time) sweepCycleState {
	path := filepath.Join(dir, sweepStateName)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSweepStateBytes {
		return sweepCycleState{}
	}
	data, err := fsutil.ReadFileLimited(fsutil.OpenSharedFile, path, maxSweepStateBytes)
	if err != nil {
		return sweepCycleState{}
	}
	var st sweepCycleState
	if err := json.Unmarshal(data, &st); err != nil {
		return sweepCycleState{}
	}
	if st.NextShard == "" || !isHexShard(st.NextShard) || st.SeenEntries < 0 || st.SeenBytes < 0 {
		return sweepCycleState{}
	}
	// If any previously counted entry may have expired, start a fresh cycle
	// from the first shard so expired entries are pruned instead of inflating
	// the running live totals.
	if st.SeenEntries > 0 && (st.ValidUntil.IsZero() || !now.Before(st.ValidUntil)) {
		return sweepCycleState{}
	}
	return st
}

// An empty state file marks a fresh scan. Only the sweep owner creates
// state, so its absence means a concurrent replacement invalidated the scan.
// Check it under the commit lock before quota eviction and publication.
func sweepStatePresent(dir string) bool {
	info, err := os.Lstat(filepath.Join(dir, sweepStateName))
	return err == nil && info.Mode().IsRegular()
}

func writeSweepState(dir string, st sweepCycleState) {
	path := filepath.Join(dir, sweepStateName)
	if st.NextShard == "" {
		_ = os.Remove(path)
		return
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return
	}
	payload = append(payload, '\n')
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", path, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))
	f, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|fsutil.OpenNoFollow, 0600)
	if err != nil {
		return
	}
	_, writeErr := f.Write(payload)
	closeErr := f.Close()
	if errors.Join(writeErr, closeErr) != nil {
		_ = os.Remove(tempPath)
		return
	}
	if err := fsutil.RenameWithRetry(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
	}
}

// removeEntryIfUnchanged removes fullPath only if it still refers to the same
// file version that Sweep inspected, coordinated with Store via .commit.lock so
// Sweep never deletes a freshly published replacement.
func removeEntryIfUnchanged(dir, fullPath string, expected os.FileInfo, quota bool) bool {
	if sweepBeforeRemoveHook != nil {
		sweepBeforeRemoveHook(fullPath)
	}
	removed := false
	_, _ = withCommitLock(dir, func() error {
		if quota && !sweepStatePresent(dir) {
			return nil
		}
		cur, err := sweepLstat(fullPath)
		if err != nil {
			return nil
		}
		if !os.SameFile(expected, cur) || !cur.ModTime().Equal(expected.ModTime()) || cur.Size() != expected.Size() {
			return nil
		}
		if sweepRemove(fullPath) == nil {
			removed = true
		}
		return nil
	})
	return removed
}

func isSweepControlFile(name string) bool {
	switch name {
	case session.JudgmentSweepStampName,
		session.JudgmentInvalidationStampName,
		session.JudgmentInvalidationLockName,
		session.JudgmentInvalidationFenceName,
		session.JudgmentCommitLockName,
		sweepStateName:
		return true
	}
	return strings.HasPrefix(name, session.JudgmentInvalidationStampName+".tmp.") ||
		strings.HasPrefix(name, session.JudgmentInvalidationFenceName+".tmp.") ||
		strings.HasPrefix(name, sweepStateName+".tmp.")
}

// Sweep runs one bounded cleanup pass over CacheDir, removing expired,
// invalidated, corrupt, symlinked, and stale temporary files, and evicting the
// oldest/soonest-to-expire active entries once observed live totals across the
// scan cycle actually exceed maxEntries or maxBytes. Returns the count of files
// removed.
//
// When a pass runs out of scan budget before covering every shard, it records
// its resume position and the confirmed totals from completed shards in
// .sweep.state so repeated passes establish true quota excess without evicting
// live entries from partial estimates.
func Sweep(maxEntries int, maxBytes int64) int {
	dir, err := session.CheckJudgmentCacheDir()
	if err != nil {
		return 0
	}
	f, ok := fsutil.OpenNoFollowRegularFile(filepath.Join(dir, session.JudgmentSweepStampName))
	if !ok {
		return 0
	}
	defer f.Close()
	if locked, err := fsutil.TryLockFile(f); !locked || err != nil {
		return 0
	}
	defer fsutil.UnlockFile(f)
	return sweepLocked(dir, maxEntries, maxBytes)
}

// Hold .sweep from the first state read through publication so a clear
// cannot remove entries and then have their counts restored.
func sweepLocked(dir string, maxEntries int, maxBytes int64) int {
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
	invState, invOK := readInvalidation(dir)
	var cycle sweepCycleState
	locked, err := withCommitLock(dir, func() error {
		if !sweepStatePresent(dir) {
			f, err := os.OpenFile(filepath.Join(dir, sweepStateName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			return f.Close()
		}
		cycle = readSweepState(dir, now)
		return nil
	})
	if !locked || err != nil {
		return 0
	}

	// Start from cycle.NextShard when present; if no shard matches (e.g. it
	// was removed or past the end), start a fresh cycle from the beginning.
	startIdx := 0
	if cycle.NextShard != "" {
		found := false
		for i, s := range shards {
			if isHexShard(s.Name()) && s.Name() >= cycle.NextShard {
				startIdx = i
				found = true
				break
			}
		}
		if !found {
			cycle = sweepCycleState{}
		}
	}

	removed := 0
	var live []liveEntry
	var passBytes int64
	emptyCandidates := make([]string, 0, len(shards))
	completedShards := make(map[string]bool)
	nextShard := ""

	for i := startIdx; i < len(shards); i++ {
		shard := shards[i]
		name := shard.Name()
		if isSweepControlFile(name) {
			continue
		}
		if budget.scanOut {
			if isHexShard(name) {
				nextShard = name
				break
			}
			continue
		}
		shardPath := filepath.Join(dir, name)
		if !budget.scanStep() {
			if isHexShard(name) {
				nextShard = name
			}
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
			nextShard = name
			break
		}
		entries, err := sweepReadDir(shardPath)
		if err != nil {
			continue
		}
		remainingInShard := 0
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
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				if budget.scanStep() && sweepRemove(fullPath) == nil {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			if strings.Contains(entName, ".tmp.") {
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
				remainingInShard++
				continue
			}
			if info.Size() <= 0 || info.Size() > maxCacheEntryBytes {
				if budget.scanStep() && removeEntryIfUnchanged(dir, fullPath, info, false) {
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
			data, err := fsutil.ReadFileLimited(sweepOpenFile, fullPath, maxCacheEntryBytes)
			if err != nil {
				if !os.IsNotExist(err) && budget.scanStep() && removeEntryIfUnchanged(dir, fullPath, info, false) {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			parsed, ok := decodeEntry(data)
			if !ok || entryExpired(parsed, now, MaxTTL) || (invOK && invalidatedBy(parsed, invState)) {
				if budget.scanStep() && removeEntryIfUnchanged(dir, fullPath, info, false) {
					removed++
				} else {
					remainingInShard++
				}
				continue
			}
			remainingInShard++
			live = append(live, liveEntry{
				path:      fullPath,
				shardName: name,
				shardDir:  shardPath,
				expiresAt: parsed.ExpiresAt,
				modTime:   info.ModTime(),
				size:      info.Size(),
				info:      info,
			})
			passBytes += info.Size()
		}
		if budget.scanOut {
			// This shard was only partially inspected; resume at it next pass
			// without adding its entries to cycle.SeenEntries.
			nextShard = name
			break
		}
		completedShards[name] = true
		if remainingInShard == 0 {
			emptyCandidates = append(emptyCandidates, shardPath)
		}
	}

	// Only evict live entries once confirmed totals across the scan cycle
	// actually exceed maxEntries or maxBytes.
	confirmedCount := cycle.SeenEntries + len(live)
	confirmedBytes := cycle.SeenBytes + passBytes
	needEvict := (maxEntries > 0 && confirmedCount > maxEntries) || (maxBytes > 0 && confirmedBytes > maxBytes)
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
		for idx := range live {
			overCount := maxEntries > 0 && confirmedCount > maxEntries
			overBytes := maxBytes > 0 && confirmedBytes > maxBytes
			if !overCount && !overBytes {
				break
			}
			if !budget.step() {
				break
			}
			if removeEntryIfUnchanged(dir, live[idx].path, live[idx].info, true) {
				live[idx].evicted = true
				removed++
				confirmedCount--
				confirmedBytes -= live[idx].size
			}
		}
	}

	// Persist multi-pass accounting if the cycle did not finish; reset otherwise.
	if nextShard != "" {
		nextState := sweepCycleState{
			NextShard:   nextShard,
			SeenEntries: cycle.SeenEntries,
			SeenBytes:   cycle.SeenBytes,
			ValidUntil:  cycle.ValidUntil,
		}
		for _, item := range live {
			if item.evicted || !completedShards[item.shardName] {
				continue
			}
			nextState.SeenEntries++
			nextState.SeenBytes += item.size
			if nextState.ValidUntil.IsZero() || item.expiresAt.Before(nextState.ValidUntil) {
				nextState.ValidUntil = item.expiresAt
			}
		}
		_, _ = withCommitLock(dir, func() error {
			if sweepStatePresent(dir) {
				writeSweepState(dir, nextState)
			}
			return nil
		})
	} else {
		writeSweepState(dir, sweepCycleState{})
	}

	for _, shardPath := range emptyCandidates {
		if !budget.step() {
			break
		}
		_ = sweepRemove(shardPath)
	}

	return removed
}
