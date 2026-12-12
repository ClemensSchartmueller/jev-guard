package session

import (
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The sweep removes what abandoned sessions leave behind: lock files, which
// are created once per session ID and otherwise never deleted, taint and abort
// markers that expired without a clear, and session files that expired long
// ago (an aborted session is kept by end-turn and is only reaped when it is
// read again).
//
// Safety rules:
//
//   - Every removal happens under the session's lock, taken without waiting.
//     A session whose lock is held, or whose lock cannot be taken at once for
//     any other reason, is skipped until a later sweep.
//   - Markers and session files are removed only when they are older than
//     sweepStaleAge, which is longer than any configurable intent TTL. They
//     are therefore expired whatever TTL the current project configures, and
//     their age is checked again under the lock.
//   - A lock file is removed only while its session file is absent, every
//     marker the sweep listed for the session is gone (and it listed no more
//     than one run handles), and the lock file has
//     been idle for sweepLockIdle (holders refresh its modification time, see
//     verifyLock). Acquisition verifies that the path still names the locked
//     file and retries otherwise, so removing it never lets two processes
//     hold locks on different files at the same path (lock.go). A marker the
//     sweep did not list (outside this run's window, or written later) does
//     not need the lock file to exist.
//   - Errors are ignored. A file the sweep cannot remove stays, which is
//     harmless, and a sweep never fails the hook that runs it.
//
// Bounded work: hooks run the sweep synchronously, so every run is bounded
// in time and in filesystem calls, and the bounds are checked before each
// individual call:
//
//   - Listing reads names only (no stat per name), at most sweepMaxNames of
//     them in chunks of sweepReadChunk, and lstats only the session, lock,
//     and marker names in its window of at most sweepMaxEntries entries. It
//     stops at the listing deadline, half of sweepBudget, checked before
//     opening the directory, before each chunk, and before each lstat.
//   - Visiting sessions charges one unit of a sweepMaxOps budget before each
//     filesystem call (open, lock, stat, read, remove) and checks the shared
//     sweepBudget deadline at the same point. A session directory is
//     inspected (at most sweepMaxDirNames names) only when the visit reaches
//     it, charged the same way; a run that cannot finish inspecting one stops
//     in front of it. Closing or unlocking a file the
//     sweep holds is never skipped and is not charged. At most
//     sweepMaxSessions sessions and sweepMaxMarkers markers per session are
//     visited. A session file larger than sweepMaxSessionFile is kept without
//     being read, and reading one is capped at that size as well.
//   - The coordination file adds a fixed handful of calls per run.
//
// A run that stops early keeps everything it has not checked.
//
// Progress: the position in the directory listing is persisted as a cursor,
// and each run reads the names before the cursor (names only) to get there.
// It stops reading at the entry at the cursor and inspects it before reading
// any further name, and from there inspects each name as it reads it, so a
// run that has read the name at the cursor with listing time left always
// inspects that entry. Every run ends in one of three ways:
//
//  1. It inspected entries at the cursor and processed some of them: the
//     next cursor is past the first entry it started at, or that entry was
//     removed and the listing shrank. A run never returns its own start
//     unchanged with nothing removed.
//  2. It reached the end of the listing: the cursor wraps to 0.
//  3. It could not reach the cursor (the name budget or the listing deadline
//     ran out while skipping or right at the cursor, or the listing shrank
//     below it): it falls back to the start of the listing, processes the
//     names it already read there if time allows, and returns a cursor
//     counted from 0 that does not pass any entry it did not inspect.
//
// Progress argument. Assume the directory changes only by the sweep's own
// removals and that reading a given prefix of names costs about the same in
// every run. Call position p reachable when a run whose cursor is p reads
// names 0..p within sweepMaxNames and the listing deadline and still has
// time to inspect p. A run with cursor c <= p does exactly a prefix of that
// work before inspecting c, so c is reachable too and the run inspects c and
// returns a cursor past c (case 1), or one past the end (case 2), or c's entry
// is gone and p's entry moved to p-1. Hence, from any cursor at or before a
// reachable entry, the cursor passes that entry within p+1 runs and the run
// whose window holds it inspects it, even when every entry in front of it is
// in use and cannot be removed. From a cursor beyond p, the cursor grows each
// run until it wraps or becomes unreachable (case 3, cursor counted from 0),
// which takes at most sweepMaxNames runs. An inspected entry that needs
// cleanup is then visited; the first session a run visits gets the whole
// op budget and at least half of sweepBudget. Entries beyond the reachable
// horizon cannot be reached by any bounded run, positional or not; the
// horizon is large because reading names is cheap, and it widens as the
// sweep removes abandoned entries in front of them.
//
// MaybeSweep runs at most once per sweepInterval, tracked by the modification
// time of a permanent coordination file that also stores the cursor. A sweep
// holds a non-blocking lock on that file for its whole run, so concurrent
// hooks never sweep at the same time: a hook that finds it locked skips.

// Sweep parameters. Variables so tests can change them.
var (
	sweepInterval    = time.Hour
	sweepStaleAge    = 48 * time.Hour     // more than the 24 h maximum intent TTL
	sweepLockIdle    = 7 * 24 * time.Hour // much longer than any intent TTL
	sweepMaxSessions = 128
	sweepMaxNames    = 16384 // directory names read per run, skipped ones included
	sweepMaxEntries  = 1024  // entries in one run's window (each lstat'ed at most once)
	sweepMaxDirNames = 256   // names inspected in one session directory per run
	sweepMaxMarkers  = 64    // markers handled per session per run
	sweepMaxOps      = 1024  // filesystem calls on sessions per run
	// sweepMaxSessionFile caps how much of a session file the sweep reads.
	// The session code sets no limit of its own (prompts are stored whole),
	// so the cap is far above any realistic session file. A larger stale
	// file is kept, never deleted; the gate still reaps it by TTL when it
	// reads the session again.
	sweepMaxSessionFile = int64(16 << 20)
	sweepBudget         = 150 * time.Millisecond
	sweepReadChunk      = 256 // names read per Readdirnames call

	sweepNow = time.Now

	// Filesystem calls of the sweep, replaceable so tests can count them
	// or simulate slow storage. Lock acquisition uses openLockFile and
	// statLockPath (lock.go).
	sweepLstat = os.Lstat
	sweepOpen  = os.Open
	// sweepOpenFile opens a session file to check it. On Windows it shares
	// delete access, so a concurrent save's rename never fails on it.
	sweepOpenFile  = openSharedFile
	sweepRemove    = os.Remove
	sweepReadNames = func(f *os.File, n int) ([]string, error) { return f.Readdirnames(n) }

	// sweepLockedHook runs after MaybeSweep takes the coordination lock.
	// Tests use it to hold the lock while another MaybeSweep runs.
	sweepLockedHook func()
)

// sweepStampName is the permanent coordination file: its lock excludes
// concurrent sweeps, its modification time records the last sweep, and its
// content is the cursor. It is never deleted. It is not a session, marker,
// lock, or temp file name.
const sweepStampName = ".sweep"

// MaybeSweep runs a sweep when no sweep has started within sweepInterval and
// no other sweep is running. It never creates the sessions directory and
// never reports an error.
func MaybeSweep() {
	dir := GetSessionsDir()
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
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return
	}
	f, err := os.OpenFile(stamp, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	if locked, err := tryLockFile(f); !locked || err != nil {
		return // another hook is sweeping
	}
	defer func() { _ = unlockFile(f) }()
	if sweepLockedHook != nil {
		sweepLockedHook()
	}
	// Recheck under the lock: a sweep may have finished since the first stat.
	if info, err := f.Stat(); err != nil || recentSweep(info) {
		return
	}
	// Claim the interval: a claimed stamp is recent and never empty.
	start := readCursor(f)
	if err := touchLockFile(f); err != nil || !writeCursor(f, start) {
		return
	}
	_, next := sweepFrom(start)
	writeCursor(f, next)
}

// recentSweep reports whether the stamp records a sweep within sweepInterval.
// A sweep always leaves the stamp non-empty, so an empty stamp (just created
// by this or a concurrent hook, which then failed to claim it) is not one.
func recentSweep(info os.FileInfo) bool {
	age := time.Since(info.ModTime())
	return info.Size() > 0 && age >= 0 && age < sweepInterval
}

// readCursor reads the cursor stored in the coordination file; anything
// unparseable reads as 0.
func readCursor(f *os.File) int {
	buf := make([]byte, 32)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// writeCursor stores the cursor and, by writing, refreshes the stamp's
// modification time. It reports success.
func writeCursor(f *os.File, cursor int) bool {
	if err := f.Truncate(0); err != nil {
		return false
	}
	_, err := f.WriteAt([]byte(strconv.Itoa(cursor)), 0)
	return err == nil
}

// Sweep runs one bounded sweep from the start of the directory listing. It
// returns the number of sessions it visited under their lock.
func Sweep() int {
	visited, _ := sweepFrom(0)
	return visited
}

// sweepBudgetState bounds one phase of a run: a deadline and a count of
// filesystem calls. Once a charge is refused, out stays set.
type sweepBudgetState struct {
	deadline time.Time
	ops      int
	out      bool
}

// take charges n filesystem calls, or n names for the listing. It reports
// false, and charges nothing, when they do not fit the count or the deadline
// has passed.
func (b *sweepBudgetState) take(n int) bool {
	if b.out || b.ops < n || !sweepNow().Before(b.deadline) {
		b.out = true
		return false
	}
	b.ops -= n
	return true
}

// step charges one filesystem call.
func (b *sweepBudgetState) step() bool { return b.take(1) }

func (b *sweepBudgetState) expired() bool {
	return !sweepNow().Before(b.deadline)
}

// sweepCandidate is one session the sweep visits: either a per-session
// directory (isDir == true) or a pre-upgrade flat session file (isDir == false).
type sweepCandidate struct {
	base      string // directory name when isDir, or flat "<name>.json"
	isDir     bool
	emptyDir  bool // per-session directory has no files and can be removed directly
	hasOther  bool // per-session directory contains non-marker/non-state/non-lock entries
	markers   []string
	truncated bool // more markers were listed than this run handles
	first     int
}

func (c *sweepCandidate) paths(dir string) (sessionDir, sessionPath, lockPath string) {
	if c.isDir {
		sessionDir = filepath.Join(dir, c.base)
		return sessionDir, filepath.Join(sessionDir, sessionStateFileName), filepath.Join(sessionDir, sessionLockFileName)
	}
	sessionPath = filepath.Join(dir, c.base)
	return "", sessionPath, sessionPath + ".lock"
}

func (c *sweepCandidate) reportFlatGone(gone func(string), path string) {
	if !c.isDir {
		gone(path)
	}
}

// sweepFrom runs one bounded sweep over the directory entries starting at
// position start of the listing. It returns the number of sessions visited
// under their lock and the cursor for the next run (see Progress above).
func sweepFrom(start int) (visited, next int) {
	dir := GetSessionsDir()
	if dir == "" {
		return 0, 0
	}
	begin := sweepNow()
	budget := &sweepBudgetState{deadline: begin.Add(sweepBudget), ops: sweepMaxOps}
	// Listing gets half the time, so visiting sessions always has some left.
	listDeadline := begin.Add(sweepBudget / 2)

	window, start, eof := readWindow(dir, start, listDeadline)
	if len(window) == 0 {
		// Nothing inspected at the cursor: restart from the beginning.
		return 0, 0
	}
	ttl := SessionTTL()
	staleAge := maxDuration(sweepStaleAge, 2*ttl)
	lockIdle := maxDuration(sweepLockIdle, 4*ttl)

	// Visit in listing order, so a run that stops early can resume at the
	// first session it did not finish: every entry before that session's
	// first entry belongs to a finished session or to none.
	ordered := make([]*sweepCandidate, len(window))

	// Legacy flat entries in the top-level sessions directory.
	ages := map[string]time.Duration{}
	firsts := map[string]int{}
	markers := map[string][]string{}
	for i, e := range window {
		if e.isDir {
			continue // inspected when the visit reaches it, below
		}
		base := ""
		if b, _, isMarker := parseMarkerName(e.name); isMarker {
			base = b
			markers[b] = append(markers[b], filepath.Join(dir, e.name))
		} else if strings.HasSuffix(e.name, ".json.lock") {
			base = strings.TrimSuffix(e.name, ".lock")
		} else if strings.HasSuffix(e.name, ".json") {
			base = e.name
		}
		if base == "" {
			continue
		}
		if _, seen := firsts[base]; !seen {
			firsts[base] = i
		}
		if e.regular {
			ages[e.name] = e.age
		}
	}
	candidates := map[string]bool{}
	for base, paths := range markers {
		for _, p := range paths {
			if age, ok := ages[filepath.Base(p)]; ok && age > staleAge {
				candidates[base] = true
				break
			}
		}
	}
	for name, age := range ages {
		switch {
		case strings.HasSuffix(name, ".json") && age > staleAge:
			// The modification time bounds the recorded activity from above; its
			// recorded activity is checked under the lock.
			candidates[name] = true
		case strings.HasSuffix(name, ".json.lock") && age > lockIdle:
			// A session file outside the window is found under the lock.
			base := strings.TrimSuffix(name, ".lock")
			if _, hasSession := ages[base]; !hasSession {
				candidates[base] = true
			}
		}
	}
	for base := range candidates {
		c := &sweepCandidate{base: base, first: firsts[base]}
		// Only markers already seen to be stale count against the cap, so
		// fresh ones listed first cannot hide stale ones behind them. Any
		// marker left out keeps the lock file.
		all := markers[base]
		for _, p := range all {
			if age, ok := ages[filepath.Base(p)]; ok && age > staleAge {
				c.markers = append(c.markers, p)
			}
		}
		c.truncated = len(c.markers) < len(all)
		capSweepMarkers(c)
		ordered[c.first] = c
	}

	// Removing an entry shifts the later ones up in the listing, so the
	// cursor counts only the entries before the cut that are still there.
	index := make(map[string]int, len(window))
	for i, e := range window {
		index[e.name] = i
	}
	removed := make([]bool, len(window))
	gone := func(path string) {
		if i, ok := index[filepath.Base(path)]; ok {
			removed[i] = true
		}
	}
	cursor := func(cut int) int {
		// Never end where this run started: an unfinished first entry is
		// left for the next pass over the listing (case 1 above).
		if cut < 1 {
			cut = 1
		}
		n := start
		for i := 0; i < cut; i++ {
			if !removed[i] {
				n++
			}
		}
		return n
	}
	for i, c := range ordered {
		if window[i].isDir {
			// Inspection shares the visiting budget, so it can never use up
			// the run before any session is visited, and a directory it could
			// not finish stops the cursor in front of it.
			if visited >= sweepMaxSessions || budget.expired() || budget.out {
				return visited, cursor(i)
			}
			var done bool
			c, done = inspectSessionDir(filepath.Join(dir, window[i].name), window[i].name, i, staleAge, lockIdle, budget)
			if !done {
				return visited, cursor(i)
			}
		}
		if c == nil {
			continue
		}
		if visited >= sweepMaxSessions || budget.expired() || budget.out {
			return visited, cursor(c.first)
		}
		got, done := sweepSession(dir, c, staleAge, lockIdle, budget, gone)
		if got {
			visited++
		}
		if !done {
			return visited, cursor(c.first)
		}
	}
	if eof {
		return visited, 0
	}
	return visited, cursor(len(window))
}

// capSweepMarkers limits c.markers to sweepMaxMarkers, starting at a random
// offset so markers whose removal keeps failing cannot hide the rest forever.
func capSweepMarkers(c *sweepCandidate) {
	if n := len(c.markers); n > sweepMaxMarkers {
		off := rand.IntN(n)
		rotated := make([]string, 0, sweepMaxMarkers)
		for i := 0; i < sweepMaxMarkers; i++ {
			rotated = append(rotated, c.markers[(off+i)%n])
		}
		c.markers = rotated
		c.truncated = true
	}
}

// dirInspect summarizes the entries of one per-session directory during sweep.
type dirInspect struct {
	hasLock       bool
	lockAge       time.Duration
	hasState      bool
	stateAge      time.Duration
	hasOther      bool
	totalMarkers  int
	staleMarkers  []string
	readTruncated bool
}

func (d *dirInspect) classify(sessionDir, child string, staleAge time.Duration) {
	childPath := filepath.Join(sessionDir, child)
	info, statErr := sweepLstat(childPath)
	if statErr != nil {
		if !os.IsNotExist(statErr) {
			d.hasOther = true
		}
		return
	}
	if !info.Mode().IsRegular() {
		d.hasOther = true
		return
	}
	age := time.Since(info.ModTime())
	switch {
	case child == sessionLockFileName:
		d.hasLock = true
		d.lockAge = age
	case child == sessionStateFileName:
		d.hasState = true
		d.stateAge = age
	default:
		if _, ok := parseSessionMarkerName(child); ok {
			d.totalMarkers++
			if age > staleAge {
				d.staleMarkers = append(d.staleMarkers, childPath)
			}
		} else {
			d.hasOther = true
		}
	}
}

// inspectSessionDir scans one per-session directory to decide whether
// sweepSession needs to visit it. It charges budget before each filesystem
// call (open, each read of names, each lstat) and reads at most
// sweepMaxDirNames names, so inspecting the first directory of a run always
// leaves most of the op budget for visiting it. done is false when the budget
// ran out first; the directory then counts as not inspected.
func inspectSessionDir(sessionDir, name string, first int, staleAge, lockIdle time.Duration, budget *sweepBudgetState) (c *sweepCandidate, done bool) {
	if !budget.step() {
		return nil, false
	}
	f, err := sweepOpen(sessionDir)
	if err != nil {
		return nil, true
	}
	defer f.Close()

	var d dirInspect
	seen := 0
	// Reserve time to reclaim a partial batch on slow filesystems.
	inspectUntil := budget.deadline.Add(-sweepBudget / 4)
inspection:
	for seen < sweepMaxDirNames {
		want := sweepReadChunk
		if rem := sweepMaxDirNames - seen; rem < want {
			want = rem
		}
		if !budget.step() {
			return nil, false
		}
		names, err := sweepReadNames(f, want)
		for _, child := range names {
			if len(d.staleMarkers) > 0 && !sweepNow().Before(inspectUntil) {
				d.readTruncated = true
				break inspection
			}
			seen++
			if !budget.step() {
				return nil, false
			}
			d.classify(sessionDir, child, staleAge)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return nil, true
			}
			break
		}
		if seen >= sweepMaxDirNames {
			// Check if more entries remain beyond the cap.
			if !budget.step() {
				return nil, false
			}
			if more, moreErr := sweepReadNames(f, 1); len(more) > 0 || (moreErr != nil && !errors.Is(moreErr, io.EOF)) {
				d.readTruncated = true
			}
			break
		}
	}

	if !d.hasLock && !d.hasState && d.totalMarkers == 0 && !d.hasOther && !d.readTruncated {
		return &sweepCandidate{base: name, isDir: true, emptyDir: true, first: first}, true
	}
	needsVisit := len(d.staleMarkers) > 0 ||
		(d.hasState && d.stateAge > staleAge) ||
		(d.hasLock && d.lockAge > lockIdle && !d.hasState && d.totalMarkers == 0 && !d.hasOther && !d.readTruncated)
	if !needsVisit {
		return nil, true
	}
	c = &sweepCandidate{
		base:      name,
		isDir:     true,
		hasOther:  d.hasOther,
		markers:   d.staleMarkers,
		truncated: d.readTruncated || len(d.staleMarkers) < d.totalMarkers,
		first:     first,
	}
	capSweepMarkers(c)
	return c, true
}

// windowEntry is one inspected directory entry.
type windowEntry struct {
	name    string
	isDir   bool
	regular bool
	age     time.Duration
}

// readWindow lists dir by name and returns the window of entries starting at
// position start, at most sweepMaxEntries of them, together with the window's
// actual start and whether the listing ended within the window. Names before
// start are skipped unread beyond the name itself; every name read counts
// against sweepMaxNames. Reading stops at the entry at start, and from there
// each name is inspected before the next one is read: session, lock, and
// marker names are lstat'ed, each after a deadline check, and the window ends
// before the first one the deadline leaves unchecked. A run that reads the
// name at start with time left therefore always inspects that entry. When no
// entry at start could be inspected (the name budget or the deadline ran out
// while skipping or at the cursor, or the listing has fewer entries), the
// window falls back to the names already read from position 0, inspected the
// same way. The window is empty when nothing could be inspected.
func readWindow(dir string, start int, deadline time.Time) (window []windowEntry, at int, eof bool) {
	names := &sweepBudgetState{deadline: deadline, ops: sweepMaxNames}
	if !names.step() {
		return nil, 0, false
	}
	f, err := sweepOpen(dir)
	if err != nil {
		return nil, 0, false
	}
	defer f.Close()
	// inspect appends name to window, lstat'ing it first if the sweep looks
	// at it. It reports false, appending nothing, when the deadline passed.
	inspect := func(name string) bool {
		we := windowEntry{name: name}
		if name != sweepStampName && name != flatCheckName {
			if !sweepNow().Before(deadline) {
				return false
			}
			if info, err := sweepLstat(filepath.Join(dir, name)); err == nil {
				switch {
				case info.Mode()&os.ModeSymlink != 0:
					// Never follow symlinks inside the sessions directory.
				case info.IsDir():
					we.isDir = true
				case info.Mode().IsRegular() && sweepRelevant(name):
					we.regular = true
					we.age = time.Since(info.ModTime())
				}
			}
		}
		window = append(window, we)
		return true
	}
	var head []string
	pos, ended, cut := 0, false, false
	for len(window) < sweepMaxEntries && !cut {
		n := sweepReadChunk
		if pos <= start && len(window) == 0 {
			if start+1-pos < n {
				n = start + 1 - pos // stop at the cursor entry, even at 0, and inspect it first
			}
		} else if sweepMaxEntries-len(window) < n {
			n = sweepMaxEntries - len(window) // never read past the window
		}
		if names.ops < n {
			n = names.ops
		}
		if n <= 0 || !names.take(n) {
			break
		}
		chunk, err := sweepReadNames(f, n)
		for _, name := range chunk {
			switch {
			case pos >= start:
				// Names after the first uninspected one are dropped.
				if !cut && !inspect(name) {
					cut = true
				}
			case len(head) < sweepMaxEntries:
				head = append(head, name)
			}
			pos++
		}
		if err != nil {
			ended = errors.Is(err, io.EOF)
			if !ended {
				return nil, 0, false
			}
			break
		}
	}
	if len(window) > 0 || start == 0 {
		return window, start, ended && !cut
	}
	// No entry at the cursor was inspected in this run: start over from 0
	// with the names already read, so the next run never repeats this skip.
	for _, name := range head {
		if !inspect(name) {
			return window, 0, false
		}
	}
	return window, 0, ended && pos <= sweepMaxEntries
}

// sweepRelevant reports whether the sweep looks at a directory entry: a
// session file, a lock file, or a marker.
func sweepRelevant(name string) bool {
	if _, _, ok := parseMarkerName(name); ok {
		return true
	}
	return strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".json.lock")
}

// sweepSession cleans one session under its lock, taken without waiting. It
// reports whether it got the lock and whether it finished within the budget;
// an unfinished session keeps everything it did not check. It calls gone for
// each top-level entry it found absent or removed. Every filesystem call is
// charged to budget first.
func sweepSession(dir string, c *sweepCandidate, staleAge, lockIdle time.Duration, budget *sweepBudgetState, gone func(path string)) (got, done bool) {
	sessionDir, sessionPath, lockPath := c.paths(dir)
	if c.emptyDir {
		if !budget.step() {
			return false, false
		}
		if err := sweepRemove(sessionDir); err == nil || os.IsNotExist(err) {
			gone(sessionDir)
		}
		return false, true
	}

	l, err := acquireLock(lockPath, false, false, budget.step)
	if err != nil || l == nil {
		// A held or unusable lock skips the session; an exhausted budget
		// leaves it unfinished.
		return false, !budget.out
	}
	remaining := 0
	for _, p := range c.markers {
		if removeIfOlder(p, staleAge, budget.step) {
			c.reportFlatGone(gone, p)
		} else {
			remaining++
		}
		if budget.out {
			l.release(false)
			return true, false
		}
	}
	sessionGone := reapStaleSessionFile(sessionPath, staleAge, budget.step)
	if budget.out {
		l.release(false)
		return true, false
	}
	if sessionGone {
		c.reportFlatGone(gone, sessionPath)
	}
	idle := time.Since(l.info.ModTime()) > lockIdle
	// Markers created after the listing are fresh signals; they survive
	// (they are not touched) and do not need this lock file to exist.
	remove := remaining == 0 && !c.truncated && sessionGone && !c.hasOther && idle
	if remove && !budget.step() {
		// No budget left to delete the lock file: finish on a later run.
		l.release(false)
		return true, false
	}
	l.release(remove)
	if remove && budget.step() {
		// Windows may refuse the deletion (an open handle); only a lock
		// file that is really gone shifts the listing or allows removing the
		// empty session directory.
		if _, err := sweepLstat(l.path); os.IsNotExist(err) {
			if !c.isDir {
				gone(l.path)
			} else if budget.step() {
				if err := sweepRemove(sessionDir); err == nil || os.IsNotExist(err) {
					gone(sessionDir)
				}
			}
		}
	}
	return true, true
}

// removeIfOlder removes the regular file at path if it is older than age,
// charging step before each filesystem call. It reports whether the file is
// gone afterwards.
func removeIfOlder(path string, age time.Duration, step func() bool) bool {
	if !step() {
		return false
	}
	info, err := sweepLstat(path)
	if err != nil {
		return os.IsNotExist(err)
	}
	if !info.Mode().IsRegular() || time.Since(info.ModTime()) <= age || !step() {
		return false
	}
	err = sweepRemove(path)
	return err == nil || os.IsNotExist(err)
}

// reapStaleSessionFile removes the session file at path, called under its
// lock, when both its modification time and its last recorded activity
// (UpdatedAt or a later taint time) are older than age. It charges step before each filesystem call, including each read.
// It fails closed: a file that is unreadable, undecodable, larger than
// sweepMaxSessionFile, or not fully read within the budget is kept (the gate
// fails closed on an unreadable file and status reports it). It reads once,
// without the transient-error backoff, so the sweep stays bounded. It reports
// whether no session file exists afterwards.
func reapStaleSessionFile(path string, age time.Duration, step func() bool) bool {
	if !step() {
		return false
	}
	info, err := sweepLstat(path)
	if err != nil {
		return os.IsNotExist(err)
	}
	if !info.Mode().IsRegular() || time.Since(info.ModTime()) <= age || info.Size() > sweepMaxSessionFile || !step() {
		return false
	}
	f, err := sweepOpenFile(path)
	if err != nil {
		return os.IsNotExist(err)
	}
	// The file may have grown since the lstat: read at most one byte more
	// than the cap, so an oversized file is detected without reading it all.
	data, err := io.ReadAll(io.LimitReader(&stepReader{r: f, step: step}, sweepMaxSessionFile+1))
	_ = f.Close()
	if err != nil || int64(len(data)) > sweepMaxSessionFile {
		return false
	}
	state, err := decodeSession(data)
	if err != nil || state.lastActivity().IsZero() || time.Since(state.lastActivity()) <= age || !step() {
		return false
	}
	err = sweepRemove(path)
	return err == nil || os.IsNotExist(err)
}

// errSweepBudget stops a read when the sweep's budget is exhausted.
var errSweepBudget = errors.New("sweep budget exhausted")

// stepReader charges step before each read call.
type stepReader struct {
	r    io.Reader
	step func() bool
}

func (s *stepReader) Read(p []byte) (int, error) {
	if !s.step() {
		return 0, errSweepBudget
	}
	return s.r.Read(p)
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
