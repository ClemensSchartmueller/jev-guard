package session

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Releases before per-session directories stored every session as flat files
// directly inside ~/.jevguard/sessions/: <key>.json, <key>.json.lock, and
// markers <key>.json.taint.<id> / <key>.json.abort.<id>, where <key> is
// SafeSessionDirName(sessionID).
//
// To preserve active abort and taint holds across an upgrade without taking
// locks on the read path (preserving marker ordering invariant 5) and without
// scanning unrelated sessions on every hook:
//
//   - LoadSession reads <key>.json directly (O(1) single-path lookup, no lock)
//     and checks for flat markers only when the sessions directory has changed
//     since the last check that found none (tracked by flatCheckName).
//   - Writers (SaveSession, EndTurn, ClearSession, ClearPositiveIntent,
//     MarkTainted) retire flat markers and remove <key>.json under the
//     session's own session.lock so cleared signals never resurrect.
//   - Bare 32-hex legacy hash names (legacySessionHash) remain ignored.
//   - Flat lock files (<key>.json.lock) are never created or unlinked here;
//     the sweep reaps idle ones only while holding their lock.
const flatCheckName = ".flat-checked"

// flatCheckSettle is how old the sessions directory's modification time must
// be before a no-flat-markers check is stamped. It covers the coarsest
// write-time resolution among supported filesystems (FAT: 2 s), so a marker
// created after the stamp always moves the root's mtime past the stamped one.
// Until then, each lookup lists the root; that lasts at most this long after
// the root last changed.
var flatCheckSettle = 2 * time.Second

// flatNow and openFlatRoot are variables so tests can control the clock and
// observe whether a lookup lists the sessions directory.
var (
	flatNow      = time.Now
	openFlatRoot = os.Open
)

// flatStatePath returns the flat-layout state file path (<sessions>/<key>.json)
// for sessionID, or "" when the account home is unavailable.
func flatStatePath(sessionID string) string {
	dir := GetSessionsDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, SafeSessionFileName(sessionID))
}

// readFlatState reads a session's pre-upgrade flat state file (<key>.json)
// without taking any lock. Returns nil, nil when absent or expired, and an
// error (fail closed) if the path is a symlink, non-regular, unreadable, or
// corrupt.
func readFlatState(sessionID string) (*SessionState, error) {
	path := flatStatePath(sessionID)
	if path == "" {
		return nil, errSessionStateUnavailable
	}
	info, err := statWithRetry(os.Lstat, path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to inspect flat session file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink session file %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("flat session path is not a regular file: %s", path)
	}
	state, expired, err := readSessionFile(path)
	if err != nil {
		return nil, err
	}
	if expired {
		return nil, nil
	}
	return state, nil
}

// removeFlatState deletes a session's flat state file (<key>.json) if present.
func removeFlatState(sessionID string) error {
	path := flatStatePath(sessionID)
	if path == "" {
		return errSessionStateUnavailable
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove flat session file: %w", err)
	}
	return nil
}

// mergeFlatState combines a session's per-session state.json with any active
// signals from a pre-upgrade flat <key>.json file. When state is nil, flat
// becomes the state; when both exist, active abort and taint signals from flat
// are folded conservatively into state.
func mergeFlatState(state, flat *SessionState) *SessionState {
	if flat == nil {
		return state
	}
	if state == nil {
		return flat
	}
	if flat.Tainted && (!state.Tainted || state.TaintSource == nil ||
		(flat.TaintSource != nil && flat.TaintSource.At.After(state.TaintSource.At))) {
		state.Tainted = true
		state.TaintSource = flat.TaintSource
	}
	if flat.Aborted {
		// The retained abort keeps its own expiry: take the newer timestamp
		// only when both records hold an abort, never a newer prompt's.
		if !state.Aborted || flat.UpdatedAt.After(state.UpdatedAt) {
			state.UpdatedAt = flat.UpdatedAt
		}
		state.Aborted = true
		state.Prompt = ""
	}
	return state
}

// flatMarkersFor lists any flat-layout markers (<key>.json.taint.* and
// <key>.json.abort.*) for sessionID without taking any lock. When the sessions
// directory has not changed since the last check that found no flat markers,
// it skips listing the directory entirely (O(1)).
func flatMarkersFor(sessionID string) (*sessionMarkers, error) {
	root := GetSessionsDir()
	if root == "" {
		return nil, errSessionStateUnavailable
	}
	m := &sessionMarkers{}
	rootInfo, err := os.Stat(root)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, fmt.Errorf("failed to inspect sessions directory: %w", err)
	}
	checkPath := filepath.Join(root, flatCheckName)
	if info, err := os.Lstat(checkPath); err == nil && info.Mode().IsRegular() && info.ModTime().Equal(rootInfo.ModTime()) {
		return m, nil
	}

	f, err := openFlatRoot(root)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, fmt.Errorf("failed to read sessions directory: %w", err)
	}
	defer f.Close()

	wantBase := SafeSessionFileName(sessionID)
	anyFlatMarkers := false
	for {
		names, readErr := f.Readdirnames(256)
		for _, name := range names {
			base, _, ok := parseMarkerName(name)
			if !ok || isLegacySessionFile(base) {
				continue
			}
			anyFlatMarkers = true
			if base != wantBase {
				continue
			}
			path := filepath.Join(root, name)
			info, statErr := statWithRetry(os.Lstat, path)
			if os.IsNotExist(statErr) {
				continue
			}
			if statErr != nil {
				return nil, fmt.Errorf("failed to inspect flat marker %s: %w", path, statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing symlink marker %s", path)
			}
			if !info.Mode().IsRegular() {
				continue
			}
			m.Paths = append(m.Paths, path)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("failed to read sessions directory: %w", readErr)
		}
	}

	if !anyFlatMarkers && flatNow().Sub(rootInfo.ModTime()) >= flatCheckSettle {
		recordFlatCheck(root, checkPath, rootInfo.ModTime())
	}

	if len(m.Paths) > 0 {
		sort.Strings(m.Paths)
		for _, path := range m.Paths {
			_, kind, _ := parseMarkerName(filepath.Base(path))
			if kind == taintMarkerKind {
				m.taint = append(m.taint, path)
			} else {
				m.abort = append(m.abort, path)
			}
		}
	}
	return m, nil
}

// Only certify the pre-scan timestamp. Publish the first stamp already dated
// so concurrent readers never trust its creation time. Installing it changes
// root's mtime, so the first scan may need one more pass to warm the cache.
func recordFlatCheck(root, checkPath string, rootModTime time.Time) {
	if info, err := os.Lstat(checkPath); err == nil {
		if info.Mode().IsRegular() {
			_ = os.Chtimes(checkPath, rootModTime, rootModTime)
		}
		return
	}
	f, err := os.CreateTemp(filepath.Dir(root), ".flat-checked-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	if f.Close() == nil && os.Chtimes(f.Name(), rootModTime, rootModTime) == nil {
		_ = os.Rename(f.Name(), checkPath)
	}
}

// allMarkersFor returns both per-session directory markers and any pre-upgrade
// flat markers for sessionID, without taking any lock.
func allMarkersFor(sessionID string) (*sessionMarkers, error) {
	dirMarkers, err := markersFor(sessionID)
	if err != nil {
		return nil, err
	}
	flatMarkers, err := flatMarkersFor(sessionID)
	if err != nil {
		return nil, err
	}
	return mergeMarkers(dirMarkers, flatMarkers), nil
}

// mergeMarkers lists dir's markers followed by flat's; either may be nil.
func mergeMarkers(dir, flat *sessionMarkers) *sessionMarkers {
	if flat == nil || len(flat.Paths) == 0 {
		return dir
	}
	if dir == nil {
		return flat
	}
	return &sessionMarkers{
		Paths: append(append([]string{}, dir.Paths...), flat.Paths...),
		taint: append(append([]string{}, dir.taint...), flat.taint...),
		abort: append(append([]string{}, dir.abort...), flat.abort...),
	}
}
