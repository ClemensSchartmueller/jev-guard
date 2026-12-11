package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Releases before per-session directories kept every session as flat files
// in the sessions directory: <key>.json, <key>.json.lock, and markers named
// <key>.json.taint.<id> and <key>.json.abort.<id>, where <key> is the same
// SafeSessionDirName used now. A session that was live across an upgrade (or
// that an older binary keeps writing during a version switch) must keep its
// abort and taint, so before a session is loaded or locked its flat files are
// moved into its directory:
//
//   - Markers are renamed to <key>/<kind>.<id>. A rename keeps the
//     modification time, so a moved marker expires when it would have.
//   - <key>.json becomes <key>/state.json when the session has no state yet.
//     Otherwise its still-active abort and taint are written as markers whose
//     modification time is the time they were recorded, and the flat file is
//     removed; its prompt is dropped, which never grants more than before.
//   - An unreadable <key>.json beside an existing state.json stays in place
//     and loading that session fails (the gate fails closed). ClearSession and
//     ClearAllSessions remove it.
//
// Both the session's lock and its legacy lock are held while its files move.
// Names in the old bare-hash namespace are ignored, as before, and so are
// files older than the sweep's stale age, which are expired under any TTL and
// left to the sweep.
//
// The check lists the sessions directory only when it changed since the last
// check that found nothing to move: legacyCheckName records, as its own
// modification time, the directory's modification time at that check. Every
// flat file an older binary creates changes the directory's modification
// time, so it is seen by the next load or lock.
const legacyCheckName = ".legacy-checked"

// legacySettle is how old the directory's modification time must be before a
// check is recorded, so a file created within the same timestamp tick as the
// listing is not missed on coarse-grained file systems.
var legacySettle = 2 * time.Second

var hashedSessionDirName = regexp.MustCompile(`^` + hashedSessionPrefix + `[0-9a-f]{32}$`)

// legacyFiles names one session's flat files, relative to the sessions directory.
type legacyFiles struct {
	state   string
	markers []string
}

// migrateLegacySessions moves the flat files of every session into its
// directory (see above). It returns an error only when the session stored
// under ownKey could not be migrated; for other sessions it waits for no lock
// and leaves failures to a later call.
func migrateLegacySessions(ownKey string) error {
	root := GetSessionsDir()
	if root == "" {
		return errSessionStateUnavailable
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to inspect sessions directory: %w", err)
	}
	check := filepath.Join(root, legacyCheckName)
	if info, err := os.Lstat(check); err == nil && info.Mode().IsRegular() && !info.ModTime().Before(rootInfo.ModTime()) {
		return nil
	}
	groups, err := listLegacyFiles(root)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ownErr error
	for _, key := range keys {
		if err := migrateLegacySession(root, key, groups[key], key == ownKey); err != nil && key == ownKey {
			ownErr = err
		}
	}
	if len(keys) == 0 && time.Since(rootInfo.ModTime()) > legacySettle {
		recordLegacyCheck(check, rootInfo.ModTime())
	}
	return ownErr
}

// listLegacyFiles groups the flat session files in root by session key.
func listLegacyFiles(root string) (map[string]*legacyFiles, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read sessions directory: %w", err)
	}
	groups := map[string]*legacyFiles{}
	staleAge := maxDuration(sweepStaleAge, 2*sessionTTL)
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") && !strings.Contains(name, ".json.") {
			continue
		}
		base, _, isMarker := parseMarkerName(name)
		if !isMarker {
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			base = name
		}
		key := strings.TrimSuffix(base, ".json")
		if !isLegacySessionKey(key) {
			continue
		}
		// A file this old is expired under any TTL (its modification time
		// bounds its recorded activity from above); the sweep removes it.
		if info, err := e.Info(); err != nil || time.Since(info.ModTime()) > staleAge {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &legacyFiles{}
			groups[key] = g
		}
		if isMarker {
			g.markers = append(g.markers, name)
		} else {
			g.state = name
		}
	}
	return groups, nil
}

// isLegacySessionKey reports whether key is a name SafeSessionDirName can
// produce, excluding the bare-hash namespace of older releases.
func isLegacySessionKey(key string) bool {
	return SafeSessionDirName(key) == key || hashedSessionDirName.MatchString(key)
}

// errLegacyBusy reports a session whose lock another process holds.
var errLegacyBusy = errors.New("session busy")

// migrateLegacySession moves one session's flat files under both its locks.
// With wait false it gives up at once when a lock is busy.
func migrateLegacySession(root, key string, files *legacyFiles, wait bool) error {
	dir := filepath.Join(root, key)
	l, err := acquireLock(filepath.Join(dir, sessionLockFileName), wait, true, nil)
	if err != nil {
		return err
	}
	if l == nil {
		return errLegacyBusy
	}
	defer l.release(false)
	// Not touched: an older binary's lock stays idle for the sweep.
	ll, err := acquireLock(filepath.Join(root, key+".json.lock"), wait, false, nil)
	if err != nil {
		return err
	}
	if ll == nil {
		return errLegacyBusy
	}
	defer ll.release(false)

	var errs []error
	for _, name := range files.markers {
		errs = append(errs, moveLegacyMarker(root, dir, name))
	}
	if files.state != "" {
		errs = append(errs, moveLegacyState(filepath.Join(root, files.state), dir))
	}
	return errors.Join(errs...)
}

// moveLegacyMarker renames a flat marker into the session directory, keeping
// its event ID.
func moveLegacyMarker(root, dir, name string) error {
	base, kind, _ := parseMarkerName(name)
	id := strings.TrimPrefix(name[len(base)+1+len(kind):], ".")
	if id == "" {
		id = "legacy"
	}
	dst := filepath.Join(dir, kind+"."+id)
	for n := 1; ; n++ {
		if _, err := os.Lstat(dst); os.IsNotExist(err) {
			break
		} else if err != nil {
			return fmt.Errorf("failed to inspect marker %s: %w", dst, err)
		}
		dst = filepath.Join(dir, kind+"."+id+"."+strconv.Itoa(n))
	}
	if err := renameWithRetry(filepath.Join(root, name), dst); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to move legacy marker %s: %w", name, err)
	}
	return nil
}

// moveLegacyState moves a flat session file into the session directory, or
// folds its active signals into markers when the session already has a state.
func moveLegacyState(src, dir string) error {
	dst := filepath.Join(dir, sessionStateFileName)
	if _, err := os.Lstat(dst); os.IsNotExist(err) {
		if err := renameWithRetry(src, dst); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to move legacy session file %s: %w", filepath.Base(src), err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to inspect session file %s: %w", dst, err)
	}
	state, _, err := readSessionFile(src)
	if err != nil {
		return fmt.Errorf("legacy session file %s: %w", filepath.Base(src), err)
	}
	if state != nil {
		if state.Aborted {
			if err := writeLegacySignal(dir, abortMarkerKind, markerRecord{SessionID: state.SessionID}, state.UpdatedAt); err != nil {
				return err
			}
		}
		if state.Tainted {
			rec := markerRecord{SessionID: state.SessionID, ToolName: "unknown tool", At: state.UpdatedAt}
			if src := state.TaintSource; src != nil {
				rec.ToolName, rec.At = src.ToolName, src.At
			}
			if err := writeLegacySignal(dir, taintMarkerKind, rec, rec.At); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(src); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove legacy session file %s: %w", filepath.Base(src), err)
	}
	return nil
}

// writeLegacySignal writes a marker dated at, so it expires with the signal
// it carries. A date that cannot be set leaves the marker fresh (conservative).
func writeLegacySignal(dir, kind string, rec markerRecord, at time.Time) error {
	path := markerPathIn(dir, kind)
	if err := writeMarker(path, rec); err != nil {
		return err
	}
	if !at.IsZero() && at.Before(time.Now()) {
		_ = os.Chtimes(path, at, at)
	}
	return nil
}

// recordLegacyCheck stores the directory modification time seen by a check
// that found no flat files.
func recordLegacyCheck(path string, rootModTime time.Time) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_ = f.Close()
	_ = os.Chtimes(path, rootModTime, rootModTime)
}

// removeLegacyFiles deletes one session's flat state file and the flat
// markers listed with it, the state first (invariant 5 in marker.go). Used
// by ClearSession, under the session lock, so a clear also recovers a session
// whose flat files could not be migrated.
func removeLegacyFiles(sessionID string) error {
	root := GetSessionsDir()
	if root == "" {
		return errSessionStateUnavailable
	}
	groups, err := listLegacyFiles(root)
	if err != nil {
		return err
	}
	files := groups[SafeSessionDirName(sessionID)]
	if files == nil {
		return nil
	}
	var errs []error
	if files.state != "" {
		if err := os.Remove(filepath.Join(root, files.state)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("failed to remove legacy session file: %w", err))
		}
	}
	for _, name := range files.markers {
		errs = append(errs, removeMarker(filepath.Join(root, name)))
	}
	return errors.Join(errs...)
}
