package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"jev-guard/internal/accountprofile"
	"jev-guard/pkg/auditlog"
	"jev-guard/pkg/boundary"
)

// DefaultSessionTTL defines how long an inactive session intent remains valid.
// It is the fallback used when no TTL has been configured via SetSessionTTL.
const DefaultSessionTTL = 30 * time.Minute

var sessionTTL atomic.Int64

func init() {
	sessionTTL.Store(int64(DefaultSessionTTL))
}

// SetSessionTTL overrides the intent TTL used by LoadSession and ListSessions.
// Non-positive values restore DefaultSessionTTL.
func SetSessionTTL(ttl time.Duration) {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	sessionTTL.Store(int64(ttl))
}

// SessionTTL returns the intent TTL currently in effect.
func SessionTTL() time.Duration {
	return time.Duration(sessionTTL.Load())
}

// Named sub-patterns for abort detection; combined into abortPattern.
const (
	// abortAffirmative matches imperatives such as "stop", "please cancel the build", "wait, abort!".
	abortAffirmative = `(?i)^\s*(?:please\s+|wait[!,.]*\s*|hey[!,.]*\s*)?(?:stop|cancel|abort|halt|terminate|kill|quit)(?:!(?:\s+.*)?|(?:\s+(?:please|now|immediately|right\s+now|that|it|all|everything|running|execution|operation|(?:the|this)\s+(?:build|task|run|process|command|execution|operation)))?\s*(?:[!.]|$|\bplease\b))`

	// abortLeadIn matches optional interjections before a negated imperative,
	// e.g. "No, don't run this", "Wait, don't do that", "Stop, don't run this".
	abortLeadIn = `(?:(?:no|wait|stop|hey)(?:[!,.]+\s*|\s+))*`

	// abortNegatedLegacy matches "don't/do not" + proceed-like verbs; any trailing text is accepted
	// (e.g. "don't proceed with the migration").
	abortNegatedLegacy = `(?i)^\s*` + abortLeadIn + `(?:don['’]?t|do\s+not)\s+(?:do\s+that|run\s+that|proceed|continue|execute|go\s+ahead)\b`

	// abortNegatedImperative matches "don't/do not/never" + verb + optional vague object,
	// e.g. "do not run this", "don't push anything", "never delete that".
	// A specific object ("dont modify package.json") is a scoped instruction, not an abort.
	// An optional lead-in ("no,", "wait,") and trailing adverb ("yet", "again") are accepted; apostrophes may be ' or ’ (U+2019) or omitted.
	abortNegatedImperative = `(?i)^\s*` + abortLeadIn + `(?:(?:don['’]?t|do\s+not|never)\s+(?:run|execute|delete|remove|rm|drop|push|commit|deploy|overwrite|change|modify|touch|do|proceed|continue)(?:\s+(?:this|that|it|these|those|anything|everything)(?:\s+(?:command|task|build|process|operation|change|changes))?)?(?:\s+(?:yet|again|now|anymore|for\s+now))?\s*(?:[!.,]|$|\bplease\b))`

	// abortNeverMind matches "never mind" / "nevermind", optionally followed by more text.
	abortNeverMind = `(?i)^\s*never\s*mind\b`
)

var (
	abortPattern = regexp.MustCompile(abortAffirmative + `|` + abortNegatedLegacy + `|` + abortNegatedImperative + `|` + abortNeverMind)
	// safeSessionIDRegex admits the IDs stored under their own name. Lowercase only, so
	// IDs that differ only by letter case cannot share a file on a case-insensitive file system.
	safeSessionIDRegex = regexp.MustCompile(`^[a-z0-9_\-]+$`)
	// Older releases put hashes in the verbatim namespace. Reserve those names
	// so an old cache file or marker cannot be mistaken for a different session.
	legacySessionHash = regexp.MustCompile(`^[0-9a-f]{32}$`)

	reservedWindowsNames = map[string]bool{
		"CON": true, "PRN": true, "AUX": true, "NUL": true,
		"COM0": true, "LPT0": true,
		"COM1": true, "COM2": true, "COM3": true, "COM4": true,
		"COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
		"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true,
		"LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	}
)

func isReservedWindowsName(name string) bool {
	return reservedWindowsNames[strings.ToUpper(name)]
}

// isLegacySessionFile reports whether a session filename is in the old bare hash namespace.
func isLegacySessionFile(name string) bool {
	return legacySessionHash.MatchString(strings.TrimSuffix(name, ".json"))
}

// SessionState records the active user prompt and turn context for a session.
type SessionState struct {
	SessionID string `json:"session_id"`
	TurnID    int    `json:"turn_id"`
	TurnKey   string `json:"turn_key,omitempty"`
	// TurnUnusable means the ingested turn_id named no turn, so the prompt is never positive intent.
	TurnUnusable bool      `json:"turn_unusable,omitempty"`
	Prompt       string    `json:"prompt"`
	UpdatedAt    time.Time `json:"updated_at"`
	Aborted      bool      `json:"aborted,omitempty"`
	// Tainted is set by a PostToolUse hook after an untrusted tool (WebFetch,
	// WebSearch, MCP) returned content into the agent's context. It lasts until
	// end-turn clears the session, ingest records the next prompt, or no taint
	// event has arrived for the session TTL (each one refreshes TaintSource.At).
	Tainted     bool         `json:"tainted,omitempty"`
	TaintSource *TaintSource `json:"taint_source,omitempty"`
}

// TaintSource records which untrusted tool tainted a session and when.
type TaintSource struct {
	ToolName string    `json:"tool_name"`
	At       time.Time `json:"at"`
}

// GetJevguardDir returns the jev-guard directory, ~/.jevguard under the OS account
// home, the same home that holds the user config and trust registry. HOME and
// JEV_GUARD_HOME are deliberately ignored, so a repository or hook process cannot
// redirect session state (see accountprofile.StateDir). It returns "" when the
// account home is unavailable.
func GetJevguardDir() string {
	return accountprofile.StateDir()
}

// GetSessionsDir returns the directory where session intent cache files reside,
// or "" when the account home is unavailable.
func GetSessionsDir() string {
	dir := GetJevguardDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "sessions")
}

// GetJudgmentCacheDir returns the directory where cached semantic judgments reside,
// or "" when the account home is unavailable.
func GetJudgmentCacheDir() string {
	dir := GetJevguardDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "cache", "judgments")
}

var errSessionStateUnavailable = errors.New("session state unavailable: cannot resolve the OS account home")

// hashedSessionPrefix starts the file name of every session ID that is not stored
// under its own name.
const hashedSessionPrefix = "h_"

// SafeSessionFileName generates a sanitized filename for a session ID. A lowercase ID
// of letters, digits, '_' and '-' (at most 64 bytes) is used directly unless it is
// a Windows device name, starts with the hash prefix, or looks like a legacy bare
// hash. Every other ID maps to h_<32 lowercase hex>.json, the first 16 bytes of
// its SHA-256, so IDs that differ only by case stay distinct on disk.
func SafeSessionFileName(sessionID string) string {
	cleaned := strings.TrimSpace(sessionID)
	if cleaned == "" {
		cleaned = "default"
	}

	if len(cleaned) <= 64 && safeSessionIDRegex.MatchString(cleaned) && !isReservedWindowsName(cleaned) &&
		!strings.HasPrefix(cleaned, hashedSessionPrefix) && !legacySessionHash.MatchString(cleaned) {
		return cleaned + ".json"
	}

	// Hashing also prevents path traversal and Windows reserved device names.
	h := sha256.Sum256([]byte(cleaned))
	return hashedSessionPrefix + hex.EncodeToString(h[:16]) + ".json"
}

// SessionFilePath returns the absolute file path for a session's cache file,
// or "" when the account home is unavailable.
func SessionFilePath(sessionID string) string {
	dir := GetSessionsDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, SafeSessionFileName(sessionID))
}

// IsNegativeIntent checks if a prompt expresses an explicit command to abort, cancel, or stop.
func IsNegativeIntent(prompt string) bool {
	return abortPattern.MatchString(prompt)
}

// SaveSession atomically replaces the session state on disk. It holds the
// session lock so it cannot interleave with MarkTainted or EndTurn, and it
// retires the taint and abort markers published before it, as far as the new
// state no longer carries them (see the invariants in marker.go). If an abort
// prompt cannot be saved (for example on a lock timeout), it writes an abort
// marker so the gate still holds, and returns the error.
func SaveSession(state *SessionState) error {
	if state == nil {
		return fmt.Errorf("session state cannot be nil")
	}
	abort := state.Aborted || IsNegativeIntent(state.Prompt)
	err := withSessionLock(state.SessionID, func() error {
		markers, err := markersFor(state.SessionID)
		if err != nil {
			return err
		}
		if err := saveSessionLocked(state); err != nil {
			return err
		}
		return markers.retire(state)
	})
	if err != nil && abort {
		path := abortMarkerPath(state.SessionID)
		if markerErr := writeMarkerFunc(path, markerRecord{SessionID: state.SessionID}); markerErr != nil {
			return fmt.Errorf("%w; abort marker also failed: %v", err, markerErr)
		}
		return fmt.Errorf("%w; abort recorded in marker %s", err, path)
	}
	return err
}

func saveSessionLocked(state *SessionState) error {
	sessionsDir := GetSessionsDir()
	if err := os.MkdirAll(sessionsDir, 0700); err != nil {
		return fmt.Errorf("failed to create sessions directory: %w", err)
	}

	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = time.Now().UTC()
	}

	// If prompt is an abort command, flag session as aborted and clear positive prompt
	if IsNegativeIntent(state.Prompt) {
		state.Aborted = true
		state.Prompt = ""
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize session state: %w", err)
	}

	targetPath := SessionFilePath(state.SessionID)
	tempPath := fmt.Sprintf("%s.tmp.%d.%d.%d", targetPath, os.Getpid(), time.Now().UnixNano(), tempSeq.Add(1))

	if err := os.WriteFile(tempPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write temporary session file: %w", err)
	}

	if err := renameWithRetry(tempPath, targetPath); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to commit session file: %w", err)
	}
	return nil
}

// tempSeq guarantees unique temp file names across concurrent saves.
var tempSeq atomic.Uint64

// Retry parameters for transient filesystem errors. Variables so tests can
// override them. Worst case: 9 sleeps of 5+10+20+40+50*5 = 325ms.
var (
	retryAttempts = 10
	retryBackoff  = 5 * time.Millisecond
	retryMaxSleep = 50 * time.Millisecond
	retrySleep    = time.Sleep
	retryable     = isTransientFSError
	renameFunc    = replaceFile
	readFileFunc  = readSharedFile
)

// retryTransient runs fn until it succeeds, returns a non-transient error, or
// retryAttempts is exhausted, sleeping with capped exponential backoff between
// attempts. Only errors accepted by retryable are retried.
func retryTransient(fn func() error) error {
	delay := retryBackoff
	for attempt := 1; ; attempt++ {
		err := fn()
		if err == nil || attempt >= retryAttempts || !retryable(err) {
			return err
		}
		retrySleep(delay)
		delay *= 2
		if delay > retryMaxSleep {
			delay = retryMaxSleep
		}
	}
}

// renameWithRetry replaces dst with src. The target is never removed first, so
// concurrent readers always see either the old or the new file. Readers in
// this package share delete access on Windows and do not block it; transient
// failures from other openers (older binaries, scanners) are retried with a
// short bounded backoff; other errors return immediately.
func renameWithRetry(src, dst string) error {
	return retryTransient(func() error { return renameFunc(src, dst) })
}

// statWithRetry stats path, retrying transient errors: on Windows without
// POSIX delete semantics, a removed file that a reader still holds open stays
// listed and reports access denied until the reader closes it.
func statWithRetry(stat func(string) (os.FileInfo, error), path string) (os.FileInfo, error) {
	var info os.FileInfo
	err := retryTransient(func() error {
		var err error
		info, err = stat(path)
		return err
	})
	return info, err
}

// readFileWithRetry reads path, retrying transient errors (on Windows, a file
// pending deletion or one another process opened without sharing). Missing
// files and other permanent errors are returned immediately.
func readFileWithRetry(path string) ([]byte, error) {
	var data []byte
	err := retryTransient(func() error {
		var err error
		data, err = readFileFunc(path)
		return err
	})
	return data, err
}

// LoadSession reads the session state from disk, folding in fresh taint and
// abort markers. Returns nil, nil if neither the session nor a marker exists.
// The markers are read before the session file (invariant 5 in marker.go).
// An expired session is removed, under the session lock and only if it is
// still expired, so a concurrent ingest is never deleted.
func LoadSession(sessionID string) (*SessionState, error) {
	markers, err := markersFor(sessionID)
	if err != nil {
		return nil, err
	}
	signals, err := markers.read()
	if err != nil {
		return nil, err
	}
	state, err := loadSessionFile(sessionID)
	if err != nil {
		return nil, err
	}
	return signals.apply(state, sessionID), nil
}

func loadSessionFile(sessionID string) (*SessionState, error) {
	state, expired, err := readSession(sessionID)
	if err != nil || !expired {
		return state, err
	}
	return reapExpiredSession(SessionFilePath(sessionID))
}

// reapExpiredSession handles a session file that a lock-free read found
// expired. A writer may have replaced it since, so it removes the file only if
// it is still expired under the session lock, and then returns whatever is
// there now. That way a fresh abort saved after the first read is neither
// deleted nor missed. If the lock is unavailable, the file stays in place.
func reapExpiredSession(path string) (*SessionState, error) {
	_ = withLockFile(path+".lock", func() error {
		if _, stillExpired, err := readSessionFile(path); err == nil && stillExpired {
			_ = os.Remove(path)
		}
		return nil
	})
	state, _, err := readSessionFile(path)
	return state, err
}

// readSession reads and decodes a session file without taking the lock. It
// returns nil state for an absent or expired session; expired reports the latter.
func readSession(sessionID string) (*SessionState, bool, error) {
	return readSessionFile(SessionFilePath(sessionID))
}

// readSessionFile reads and decodes the session file at path, like readSession.
func readSessionFile(path string) (*SessionState, bool, error) {
	data, err := readFileWithRetry(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to read session file: %w", err)
	}

	state, err := decodeSession(data)
	if err != nil {
		return nil, false, err
	}

	if isStale(state.UpdatedAt) {
		if !state.Tainted || state.TaintSource == nil || state.TaintSource.At.IsZero() || isStale(state.TaintSource.At) {
			return nil, true, nil
		}
		// A later taint keeps the session alive; the prompt, turn and abort
		// recorded at UpdatedAt have expired. A fresh abort marker still
		// applies on load.
		state.Prompt, state.TurnID, state.TurnKey, state.TurnUnusable = "", 0, "", false
		state.Aborted = false
	}
	return state, false, nil
}

// isStale reports whether a non-zero time is older than the session TTL.
func isStale(t time.Time) bool {
	return !t.IsZero() && time.Since(t) > SessionTTL()
}

// lastActivity is the later of the session's UpdatedAt and its taint time.
// Each taint event refreshes the taint time, so a session that keeps receiving
// untrusted output stays tainted while its prompt expires on schedule.
func (s *SessionState) lastActivity() time.Time {
	if s.Tainted && s.TaintSource != nil && s.TaintSource.At.After(s.UpdatedAt) {
		return s.TaintSource.At
	}
	return s.UpdatedAt
}

// decodeSession parses the content of a session file.
func decodeSession(data []byte) (*SessionState, error) {
	var state SessionState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("failed to parse session file: %w", err)
	}
	return &state, nil
}

// ClearPositiveIntent removes a session's prompt and turn (Prompt, TurnID, TurnKey)
// after a failed or empty ingest, so an earlier prompt's intent never approves calls
// made for a prompt that was not recorded. Everything else is kept: an abort, a taint,
// and their markers. An absent or expired session needs nothing. An unreadable session
// file is left in place and its error returned; the gate already fails closed for it.
func ClearPositiveIntent(sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		sessionID = "default"
	}
	return withSessionLock(sessionID, func() error {
		state, _, err := readSession(sessionID)
		if err != nil || state == nil {
			return err
		}
		if state.Prompt == "" && state.TurnID == 0 && state.TurnKey == "" {
			return nil
		}
		state.SessionID = sessionID
		state.Prompt, state.TurnID, state.TurnKey = "", 0, ""
		return saveSessionLocked(state)
	})
}

// ErrTaintNotRecorded marks a MarkTainted failure in which neither the taint
// marker nor the session state could be written.
var ErrTaintNotRecorded = errors.New("taint not recorded")

// MarkTainted records that toolName returned untrusted content into the
// session. It first writes its own taint marker without the lock, so a lock
// timeout or a failed state write still leaves the session tainted for the
// gate. It then merges the taint into the state under the session lock: it
// re-reads the current state and only adds the taint, so it never clears an
// abort flag or replaces a newer prompt. The merge is skipped when a later
// prompt or end-turn already retired the marker (invariant 3 in marker.go). A
// missing or expired session is created with an empty prompt. An unreadable
// session file is left untouched and reported as an error. The error wraps
// ErrTaintNotRecorded only when both writes failed.
func MarkTainted(sessionID, toolName string, at time.Time) error {
	if strings.TrimSpace(sessionID) == "" {
		sessionID = "default"
	}
	src := TaintSource{ToolName: toolName, At: at.UTC()}
	marker := taintMarkerPath(sessionID)
	markerErr := writeMarkerFunc(marker, markerRecord{SessionID: sessionID, ToolName: src.ToolName, At: src.At})
	requiredMarker := marker
	if markerErr != nil {
		requiredMarker = ""
	}
	err := mergeTaint(sessionID, src, requiredMarker)
	switch {
	case err == nil:
		return nil
	case markerErr == nil:
		return fmt.Errorf("session state not updated, taint kept in marker %s: %w", marker, err)
	default:
		return fmt.Errorf("%w: marker: %v; session state: %v", ErrTaintNotRecorded, markerErr, err)
	}
}

// mergeTaint adds the taint to the session file. With a non-empty marker it
// merges only while that marker exists, then removes it, since the session
// file now carries the taint.
func mergeTaint(sessionID string, src TaintSource, marker string) error {
	return withSessionLock(sessionID, func() error {
		if marker != "" {
			if _, err := os.Stat(marker); err != nil {
				if os.IsNotExist(err) {
					return nil // retired by a later prompt or end-turn
				}
				return fmt.Errorf("failed to check marker %s: %w", marker, err)
			}
		}
		state, _, err := readSession(sessionID)
		if err != nil {
			return err
		}
		if state == nil {
			state = &SessionState{SessionID: sessionID}
		}
		state.Tainted = true
		if state.TaintSource == nil || !state.TaintSource.At.After(src.At) {
			state.TaintSource = &src // the newest taint sets the taint's lifetime
		}
		if err := saveSessionLocked(state); err != nil {
			return err
		}
		if marker != "" {
			_ = removeMarker(marker)
		}
		return nil
	})
}

// EndTurn clears a session's prompt and taint at the end of a reply. An
// aborted session is kept (aborted is true) so background work stays held.
// The check and the removal happen under the session lock, so an abort
// recorded concurrently by ingest is never deleted.
func EndTurn(sessionID string) (aborted bool, err error) {
	err = withSessionLock(sessionID, func() error {
		state, _, err := readSession(sessionID)
		if err != nil {
			return err
		}
		markers, err := markersFor(sessionID)
		if err != nil {
			return err
		}
		markerAbort, err := markers.hasFreshAbort()
		if err != nil {
			return err
		}
		if (state != nil && state.Aborted) || markerAbort {
			aborted = true
			return nil
		}
		return removeSessionFile(sessionID, markers)
	})
	return aborted, err
}

// ClearSession deletes the session cache file and markers for a specific session ID.
func ClearSession(sessionID string) error {
	return withSessionLock(sessionID, func() error {
		markers, err := markersFor(sessionID)
		if err != nil {
			return err
		}
		return removeSessionFile(sessionID, markers)
	})
}

// removeSessionFile deletes the session file and the listed markers; markers
// published after the listing survive (see marker.go). The lock file is kept;
// only the sweep removes lock files (see sweep.go).
func removeSessionFile(sessionID string, markers *sessionMarkers) error {
	err := os.Remove(SessionFilePath(sessionID))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove session file: %w", err)
	}
	return removeMarkers(markers.Paths)
}

// ClearAllSessions deletes all cached session files, including legacy files and markers.
// Session files and cached judgments are cleared independently, and each
// failure is reported under its own heading, so a failure of one never hides
// or masks the result of the other.
func ClearAllSessions() error {
	var errs []error
	if err := clearSessionFiles(); err != nil {
		errs = append(errs, fmt.Errorf("failed to clear session files: %w", err))
	}
	// Judgments live separately and can outlast the sessions directory.
	if _, err := ClearJudgmentCache(); err != nil {
		errs = append(errs, fmt.Errorf("failed to clear judgment cache: %w", err))
	}
	return errors.Join(errs...)
}

func clearSessionFiles() error {
	sessionsDir := GetSessionsDir()
	if sessionsDir == "" {
		return errSessionStateUnavailable
	}
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to read sessions directory: %w", err)
	}

	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		_, _, isMarker := parseMarkerName(name)
		if !entry.IsDir() && (strings.HasSuffix(name, ".json") || isMarker || strings.Contains(name, ".tmp.")) {
			path := filepath.Join(sessionsDir, name)
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("failed to remove %s: %w", path, err))
			}
		}
	}
	return errors.Join(errs...)
}

// UnreadableSession describes a session file that exists but could not be
// read or decoded. The gate fails closed for such sessions, so callers that
// list sessions should report them rather than skip them.
type UnreadableSession struct {
	// FileName is the session file's base name (a sanitized or hashed session ID plus ".json").
	FileName string
	Err      error
}

// SessionScan is the result of ScanSessions.
type SessionScan struct {
	Active     []*SessionState
	Unreadable []UnreadableSession
}

// ListSessions returns all active, non-expired sessions. Unreadable session
// files are omitted; use ScanSessions to see them.
func ListSessions() ([]*SessionState, error) {
	scan, err := ScanSessions()
	if err != nil {
		return nil, err
	}
	return scan.Active, nil
}

// ScanSessions reads every session file and folds in its taint and abort
// markers with the same semantics as LoadSession, so a session that exists
// only as a marker is listed too. As in LoadSession, all markers are read
// before any session file (invariant 5 in marker.go), and a marker-only
// session's file is read too, since a merge may have created it meanwhile.
// Valid, non-expired sessions are returned in Active, ordered by file name;
// expired sessions and stale temp files are removed; files that cannot be
// read or decoded are returned in Unreadable and left in place.
func ScanSessions() (*SessionScan, error) {
	scan := &SessionScan{}
	sessionsDir := GetSessionsDir()
	if sessionsDir == "" {
		return nil, errSessionStateUnavailable
	}
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return scan, nil
		}
		return nil, fmt.Errorf("failed to read sessions directory: %w", err)
	}
	markers := groupMarkers(entries)
	signals := map[string]*markerSignals{}
	signalErrs := map[string]error{}
	for name, m := range markers {
		if signals[name], err = m.read(); err != nil {
			signalErrs[name] = err
		}
	}

	for _, entry := range entries {
		name := entry.Name()
		if strings.Contains(name, ".tmp.") {
			if entry.IsDir() {
				continue
			}
			if info, err := entry.Info(); err == nil {
				if time.Since(info.ModTime()) > 5*time.Minute {
					_ = os.Remove(filepath.Join(sessionsDir, name))
				}
			}
			continue
		}
		if strings.HasSuffix(name, ".json") && !isLegacySessionFile(name) && markers[name] == nil {
			markers[name] = &sessionMarkers{}
		}
	}

	for _, name := range sortedBases(markers) {
		fullPath := filepath.Join(sessionsDir, name)
		state, expired, err := readSessionFile(fullPath)
		if err != nil {
			scan.Unreadable = append(scan.Unreadable, UnreadableSession{FileName: name, Err: err})
			continue
		}
		if expired {
			if state, err = reapExpiredSession(fullPath); err != nil {
				scan.Unreadable = append(scan.Unreadable, UnreadableSession{FileName: name, Err: err})
				continue
			}
		}
		if err := signalErrs[name]; err != nil {
			scan.Unreadable = append(scan.Unreadable, UnreadableSession{FileName: name, Err: err})
			continue
		}
		if sig := signals[name]; sig != nil {
			state = sig.apply(state, strings.TrimSuffix(name, ".json"))
		}
		if state != nil {
			scan.Active = append(scan.Active, state)
		}
	}
	return scan, nil
}

// IsJevguardPath checks if a given file path is located inside ~/.jevguard or targets the security cache.
//
// It also reports true when the path, or the jev-guard directory, cannot be canonicalized
// because a resolution limit was reached (boundary.ErrResolutionLimit: the path is too long
// for the OS, or the evaluation's resolution budget is spent). Such a path could be a symlink
// or junction alias of the jev-guard directory, and anti-tampering is an unconditional DENY:
// an unverifiable path must not downgrade it to an ASK the user could approve. A path over
// the OS limit cannot be opened anyway, so denying it blocks nothing that could have run.
func IsJevguardPath(targetPath string) bool {
	return IsJevguardPathWithLookups(targetPath, nil)
}

// IsJevguardPathWithLookups checks a direct target within the invocation's path scope.
func IsJevguardPathWithLookups(targetPath string, lookups *boundary.PathLookups, protected ...string) bool {
	if strings.TrimSpace(targetPath) == "" {
		return false
	}
	home, err := CanonicalJevguardDirWithLookups(lookups)
	if err != nil {
		return true
	}
	in, err := IsJevguardPathInWithLookups(home, targetPath, lookups, protected...)
	return in || err != nil
}

// IsJevguardSpellingsWithLookups is IsJevguardPathWithLookups for several spellings of one
// target (decoded URI forms, forms joined to a working directory): it reports true when any
// spelling is a jev-guard path, or when the spellings could not be verified (see
// jevguardSpellingsIn).
func IsJevguardSpellingsWithLookups(spellings []string, lookups *boundary.PathLookups, protected ...string) bool {
	home, err := CanonicalJevguardDir()
	if err != nil {
		for _, s := range spellings {
			if strings.TrimSpace(s) != "" {
				return true
			}
		}
		return false
	}
	var candidates []string
	for _, s := range spellings {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			candidates = append(candidates, jevguardPathCandidates(trimmed)...)
		}
	}
	in, err := jevguardSpellingsIn(home, candidates, lookups, protected...)
	return in || err != nil
}

// CanonicalJevguardDir returns the jev-guard directory (GetJevguardDir) with its symlinks
// resolved, or as configured when it cannot be resolved for another reason (such as not
// existing yet). The error matches boundary.ErrResolutionLimit when a resolution limit was
// reached. Callers checking many paths in one evaluation resolve it once and pass it to
// IsJevguardPathIn.
func CanonicalJevguardDir() (string, error) {
	return CanonicalJevguardDirWithLookups(nil)
}

// CanonicalJevguardDirWithLookups is CanonicalJevguardDir using lookups's boundary scope
// when one is set.
func CanonicalJevguardDirWithLookups(lookups *boundary.PathLookups) (string, error) {
	cleanHome := GetJevguardDir()
	if cleanHome == "" {
		return "", nil
	}
	canonHome, err := lookups.CanonicalizePath(cleanHome)
	if errors.Is(err, boundary.ErrResolutionLimit) {
		return "", err
	}
	if err == nil && canonHome != "" {
		return canonHome, nil
	}
	return cleanHome, nil
}

// IsJevguardPathIn is IsJevguardPath against home, the result of CanonicalJevguardDir. It
// reports true for a path that names a protected file or lies inside home once its symlinks
// are resolved, and an error matching boundary.ErrResolutionLimit, with false, when the path
// could not be resolved within a resolution limit. The caller decides how to fail closed.
func IsJevguardPathIn(home, targetPath string) (bool, error) {
	return IsJevguardPathInWithLookups(home, targetPath, nil)
}

// IsJevguardPathInWithLookups shares missing leaf lookups with the other checks
// in the invocation.
func IsJevguardPathInWithLookups(home, targetPath string, lookups *boundary.PathLookups, protected ...string) (bool, error) {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return false, nil
	}

	return jevguardSpellingsIn(home, jevguardPathCandidates(trimmed), lookups, protected...)
}

// jevguardSpellingsIn checks spellings of one target against home. A match wins over any
// error. Otherwise the first resolution-limit error is returned, so the caller fails closed,
// except an OS name-too-long error (boundary.ErrOSNameTooLong) when another spelling resolved
// without error: the OS rejected a name in that spelling, so no open reaches it, and the
// target is the spelling that resolved (an escaped file: URI leaf can be over the name limit
// while its decoded name is not). With no spelling resolved, that error is returned as well.
func jevguardSpellingsIn(home string, candidates []string, lookups *boundary.PathLookups, protected ...string) (bool, error) {
	var limitErr, nameErr error
	resolved := false
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		in, err := isJevguardPathCandidate(home, candidate, lookups, protected...)
		switch {
		case in:
			return true, nil
		case err == nil:
			resolved = true
		case errors.Is(err, boundary.ErrOSNameTooLong):
			if nameErr == nil {
				nameErr = err
			}
		case limitErr == nil:
			limitErr = err
		}
	}
	if limitErr != nil {
		return false, limitErr
	}
	if !resolved {
		return false, nameErr
	}
	return false, nil
}

func isJevguardPathCandidate(home, candidate string, lookups *boundary.PathLookups, protected ...string) (bool, error) {
	if candidate == "" {
		return false, nil
	}

	// Expand ~ to user home directory
	if strings.HasPrefix(candidate, "~") {
		if userHome, err := os.UserHomeDir(); err == nil && userHome != "" {
			candidate = boundary.JoinPath(userHome, strings.TrimLeft(strings.TrimPrefix(candidate, "~"), `/\`))
		}
	}

	// Check if the path lexically contains .jevguard directory or configuration segment
	normalized := strings.ToLower(filepath.ToSlash(filepath.Clean(candidate)))
	for _, segment := range strings.Split(normalized, "/") {
		switch segment {
		case ".jevguard", ".jevguard.json", "jevguard.json", ".jevguard.log", ".jevguard.log.1", ".jevguard.log.lock":
			return true, nil
		}
	}

	// CanonicalizePath makes a relative path absolute itself, keeping its ".." components
	// for the walk to apply after the symlinks before them, as the OS does.
	absTarget := candidate
	canonTarget, err := lookups.CanonicalizePath(absTarget)
	if errors.Is(err, boundary.ErrResolutionLimit) {
		return false, err
	}
	if err == nil && canonTarget != "" {
		absTarget = canonTarget
	} else if abs, err := filepath.Abs(absTarget); err == nil {
		absTarget = abs
	}

	for _, file := range protected {
		if sameProtectedFile(file, absTarget) || sameProtectedFile(file, candidate) {
			return true, nil
		}
	}
	return boundary.IsSubPath(home, absTarget), nil
}

func sameProtectedFile(file, target string) bool {
	if runtime.GOOS == "windows" {
		target = auditlog.LivePath(target)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(file, target)
	}
	return file == target
}

// maxURIDecodeRounds bounds iterative percent-decoding of file: URIs so
// double- or multi-encoded spellings are caught without unbounded work.
const maxURIDecodeRounds = 4

// jevguardPathCandidates returns the raw trimmed target followed by any local path
// spellings extracted from a file: URI (raw and leniently percent-decoded, matching
// harness.FileURIPath, with bounded iterative decoding for multi-encoded escapes).
func jevguardPathCandidates(trimmed string) []string {
	candidates := []string{trimmed}
	add := func(v string) {
		if v == "" {
			return
		}
		for _, existing := range candidates {
			if existing == v {
				return
			}
		}
		candidates = append(candidates, v)
	}
	name, ok := fileURILocalName(trimmed)
	if !ok {
		return candidates
	}
	add(filepath.FromSlash(stripLeadingDriveSlash(name)))
	cur := name
	for i := 0; i < maxURIDecodeRounds; i++ {
		next := percentDecodeLenient(cur)
		if next == cur {
			break
		}
		add(filepath.FromSlash(stripLeadingDriveSlash(next)))
		cur = next
	}
	return candidates
}

// fileURILocalName extracts the local path portion of a "file:" URI before percent-decoding,
// dropping query/fragment suffixes and any "//host" authority (matching harness.FileURIPath).
func fileURILocalName(value string) (string, bool) {
	if len(value) < len("file:") || !strings.EqualFold(value[:len("file:")], "file:") {
		return "", false
	}
	rest := value[len("file:"):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[i:]
		} else {
			rest = ""
		}
	}
	return rest, rest != ""
}

func stripLeadingDriveSlash(name string) string {
	if len(name) >= 3 && name[0] == '/' && isASCIILetter(name[1]) && name[2] == ':' {
		return name[1:]
	}
	return name
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// percentDecodeLenient decodes every valid "%XX" escape and keeps any other "%" as written.
func percentDecodeLenient(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '%' && i+2 < len(value) && isHexDigit(value[i+1]) && isHexDigit(value[i+2]) {
			b.WriteByte(unhexDigit(value[i+1])<<4 | unhexDigit(value[i+2]))
			i += 2
			continue
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhexDigit(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
