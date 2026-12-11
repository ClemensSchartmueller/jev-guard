// Package transcript extracts the latest explicit user request from an
// Antigravity conversation transcript. The transcript format is not officially
// documented, so every failure mode here is reported as an error and callers
// are expected to fall back to stateless gating.
package transcript

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	chunkSize    = 64 << 10
	maxScanBytes = 8 << 20
	maxTextBytes = 8 << 10
)

// ErrNoUserInput means no explicit user message was found in the scanned window.
var ErrNoUserInput = errors.New("no user input found in transcript")

// ErrUnusableUserInput means the latest explicit user message exists but carries no usable text (empty, non-text, missing, malformed, truncated, or over the size cap).
var ErrUnusableUserInput = errors.New("latest user input in transcript has no usable text")

// ErrUntrustedLocation means the canonical transcript location is a symlink or lies behind one
// below the home directory, so the file it leads to may not be what Antigravity wrote.
var ErrUntrustedLocation = errors.New("transcript location is redirected")

var conversationIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)

type record struct {
	Type            string          `json:"type"`
	Source          string          `json:"source"`
	Content         json.RawMessage `json:"content"`
	TruncatedFields json.RawMessage `json:"truncated_fields"`
}

// LatestUserInput returns the content of the last USER_INPUT/USER_EXPLICIT record
// in the transcript at path. The path must resolve to the canonical transcript location of
// conversationID under home, otherwise an error is returned. No component of that location
// below home may be a symlink (ErrUntrustedLocation). If the latest explicit
// user record has no usable text, ErrUnusableUserInput (possibly wrapped) is returned
// and older messages are never used.
func LatestUserInput(path, conversationID, home string) (string, error) {
	resolved, err := validatePath(path, conversationID, home)
	if err != nil {
		return "", err
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", fmt.Errorf("open transcript: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat transcript: %w", err)
	}
	// The location may have been swapped between validation and open.
	if current, err := os.Lstat(resolved); err != nil || !os.SameFile(info, current) {
		return "", fmt.Errorf("transcript changed while opening: %w", ErrUntrustedLocation)
	}
	return scanBackwards(f, info.Size())
}

func validatePath(path, conversationID, home string) (string, error) {
	if !conversationIDPattern.MatchString(conversationID) {
		return "", errors.New("invalid conversation id")
	}
	if strings.TrimSpace(path) == "" || strings.TrimSpace(home) == "" {
		return "", errors.New("transcript path or home directory is empty")
	}
	// Home itself may be a symlink (macOS /var, a relocated /home); nothing below it may be.
	expected, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	components := []string{".gemini", "antigravity", "brain", conversationID, ".system_generated", "logs", "transcript.jsonl"}
	for i, component := range components {
		expected = filepath.Join(expected, component)
		info, err := os.Lstat(expected)
		if err != nil {
			return "", fmt.Errorf("stat transcript location: %w", err)
		}
		if leaf := i == len(components)-1; (leaf && !info.Mode().IsRegular()) || (!leaf && !info.IsDir()) {
			return "", fmt.Errorf("%s is not a plain file or directory: %w", expected, ErrUntrustedLocation)
		}
	}
	got, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve transcript path: %w", err)
	}
	if !pathsEqual(got, expected) {
		return "", errors.New("transcript path is not the expected location for this conversation")
	}
	return expected, nil
}

func pathsEqual(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func scanBackwards(r io.ReaderAt, size int64) (string, error) {
	if size <= 0 {
		return "", ErrNoUserInput
	}
	bufSize := int64(chunkSize)
	if size < bufSize {
		bufSize = size
	}
	readBuf := make([]byte, bufSize)
	var carry lineCarry
	pos := size
	var scanned int64
	for pos > 0 && scanned < maxScanBytes {
		n := int64(chunkSize)
		if n > pos {
			n = pos
		}
		if rest := maxScanBytes - scanned; n > rest {
			n = rest
		}
		chunk := readBuf[:n]
		read, err := r.ReadAt(chunk, pos-n)
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("read transcript: %w", err)
		}
		if int64(read) != n {
			// The file shrank after stat; the buffer tail would hold stale bytes.
			// Wrap ErrUnusableUserInput so the gate clears any cached session intent.
			return "", fmt.Errorf("read transcript: short read: %w: %w", io.ErrUnexpectedEOF, ErrUnusableUserInput)
		}
		pos -= n
		scanned += n

		end := len(chunk)
		for {
			nl := bytes.LastIndexByte(chunk[:end], '\n')
			if nl < 0 {
				break
			}
			if text, found, err := inspectLine(carry.assemble(chunk[nl+1 : end])); err != nil || found {
				return text, err
			}
			end = nl
		}

		// chunk[:end] has no '\n' and is the start of the line ending with carry.
		if pos == 0 {
			if text, found, err := inspectLine(carry.assemble(chunk[:end])); err != nil || found {
				return text, err
			}
		} else if scanned < maxScanBytes {
			carry.push(chunk[:end])
		} else {
			carry.reset()
		}
	}
	return "", ErrNoUserInput
}

type lineCarry struct {
	parts [][]byte // suffix segments of an unfinished line, stored right-to-left
	size  int
}

func (c *lineCarry) push(prefix []byte) {
	if len(prefix) == 0 {
		return
	}
	c.parts = append(c.parts, bytes.Clone(prefix))
	c.size += len(prefix)
}

func (c *lineCarry) reset() {
	c.parts = nil
	c.size = 0
}

// assemble joins prefix with any carried suffix segments and resets c.
// When nothing is carried, prefix is returned directly without allocating.
func (c *lineCarry) assemble(prefix []byte) []byte {
	if c.size == 0 {
		return prefix
	}
	line := make([]byte, len(prefix)+c.size)
	off := copy(line, prefix)
	for i := len(c.parts) - 1; i >= 0; i-- {
		off += copy(line[off:], c.parts[i])
	}
	c.reset()
	return line
}

// inspectLine reports whether line is the latest explicit user record. found is
// true for the first such record; it is returned with either text or an error,
// so an unusable latest record stops the backward scan instead of falling back.
func inspectLine(line []byte) (string, bool, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return "", false, nil
	}
	var rec record
	if err := json.Unmarshal(line, &rec); err != nil {
		// Fail closed if a malformed line may be an explicit user record.
		if bytes.Contains(line, []byte(`"USER_INPUT"`)) {
			return "", true, ErrUnusableUserInput
		}
		return "", false, nil
	}
	if rec.Type != "USER_INPUT" || rec.Source != "USER_EXPLICIT" {
		return "", false, nil
	}
	if bytes.Contains(bytes.ToLower(rec.TruncatedFields), []byte("content")) {
		return "", true, fmt.Errorf("latest user input is truncated in transcript: %w", ErrUnusableUserInput)
	}
	var content string
	if len(rec.Content) == 0 || json.Unmarshal(rec.Content, &content) != nil || strings.TrimSpace(content) == "" {
		return "", true, ErrUnusableUserInput
	}
	if len(content) > maxTextBytes {
		return "", true, fmt.Errorf("latest user input exceeds %d bytes: %w", maxTextBytes, ErrUnusableUserInput)
	}
	return content, true, nil
}
